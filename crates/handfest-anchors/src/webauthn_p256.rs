//! WebAuthn / passkey NIST P-256 (`COSE alg = -7`, `webauthn-p256`) biometric platform
//! authenticator assertions (Touch ID / Secure Enclave, Face ID passkeys, Windows Hello,
//! YubiKey Bio): pure-Rust verifier (`AssuranceLevel::Passkey`) that fails closed unless the
//! authenticator asserted both user presence (`UP`) and user verification (`UV`).

use std::collections::BTreeMap;

use handfest_core::ast::KeyId;
use handfest_core::base64::encode_standard;
use handfest_core::exact_json::{parse_exact_json, ExactJson};
use handfest_core::gate::{VerifiedAnchorProof, VerifiedMandate, VerifiedRevocation};

use crate::fido2::{
    sha256_bytes, take_slice, take_u8, validate_rp_id, MAX_AUTH_DATA_LEN, MAX_RP_ID_LEN,
};
use crate::p256::{decode_minimal_positive_be_u256, normalize_low_s, P256PublicKey};
use crate::revocation::{revocation_signing_payload, validate_revocation_metadata};
use crate::ssh_sk_p256::parse_p256_key_from_key_id;
use crate::{
    decode_lower_hex_var, signing_payload, validate_envelope_metadata, AnchorError, AnchorVerifier,
    AssuranceLevel, SignedMandate, SignedRevocation, FIDO2_FLAG_UP, MIN_AUTH_DATA_LEN,
};

/// Canonical `KeyId` scheme for WebAuthn NIST P-256 keys: `webauthn-p256:<130-lowercase-hex>`,
/// the uncompressed SEC1 point `0x04 || X || Y` (the same encoding as `ssh-sk-p256`).
pub const WEBAUTHN_P256_SCHEME: &str = "webauthn-p256";

/// Wire format version byte for [`WebauthnAssertionEnvelope`].
pub const WEBAUTHN_ENVELOPE_VERSION: u8 = 1;

/// WebAuthn `authenticatorData` User Verified (`UV`) flag bit (bit 2): the authenticator checked
/// a biometric or PIN, not merely a touch.
pub const WEBAUTHN_FLAG_UV: u8 = 0x04;

/// Domain-separation prefix hashed into the WebAuthn challenge of a `HANDFEST v1` mandate.
pub const WEBAUTHN_MANDATE_CHALLENGE_PREFIX: &[u8] = b"handfest-mandate-v1:";

/// Domain-separation prefix hashed into the WebAuthn challenge of a `HANDFEST REVOKE v1`
/// revocation; disjoint from [`WEBAUTHN_MANDATE_CHALLENGE_PREFIX`] so one can never be replayed
/// as the other.
pub const WEBAUTHN_REVOCATION_CHALLENGE_PREFIX: &[u8] = b"handfest-revoke-v1:";

const CLIENT_DATA_GET_TYPE: &str = "webauthn.get";
const MAX_CLIENT_DATA_JSON_LEN: usize = 4_096;
const MAX_ORIGIN_LEN: usize = 1_024;
/// Most characters of an untrusted value echoed into a refusal diagnostic.
const MAX_DIAGNOSTIC_VALUE_CHARS: usize = 128;
const MAX_DER_SIGNATURE_LEN: usize = 72;
const MAX_ENVELOPE_BYTES: usize = 1
    + 2
    + MAX_RP_ID_LEN
    + 2
    + MAX_AUTH_DATA_LEN
    + 2
    + MAX_CLIENT_DATA_JSON_LEN
    + 2
    + MAX_DER_SIGNATURE_LEN;

/// Canonical binary payload carried (as lowercase hex) inside `signature_hex` for
/// `webauthn-p256` assertions.
///
/// Big-endian wire layout, every length a `u16`:
/// - `version: u8` (`1`)
/// - `rp_id_len`, `rp_id` (UTF-8, `1..=255` bytes, no control or whitespace characters)
/// - `auth_data_len`, `auth_data` (raw WebAuthn `authenticatorData`, `37..=16384` bytes)
/// - `client_data_len`, `client_data_json` (UTF-8 `clientDataJSON`, `1..=4096` bytes)
/// - `signature_len`, `signature` (ASN.1 DER ECDSA signature, `1..=72` bytes) over
///   `auth_data || SHA-256(client_data_json)`
/// - Exact EOF (no trailing bytes permitted).
///
/// Every instance satisfies those bounds: the only constructors are [`Self::new`] and
/// [`Self::decode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebauthnAssertionEnvelope {
    rp_id: String,
    auth_data: Vec<u8>,
    client_data_json: String,
    signature_der: Vec<u8>,
}

impl WebauthnAssertionEnvelope {
    /// Builds an envelope, rejecting any field outside the wire-format bounds.
    pub fn new(
        rp_id: impl Into<String>,
        auth_data: Vec<u8>,
        client_data_json: impl Into<String>,
        signature_der: Vec<u8>,
    ) -> Result<Self, AnchorError> {
        let rp_id = rp_id.into();
        let client_data_json = client_data_json.into();
        validate_rp_id(&rp_id).map_err(AnchorError::InvalidSignature)?;
        check_len(
            "authenticatorData",
            auth_data.len(),
            MIN_AUTH_DATA_LEN,
            MAX_AUTH_DATA_LEN,
        )?;
        check_len(
            "clientDataJSON",
            client_data_json.len(),
            1,
            MAX_CLIENT_DATA_JSON_LEN,
        )?;
        check_len("signature", signature_der.len(), 1, MAX_DER_SIGNATURE_LEN)?;
        Ok(Self {
            rp_id,
            auth_data,
            client_data_json,
            signature_der,
        })
    }

    /// Returns the WebAuthn Relying Party ID this assertion claims.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// Serializes this envelope into its canonical length-prefixed binary representation.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![WEBAUTHN_ENVELOPE_VERSION];
        for field in [
            self.rp_id.as_bytes(),
            self.auth_data.as_slice(),
            self.client_data_json.as_bytes(),
            self.signature_der.as_slice(),
        ] {
            let len = u16::try_from(field.len())
                .expect("validated WebAuthn envelope field length fits in u16");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    /// Parses a canonical binary envelope, rejecting unknown versions, truncated or out-of-range
    /// fields, non-UTF-8 text, and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, AnchorError> {
        let mut cursor = bytes;
        let version = take_u8(&mut cursor)?;
        if version != WEBAUTHN_ENVELOPE_VERSION {
            return Err(AnchorError::InvalidSignature(format!(
                "unsupported WebAuthn assertion envelope version {version}"
            )));
        }
        let rp_id = take_utf8_field(&mut cursor, "rp_id")?;
        let auth_data = take_field(&mut cursor, "authenticatorData")?.to_vec();
        let client_data_json = take_utf8_field(&mut cursor, "clientDataJSON")?;
        let signature_der = take_field(&mut cursor, "signature")?.to_vec();
        if !cursor.is_empty() {
            return Err(AnchorError::InvalidSignature(format!(
                "WebAuthn assertion envelope has {} trailing byte(s)",
                cursor.len()
            )));
        }
        Self::new(rp_id, auth_data, client_data_json, signature_der)
    }
}

fn check_len(field: &str, len: usize, min: usize, max: usize) -> Result<(), AnchorError> {
    if len < min || len > max {
        return Err(AnchorError::InvalidSignature(format!(
            "WebAuthn {field} length {len} is outside {min}..={max} bytes"
        )));
    }
    Ok(())
}

fn take_field<'a>(cursor: &mut &'a [u8], field: &str) -> Result<&'a [u8], AnchorError> {
    let len = take_slice(cursor, 2, field)?;
    let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
    take_slice(cursor, len, field)
}

fn take_utf8_field<'a>(cursor: &mut &'a [u8], field: &str) -> Result<&'a str, AnchorError> {
    std::str::from_utf8(take_field(cursor, field)?)
        .map_err(|_| AnchorError::InvalidSignature(format!("WebAuthn {field} is not valid UTF-8")))
}

/// Relying party a [`WebauthnP256Verifier`] is pinned to: the only `rp_id` it accepts and the
/// exact `clientDataJSON.origin` it requires (for deployments whose origin is not
/// `https://<rp_id>`, such as a subdomain or an explicit port).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebauthnRelyingParty {
    rp_id: String,
    origin: String,
}

impl WebauthnRelyingParty {
    /// Validates and pins a relying party ID and its expected origin.
    pub fn new(rp_id: impl Into<String>, origin: impl Into<String>) -> Result<Self, AnchorError> {
        let rp_id = rp_id.into();
        let origin = origin.into();
        validate_rp_id(&rp_id).map_err(AnchorError::InvalidConfig)?;
        if origin.is_empty()
            || origin.len() > MAX_ORIGIN_LEN
            || origin
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(AnchorError::InvalidConfig(format!(
                "WebAuthn origin must be 1..={MAX_ORIGIN_LEN} bytes without control or whitespace characters"
            )));
        }
        Ok(Self { rp_id, origin })
    }
}

/// Pure-Rust WebAuthn NIST P-256 verifier (`AssuranceLevel::Passkey`).
///
/// The default verifier takes the relying party from the assertion envelope and requires
/// `clientDataJSON.origin == "https://<rp_id>"`. [`Self::pinned`] additionally refuses every
/// relying party but the configured one.
#[derive(Debug, Default, Clone)]
pub struct WebauthnP256Verifier {
    relying_party: Option<WebauthnRelyingParty>,
}

impl WebauthnP256Verifier {
    /// Creates a verifier that accepts assertions for `relying_party` only.
    #[must_use]
    pub fn pinned(relying_party: WebauthnRelyingParty) -> Self {
        Self {
            relying_party: Some(relying_party),
        }
    }

    fn expected_origin(&self, rp_id: &str) -> Result<String, AnchorError> {
        match &self.relying_party {
            None => Ok(default_origin(rp_id)),
            Some(pinned) if pinned.rp_id == rp_id => Ok(pinned.origin.clone()),
            Some(pinned) => Err(AnchorError::InvalidSignature(format!(
                "WebAuthn rp_id '{}' is not the pinned relying party '{}'",
                escape_untrusted_for_diagnostic(rp_id),
                escape_untrusted_for_diagnostic(&pinned.rp_id)
            ))),
        }
    }

    fn verify_envelope(
        &self,
        signer_key: &KeyId,
        signature_hex: &str,
        challenge_prefix: &[u8],
        payload: &[u8],
    ) -> Result<(), AnchorError> {
        let public_key = parse_p256_key_from_key_id(signer_key)?;
        let raw = decode_lower_hex_var(signature_hex, MAX_ENVELOPE_BYTES)
            .map_err(AnchorError::InvalidSignature)?;
        let envelope = WebauthnAssertionEnvelope::decode(&raw)?;
        let origin = self.expected_origin(&envelope.rp_id)?;
        let challenge = webauthn_challenge(challenge_prefix, payload);
        verify_assertion(&public_key, &envelope, &challenge, &origin)
    }
}

impl AnchorVerifier for WebauthnP256Verifier {
    fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        let header =
            validate_envelope_metadata(signed, WEBAUTHN_P256_SCHEME, AssuranceLevel::Passkey)?;
        self.verify_envelope(
            &header.signer_key,
            &signed.signature_hex,
            WEBAUTHN_MANDATE_CHALLENGE_PREFIX,
            &signing_payload(signed),
        )?;
        crate::evidence::attach_authenticator_flags_mandate(
            signed,
            header.ast,
            VerifiedAnchorProof {
                anchor_id: signed.anchor_id.clone(),
                assurance: header.assurance,
                signer_key: header.signer_key,
                actor_kind: header.actor_kind,
                valid_from: signed.valid_from,
                valid_until: signed.valid_until,
            },
            true,
            false,
        )
    }

    fn verify_revocation(
        &self,
        signed: &SignedRevocation,
    ) -> Result<VerifiedRevocation, AnchorError> {
        let header =
            validate_revocation_metadata(signed, WEBAUTHN_P256_SCHEME, AssuranceLevel::Passkey)?;
        self.verify_envelope(
            &header.signer_key,
            &signed.signature_hex,
            WEBAUTHN_REVOCATION_CHALLENGE_PREFIX,
            &revocation_signing_payload(signed),
        )?;
        crate::evidence::attach_authenticator_flags_revocation(
            signed,
            header.ast,
            VerifiedAnchorProof {
                anchor_id: signed.anchor_id.clone(),
                assurance: header.assurance,
                signer_key: header.signer_key,
                actor_kind: header.actor_kind,
                valid_from: signed.valid_from,
                valid_until: signed.valid_until,
            },
            true,
            false,
        )
    }
}

/// Verifies a single WebAuthn P-256 [`SignedMandate`] envelope offline in pure Rust.
pub fn verify_webauthn_p256(signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
    WebauthnP256Verifier::default().verify(signed)
}

/// Verifies a single WebAuthn P-256 [`SignedRevocation`] envelope offline in pure Rust.
pub fn verify_revocation_webauthn_p256(
    signed: &SignedRevocation,
) -> Result<VerifiedRevocation, AnchorError> {
    WebauthnP256Verifier::default().verify_revocation(signed)
}

/// Derives the canonical `KeyId` (`webauthn-p256:<130-lowercase-hex>`) of a validated key.
#[must_use]
pub fn webauthn_p256_key_id(public_key: &P256PublicKey) -> KeyId {
    KeyId::new(
        WEBAUTHN_P256_SCHEME,
        hex::encode(public_key.as_sec1_bytes()),
    )
    .expect("hex-encoded webauthn-p256 key is always a valid KeyId")
}

/// The origin a WebAuthn client reports for `rp_id` when none is configured.
pub(crate) fn default_origin(rp_id: &str) -> String {
    format!("https://{rp_id}")
}

/// The `clientDataJSON.challenge` binding `payload`: unpadded base64url of
/// `SHA-256(challenge_prefix || payload)`.
pub(crate) fn webauthn_challenge(challenge_prefix: &[u8], payload: &[u8]) -> String {
    let mut preimage = Vec::with_capacity(challenge_prefix.len() + payload.len());
    preimage.extend_from_slice(challenge_prefix);
    preimage.extend_from_slice(payload);
    encode_standard(&sha256_bytes(&preimage))
        .trim_end_matches('=')
        .chars()
        .map(|ch| match ch {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect()
}

/// The one home of the assertion security invariant, shared by the verifier and by the signer
/// bridges before they release a signature: relying party, `UP` + `UV`, `clientDataJSON`
/// binding, strict low-S DER, and the ECDSA check itself.
pub(crate) fn verify_assertion(
    public_key: &P256PublicKey,
    envelope: &WebauthnAssertionEnvelope,
    expected_challenge: &str,
    expected_origin: &str,
) -> Result<(), AnchorError> {
    verify_auth_data(&envelope.auth_data, &envelope.rp_id)?;
    verify_client_data(
        &envelope.client_data_json,
        expected_challenge,
        expected_origin,
    )?;
    let (r, s) = parse_der_ecdsa_signature(&envelope.signature_der)
        .map_err(AnchorError::InvalidSignature)?;
    let low_s =
        normalize_low_s(&s).map_err(|err| AnchorError::InvalidSignature(err.to_string()))?;
    if low_s != s {
        return Err(AnchorError::InvalidSignature(
            "WebAuthn ECDSA signature is not low-S (malleable high-S encoding)".to_string(),
        ));
    }

    let mut signed_data = envelope.auth_data.clone();
    signed_data.extend_from_slice(&sha256_bytes(envelope.client_data_json.as_bytes()));
    public_key
        .verify_prehash(&sha256_bytes(&signed_data), &r, &s)
        .map_err(|err| AnchorError::InvalidSignature(err.to_string()))
}

fn verify_auth_data(auth_data: &[u8], rp_id: &str) -> Result<(), AnchorError> {
    if auth_data[..32] != sha256_bytes(rp_id.as_bytes()) {
        return Err(AnchorError::InvalidSignature(
            "WebAuthn authenticatorData rpIdHash does not match rp_id".to_string(),
        ));
    }
    let flags = auth_data[32];
    if (flags & FIDO2_FLAG_UP) == 0 {
        return Err(AnchorError::InvalidSignature(format!(
            "WebAuthn authenticatorData missing UP (user presence) flag (flags=0x{flags:02x})"
        )));
    }
    if (flags & WEBAUTHN_FLAG_UV) == 0 {
        return Err(AnchorError::InvalidSignature(format!(
            "WebAuthn authenticatorData missing UV (user verification) flag: a touch without a biometric or PIN check is refused (flags=0x{flags:02x})"
        )));
    }
    Ok(())
}

fn verify_client_data(
    client_data_json: &str,
    expected_challenge: &str,
    expected_origin: &str,
) -> Result<(), AnchorError> {
    // The parser's message can quote attacker-chosen text (a duplicate key, an invalid escape
    // byte), so the whole rendering is escaped rather than one variant at a time.
    let parsed = parse_exact_json(client_data_json).map_err(|err| {
        AnchorError::InvalidSignature(format!(
            "invalid WebAuthn clientDataJSON: {}",
            escape_untrusted_for_diagnostic(&err.to_string())
        ))
    })?;
    let object = parsed.as_object().ok_or_else(|| {
        AnchorError::InvalidSignature("WebAuthn clientDataJSON must be a JSON object".to_string())
    })?;
    require_client_data_member(object, "type", CLIENT_DATA_GET_TYPE)?;
    require_client_data_member(object, "challenge", expected_challenge)?;
    require_client_data_member(object, "origin", expected_origin)?;
    match object.get("crossOrigin") {
        None | Some(ExactJson::Bool(false)) => Ok(()),
        Some(_) => Err(AnchorError::InvalidSignature(
            "WebAuthn clientDataJSON crossOrigin must be absent or false".to_string(),
        )),
    }
}

fn require_client_data_member(
    object: &BTreeMap<String, ExactJson>,
    name: &str,
    expected: &str,
) -> Result<(), AnchorError> {
    let actual = object
        .get(name)
        .and_then(ExactJson::as_str)
        .ok_or_else(|| {
            AnchorError::InvalidSignature(format!(
                "WebAuthn clientDataJSON is missing string member '{name}'"
            ))
        })?;
    if actual != expected {
        return Err(AnchorError::InvalidSignature(format!(
            "WebAuthn clientDataJSON {name} mismatch: expected '{}', got '{}'",
            escape_untrusted_for_diagnostic(expected),
            escape_untrusted_for_diagnostic(actual)
        )));
    }
    Ok(())
}

/// Renders an untrusted value (envelope text, `clientDataJSON` content, helper stderr) for a
/// diagnostic: at most [`MAX_DIAGNOSTIC_VALUE_CHARS`] characters, a trailing `...` when that cap
/// cut the value short, and control and other non-printable characters (ESC, CR, bidi
/// overrides, ...) escaped so the value can never drive the terminal that prints the refusal.
pub(crate) fn escape_untrusted_for_diagnostic(value: &str) -> String {
    match value.char_indices().nth(MAX_DIAGNOSTIC_VALUE_CHARS) {
        None => value.escape_debug().to_string(),
        Some((end, _)) => format!("{}...", value[..end].escape_debug()),
    }
}

/// Strictly parses an ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` ECDSA P-256 signature,
/// rejecting long-form lengths, length mismatches, trailing bytes, and non-minimal, negative,
/// zero, or oversized integers.
pub(crate) fn parse_der_ecdsa_signature(der: &[u8]) -> Result<([u8; 32], [u8; 32]), String> {
    let [0x30, seq_len, body @ ..] = der else {
        return Err("ECDSA signature is not an ASN.1 DER SEQUENCE".to_string());
    };
    if usize::from(*seq_len) != body.len() {
        return Err(format!(
            "ECDSA signature DER SEQUENCE length byte 0x{seq_len:02x} does not match its {} content byte(s)",
            body.len()
        ));
    }
    let (r, rest) = take_der_integer(body, "r")?;
    let (s, rest) = take_der_integer(rest, "s")?;
    if !rest.is_empty() {
        return Err(format!(
            "ECDSA signature DER SEQUENCE has {} trailing byte(s)",
            rest.len()
        ));
    }
    Ok((r, s))
}

fn take_der_integer<'a>(input: &'a [u8], label: &str) -> Result<([u8; 32], &'a [u8]), String> {
    let [0x02, len, rest @ ..] = input else {
        return Err(format!("ECDSA {label} is not an ASN.1 DER INTEGER"));
    };
    let Some((content, tail)) = rest.split_at_checked(usize::from(*len)) else {
        return Err(format!(
            "ECDSA {label} DER INTEGER length byte 0x{len:02x} exceeds its {} remaining byte(s)",
            rest.len()
        ));
    };
    if content == [0x00] {
        return Err(format!(
            "ECDSA {label} DER INTEGER must be positive (got zero)"
        ));
    }
    let value = decode_minimal_positive_be_u256(content, &format!("{label} DER INTEGER"))?;
    Ok((value, tail))
}

/// Encodes `(r, s)` as the unique canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
pub(crate) fn encode_der_ecdsa_signature(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::with_capacity(MAX_DER_SIGNATURE_LEN);
    for value in [r, s] {
        let first_significant = value.iter().position(|&b| b != 0).unwrap_or(31);
        let magnitude = &value[first_significant..];
        let pad = usize::from((magnitude[0] & 0x80) != 0);
        body.push(0x02);
        body.push(u8::try_from(magnitude.len() + pad).expect("DER INTEGER of <= 33 bytes"));
        body.extend(std::iter::repeat_n(0x00, pad));
        body.extend_from_slice(magnitude);
    }
    let mut out = vec![
        0x30,
        u8::try_from(body.len()).expect("DER SEQUENCE of <= 70 bytes"),
    ];
    out.extend_from_slice(&body);
    out
}

#[cfg(test)]
#[path = "webauthn_p256_tests.rs"]
pub(crate) mod tests;
