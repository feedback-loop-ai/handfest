use handfest_core::ast::{parse_rfc3339_utc, MandateId};
use handfest_core::exact_json::JsonError;

use super::*;
use crate::p256::{test_public_key_from_secret, test_sign_prehash_with_nonce, P256Error};
use crate::{verify_chain, verify_revocation};

pub(crate) const SECRET: [u8; 32] = [0x11; 32];
pub(crate) const OTHER_SECRET: [u8; 32] = [0x22; 32];
pub(crate) const RP_ID: &str = "handfest.local";
pub(crate) const ORIGIN: &str = "https://handfest.local";
pub(crate) const UP_UV: u8 = FIDO2_FLAG_UP | WEBAUTHN_FLAG_UV;
const NONCE: [u8; 32] = [0x23; 32];
const AGENT_KEY: &str = "ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SCALAR_N_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";

pub(crate) fn ts(s: &str) -> i64 {
    parse_rfc3339_utc(s).expect("valid RFC 3339 timestamp")
}

pub(crate) fn test_key(secret: &[u8; 32]) -> P256PublicKey {
    P256PublicKey::from_sec1_uncompressed(&test_public_key_from_secret(secret)).unwrap()
}

pub(crate) fn test_key_id() -> KeyId {
    webauthn_p256_key_id(&test_key(&SECRET))
}

pub(crate) fn auth_data(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut out = sha256_bytes(rp_id.as_bytes()).to_vec();
    out.push(flags);
    out.extend_from_slice(&7u32.to_be_bytes());
    out
}

pub(crate) fn client_data(kind: &str, challenge: &str, origin: &str) -> String {
    format!(
        r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
    )
}

/// Signs `auth_data || SHA-256(client_data_json)` exactly as an authenticator would, returning
/// the raw `(r, s)` pair without low-S normalization.
pub(crate) fn sign_raw(
    secret: &[u8; 32],
    auth_data: &[u8],
    client_data_json: &str,
) -> ([u8; 32], [u8; 32]) {
    let mut signed_data = auth_data.to_vec();
    signed_data.extend_from_slice(&sha256_bytes(client_data_json.as_bytes()));
    test_sign_prehash_with_nonce(secret, &NONCE, &sha256_bytes(&signed_data))
}

pub(crate) fn sign_der(secret: &[u8; 32], auth_data: &[u8], client_data_json: &str) -> Vec<u8> {
    let (r, s) = sign_raw(secret, auth_data, client_data_json);
    encode_der_ecdsa_signature(&r, &normalize_low_s(&s).unwrap())
}

/// Computes `n - s` independently of the production arithmetic.
pub(crate) fn scalar_complement(s: &[u8; 32]) -> [u8; 32] {
    let n = hex::decode(SCALAR_N_HEX).unwrap();
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let diff = i16::from(n[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(diff < 0);
        out[i] = u8::try_from(diff + 256 * borrow).unwrap();
    }
    out
}

pub(crate) fn mandate_words(from_key: &KeyId) -> String {
    format!(
        "HANDFEST v1\n\
         FROM human \"Valentin\" (key: {from_key})\n\
         TO agent \"Bot\" (key: {AGENT_KEY})\n\
         DELEGATION max 1 hop\n\
         ALLOW git.pr.merge\n\
         ON repo \"org/app\"\n"
    )
}

pub(crate) fn revocation_words(by_key: &KeyId, target: &MandateId) -> String {
    format!(
        "HANDFEST REVOKE v1\n\
         BY human \"Valentin\" (key: {by_key})\n\
         TARGET mandate {target}\n\
         EFFECTIVE 2026-11-26T17:15:00Z\n\
         REASON \"Task finished early\"\n"
    )
}

/// The independently mutable pieces of one assertion; `der: None` signs whatever the other
/// fields end up holding, so a test that corrupts one field still carries a valid signature.
struct Parts {
    rp_id: String,
    auth_data: Vec<u8>,
    client_data_json: String,
    der: Option<Vec<u8>>,
}

impl Parts {
    fn valid(challenge: &str) -> Self {
        Self {
            rp_id: RP_ID.to_string(),
            auth_data: auth_data(RP_ID, UP_UV),
            client_data_json: client_data("webauthn.get", challenge, ORIGIN),
            der: None,
        }
    }

    fn into_hex(self) -> String {
        let der = self
            .der
            .unwrap_or_else(|| sign_der(&SECRET, &self.auth_data, &self.client_data_json));
        let envelope =
            WebauthnAssertionEnvelope::new(self.rp_id, self.auth_data, self.client_data_json, der)
                .expect("test parts stay inside the envelope bounds");
        hex::encode(envelope.encode())
    }
}

fn unsigned_mandate(from_key: &KeyId) -> SignedMandate {
    SignedMandate {
        canonical_words: mandate_words(from_key),
        anchor_id: "biometric-webauthn".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: from_key.to_string(),
        valid_from: ts("2026-11-24T17:00:00Z"),
        valid_until: ts("2026-11-25T01:00:00Z"),
        signature_hex: String::new(),
    }
}

fn mandate_challenge(signed: &SignedMandate) -> String {
    webauthn_challenge(WEBAUTHN_MANDATE_CHALLENGE_PREFIX, &signing_payload(signed))
}

fn mandate_with(mutate: impl FnOnce(&mut Parts)) -> SignedMandate {
    let mut signed = unsigned_mandate(&test_key_id());
    let mut parts = Parts::valid(&mandate_challenge(&signed));
    mutate(&mut parts);
    signed.signature_hex = parts.into_hex();
    signed
}

fn unsigned_revocation() -> SignedRevocation {
    SignedRevocation {
        canonical_words: revocation_words(&test_key_id(), &MandateId::sha256(b"mandate-abc")),
        anchor_id: "biometric-webauthn".to_string(),
        assurance: "passkey".to_string(),
        actor_kind: "human".to_string(),
        signer_key: test_key_id().to_string(),
        valid_from: ts("2026-11-26T17:00:00Z"),
        valid_until: ts("2026-11-26T18:00:00Z"),
        signature_hex: String::new(),
    }
}

fn revocation_with_prefix(challenge_prefix: &[u8]) -> SignedRevocation {
    let mut signed = unsigned_revocation();
    let challenge = webauthn_challenge(challenge_prefix, &revocation_signing_payload(&signed));
    signed.signature_hex = Parts::valid(&challenge).into_hex();
    signed
}

fn refusal(signed: &SignedMandate) -> String {
    match verify_webauthn_p256(signed) {
        Err(AnchorError::InvalidSignature(msg)) => msg,
        other => panic!("expected InvalidSignature, got {other:?}"),
    }
}

fn raw_envelope(version: u8, fields: [&[u8]; 4]) -> Vec<u8> {
    let mut out = vec![version];
    for field in fields {
        out.extend_from_slice(&u16::try_from(field.len()).unwrap().to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn decode_refusal(bytes: &[u8]) -> String {
    match WebauthnAssertionEnvelope::decode(bytes) {
        Err(AnchorError::InvalidSignature(msg)) => msg,
        other => panic!("expected InvalidSignature, got {other:?}"),
    }
}

#[test]
fn verifies_up_uv_assertion_and_refuses_replay_onto_any_other_envelope() {
    let signed = mandate_with(|_| {});
    let verified = verify_webauthn_p256(&signed).expect("valid UP+UV assertion verifies");
    assert_eq!(verified.proof.signer_key, test_key_id());
    assert_eq!(verified.proof.assurance, AssuranceLevel::Passkey);
    assert_eq!(verified.proof.anchor_id, "biometric-webauthn");
    assert_eq!(verified.proof.valid_until, ts("2026-11-25T01:00:00Z"));
    assert_eq!(
        test_key_id().to_string().len(),
        "webauthn-p256:".len() + 130
    );

    let via_registry = verify_chain(std::slice::from_ref(&signed)).expect("default registry");
    assert_eq!(via_registry, vec![verified]);

    // The same assertion replayed under a widened window or another anchor binds nothing.
    let mut widened = signed.clone();
    widened.valid_until += 1;
    let mut relabelled = signed.clone();
    relabelled.anchor_id = "other-anchor".to_string();
    for replayed in [widened, relabelled] {
        assert_eq!(
            refusal(&replayed),
            format!(
                "WebAuthn clientDataJSON challenge mismatch: expected '{}', got '{}'",
                mandate_challenge(&replayed),
                mandate_challenge(&signed)
            )
        );
    }
}

#[test]
fn refuses_assertions_missing_user_verification_or_user_presence() {
    let uv = "WebAuthn authenticatorData missing UV (user verification) flag: a touch without a biometric or PIN check is refused";
    let up = "WebAuthn authenticatorData missing UP (user presence) flag";
    for (flags, expected) in [
        (0x01, format!("{uv} (flags=0x01)")),
        (0xfb, format!("{uv} (flags=0xfb)")),
        (0x04, format!("{up} (flags=0x04)")),
        (0x00, format!("{up} (flags=0x00)")),
    ] {
        let signed = mandate_with(|parts| parts.auth_data = auth_data(RP_ID, flags));
        assert_eq!(refusal(&signed), expected);
    }
    // Backup-eligibility bits alongside UP+UV change nothing.
    let synced = mandate_with(|parts| parts.auth_data = auth_data(RP_ID, UP_UV | 0x18));
    verify_webauthn_p256(&synced).expect("UP+UV with BE/BS verifies");
}

#[test]
fn refuses_wrong_relying_party_and_wrong_origin() {
    let foreign_auth = mandate_with(|parts| parts.auth_data = auth_data("evil.example", UP_UV));
    assert_eq!(
        refusal(&foreign_auth),
        "WebAuthn authenticatorData rpIdHash does not match rp_id"
    );

    let foreign_rp = mandate_with(|parts| {
        parts.rp_id = "evil.example".to_string();
        parts.auth_data = auth_data("evil.example", UP_UV);
    });
    assert_eq!(
        refusal(&foreign_rp),
        "WebAuthn clientDataJSON origin mismatch: expected 'https://evil.example', got 'https://handfest.local'"
    );

    for origin in ["https://evil.example", "http://handfest.local"] {
        let signed = mandate_with(|parts| {
            let challenge = mandate_challenge(&unsigned_mandate(&test_key_id()));
            parts.client_data_json = client_data("webauthn.get", &challenge, origin);
        });
        assert_eq!(
            refusal(&signed),
            format!(
                "WebAuthn clientDataJSON origin mismatch: expected 'https://handfest.local', got '{origin}'"
            )
        );
    }
}

#[test]
fn client_data_json_is_parsed_strictly_and_bound_member_by_member() {
    let challenge = mandate_challenge(&unsigned_mandate(&test_key_id()));
    let with_json = |json: String| mandate_with(|parts| parts.client_data_json = json);
    let member = |name: &str| format!("WebAuthn clientDataJSON is missing string member '{name}'");

    let duplicate = format!(
        r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","origin":"{ORIGIN}"}}"#
    );
    let duplicate_err = parse_exact_json(&duplicate).unwrap_err();
    assert_eq!(duplicate_err, JsonError::DuplicateKey("origin".to_string()));
    assert_eq!(
        refusal(&with_json(duplicate)),
        r"invalid WebAuthn clientDataJSON: duplicate JSON object key \'origin\'"
    );

    let cross_origin = "WebAuthn clientDataJSON crossOrigin must be absent or false".to_string();
    for (json, expected) in [
        (
            client_data("webauthn.create", &challenge, ORIGIN),
            "WebAuthn clientDataJSON type mismatch: expected 'webauthn.get', got 'webauthn.create'"
                .to_string(),
        ),
        (
            format!(r#"{{"type":1,"challenge":"{challenge}","origin":"{ORIGIN}"}}"#),
            member("type"),
        ),
        (
            format!(r#"{{"type":"webauthn.get","origin":"{ORIGIN}"}}"#),
            member("challenge"),
        ),
        (
            format!(r#"{{"type":"webauthn.get","challenge":"{challenge}"}}"#),
            member("origin"),
        ),
        (
            format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":true}}"#
            ),
            cross_origin.clone(),
        ),
        (
            format!(
                r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":"false"}}"#
            ),
            cross_origin,
        ),
        (
            "[]".to_string(),
            "WebAuthn clientDataJSON must be a JSON object".to_string(),
        ),
    ] {
        assert_eq!(refusal(&with_json(json)), expected);
    }

    let truncated = refusal(&with_json(r#"{"type":"webauthn.get""#.to_string()));
    assert!(truncated.starts_with("invalid WebAuthn clientDataJSON: "));

    // Clients may omit crossOrigin and add members the verifier does not know.
    let extended = format!(
        r#"{{"challenge":"{challenge}","other_keys_can_be_added_here":"x","origin":"{ORIGIN}","type":"webauthn.get"}}"#
    );
    verify_webauthn_p256(&with_json(extended)).expect("unknown members are tolerated");
}

#[test]
fn client_data_mismatch_diagnostics_escape_and_cap_the_untrusted_value() {
    let challenge = mandate_challenge(&unsigned_mandate(&test_key_id()));
    let with_type = |kind: &str| {
        let json = format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{ORIGIN}"}}"#);
        refusal(&mandate_with(|parts| parts.client_data_json = json))
    };
    let mismatch = "WebAuthn clientDataJSON type mismatch: expected 'webauthn.get', got";

    // JSON `\u001b` decodes to a raw ESC: an erase-line sequence must never reach a terminal.
    let erase_line = with_type(r"\u001b[2K\r'webauthn.get");
    assert_eq!(
        erase_line,
        format!(r"{mismatch} '\u{{1b}}[2K\r\'webauthn.get'")
    );
    assert!(!erase_line.contains(['\x1b', '\r']), "{erase_line:?}");

    // The cap counts characters, not bytes, applies before escaping, and is marked with `...`
    // only when it cut the value short.
    let at_cap = "é".repeat(MAX_DIAGNOSTIC_VALUE_CHARS);
    assert_eq!(with_type(&at_cap), format!("{mismatch} '{at_cap}'"));
    assert_eq!(
        with_type(&format!("{at_cap}é")),
        format!("{mismatch} '{at_cap}...'")
    );
}

#[test]
fn client_data_parse_diagnostics_escape_and_cap_untrusted_text() {
    let parse_refusal =
        |json: String| refusal(&mandate_with(|parts| parts.client_data_json = json));
    let invalid = "invalid WebAuthn clientDataJSON:";

    // A duplicate key decodes to raw ESC / BEL / CR / LF: clear-screen, set-title and a forged
    // line must all reach the diagnostic as inert escapes.
    let key = r"\u001b[2J\u001b]0;PWNED\u0007\r\nforged";
    let hostile = parse_refusal(format!(r#"{{"{key}":1,"{key}":2}}"#));
    assert_eq!(
        hostile,
        format!(
            r"{invalid} duplicate JSON object key \'\u{{1b}}[2J\u{{1b}}]0;PWNED\u{{7}}\r\nforged\'"
        )
    );
    assert!(
        !hostile.contains(['\x1b', '\x07', '\r', '\n']),
        "{hostile:?}"
    );

    // The byte after a backslash is echoed by the parser too.
    let bad_escape = parse_refusal("{\"type\":\"\\\x1b\"}".to_string());
    assert_eq!(
        bad_escape,
        format!(r"{invalid} invalid JSON string: invalid escape \'\\\u{{1b}}\' at offset 10")
    );

    // The whole parser message is capped at `MAX_DIAGNOSTIC_VALUE_CHARS` and marked truncated.
    let quoted_prefix = "duplicate JSON object key '";
    let long_key = "k".repeat(MAX_DIAGNOSTIC_VALUE_CHARS);
    assert_eq!(
        parse_refusal(format!(r#"{{"{long_key}":1,"{long_key}":2}}"#)),
        format!(
            r"{invalid} duplicate JSON object key \'{}...",
            "k".repeat(MAX_DIAGNOSTIC_VALUE_CHARS - quoted_prefix.len())
        )
    );
}

#[test]
fn rp_id_diagnostics_escape_bidi_overrides() {
    // U+202E (right-to-left override) passes the rp_id wire rule; it must not reorder the
    // refusal on the terminal that prints it.
    let spoofed = "evil\u{202e}.example";
    let signed = mandate_with(|parts| {
        parts.rp_id = spoofed.to_string();
        parts.auth_data = auth_data(spoofed, UP_UV);
    });
    assert_eq!(
        refusal(&signed),
        r"WebAuthn clientDataJSON origin mismatch: expected 'https://evil\u{202e}.example', got 'https://handfest.local'"
    );

    let pinned = WebauthnP256Verifier::pinned(
        WebauthnRelyingParty::new("pinned\u{202e}.example", "https://pinned.example").unwrap(),
    );
    assert_eq!(
        pinned.verify(&signed),
        Err(AnchorError::InvalidSignature(
            r"WebAuthn rp_id 'evil\u{202e}.example' is not the pinned relying party 'pinned\u{202e}.example'"
                .to_string()
        ))
    );
}

#[test]
fn refuses_foreign_key_tampered_auth_data_and_high_s_signatures() {
    let failed = P256Error::SignatureMismatch.to_string();
    let foreign = mandate_with(|parts| {
        parts.der = Some(sign_der(
            &OTHER_SECRET,
            &parts.auth_data,
            &parts.client_data_json,
        ));
    });
    assert_eq!(refusal(&foreign), failed);

    let tampered = mandate_with(|parts| {
        parts.der = Some(sign_der(&SECRET, &parts.auth_data, &parts.client_data_json));
        *parts.auth_data.last_mut().unwrap() ^= 1;
    });
    assert_eq!(refusal(&tampered), failed);

    // (r, n - s) satisfies the ECDSA equation too; only the low-S rule tells them apart.
    let (mut r, mut high_s) = ([0u8; 32], [0u8; 32]);
    let malleated = mandate_with(|parts| {
        let (raw_r, raw_s) = sign_raw(&SECRET, &parts.auth_data, &parts.client_data_json);
        let low_s = normalize_low_s(&raw_s).unwrap();
        (r, high_s) = (raw_r, scalar_complement(&low_s));
        assert_ne!(high_s, low_s);
        parts.der = Some(encode_der_ecdsa_signature(&r, &high_s));
    });
    assert_eq!(
        refusal(&malleated),
        "WebAuthn ECDSA signature is not low-S (malleable high-S encoding)"
    );
    let mut signed_data = auth_data(RP_ID, UP_UV);
    let challenge = mandate_challenge(&unsigned_mandate(&test_key_id()));
    let json = client_data("webauthn.get", &challenge, ORIGIN);
    signed_data.extend_from_slice(&sha256_bytes(json.as_bytes()));
    test_key(&SECRET)
        .verify_prehash(&sha256_bytes(&signed_data), &r, &high_s)
        .expect("the high-S twin is a mathematically valid signature");
}

fn der_int(value: &[u8]) -> Vec<u8> {
    let mut out = vec![0x02, u8::try_from(value.len()).unwrap()];
    out.extend_from_slice(value);
    out
}

fn der_seq(len: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0x30, len];
    out.extend(parts.iter().flat_map(|part| part.iter().copied()));
    out
}

#[test]
fn der_signatures_are_parsed_strictly() {
    let r = [0x11u8; 32];
    let s = [0x22u8; 32];
    let (int_r, int_s) = (der_int(&r), der_int(&s));
    let valid = der_seq(0x44, &[&int_r, &int_s]);
    assert_eq!(parse_der_ecdsa_signature(&valid), Ok((r, s)));
    assert_eq!(encode_der_ecdsa_signature(&r, &s), valid);

    let mut padded_zero = vec![0x00];
    padded_zero.extend_from_slice(&r);
    let mut oversized = vec![0x00, 0xff];
    oversized.extend_from_slice(&r);
    let mut long_form = vec![0x30, 0x81];
    long_form.extend_from_slice(&valid[1..]);
    let mut trailing = valid.clone();
    trailing.push(0x00);
    let mut wrong_tag = valid.clone();
    wrong_tag[0] = 0x31;

    for (der, expected) in [
        (Vec::new(), "ECDSA signature is not an ASN.1 DER SEQUENCE"),
        (wrong_tag, "ECDSA signature is not an ASN.1 DER SEQUENCE"),
        (
            long_form,
            "ECDSA signature DER SEQUENCE length byte 0x81 does not match its 69 content byte(s)",
        ),
        (
            trailing,
            "ECDSA signature DER SEQUENCE length byte 0x44 does not match its 69 content byte(s)",
        ),
        (
            der_seq(0x45, &[&int_r, &int_s, &[0x00]]),
            "ECDSA signature DER SEQUENCE has 1 trailing byte(s)",
        ),
        (
            der_seq(0x44, &[&[0x03, 0x20], &r, &int_s]),
            "ECDSA r is not an ASN.1 DER INTEGER",
        ),
        (
            der_seq(0x22, &[&int_r]),
            "ECDSA s is not an ASN.1 DER INTEGER",
        ),
        (
            der_seq(0x03, &[&[0x02, 0x05, 0x01]]),
            "ECDSA r DER INTEGER length byte 0x05 exceeds its 1 remaining byte(s)",
        ),
        (
            der_seq(0x25, &[&der_int(&[0x00]), &int_s]),
            "ECDSA r DER INTEGER must be positive (got zero)",
        ),
        (
            der_seq(0x25, &[&int_r, &der_int(&[0x00])]),
            "ECDSA s DER INTEGER must be positive (got zero)",
        ),
        (
            der_seq(0x24, &[&der_int(&[]), &int_s]),
            "ECDSA r DER INTEGER must be positive (got zero)",
        ),
        (
            der_seq(0x44, &[&der_int(&[0x80; 32]), &int_s]),
            "ECDSA r DER INTEGER must not be negative",
        ),
        (
            der_seq(0x45, &[&der_int(&padded_zero), &int_s]),
            "non-canonical leading zero byte in ECDSA r DER INTEGER",
        ),
        (
            der_seq(0x46, &[&der_int(&oversized), &int_s]),
            "ECDSA r DER INTEGER exceeds 32 bytes (got 33)",
        ),
    ] {
        assert_eq!(parse_der_ecdsa_signature(&der), Err(expected.to_string()));
    }
}

#[test]
fn der_encoding_is_minimal_and_malformed_der_is_refused_through_the_verifier() {
    let s = [0x22u8; 32];
    let int_s = der_int(&s);
    let mut padded_zero = vec![0x00];
    padded_zero.extend_from_slice(&[0x11u8; 32]);

    // Minimal encoding: strip leading zero bytes, pad only when the high bit is set.
    let mut small = [0u8; 32];
    small[31] = 0x7f;
    let high = [0x80u8; 32];
    let mut expected = vec![0x30, 0x26, 0x02, 0x21, 0x00];
    expected.extend_from_slice(&high);
    expected.extend_from_slice(&[0x02, 0x01, 0x7f]);
    assert_eq!(encode_der_ecdsa_signature(&high, &small), expected);
    assert_eq!(parse_der_ecdsa_signature(&expected), Ok((high, small)));
    assert_eq!(
        encode_der_ecdsa_signature(&[0u8; 32], &small),
        [0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x7f]
    );

    // A malformed DER signature is refused through the verifier, before any curve arithmetic.
    let non_canonical = mandate_with(|parts| {
        parts.der = Some(der_seq(0x45, &[&der_int(&padded_zero), &int_s]));
    });
    assert_eq!(
        refusal(&non_canonical),
        "non-canonical leading zero byte in ECDSA r DER INTEGER"
    );
    // r >= n survives DER parsing and the low-S rule; the scalar range check refuses it.
    let out_of_range = mandate_with(|parts| {
        parts.der = Some(der_seq(
            0x26,
            &[&der_int(&padded_high()), &der_int(&[0x01])],
        ));
    });
    assert_eq!(
        refusal(&out_of_range),
        P256Error::InvalidSignatureScalar.to_string()
    );
    let zero_s_scalar = mandate_with(|parts| {
        let mut s_n = vec![0x00];
        s_n.extend_from_slice(&hex::decode(SCALAR_N_HEX).unwrap());
        parts.der = Some(der_seq(0x26, &[&der_int(&[0x01]), &der_int(&s_n)]));
    });
    assert_eq!(
        refusal(&zero_s_scalar),
        P256Error::InvalidSignatureScalar.to_string()
    );
}

/// DER contents of the 256-bit value `0xff..ff` (>= n), padded so it stays positive.
fn padded_high() -> Vec<u8> {
    let mut out = vec![0x00];
    out.extend_from_slice(&[0xff; 32]);
    out
}

#[test]
fn refuses_off_curve_compressed_and_non_canonical_public_keys() {
    let sec1 = test_public_key_from_secret(&SECRET);
    let mut off_curve = sec1;
    off_curve[64] ^= 1;
    let compressed = &sec1[..33];
    for (value, expected) in [
        (hex::encode(off_curve), P256Error::NotOnCurve.to_string()),
        (
            hex::encode(compressed),
            "expected 130 lowercase hex chars, got 66".to_string(),
        ),
        (
            hex::encode_upper(sec1),
            "expected lowercase hexadecimal digits only".to_string(),
        ),
    ] {
        let key_id = KeyId::new(WEBAUTHN_P256_SCHEME, value).unwrap();
        let mut signed = unsigned_mandate(&key_id);
        signed.signature_hex = Parts::valid(&mandate_challenge(&signed)).into_hex();
        assert_eq!(
            verify_webauthn_p256(&signed),
            Err(AnchorError::InvalidPublicKey(expected))
        );
    }
}

#[test]
fn refuses_wrong_scheme_assurance_and_malformed_signature_hex() {
    let ssh_key = KeyId::new("ssh-sk-p256", test_key_id().value()).unwrap();
    let mut wrong_scheme = unsigned_mandate(&ssh_key);
    wrong_scheme.signature_hex = Parts::valid(&mandate_challenge(&wrong_scheme)).into_hex();
    assert_eq!(
        verify_webauthn_p256(&wrong_scheme),
        Err(AnchorError::InvalidPublicKey(
            "expected 'webauthn-p256' key scheme, got 'ssh-sk-p256'".to_string()
        ))
    );

    let mut downgraded = mandate_with(|_| {});
    downgraded.assurance = "local_key".to_string();
    assert_eq!(
        verify_webauthn_p256(&downgraded),
        Err(AnchorError::UnsupportedAssurance {
            expected: AssuranceLevel::Passkey,
            actual: AssuranceLevel::LocalKey,
        })
    );

    let mut not_hex = mandate_with(|_| {});
    not_hex.signature_hex = "zz".to_string();
    assert_eq!(
        refusal(&not_hex),
        "expected lowercase hexadecimal digits only"
    );
    let mut oversized = mandate_with(|_| {});
    oversized.signature_hex = "00".repeat(MAX_ENVELOPE_BYTES + 1);
    assert_eq!(
        refusal(&oversized),
        format!(
            "hex payload length {} bytes exceeds maximum {MAX_ENVELOPE_BYTES} bytes",
            MAX_ENVELOPE_BYTES + 1
        )
    );
}

#[test]
fn envelope_round_trips_and_refuses_truncated_or_out_of_range_fields() {
    let auth = auth_data(RP_ID, UP_UV);
    let json = client_data("webauthn.get", "c", ORIGIN);
    let der = [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
    let fields: [&[u8]; 4] = [RP_ID.as_bytes(), &auth, json.as_bytes(), &der];
    let bytes = raw_envelope(WEBAUTHN_ENVELOPE_VERSION, fields);

    let envelope = WebauthnAssertionEnvelope::decode(&bytes).expect("canonical envelope decodes");
    assert_eq!(envelope.rp_id(), RP_ID);
    assert_eq!(envelope.encode(), bytes);
    assert_eq!(
        WebauthnAssertionEnvelope::new(RP_ID, auth.clone(), json.clone(), der.to_vec()),
        Ok(envelope)
    );

    let mut trailing = bytes.clone();
    trailing.push(0x00);
    let short_auth = &auth[..MIN_AUTH_DATA_LEN - 1];
    let long_auth = vec![0u8; MAX_AUTH_DATA_LEN + 1];
    let long_json = vec![b' '; MAX_CLIENT_DATA_JSON_LEN + 1];
    let long_der = [0u8; MAX_DER_SIGNATURE_LEN + 1];
    let with = |index: usize, value: &[u8]| {
        let mut changed = fields;
        changed[index] = value;
        raw_envelope(WEBAUTHN_ENVELOPE_VERSION, changed)
    };

    for (raw, expected) in [
        (
            Vec::new(),
            "truncated FIDO2 assertion envelope version".to_string(),
        ),
        (
            raw_envelope(2, fields),
            "unsupported WebAuthn assertion envelope version 2".to_string(),
        ),
        (
            bytes[..2].to_vec(),
            "truncated FIDO2 assertion envelope while reading rp_id: need 2 bytes, have 1"
                .to_string(),
        ),
        (
            bytes[..20].to_vec(),
            "truncated FIDO2 assertion envelope while reading authenticatorData: need 37 bytes, have 1"
                .to_string(),
        ),
        (
            bytes[..bytes.len() - 1].to_vec(),
            "truncated FIDO2 assertion envelope while reading signature: need 8 bytes, have 7"
                .to_string(),
        ),
        (
            trailing,
            "WebAuthn assertion envelope has 1 trailing byte(s)".to_string(),
        ),
        (
            with(0, b"\xff"),
            "WebAuthn rp_id is not valid UTF-8".to_string(),
        ),
        (with(0, b""), "FIDO2 rp_id must not be empty".to_string()),
        (
            with(2, b"\xff"),
            "WebAuthn clientDataJSON is not valid UTF-8".to_string(),
        ),
        (
            with(1, short_auth),
            "WebAuthn authenticatorData length 36 is outside 37..=16384 bytes".to_string(),
        ),
        (
            with(1, &long_auth),
            "WebAuthn authenticatorData length 16385 is outside 37..=16384 bytes".to_string(),
        ),
        (
            with(2, b""),
            "WebAuthn clientDataJSON length 0 is outside 1..=4096 bytes".to_string(),
        ),
        (
            with(2, &long_json),
            "WebAuthn clientDataJSON length 4097 is outside 1..=4096 bytes".to_string(),
        ),
        (
            with(3, b""),
            "WebAuthn signature length 0 is outside 1..=72 bytes".to_string(),
        ),
        (
            with(3, &long_der),
            "WebAuthn signature length 73 is outside 1..=72 bytes".to_string(),
        ),
    ] {
        assert_eq!(decode_refusal(&raw), expected);
    }

    // A truncated authenticatorData is refused through the verifier as well.
    let mut signed = mandate_with(|_| {});
    signed.signature_hex = hex::encode(with(1, short_auth));
    assert_eq!(
        refusal(&signed),
        "WebAuthn authenticatorData length 36 is outside 37..=16384 bytes"
    );
}

#[test]
fn pinned_verifier_accepts_only_its_relying_party_and_configured_origin() {
    let custom_origin = "https://login.example.com:8443";
    let signed = mandate_with(|parts| {
        let challenge = mandate_challenge(&unsigned_mandate(&test_key_id()));
        parts.rp_id = "example.com".to_string();
        parts.auth_data = auth_data("example.com", UP_UV);
        parts.client_data_json = client_data("webauthn.get", &challenge, custom_origin);
    });
    let pinned = WebauthnP256Verifier::pinned(
        WebauthnRelyingParty::new("example.com", custom_origin).unwrap(),
    );
    let verified = pinned
        .verify(&signed)
        .expect("pinned relying party verifies");
    assert_eq!(verified.proof.signer_key, test_key_id());
    assert_eq!(
        refusal(&signed),
        format!(
            "WebAuthn clientDataJSON origin mismatch: expected 'https://example.com', got '{custom_origin}'"
        )
    );

    let default_rp = mandate_with(|_| {});
    assert_eq!(
        pinned.verify(&default_rp),
        Err(AnchorError::InvalidSignature(
            "WebAuthn rp_id 'handfest.local' is not the pinned relying party 'example.com'"
                .to_string()
        ))
    );

    let origin_rule =
        "WebAuthn origin must be 1..=1024 bytes without control or whitespace characters";
    for origin in [String::new(), "https://a b".to_string(), "x".repeat(1025)] {
        assert_eq!(
            WebauthnRelyingParty::new("example.com", origin),
            Err(AnchorError::InvalidConfig(origin_rule.to_string()))
        );
    }
    assert_eq!(
        WebauthnRelyingParty::new("", custom_origin),
        Err(AnchorError::InvalidConfig(
            "FIDO2 rp_id must not be empty".to_string()
        ))
    );
}

#[test]
fn revocations_verify_under_their_own_challenge_domain_only() {
    let signed = revocation_with_prefix(WEBAUTHN_REVOCATION_CHALLENGE_PREFIX);
    let verified = verify_revocation_webauthn_p256(&signed).expect("revocation verifies");
    assert_eq!(verified.proof.signer_key, test_key_id());
    assert_eq!(verified.proof.assurance, AssuranceLevel::Passkey);
    assert_eq!(verify_revocation(&signed), Ok(verified));

    let expected = webauthn_challenge(
        WEBAUTHN_REVOCATION_CHALLENGE_PREFIX,
        &revocation_signing_payload(&signed),
    );
    let mismatch = |got: &str| {
        Err(AnchorError::InvalidSignature(format!(
            "WebAuthn clientDataJSON challenge mismatch: expected '{expected}', got '{got}'"
        )))
    };

    // The same revocation payload approved under the mandate challenge domain is not a revocation.
    let confused = revocation_with_prefix(WEBAUTHN_MANDATE_CHALLENGE_PREFIX);
    let confused_challenge = webauthn_challenge(
        WEBAUTHN_MANDATE_CHALLENGE_PREFIX,
        &revocation_signing_payload(&confused),
    );
    assert_ne!(confused_challenge, expected);
    assert_eq!(
        verify_revocation_webauthn_p256(&confused),
        mismatch(&confused_challenge)
    );

    // A genuine mandate assertion replayed inside a revocation envelope binds nothing either.
    let mandate = mandate_with(|_| {});
    let mut replayed = unsigned_revocation();
    replayed.signature_hex = mandate.signature_hex.clone();
    assert_eq!(
        verify_revocation_webauthn_p256(&replayed),
        mismatch(&mandate_challenge(&mandate))
    );

    let mut downgraded = signed;
    downgraded.assurance = "local_key".to_string();
    assert_eq!(
        verify_revocation_webauthn_p256(&downgraded),
        Err(AnchorError::UnsupportedAssurance {
            expected: AssuranceLevel::Passkey,
            actual: AssuranceLevel::LocalKey,
        })
    );
}

mod hf107_webauthn_p256 {
    use super::*;
    use std::collections::BTreeMap;

    use crate::{AnchorRegistry, AnchorVerifier, WebauthnP256Verifier};
    use handfest_core::ast::{ActionPat, ActorDecl, HandfestAstBuilder, ResourceSel, Scalar};
    use handfest_core::cnl::render_canonical;
    use handfest_core::evidence::{
        check_mandate_binding, check_revocation_binding, CheckedMandateEnvelopeView,
        CheckedRevocationEnvelopeView, EnvelopeProofView, EvidenceBindingError, EvidenceDecision,
        EvidenceRequirement, EvidenceStatus,
    };
    use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
    use handfest_core::ActorKind;

    fn auth_data_counter(rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(37);
        out.extend_from_slice(&sha256_bytes(rp_id.as_bytes()));
        out.push(flags);
        out.extend_from_slice(&counter.to_be_bytes());
        out
    }

    fn mk_envelopes(
        kind: ActorKind,
        attrs: BTreeMap<String, Scalar>,
        rp_id: &str,
        origin: &str,
        flags: u8,
        counter: u32,
    ) -> (ActorDecl, SignedMandate, SignedRevocation) {
        let key = test_key_id();
        let subj = ActorDecl::new(kind, "Signer", key.clone(), attrs).unwrap();
        let agent = KeyId::parse(AGENT_KEY).unwrap();
        let g_ast = HandfestAstBuilder {
            profile: None,
            parent: None,
            from: subj.clone(),
            to: ActorDecl::new(ActorKind::Agent, "Bot", agent, BTreeMap::new()).unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.read").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let r_ast = RevocationAst::new(
            subj.clone(),
            RevocationTarget::Mandate(g_ast.mandate_id()),
            1_795_543_200,
            None,
        )
        .unwrap();
        let kind_str = handfest_core::envelope::format_actor_kind(kind);
        let mut g = SignedMandate {
            canonical_words: render_canonical(&g_ast),
            anchor_id: "webauthn-hf107".into(),
            assurance: "passkey".into(),
            actor_kind: kind_str.into(),
            signer_key: key.to_string(),
            valid_from: 1_795_539_600,
            valid_until: 1_795_626_000,
            signature_hex: String::new(),
        };
        let g_ch = mandate_challenge(&g);
        g.signature_hex = Parts {
            rp_id: rp_id.into(),
            auth_data: auth_data_counter(rp_id, flags, counter),
            client_data_json: client_data("webauthn.get", &g_ch, origin),
            der: None,
        }
        .into_hex();

        let mut r = SignedRevocation {
            canonical_words: render_canonical_revocation(&r_ast),
            anchor_id: "webauthn-hf107".into(),
            assurance: "passkey".into(),
            actor_kind: kind_str.into(),
            signer_key: key.to_string(),
            valid_from: 1_795_539_600,
            valid_until: 1_795_626_000,
            signature_hex: String::new(),
        };
        let r_ch = webauthn_challenge(
            WEBAUTHN_REVOCATION_CHALLENGE_PREFIX,
            &revocation_signing_payload(&r),
        );
        r.signature_hex = Parts {
            rp_id: rp_id.into(),
            auth_data: auth_data_counter(rp_id, flags, counter),
            client_data_json: client_data("webauthn.get", &r_ch, origin),
            der: None,
        }
        .into_hex();
        (subj, g, r)
    }

    #[test]
    fn hf107_webauthn_decoded_size() {
        let (_, good_g, good_r) =
            mk_envelopes(ActorKind::Human, BTreeMap::new(), RP_ID, ORIGIN, 0x05, 1);
        let (mut g_20816, mut r_20816) = (good_g.clone(), good_r.clone());
        let (mut g_20817, mut r_20817) = (good_g.clone(), good_r.clone());
        let hex_20816 = "00".repeat(20_816);
        let hex_20817 = "00".repeat(20_817);
        assert_eq!(hex_20816.len(), 41_632);
        assert_eq!(hex_20817.len(), 41_634);
        g_20816.signature_hex = hex_20816.clone();
        r_20816.signature_hex = hex_20816;
        g_20817.signature_hex = hex_20817.clone();
        r_20817.signature_hex = hex_20817;

        let def_v = WebauthnP256Verifier::default();
        let def_reg = AnchorRegistry::default_registry();
        let pinned =
            WebauthnP256Verifier::pinned(WebauthnRelyingParty::new(RP_ID, ORIGIN).unwrap());
        let mut pinned_reg = AnchorRegistry::new();
        pinned_reg.register(
            WEBAUTHN_P256_SCHEME,
            WebauthnP256Verifier::pinned(WebauthnRelyingParty::new(RP_ID, ORIGIN).unwrap()),
        );

        let verify = || {
            let expected_g = verify_webauthn_p256(&good_g).unwrap();
            let expected_r = verify_revocation_webauthn_p256(&good_r).unwrap();
            for entry in [
                &def_v as &dyn AnchorVerifier,
                &def_reg,
                &pinned,
                &pinned_reg,
            ] {
                assert_eq!(entry.verify(&good_g).unwrap(), expected_g);
                assert_eq!(entry.verify_revocation(&good_r).unwrap(), expected_r);
            }
        };
        verify();
        let ver_err = AnchorError::InvalidSignature(
            "unsupported WebAuthn assertion envelope version 0".into(),
        );
        let cap_err = AnchorError::InvalidSignature(
            "hex payload length 20817 bytes exceeds maximum 20816 bytes".into(),
        );
        for err in [
            verify_webauthn_p256(&g_20816).unwrap_err(),
            def_v.verify(&g_20816).unwrap_err(),
            def_reg.verify(&g_20816).unwrap_err(),
            pinned.verify(&g_20816).unwrap_err(),
            pinned_reg.verify(&g_20816).unwrap_err(),
            verify_revocation_webauthn_p256(&r_20816).unwrap_err(),
            def_v.verify_revocation(&r_20816).unwrap_err(),
            def_reg.verify_revocation(&r_20816).unwrap_err(),
            pinned.verify_revocation(&r_20816).unwrap_err(),
            pinned_reg.verify_revocation(&r_20816).unwrap_err(),
        ] {
            assert_eq!(err, ver_err);
        }
        for err in [
            verify_webauthn_p256(&g_20817).unwrap_err(),
            def_v.verify(&g_20817).unwrap_err(),
            def_reg.verify(&g_20817).unwrap_err(),
            pinned.verify(&g_20817).unwrap_err(),
            pinned_reg.verify(&g_20817).unwrap_err(),
            verify_revocation_webauthn_p256(&r_20817).unwrap_err(),
            def_v.verify_revocation(&r_20817).unwrap_err(),
            def_reg.verify_revocation(&r_20817).unwrap_err(),
            pinned.verify_revocation(&r_20817).unwrap_err(),
            pinned_reg.verify_revocation(&r_20817).unwrap_err(),
        ] {
            assert_eq!(err, cap_err);
        }
        verify();
    }

    fn assert_webauthn_grant_evidence(
        v: &dyn AnchorVerifier,
        subj: &ActorDecl,
        ga: &SignedMandate,
        gb: &SignedMandate,
    ) {
        let vm = v.verify(ga).unwrap();
        assert_eq!(vm.ast.from(), subj);
        let va = CheckedMandateEnvelopeView::new(
            &ga.canonical_words,
            EnvelopeProofView::from_proof(&vm.proof),
            &ga.signature_hex,
        )
        .unwrap();
        let vb = CheckedMandateEnvelopeView::new(
            &gb.canonical_words,
            EnvelopeProofView::from_proof(&vm.proof),
            &gb.signature_hex,
        )
        .unwrap();
        assert_eq!(check_mandate_binding(&va, &vm), Ok(()));
        assert_eq!(
            check_mandate_binding(&vb, &vm),
            Err(EvidenceBindingError::WrongEnvelope)
        );
        for req in [
            EvidenceRequirement::Identity,
            EvidenceRequirement::HumanSignature,
            EvidenceRequirement::QualifiedHumanSignature,
            EvidenceRequirement::OrganizationalSeal,
        ] {
            assert_eq!(vm.inspect(req), Ok(EvidenceStatus::Absent));
            assert_eq!(vm.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
        }
        for req in [
            EvidenceRequirement::UserPresence,
            EvidenceRequirement::UserVerification,
        ] {
            assert_eq!(vm.inspect(req), Ok(EvidenceStatus::Verified));
            assert_eq!(vm.satisfies(req), Ok(EvidenceDecision::Satisfied));
        }
    }

    fn assert_webauthn_revocation_evidence(
        v: &dyn AnchorVerifier,
        subj: &ActorDecl,
        ra: &SignedRevocation,
        rb: &SignedRevocation,
    ) {
        let vr = v.verify_revocation(ra).unwrap();
        assert_eq!(vr.ast.by(), subj);
        let rva = CheckedRevocationEnvelopeView::new(
            &ra.canonical_words,
            EnvelopeProofView::from_proof(&vr.proof),
            &ra.signature_hex,
        )
        .unwrap();
        let rvb = CheckedRevocationEnvelopeView::new(
            &rb.canonical_words,
            EnvelopeProofView::from_proof(&vr.proof),
            &rb.signature_hex,
        )
        .unwrap();
        assert_eq!(check_revocation_binding(&rva, &vr), Ok(()));
        assert_eq!(
            check_revocation_binding(&rvb, &vr),
            Err(EvidenceBindingError::WrongEnvelope)
        );
        for req in [
            EvidenceRequirement::Identity,
            EvidenceRequirement::HumanSignature,
            EvidenceRequirement::QualifiedHumanSignature,
            EvidenceRequirement::OrganizationalSeal,
        ] {
            assert_eq!(vr.inspect(req), Ok(EvidenceStatus::Absent));
            assert_eq!(vr.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
        }
        for req in [
            EvidenceRequirement::UserPresence,
            EvidenceRequirement::UserVerification,
        ] {
            assert_eq!(vr.inspect(req), Ok(EvidenceStatus::Verified));
            assert_eq!(vr.satisfies(req), Ok(EvidenceDecision::Satisfied));
        }
    }

    fn assert_verified_up_uv(
        subj: &ActorDecl,
        ga: &SignedMandate,
        gb: &SignedMandate,
        ra: &SignedRevocation,
        rb: &SignedRevocation,
        verifiers: &[&dyn AnchorVerifier],
    ) {
        for v in verifiers {
            assert_webauthn_grant_evidence(*v, subj, ga, gb);
            assert_webauthn_revocation_evidence(*v, subj, ra, rb);
        }
    }

    fn assert_webauthn_flag_refusal(
        verifiers: &[&dyn AnchorVerifier],
        ga: &SignedMandate,
        ra: &SignedRevocation,
        expected: &AnchorError,
    ) {
        let pinned_default =
            WebauthnP256Verifier::pinned(WebauthnRelyingParty::new(RP_ID, ORIGIN).unwrap());
        let mut pinned_default_reg = AnchorRegistry::new();
        pinned_default_reg.register(WEBAUTHN_P256_SCHEME, pinned_default.clone());
        let mut errors = vec![
            verify_webauthn_p256(ga).unwrap_err(),
            verify_revocation_webauthn_p256(ra).unwrap_err(),
            pinned_default.verify(ga).unwrap_err(),
            pinned_default.verify_revocation(ra).unwrap_err(),
            pinned_default_reg.verify(ga).unwrap_err(),
            pinned_default_reg.verify_revocation(ra).unwrap_err(),
        ];
        for v in verifiers {
            errors.push(v.verify(ga).unwrap_err());
            errors.push(v.verify_revocation(ra).unwrap_err());
        }
        for err in errors {
            assert_eq!(&err, expected);
        }
    }

    #[test]
    fn hf107_webauthn_human_org_attributed_pinned_custom_origin_and_flags() {
        let def_v = WebauthnP256Verifier::default();
        let def_reg = AnchorRegistry::default_registry();
        let custom_rp = "login.example.com";
        let custom_origin = "https://login.example.com:8443";
        let pinned_custom = WebauthnP256Verifier::pinned(
            WebauthnRelyingParty::new(custom_rp, custom_origin).unwrap(),
        );
        let mut pinned_reg = AnchorRegistry::new();
        pinned_reg.register(
            WEBAUTHN_P256_SCHEME,
            WebauthnP256Verifier::pinned(
                WebauthnRelyingParty::new(custom_rp, custom_origin).unwrap(),
            ),
        );
        let attr_sets = [
            BTreeMap::new(),
            BTreeMap::from([("reviewed".to_string(), Scalar::Bool(true))]),
            BTreeMap::from([("reviewed".to_string(), Scalar::Str("true".into()))]),
        ];
        for kind in [ActorKind::Human, ActorKind::Org] {
            for (a_idx, attrs) in attr_sets.iter().enumerate() {
                let flag_list: &[u8] = if a_idx == 0 { &[0x05, 0x0d] } else { &[0x05] };
                for &flags in flag_list {
                    let (subj, ga, ra) = mk_envelopes(kind, attrs.clone(), RP_ID, ORIGIN, flags, 1);
                    let (_, gb, rb) = mk_envelopes(kind, attrs.clone(), RP_ID, ORIGIN, flags, 2);
                    assert_verified_up_uv(&subj, &ga, &gb, &ra, &rb, &[&def_v, &def_reg]);

                    let (c_subj, cga, cra) =
                        mk_envelopes(kind, attrs.clone(), custom_rp, custom_origin, flags, 1);
                    let (_, cgb, crb) =
                        mk_envelopes(kind, attrs.clone(), custom_rp, custom_origin, flags, 2);
                    assert_verified_up_uv(
                        &c_subj,
                        &cga,
                        &cgb,
                        &cra,
                        &crb,
                        &[&pinned_custom, &pinned_reg],
                    );
                    // Default verifier refuses custom non-443 port origin on both acts
                    assert!(matches!(
                        verify_webauthn_p256(&cga),
                        Err(AnchorError::InvalidSignature(_))
                    ));
                    assert!(matches!(
                        verify_revocation_webauthn_p256(&cra),
                        Err(AnchorError::InvalidSignature(_))
                    ));
                }
            }
            // Touch-only 0x01 / 0x09 (missing UV) & UP-clear 0x00 / 0x04 on both acts
            for bad_flags in [0x00u8, 0x04u8, 0x01u8, 0x09u8] {
                let (_, g_bad, r_bad) =
                    mk_envelopes(kind, BTreeMap::new(), RP_ID, ORIGIN, bad_flags, 1);
                let expected = if bad_flags & 0x01 == 0 {
                    AnchorError::InvalidSignature(format!(
                        "WebAuthn authenticatorData missing UP (user presence) flag (flags=0x{bad_flags:02x})"
                    ))
                } else {
                    AnchorError::InvalidSignature(format!(
                        "WebAuthn authenticatorData missing UV (user verification) flag: a touch without a biometric or PIN check is refused (flags=0x{bad_flags:02x})"
                    ))
                };
                assert_webauthn_flag_refusal(&[&def_v, &def_reg], &g_bad, &r_bad, &expected);
            }
        }
    }
}

/// Asserts every field of a verified mandate against the public envelope that carried it.
fn assert_p256_mandate(signed: &SignedMandate, verified: &VerifiedMandate) {
    let expected = VerifiedMandate::legacy(
        handfest_core::cnl::parse_mandate(&signed.canonical_words).unwrap(),
        VerifiedAnchorProof {
            anchor_id: signed.anchor_id.clone(),
            assurance: AssuranceLevel::Passkey,
            signer_key: signed.signer_key.parse().unwrap(),
            actor_kind: handfest_core::ActorKind::Human,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        },
    );
    assert_eq!(verified, &expected);
}

/// Checks each adapter result exactly before recording it for the offline replay.
pub(crate) struct AdapterRecorder {
    check: &'static str,
    records: Vec<serde_json::Value>,
    accepted: usize,
}

impl AdapterRecorder {
    pub(crate) fn new(check: &'static str) -> Self {
        Self {
            check,
            records: Vec::new(),
            accepted: 0,
        }
    }

    /// `refusal` is the replay outcome and the exact diagnostic, or `None` for an acceptance.
    pub(crate) fn record(
        &mut self,
        case: &'static str,
        signed: &SignedMandate,
        actual: Result<VerifiedMandate, AnchorError>,
        refusal: Option<(&'static str, &str)>,
    ) {
        let check = self.check;
        println!(
            "HF105-ACTUAL {check} {case} signature_hex={} result={actual:?}",
            signed.signature_hex
        );
        let (status, outcome) = match (&actual, refusal) {
            (Ok(verified), None) => {
                assert_p256_mandate(signed, verified);
                self.accepted += 1;
                ("accept", "VerifiedMandate")
            }
            (Err(error), Some((outcome, message))) => {
                let expected = AnchorError::InvalidSignature(message.to_owned());
                assert_eq!(error, &expected, "{check} {case}");
                ("refuse", outcome)
            }
            _ => panic!("{check} {case}: expected refusal {refusal:?}, observed {actual:?}"),
        };
        self.records.push(serde_json::json!({
            "check": check, "case": case, "status": status, "outcome": outcome
        }));
    }

    /// Requires exactly the named cases in order, then prints them with their totals.
    pub(crate) fn finish(self, inventory: &[&str]) {
        let recorded: Vec<_> = self.records.iter().map(|row| &row["case"]).collect();
        assert_eq!(recorded, inventory, "{} case inventory", self.check);
        for row in &self.records {
            println!("HF105 {row}");
        }
        let executed = self.records.len();
        let counts = serde_json::json!({
            "declared": executed,
            "executed": executed,
            "accepted": self.accepted,
            "refused": executed - self.accepted,
            "unsupported": 0
        });
        let summary = serde_json::json!({"check": self.check, "counts": counts});
        println!("HF105 {summary}");
    }
}

// Public pre-signed specimen, copied from the constants of the same name in
// crates/handfest-cli/tests/webauthn_p256_cli_tests.rs. Every variation below edits these bytes.
const KEY_ID: &str = "webauthn-p256:040217e617f0b6443928278f96999e69a23a4f2c152bdf6d6cdf66e5b80282d4ed194a7debcb97712d2dda3ca85aa8765a56f45fc758599652f2897c65306e5794";
const DISPATCHER_KEY_ID: &str =
    "ed25519:d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48";
const AUTH_DATA_UP_UV_B64: &str = "qS9bfwm/tQcwEMkK6Zp+TyT38buIZEteFeoO35DOHiAFAAAABw==";
const MANDATE_CLIENT_DATA_B64: &str = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiMHlQTlItcGtZTTZnTHB5ZmpzaTZQR2EyNlY5V3BGaVdDMW9uc1J2R3VaayIsIm9yaWdpbiI6Imh0dHBzOi8vaGFuZGZlc3QubG9jYWwiLCJjcm9zc09yaWdpbiI6ZmFsc2V9";
const MANDATE_SIGNATURE_B64: &str = "MEQCICRkoviBPgBymbnAvu+cjW2NF0cLMrugMpwUXwz8YLaDAiBfonItLSUitq75XFH1B3uHenOI13JR8jtTRoSxg5amkw==";

/// The mandate that `MANDATE_SIGNATURE_B64` signs, carrying `der` as its signature field.
fn presigned_mandate(auth_data: &[u8], client_data_json: &str, der: Vec<u8>) -> SignedMandate {
    let envelope =
        WebauthnAssertionEnvelope::new(RP_ID, auth_data.to_vec(), client_data_json, der).unwrap();
    SignedMandate {
        canonical_words: format!(
            "HANDFEST v1\n\
             FROM human \"Valentin\" (key: {KEY_ID})\n\
             TO agent \"Dispatcher\" (key: {DISPATCHER_KEY_ID})\n\
             DELEGATION max 1 hop\n\
             ALLOW git.pr.merge\n\
             ON repo \"feedback-loop-ai/*\"\n"
        ),
        anchor_id: "biometric-webauthn".into(),
        assurance: "passkey".into(),
        actor_kind: "human".into(),
        signer_key: KEY_ID.into(),
        valid_from: 1_795_539_600,
        valid_until: 1_795_568_400,
        signature_hex: hex::encode(envelope.encode()),
    }
}

/// Inserts one redundant sign byte into the DER INTEGER whose tag sits at `tag`.
fn with_sign_byte(der: &[u8], tag: usize) -> Vec<u8> {
    let mut der = der.to_vec();
    assert_eq!(der[tag], 0x02);
    der.insert(tag + 2, 0);
    der[tag + 1] += 1;
    der[1] += 1;
    der
}

#[test]
fn p256_conformance_webauthn() {
    let decode = |b64| handfest_core::base64::decode_standard(b64).unwrap();
    let auth_data = decode(AUTH_DATA_UP_UV_B64);
    let client_data = String::from_utf8(decode(MANDATE_CLIENT_DATA_B64)).unwrap();
    let low = decode(MANDATE_SIGNATURE_B64);
    let (r, s) = parse_der_ecdsa_signature(&low).unwrap();
    let twin = scalar_complement(&s);
    let high = encode_der_ecdsa_signature(&r, &twin);
    assert_eq!((low.len(), high.len()), (70, 71));

    // Both S forms are valid at the primitive, so only WebAuthn policy separates them.
    let key = hex::decode(KEY_ID.strip_prefix("webauthn-p256:").unwrap()).unwrap();
    let key = P256PublicKey::from_sec1_uncompressed(&key).unwrap();
    let client_hash = sha256_bytes(client_data.as_bytes());
    let prehash = sha256_bytes(&[auth_data.as_slice(), &client_hash].concat());
    for form in [s, twin] {
        assert_eq!(key.verify_prehash(&prehash, &r, &form), Ok(()));
    }

    let mut outside = low.clone();
    outside.push(0);
    let mut inside = outside.clone();
    inside[1] += 1;
    let long_r = with_sign_byte(&low, 2);
    let long_s = with_sign_byte(&low, 4 + usize::from(low[3]));
    let mut records = AdapterRecorder::new("p256_conformance_webauthn");
    let mut run = |case, der, refusal| {
        let signed = presigned_mandate(&auth_data, &client_data, der);
        let actual = verify_webauthn_p256(&signed);
        records.record(case, &signed, actual, refusal);
    };
    run("low-s", low, None);
    for (case, der, outcome, message) in [
        (
            "high-s",
            high,
            "InvalidSignature:high-s",
            "WebAuthn ECDSA signature is not low-S (malleable high-S encoding)",
        ),
        (
            "redundant-r",
            long_r,
            "InvalidSignature:redundant-r-der-integer",
            "non-canonical leading zero byte in ECDSA r DER INTEGER",
        ),
        (
            "redundant-s",
            long_s,
            "InvalidSignature:redundant-s-der-integer",
            "non-canonical leading zero byte in ECDSA s DER INTEGER",
        ),
        (
            "trailing-outside",
            outside,
            "InvalidSignature:der-sequence-length",
            "ECDSA signature DER SEQUENCE length byte 0x44 does not match its 69 content byte(s)",
        ),
        (
            "trailing-inside",
            inside,
            "InvalidSignature:der-trailing-bytes",
            "ECDSA signature DER SEQUENCE has 1 trailing byte(s)",
        ),
    ] {
        run(case, der, Some((outcome, message)));
    }
    records.finish(&[
        "low-s",
        "high-s",
        "redundant-r",
        "redundant-s",
        "trailing-outside",
        "trailing-inside",
    ]);
}
