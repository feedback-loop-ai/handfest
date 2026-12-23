//! HF-902: which fault the anchors report first when an envelope holds two.
//!
//! Every two-fault case also asserts that its second fault alone yields its own error, so a
//! second fault that cannot fire does not pass for proof of an order.
//!
//! The postcondition, authentication and attachment functions read the labels and the signature
//! text again after a verifier has, so their refusal of every misspelled label and every malformed
//! signature text is asserted here too.

use handfest_anchors::{
    attach_mandate_evidence, attach_revocation_evidence, authenticate_mandate_evidence,
    authenticate_revocation_evidence, sign_mandate_with, sign_revocation_with, verify_ed25519,
    verify_fido2_ed25519, verify_openpgp_ed25519, verify_piv_ed25519, verify_revocation_ed25519,
    verify_revocation_fido2_ed25519, verify_revocation_openpgp_ed25519,
    verify_revocation_piv_ed25519, verify_revocation_ssh_sk_ed25519, verify_revocation_ssh_sk_p256,
    verify_revocation_verifier_postconditions, verify_revocation_webauthn_p256,
    verify_ssh_sk_ed25519, verify_ssh_sk_p256, verify_verifier_postconditions,
    verify_webauthn_p256, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair,
    MandateSigner, ProofIdentitySource, SignedMandate, SignedRevocation,
};
use handfest_core::ast::KeyId;
use handfest_core::envelope::SignatureHexError;
use handfest_core::evidence::{
    AuthenticatedClaims, EvidenceBindingError, MandateEvidenceToken, RevocationEvidenceToken,
    VerifiedProperties,
};
use handfest_core::gate::{VerifiedMandate, VerifiedRevocation};
use handfest_core::AssuranceLevel;

const VALID_FROM: i64 = 1_795_600_000;
const VALID_UNTIL: i64 = 1_795_700_000;

/// The public NIST P-256 base point, a well-formed key nobody here signs with.
const P256_BASE_POINT: &str = concat!(
    "04",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
);

const BAD_KIND: &str = "robot";
const BAD_LEVEL: &str = "LOCAL_KEY";
const BAD_KEY: &str = "not-a-key";
const BAD_SIGNATURE: &str = "0G";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Act {
    Grant,
    Revocation,
}

const ACTS: [Act; 2] = [Act::Grant, Act::Revocation];

/// One signed envelope of either act. Both acts carry the same eight fields, so the fields are
/// held once and an edit to them serves both.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Envelope {
    act: Act,
    fields: SignedMandate,
}

type VerifyGrant = fn(&SignedMandate) -> Result<VerifiedMandate, AnchorError>;
type VerifyRevocation = fn(&SignedRevocation) -> Result<VerifiedRevocation, AnchorError>;

/// A verified result of either act.
#[derive(Debug, Clone)]
enum Verified {
    Grant(Box<VerifiedMandate>),
    Revocation(Box<VerifiedRevocation>),
}

enum Token {
    Grant(Box<MandateEvidenceToken>),
    Revocation(Box<RevocationEvidenceToken>),
}

impl Verified {
    fn has_attachment(&self) -> bool {
        match self {
            Self::Grant(verified) => verified.has_evidence_attachment(),
            Self::Revocation(verified) => verified.has_evidence_attachment(),
        }
    }

    fn set_signer_key(&mut self, key: KeyId) {
        match self {
            Self::Grant(verified) => verified.proof.signer_key = key,
            Self::Revocation(verified) => verified.proof.signer_key = key,
        }
    }

    /// One verified property. A token sealed with none leaves no attachment.
    fn user_presence(&self) -> VerifiedProperties {
        let subject = match self {
            Self::Grant(verified) => verified.ast.from().clone(),
            Self::Revocation(verified) => verified.ast.by().clone(),
        };
        VerifiedProperties {
            user_presence: Some(subject),
            ..VerifiedProperties::default()
        }
    }
}

impl Envelope {
    fn with(&self, edit: impl FnOnce(&mut SignedMandate)) -> Self {
        let mut edited = self.clone();
        edit(&mut edited.fields);
        edited
    }

    fn with_kind(&self, text: &str) -> Self {
        self.with(|fields| fields.actor_kind = text.to_string())
    }

    fn with_level(&self, text: &str) -> Self {
        self.with(|fields| fields.assurance = text.to_string())
    }

    fn with_key(&self, text: &str) -> Self {
        self.with(|fields| fields.signer_key = text.to_string())
    }

    fn with_signature(&self, text: &str) -> Self {
        self.with(|fields| fields.signature_hex = text.to_string())
    }

    /// This valid envelope with each label misspelled in turn, and the refusal each must get.
    fn misspelled(&self) -> Vec<(Self, AnchorError)> {
        let (kind, level) = (&self.fields.actor_kind, &self.fields.assurance);
        let kinds = misspellings(kind, level)
            .map(|text| (self.with_kind(&text), AnchorError::InvalidActorKind(text)));
        let levels = misspellings(level, kind)
            .map(|text| (self.with_level(&text), AnchorError::InvalidAssurance(text)));
        kinds.into_iter().chain(levels).collect()
    }

    /// This valid envelope with its signature text malformed in turn, and the refusal each must
    /// get from an evidence view. Trimmed, cut at the NUL or lowercased, seven of the texts are the valid
    /// one.
    fn malformed(&self) -> Vec<(Self, AnchorError)> {
        let valid = &self.fields.signature_hex;
        let (bytes, tail) = (valid.len(), &valid[1..]);
        let letter = valid.find(|digit: char| digit.is_ascii_lowercase());
        let odd = |bytes| SignatureHexError::OddLength { bytes };
        let digit = |offset| SignatureHexError::InvalidDigit { offset };
        [
            (String::new(), SignatureHexError::Empty),
            (tail.to_string(), odd(bytes - 1)),
            (format!(" {valid}"), odd(bytes + 1)),
            (format!("{valid}\n"), odd(bytes + 1)),
            (format!("{valid}\0"), odd(bytes + 1)),
            (format!(" {valid} "), digit(0)),
            (format!("  {valid}"), digit(0)),
            (format!("{valid}\n\n"), digit(bytes)),
            (valid.to_uppercase(), digit(letter.unwrap())),
            (format!("g{tail}"), digit(0)),
            // Length and offset count bytes: the first letter is two bytes long.
            (format!("\u{e9}{tail}"), odd(bytes + 1)),
            (format!("\u{e9}{}", &valid[2..]), digit(0)),
        ]
        .map(|(text, cause)| (self.with_signature(&text), bound_signature(cause)))
        .into()
    }

    /// Every refusal of a label or of signature text that an evidence reader must give.
    fn refused(&self) -> impl Iterator<Item = (Self, AnchorError)> {
        self.misspelled().into_iter().chain(self.malformed())
    }

    fn revocation(&self) -> SignedRevocation {
        let fields = self.fields.clone();
        SignedRevocation {
            canonical_words: fields.canonical_words,
            anchor_id: fields.anchor_id,
            assurance: fields.assurance,
            actor_kind: fields.actor_kind,
            signer_key: fields.signer_key,
            valid_from: fields.valid_from,
            valid_until: fields.valid_until,
            signature_hex: fields.signature_hex,
        }
    }

    fn verify_with(
        &self,
        grant: VerifyGrant,
        revocation: VerifyRevocation,
    ) -> Result<Verified, AnchorError> {
        match self.act {
            Act::Grant => grant(&self.fields).map(|v| Verified::Grant(Box::new(v))),
            Act::Revocation => {
                revocation(&self.revocation()).map(|v| Verified::Revocation(Box::new(v)))
            }
        }
    }

    fn verify(&self) -> Result<Verified, AnchorError> {
        self.verify_with(verify_ed25519, verify_revocation_ed25519)
    }

    /// The refusal of the direct Ed25519 verifier.
    fn direct(&self) -> AnchorError {
        self.verify().unwrap_err()
    }

    /// The refusal of the default registry.
    fn registry(&self) -> AnchorError {
        let registry = AnchorRegistry::default_registry();
        match self.act {
            Act::Grant => registry.verify(&self.fields).unwrap_err(),
            Act::Revocation => registry.verify_revocation(&self.revocation()).unwrap_err(),
        }
    }

    fn postconditions(&self, result: &Verified) -> Result<(), AnchorError> {
        match result {
            Verified::Grant(verified) => verify_verifier_postconditions(&self.fields, verified),
            Verified::Revocation(verified) => {
                verify_revocation_verifier_postconditions(&self.revocation(), verified)
            }
        }
    }

    /// Seals `verified` for this envelope, the callback returning `result` as it is.
    fn authenticate(
        &self,
        result: &Verified,
        verified: VerifiedProperties,
    ) -> Result<Token, AnchorError> {
        let claims = AuthenticatedClaims::default();
        match result.clone() {
            Verified::Grant(act) => {
                authenticate_mandate_evidence(&self.fields, |_| Ok((*act, verified, claims)))
                    .map(|t| Token::Grant(Box::new(t)))
            }
            Verified::Revocation(act) => {
                authenticate_revocation_evidence(&self.revocation(), |_| {
                    Ok((*act, verified, claims))
                })
                .map(|t| Token::Revocation(Box::new(t)))
            }
        }
    }

    fn attach(&self, token: Token) -> Result<Verified, AnchorError> {
        match token {
            Token::Grant(token) => {
                attach_mandate_evidence(&self.fields, *token).map(|v| Verified::Grant(Box::new(v)))
            }
            Token::Revocation(token) => attach_revocation_evidence(&self.revocation(), *token)
                .map(|v| Verified::Revocation(Box::new(v))),
        }
    }
}

/// Empty, other case, padded, with a NUL, hyphenated, truncated, with a Cyrillic lookalike, and
/// the label of the other field.
fn misspellings(label: &str, other: &str) -> [String; 10] {
    let hyphenated = if label.contains('_') {
        label.replace('_', "-")
    } else {
        format!("{}-{}", &label[..2], &label[2..])
    };
    [
        String::new(),
        label.to_uppercase(),
        format!(" {label}"),
        format!("{label} "),
        format!("{label}\n"),
        format!("{label}\0"),
        hyphenated,
        label[..label.len() - 1].to_string(),
        label.replace('a', "\u{0430}"),
        other.to_string(),
    ]
}

/// Signs with a disposable Ed25519 key under any key ID and assurance.
struct TestSigner {
    key: KeyId,
    assurance: AssuranceLevel,
}

fn keypair() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x6a; 32])
}

/// A second valid key, which neither the words nor an unaltered proof name.
fn second_key() -> KeyId {
    Ed25519Keypair::from_secret_bytes([0x6b; 32]).key_id()
}

impl MandateSigner for TestSigner {
    fn key_id(&self) -> KeyId {
        self.key.clone()
    }

    fn assurance(&self) -> AssuranceLevel {
        self.assurance
    }

    fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, AnchorError> {
        keypair().sign_payload(payload)
    }
}

/// An envelope whose words and signer field both name `key`.
fn signed_by(act: Act, key: KeyId, assurance: AssuranceLevel) -> Envelope {
    let signer = TestSigner { key, assurance };
    let key = &signer.key;
    let fields = match act {
        Act::Grant => {
            let words = format!(
                "HANDFEST v1\nFROM human \"Signer\" (key: {key})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n",
                second_key()
            );
            sign_mandate_with(&signer, &words, "hf902", VALID_FROM, VALID_UNTIL).unwrap()
        }
        Act::Revocation => {
            let words = format!(
                "HANDFEST REVOKE v1\nBY human \"Signer\" (key: {key})\nTARGET key {}\nEFFECTIVE 2026-11-26T12:00:00Z\n",
                second_key()
            );
            let signed =
                sign_revocation_with(&signer, &words, "hf902", VALID_FROM, VALID_UNTIL).unwrap();
            SignedMandate {
                canonical_words: signed.canonical_words,
                anchor_id: signed.anchor_id,
                assurance: signed.assurance,
                actor_kind: signed.actor_kind,
                signer_key: signed.signer_key,
                valid_from: signed.valid_from,
                valid_until: signed.valid_until,
                signature_hex: signed.signature_hex,
            }
        }
    };
    Envelope { act, fields }
}

/// A valid Ed25519 envelope.
fn unaltered(act: Act) -> Envelope {
    signed_by(act, keypair().key_id(), AssuranceLevel::LocalKey)
}

fn bad_kind() -> AnchorError {
    AnchorError::InvalidActorKind(BAD_KIND.to_string())
}

fn bad_level() -> AnchorError {
    AnchorError::InvalidAssurance(BAD_LEVEL.to_string())
}

fn bad_key() -> AnchorError {
    AnchorError::InvalidPublicKey(
        "invalid KeyId 'not-a-key': invalid key id: expected '<scheme>:<value>'".to_string(),
    )
}

/// The evidence views read signature text with the canonical syntax rule.
fn bound_signature(cause: SignatureHexError) -> AnchorError {
    AnchorError::EvidenceBinding(EvidenceBindingError::InvalidSignatureHex(cause))
}

fn invalid_digit(offset: usize) -> AnchorError {
    bound_signature(SignatureHexError::InvalidDigit { offset })
}

/// Their refusal of [`BAD_SIGNATURE`].
fn bad_bound_signature() -> AnchorError {
    invalid_digit(1)
}

#[test]
fn hf902_envelope_check_order() {
    for act in ACTS {
        let valid = unaltered(act);
        valid.verify().unwrap();

        // Direct: actor kind, then assurance, then signer key.
        let level = valid.with_level(BAD_LEVEL);
        assert_eq!(level.direct(), bad_level(), "{act:?}");
        assert_eq!(level.with_kind(BAD_KIND).direct(), bad_kind(), "{act:?}");
        assert_eq!(valid.with_key(BAD_KEY).direct(), bad_key(), "{act:?}");
        assert_eq!(level.with_key(BAD_KEY).direct(), bad_level(), "{act:?}");

        // Registry: signer key syntax and scheme support, then the direct order.
        let kind = valid.with_kind(BAD_KIND);
        assert_eq!(kind.registry(), bad_kind(), "{act:?}");
        assert_eq!(kind.with_key(BAD_KEY).registry(), bad_key(), "{act:?}");
        assert_eq!(
            kind.with_key("nope:00").registry(),
            AnchorError::UnsupportedKeyScheme("nope".to_string()),
            "{act:?}"
        );
        assert_eq!(level.registry(), bad_level(), "{act:?}");
        assert_eq!(level.with_kind(BAD_KIND).registry(), bad_kind(), "{act:?}");
    }
}

struct Scheme {
    name: &'static str,
    key: &'static str,
    assurance: AssuranceLevel,
    grant: VerifyGrant,
    revocation: VerifyRevocation,
    /// Refusal of the signature text `0G` alone.
    bad_signature: &'static str,
}

const EXACT: &str = "expected 128 lowercase hex chars, got 2";
const DIGITS_ONLY: &str = "expected lowercase hexadecimal digits only";

/// Public half of the disposable key. Its value is asserted where the table is used.
const ED25519_KEY: &str = "750826c281a4f691a41ffb03ef1b4287568ebfc52ec5cca89d953e5a0093abd5";

const SCHEMES: [Scheme; 7] = [
    Scheme {
        name: "ed25519",
        key: ED25519_KEY,
        assurance: AssuranceLevel::LocalKey,
        grant: verify_ed25519,
        revocation: verify_revocation_ed25519,
        bad_signature: EXACT,
    },
    Scheme {
        name: "piv-ed25519",
        key: ED25519_KEY,
        assurance: AssuranceLevel::Passkey,
        grant: verify_piv_ed25519,
        revocation: verify_revocation_piv_ed25519,
        bad_signature: EXACT,
    },
    Scheme {
        name: "openpgp-ed25519",
        key: ED25519_KEY,
        assurance: AssuranceLevel::Passkey,
        grant: verify_openpgp_ed25519,
        revocation: verify_revocation_openpgp_ed25519,
        bad_signature: DIGITS_ONLY,
    },
    Scheme {
        name: "ssh-sk-ed25519",
        key: ED25519_KEY,
        assurance: AssuranceLevel::Passkey,
        grant: verify_ssh_sk_ed25519,
        revocation: verify_revocation_ssh_sk_ed25519,
        bad_signature: DIGITS_ONLY,
    },
    Scheme {
        name: "ssh-sk-p256",
        key: P256_BASE_POINT,
        assurance: AssuranceLevel::Passkey,
        grant: verify_ssh_sk_p256,
        revocation: verify_revocation_ssh_sk_p256,
        bad_signature: DIGITS_ONLY,
    },
    Scheme {
        name: "fido2-ed25519",
        key: ED25519_KEY,
        assurance: AssuranceLevel::Passkey,
        grant: verify_fido2_ed25519,
        revocation: verify_revocation_fido2_ed25519,
        bad_signature: DIGITS_ONLY,
    },
    Scheme {
        name: "webauthn-p256",
        key: P256_BASE_POINT,
        assurance: AssuranceLevel::Passkey,
        grant: verify_webauthn_p256,
        revocation: verify_revocation_webauthn_p256,
        bad_signature: DIGITS_ONLY,
    },
];

/// Every scheme verifier reads the signature text itself, so every one of them is asked. All rows
/// are evaluated before the one assertion, so that a failing row does not hide another.
#[test]
fn hf902_scheme_fault_order() {
    assert_eq!(keypair().key_id().value(), ED25519_KEY);
    let mut mismatches = Vec::new();
    let mut rows = 0;
    for scheme in SCHEMES {
        for act in ACTS {
            let envelope = |key: &str| {
                let key = KeyId::new(scheme.name, key).unwrap();
                signed_by(act, key, scheme.assurance).with_signature(BAD_SIGNATURE)
            };
            let faulty = envelope(scheme.key);
            // `00` parses as a key ID and matches the words, but is no public key of any scheme.
            let short_key = envelope("00");
            let key_chars = scheme.key.len();
            for (row, input, expected) in [
                (
                    "signature alone",
                    faulty.clone(),
                    AnchorError::InvalidSignature(scheme.bad_signature.to_string()),
                ),
                ("actor kind", faulty.with_kind(BAD_KIND), bad_kind()),
                ("assurance", faulty.with_level(BAD_LEVEL), bad_level()),
                (
                    "00 key",
                    short_key,
                    AnchorError::InvalidPublicKey(format!(
                        "expected {key_chars} lowercase hex chars, got 2"
                    )),
                ),
            ] {
                rows += 1;
                let actual = input
                    .verify_with(scheme.grant, scheme.revocation)
                    .map(|_| ())
                    .unwrap_err();
                if actual != expected {
                    mismatches.push(format!("{} {act:?} {row}: {actual}", scheme.name));
                }
            }
        }
    }
    assert_eq!(rows, 56);
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn hf902_postcondition_check_order() {
    for act in ACTS {
        let valid = unaltered(act);
        let result = valid.verify().unwrap();
        assert_eq!(valid.postconditions(&result), Ok(()), "{act:?}");
        let first = valid.fields.signer_key.clone();
        let second = second_key().to_string();
        let kind = valid.with_kind(BAD_KIND);
        let level = valid.with_level(BAD_LEVEL);
        assert_eq!(kind.postconditions(&result), Err(bad_kind()), "{act:?}");
        assert_eq!(level.postconditions(&result), Err(bad_level()), "{act:?}");
        for (envelope, refusal) in valid.misspelled() {
            assert_eq!(envelope.postconditions(&result), Err(refusal), "{act:?}");
        }

        // Signer key: it parses, and the proof matches it.
        assert_eq!(
            kind.with_key(BAD_KEY).postconditions(&result),
            Err(bad_key()),
            "{act:?}"
        );
        assert_eq!(
            kind.with_key(&second).postconditions(&result),
            Err(AnchorError::ProofSignerMismatch {
                source: ProofIdentitySource::Envelope,
                expected: second.clone(),
                actual: first.clone(),
            }),
            "{act:?}"
        );

        // The proof also matches the key the words name. Envelope and proof agree here, so only
        // this second match fails, and an actor kind read between the two would be reported.
        let mut other_proof = result.clone();
        other_proof.set_signer_key(second_key());
        let words_mismatch = AnchorError::ProofSignerMismatch {
            source: match act {
                Act::Grant => ProofIdentitySource::Mandate,
                Act::Revocation => ProofIdentitySource::Revocation,
            },
            expected: first,
            actual: second.clone(),
        };
        for envelope in [&valid, &kind] {
            assert_eq!(
                envelope.with_key(&second).postconditions(&other_proof),
                Err(words_mismatch.clone()),
                "{act:?}"
            );
        }

        // Then actor kind ahead of assurance.
        assert_eq!(
            level.with_kind(BAD_KIND).postconditions(&result),
            Err(bad_kind()),
            "{act:?}"
        );
    }
}

#[test]
fn hf902_attachment_check_order() {
    for act in ACTS {
        let valid = unaltered(act);
        let result = valid.verify().unwrap();
        let attach = |envelope: &Envelope| {
            let token = valid.authenticate(&result, result.user_presence()).unwrap();
            envelope.attach(token)
        };
        assert!(attach(&valid).unwrap().has_attachment(), "{act:?}");

        let kind = valid.with_kind(BAD_KIND);
        let level = valid.with_level(BAD_LEVEL);
        let signature = valid.with_signature(BAD_SIGNATURE);
        for (envelope, expected) in [
            (kind.with_key(BAD_KEY), bad_key()),
            (kind.clone(), bad_kind()),
            (level.with_kind(BAD_KIND), bad_kind()),
            (level.clone(), bad_level()),
            (level.with_signature(BAD_SIGNATURE), bad_level()),
            (signature, bad_bound_signature()),
        ] {
            assert_eq!(attach(&envelope).unwrap_err(), expected, "{act:?}");
        }
        for (envelope, refusal) in valid.refused() {
            let attached = attach(&envelope).map(|verified| verified.has_attachment());
            assert_eq!(attached, Err(refusal), "{act:?}");
        }
    }
}

#[test]
fn hf902_binding_check_order() {
    for act in ACTS {
        let valid = unaltered(act);
        let unattached = valid.verify().unwrap();
        assert!(!unattached.has_attachment());
        let signature = valid.with_signature(BAD_SIGNATURE);
        let both = signature.with_level(BAD_LEVEL);

        // Authentication always reads the signature text, after the labels.
        let authenticate = |envelope: &Envelope| {
            envelope
                .authenticate(&unattached, VerifiedProperties::default())
                .map(|_| ())
        };
        assert_eq!(authenticate(&valid), Ok(()), "{act:?}");
        assert_eq!(authenticate(&both), Err(bad_level()), "{act:?}");
        assert_eq!(
            authenticate(&signature),
            Err(bad_bound_signature()),
            "{act:?}"
        );
        for (envelope, refusal) in valid.refused() {
            assert_eq!(authenticate(&envelope), Err(refusal), "{act:?}");
        }
        // Whitespace is an invalid digit, not trimmed: `00` alone passes this syntax check.
        assert_eq!(authenticate(&valid.with_signature("00")), Ok(()), "{act:?}");
        for (padded, offset) in [(" 00 ", 0), ("  00", 0), ("00\n\n", 2)] {
            assert_eq!(
                authenticate(&valid.with_signature(padded)),
                Err(invalid_digit(offset)),
                "{act:?} {padded:?}"
            );
        }

        // The postconditions read it only for a result that carries an attachment.
        let token = valid
            .authenticate(&unattached, unattached.user_presence())
            .unwrap();
        let attached = valid.attach(token).unwrap();
        assert!(attached.has_attachment(), "{act:?}");
        assert_eq!(valid.postconditions(&attached), Ok(()), "{act:?}");
        assert_eq!(both.postconditions(&attached), Err(bad_level()), "{act:?}");
        assert_eq!(
            signature.postconditions(&attached),
            Err(bad_bound_signature()),
            "{act:?}"
        );
        assert_eq!(signature.postconditions(&unattached), Ok(()), "{act:?}");
        for (envelope, refusal) in valid.refused() {
            assert_eq!(envelope.postconditions(&attached), Err(refusal), "{act:?}");
        }
    }
}
