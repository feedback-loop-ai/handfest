//! HF-902: label and signature text in signed envelopes, written and read by the anchors.
//!
//! Every label expectation is a literal written by hand. Keys and signers are disposable software
//! values; no case needs hardware.

use std::collections::BTreeMap;

use handfest_anchors::{
    sign_mandate_with, sign_revocation_with, verify_ed25519, verify_fido2_ed25519,
    verify_openpgp_ed25519, verify_piv_ed25519, verify_revocation_ed25519,
    verify_revocation_fido2_ed25519, verify_revocation_openpgp_ed25519,
    verify_revocation_piv_ed25519, verify_revocation_ssh_sk_ed25519, verify_revocation_ssh_sk_p256,
    verify_revocation_webauthn_p256, verify_ssh_sk_ed25519, verify_ssh_sk_p256,
    verify_webauthn_p256, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair,
    MandateSigner, SignedMandate, SignedRevocation,
};
use handfest_core::ast::{ActionPat, ActorDecl, HandfestAstBuilder, KeyId, MandateId, ResourceSel};
use handfest_core::cnl::render_canonical;
use handfest_core::envelope::validate_signature_hex;
use handfest_core::gate::{VerifiedAnchorProof, VerifiedMandate, VerifiedRevocation};
use handfest_core::revocation::{render_canonical_revocation, RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel};

const VALID_FROM: i64 = 1_795_600_000;
const VALID_UNTIL: i64 = 1_795_700_000;

/// The public NIST P-256 base point, a well-formed key nobody here signs with.
const P256_BASE_POINT: &str = concat!(
    "04",
    "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
);

const DIGITS_ONLY: &str = "expected lowercase hexadecimal digits only";

const ACTOR_KINDS: [(ActorKind, &str); 4] = [
    (ActorKind::Human, "human"),
    (ActorKind::Org, "org"),
    (ActorKind::Agent, "agent"),
    (ActorKind::Service, "service"),
];

const ASSURANCES: [(AssuranceLevel, &str); 5] = [
    (AssuranceLevel::LocalKey, "local_key"),
    (AssuranceLevel::CryptoWallet, "crypto_wallet"),
    (AssuranceLevel::Passkey, "passkey"),
    (AssuranceLevel::SubstantialEidas, "substantial_eidas"),
    (AssuranceLevel::QualifiedQes, "qualified_qes"),
];

const BAD_ACTOR_KINDS: [&str; 10] = [
    "",
    "Human",
    "HUMAN",
    " human",
    "human ",
    "human\0",
    "hu-man",
    "huma",
    "hum\u{0430}n",
    "local_key",
];

const BAD_ASSURANCES: [&str; 10] = [
    "",
    "LOCAL_KEY",
    "Local_Key",
    " local_key",
    "local_key ",
    "local_key\0",
    "local-key",
    "local_ke",
    "loc\u{0430}l_key",
    "human",
];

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

impl Envelope {
    fn with(&self, edit: impl FnOnce(&mut SignedMandate)) -> Self {
        let mut edited = self.clone();
        edit(&mut edited.fields);
        edited
    }

    fn with_signature(&self, text: &str) -> Self {
        self.with(|fields| fields.signature_hex = text.to_string())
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
    ) -> Result<VerifiedAnchorProof, AnchorError> {
        match self.act {
            Act::Grant => grant(&self.fields).map(|verified| verified.proof),
            Act::Revocation => revocation(&self.revocation()).map(|verified| verified.proof),
        }
    }

    /// Reads the envelope with the Ed25519 verifier directly and through the registry, requires
    /// both to agree, and returns what they report.
    fn verify_both_paths(&self) -> Result<VerifiedAnchorProof, AnchorError> {
        let direct = self.verify_with(verify_ed25519, verify_revocation_ed25519);
        let registry = AnchorRegistry::default_registry();
        let registered = match self.act {
            Act::Grant => registry.verify(&self.fields).map(|v| v.proof),
            Act::Revocation => registry
                .verify_revocation(&self.revocation())
                .map(|v| v.proof),
        };
        assert_eq!(direct, registered, "{self:?}");
        direct
    }
}

/// Signs with a disposable Ed25519 key, or returns fixed bytes, under any key ID and assurance.
struct TestSigner {
    key: KeyId,
    assurance: AssuranceLevel,
    fixed_output: Option<Vec<u8>>,
}

fn keypair() -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([0x5a; 32])
}

impl MandateSigner for TestSigner {
    fn key_id(&self) -> KeyId {
        self.key.clone()
    }

    fn assurance(&self) -> AssuranceLevel {
        self.assurance
    }

    fn sign_payload(&self, payload: &[u8]) -> Result<Vec<u8>, AnchorError> {
        match &self.fixed_output {
            Some(bytes) => Ok(bytes.clone()),
            None => keypair().sign_payload(payload),
        }
    }
}

impl TestSigner {
    fn new(scheme: &str, assurance: AssuranceLevel) -> Self {
        let value = match scheme {
            "ssh-sk-p256" | "webauthn-p256" => P256_BASE_POINT.to_string(),
            _ => keypair().key_id().value().to_string(),
        };
        Self {
            key: KeyId::new(scheme, value).unwrap(),
            assurance,
            fixed_output: None,
        }
    }

    /// Signs words rendered from typed values, so that they carry the product's own spelling.
    fn sign(&self, act: Act, kind: ActorKind) -> Result<Envelope, AnchorError> {
        let actor = ActorDecl::new(kind, "Signer", self.key.clone(), BTreeMap::new()).unwrap();
        let fields = match act {
            Act::Grant => {
                let other = Ed25519Keypair::from_secret_bytes([0x5b; 32]).key_id();
                let ast = HandfestAstBuilder {
                    parent: None,
                    from: actor,
                    to: ActorDecl::new(ActorKind::Agent, "Bot", other, BTreeMap::new()).unwrap(),
                    max_hops: 0,
                    allow: vec![ActionPat::parse("git.read").unwrap()],
                    on: vec![ResourceSel::new("repo", "org/app").unwrap()],
                    where_clauses: vec![],
                    limits: vec![],
                }
                .build()
                .unwrap();
                let words = render_canonical(&ast);
                sign_mandate_with(self, &words, "hf902", VALID_FROM, VALID_UNTIL)?
            }
            Act::Revocation => {
                let target = RevocationTarget::Mandate(MandateId::sha256(b"hf902"));
                let ast = RevocationAst::new(actor, target, VALID_FROM, None).unwrap();
                let words = render_canonical_revocation(&ast);
                let signed = sign_revocation_with(self, &words, "hf902", VALID_FROM, VALID_UNTIL)?;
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
        Ok(Envelope { act, fields })
    }
}

fn invalid_signature(message: impl Into<String>) -> AnchorError {
    AnchorError::InvalidSignature(message.into())
}

fn odd_length(chars: usize) -> AnchorError {
    invalid_signature(format!(
        "expected even-length lowercase hex string, got {chars} chars"
    ))
}

#[test]
fn hf902_envelope_labels_written_and_read() {
    for act in ACTS {
        for (kind, kind_text) in ACTOR_KINDS {
            for (level, level_text) in ASSURANCES {
                let signed = TestSigner::new("ed25519", level).sign(act, kind).unwrap();
                assert_eq!(signed.fields.actor_kind, kind_text, "{act:?}");
                assert_eq!(signed.fields.assurance, level_text, "{act:?}");

                // The Ed25519 verifier accepts `local_key` alone. For any other level its refusal
                // carries the level it parsed.
                let read = signed.verify_both_paths();
                if level == AssuranceLevel::LocalKey {
                    let proof = read.unwrap();
                    assert_eq!(
                        (proof.actor_kind, proof.assurance),
                        (kind, level),
                        "{act:?}"
                    );
                } else {
                    let unsupported = AnchorError::UnsupportedAssurance {
                        expected: AssuranceLevel::LocalKey,
                        actual: level,
                    };
                    assert_eq!(read, Err(unsupported), "{act:?} {level_text}");
                }
            }
        }
    }
}

#[test]
fn hf902_envelope_labels_refused() {
    for act in ACTS {
        let signed = TestSigner::new("ed25519", AssuranceLevel::LocalKey)
            .sign(act, ActorKind::Human)
            .unwrap();
        for raw in BAD_ACTOR_KINDS {
            let edited = signed.with(|fields| fields.actor_kind = raw.to_string());
            let expected = AnchorError::InvalidActorKind(raw.to_string());
            assert_eq!(edited.verify_both_paths(), Err(expected), "{act:?} {raw:?}");
        }
        for raw in BAD_ASSURANCES {
            let edited = signed.with(|fields| fields.assurance = raw.to_string());
            let expected = AnchorError::InvalidAssurance(raw.to_string());
            assert_eq!(edited.verify_both_paths(), Err(expected), "{act:?} {raw:?}");
        }
    }
}

/// Rows that did not give their expected result. A test asserts once, after its last row, so that
/// one failing scheme does not hide another.
#[derive(Default)]
struct Mismatches(Vec<String>);

impl Mismatches {
    fn compare(
        &mut self,
        row: &str,
        actual: Result<VerifiedAnchorProof, AnchorError>,
        expected: AnchorError,
    ) {
        if actual != Err(expected) {
            self.0.push(format!("{row}: {actual:?}"));
        }
    }

    fn assert_none(self) {
        assert!(self.0.is_empty(), "{}", self.0.join("\n"));
    }
}

#[test]
fn hf902_exact_length_signature_schemes() {
    let schemes: [(&str, AssuranceLevel, VerifyGrant, VerifyRevocation); 2] = [
        (
            "ed25519",
            AssuranceLevel::LocalKey,
            verify_ed25519,
            verify_revocation_ed25519,
        ),
        (
            "piv-ed25519",
            AssuranceLevel::Passkey,
            verify_piv_ed25519,
            verify_revocation_piv_ed25519,
        ),
    ];
    let mut mismatches = Mismatches::default();
    for (scheme, level, grant, revocation) in schemes {
        for act in ACTS {
            let signed = TestSigner::new(scheme, level)
                .sign(act, ActorKind::Human)
                .unwrap();
            let read = |text: &str| signed.with_signature(text).verify_with(grant, revocation);
            let valid = signed.fields.signature_hex.clone();
            assert_eq!(read(&valid).unwrap().assurance, level, "{scheme} {act:?}");

            for text in [
                "00".to_string(),
                "0A".to_string(),
                "0".repeat(126),
                "0".repeat(127),
                "0".repeat(129),
                "0".repeat(130),
                // Length is reported ahead of the invalid digit.
                format!("{}g", "0".repeat(125)),
                // The valid signature, which would verify if the whitespace were trimmed.
                format!(" {valid} "),
                format!("  {valid}"),
                format!("{valid}\n\n"),
            ] {
                let expected = format!("expected 128 lowercase hex chars, got {}", text.len());
                let row = format!("{scheme} {act:?} {text}");
                mismatches.compare(&row, read(&text), invalid_signature(expected));
            }

            let uppercased = valid.to_ascii_uppercase();
            assert_ne!(uppercased, valid);
            let non_hex = format!("g{}", &valid[1..]);
            for text in [uppercased, non_hex] {
                assert_eq!(text.len(), 128);
                let row = format!("{scheme} {act:?} {text}");
                mismatches.compare(&row, read(&text), invalid_signature(DIGITS_ONLY));
            }
        }
    }
    mismatches.assert_none();
}

struct VariableScheme {
    name: &'static str,
    grant: VerifyGrant,
    revocation: VerifyRevocation,
    /// Largest accepted payload in bytes, and the refusal of an all-zero payload of that size.
    limit: Option<(usize, &'static str)>,
}

const VARIABLE_SCHEMES: [VariableScheme; 5] = [
    VariableScheme {
        name: "ssh-sk-ed25519",
        grant: verify_ssh_sk_ed25519,
        revocation: verify_revocation_ssh_sk_ed25519,
        limit: None,
    },
    VariableScheme {
        name: "ssh-sk-p256",
        grant: verify_ssh_sk_p256,
        revocation: verify_revocation_ssh_sk_p256,
        limit: None,
    },
    VariableScheme {
        name: "openpgp-ed25519",
        grant: verify_openpgp_ed25519,
        revocation: verify_revocation_openpgp_ed25519,
        limit: None,
    },
    VariableScheme {
        name: "fido2-ed25519",
        grant: verify_fido2_ed25519,
        revocation: verify_revocation_fido2_ed25519,
        limit: Some((16_710, "unsupported FIDO2 assertion envelope version 0")),
    },
    VariableScheme {
        name: "webauthn-p256",
        grant: verify_webauthn_p256,
        revocation: verify_revocation_webauthn_p256,
        limit: Some((20_816, "unsupported WebAuthn assertion envelope version 0")),
    },
];

#[test]
fn hf902_variable_length_signature_schemes() {
    let mut mismatches = Mismatches::default();
    for scheme in VARIABLE_SCHEMES {
        for act in ACTS {
            let signed = TestSigner::new(scheme.name, AssuranceLevel::Passkey)
                .sign(act, ActorKind::Human)
                .unwrap();
            let mut refused = |text: &str, expected: AnchorError| {
                let read = signed
                    .with_signature(text)
                    .verify_with(scheme.grant, scheme.revocation);
                let shown = text.get(..8).unwrap_or(text);
                let row = format!("{} {act:?} {shown:?} of {}", scheme.name, text.len());
                mismatches.compare(&row, read, expected);
            };
            refused(
                "",
                invalid_signature("expected non-empty lowercase hex string"),
            );
            refused("0", odd_length(1));
            refused("0G0", odd_length(3));
            refused("0A", invalid_signature(DIGITS_ONLY));
            refused("0g", invalid_signature(DIGITS_ONLY));
            // Canonical text if the whitespace were trimmed.
            for padded in [" 00 ", "  00", "00\n\n"] {
                refused(padded, invalid_signature(DIGITS_ONLY));
            }

            let Some((limit, at_limit)) = scheme.limit else {
                continue;
            };
            let over_limit = format!(
                "hex payload length {} bytes exceeds maximum {limit} bytes",
                limit + 1
            );
            refused(&"00".repeat(limit), invalid_signature(at_limit));
            refused(&"00".repeat(limit + 1), invalid_signature(&over_limit));
            // The limit is reported ahead of the invalid digit.
            let even = format!("{}0g", "00".repeat(limit));
            refused(&even, invalid_signature(&over_limit));
            // Odd length is reported ahead of the limit, which these texts exceed too.
            let odd = "0".repeat(2 * (limit + 1) + 1);
            assert!(odd.len() / 2 > limit);
            refused(&odd, odd_length(odd.len()));
        }
    }
    mismatches.assert_none();
}

#[test]
fn hf902_signing_paths_produce_canonical_signature_text() {
    for act in ACTS {
        let mut signer = TestSigner::new("ed25519", AssuranceLevel::LocalKey);
        let real = signer.sign(act, ActorKind::Human).unwrap();
        assert_eq!(real.fields.signature_hex.len(), 128);
        assert_eq!(validate_signature_hex(&real.fields.signature_hex), Ok(()));

        for (bytes, text) in [
            (vec![0x00], "00"),
            (vec![0x0a, 0xff, 0x00, 0xb1, 0xce], "0aff00b1ce"),
        ] {
            signer.fixed_output = Some(bytes);
            let signed = signer.sign(act, ActorKind::Human).unwrap();
            assert_eq!(signed.fields.signature_hex, text, "{act:?}");
            assert_eq!(validate_signature_hex(&signed.fields.signature_hex), Ok(()));
        }

        signer.fixed_output = Some(Vec::new());
        assert_eq!(
            signer.sign(act, ActorKind::Human),
            Err(invalid_signature("signer returned empty signature")),
            "{act:?}"
        );
    }
}
