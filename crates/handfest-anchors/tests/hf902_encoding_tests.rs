//! HF-902: label and signature text in signed envelopes, written and read by the anchors.
//!
//! Every label expectation is a literal written by hand. Keys and signers are disposable software
//! values; no case needs hardware.

use std::collections::BTreeMap;

use handfest_anchors::{
    sign_mandate_with, sign_revocation_with, verify_chain, verify_ed25519, verify_fido2_ed25519,
    verify_openpgp_ed25519, verify_piv_ed25519, verify_revocation, verify_revocation_ed25519,
    verify_revocation_fido2_ed25519, verify_revocation_openpgp_ed25519,
    verify_revocation_piv_ed25519, verify_revocation_ssh_sk_ed25519, verify_revocation_ssh_sk_p256,
    verify_revocation_webauthn_p256, verify_revocations, verify_ssh_sk_ed25519, verify_ssh_sk_p256,
    verify_webauthn_p256, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair,
    Ed25519Verifier, Fido2Ed25519Verifier, MandateSigner, OpenPgpEd25519Verifier,
    PivEd25519Verifier, SignedMandate, SignedRevocation, SshSkEd25519Verifier, SshSkP256Verifier,
    WebauthnP256Verifier,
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

const BAD_ACTOR_KINDS: [&str; 11] = [
    "",
    "Human",
    "HUMAN",
    " human",
    "human ",
    "human\0",
    "human\n",
    "hu-man",
    "huma",
    "hum\u{0430}n",
    "local_key",
];

const BAD_ASSURANCES: [&str; 13] = [
    "",
    "LOCAL_KEY",
    "Local_Key",
    " local_key",
    "local_key ",
    "local_key\0",
    "local_key\n",
    "local-key",
    "local_ke",
    "loc\u{0430}l_key",
    "human",
    // Six of the seven verifiers accept `passkey` alone.
    "PASSKEY",
    " passkey",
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
type Read = Result<VerifiedAnchorProof, AnchorError>;

struct Scheme {
    name: &'static str,
    assurance: AssuranceLevel,
    grant: VerifyGrant,
    revocation: VerifyRevocation,
}

/// Signature text of exactly 128 characters.
const EXACT_SCHEMES: [Scheme; 2] = [
    Scheme {
        name: "ed25519",
        assurance: AssuranceLevel::LocalKey,
        grant: verify_ed25519,
        revocation: verify_revocation_ed25519,
    },
    Scheme {
        name: "piv-ed25519",
        assurance: AssuranceLevel::Passkey,
        grant: verify_piv_ed25519,
        revocation: verify_revocation_piv_ed25519,
    },
];

/// Signature text of variable length. Beside each scheme is its largest accepted payload in
/// bytes, if it has one, and the refusal of an all-zero payload of that size.
const VARIABLE_SCHEMES: [(Scheme, Option<(usize, &str)>); 5] = [
    (
        Scheme {
            name: "ssh-sk-ed25519",
            assurance: AssuranceLevel::Passkey,
            grant: verify_ssh_sk_ed25519,
            revocation: verify_revocation_ssh_sk_ed25519,
        },
        None,
    ),
    (
        Scheme {
            name: "ssh-sk-p256",
            assurance: AssuranceLevel::Passkey,
            grant: verify_ssh_sk_p256,
            revocation: verify_revocation_ssh_sk_p256,
        },
        None,
    ),
    (
        Scheme {
            name: "openpgp-ed25519",
            assurance: AssuranceLevel::Passkey,
            grant: verify_openpgp_ed25519,
            revocation: verify_revocation_openpgp_ed25519,
        },
        None,
    ),
    (
        Scheme {
            name: "fido2-ed25519",
            assurance: AssuranceLevel::Passkey,
            grant: verify_fido2_ed25519,
            revocation: verify_revocation_fido2_ed25519,
        },
        Some((16_710, "unsupported FIDO2 assertion envelope version 0")),
    ),
    (
        Scheme {
            name: "webauthn-p256",
            assurance: AssuranceLevel::Passkey,
            grant: verify_webauthn_p256,
            revocation: verify_revocation_webauthn_p256,
        },
        Some((20_816, "unsupported WebAuthn assertion envelope version 0")),
    ),
];

impl Scheme {
    /// The verifier type a caller can use or register on its own, without the default registry.
    fn verifier(&self) -> Box<dyn AnchorVerifier> {
        match self.name {
            "ed25519" => Box::new(Ed25519Verifier),
            "piv-ed25519" => Box::new(PivEd25519Verifier),
            "ssh-sk-ed25519" => Box::new(SshSkEd25519Verifier),
            "ssh-sk-p256" => Box::new(SshSkP256Verifier),
            "openpgp-ed25519" => Box::new(OpenPgpEd25519Verifier),
            "fido2-ed25519" => Box::new(Fido2Ed25519Verifier),
            "webauthn-p256" => Box::new(WebauthnP256Verifier::default()),
            other => panic!("no verifier type for {other}"),
        }
    }
}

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

    /// Reads the envelope along every path to one scheme's verifier: the verifying function, the
    /// verifier type, the default registry, and the functions over that registry.
    fn read_by(&self, scheme: &Scheme) -> Vec<(&'static str, Read)> {
        let registry = AnchorRegistry::default_registry();
        let verifier = scheme.verifier();
        match self.act {
            Act::Grant => {
                let signed = &self.fields;
                let chain = verify_chain(std::slice::from_ref(signed));
                let only_hop = chain
                    .map(|mut hops| hops.remove(0))
                    .map_err(|err| match err {
                        AnchorError::ChainHop { hop: 0, source } => *source,
                        other => other,
                    });
                vec![
                    ("direct", (scheme.grant)(signed).map(|v| v.proof)),
                    ("type", verifier.verify(signed).map(|v| v.proof)),
                    ("registry", registry.verify(signed).map(|v| v.proof)),
                    ("verify_chain", only_hop.map(|v| v.proof)),
                ]
            }
            Act::Revocation => {
                let signed = &self.revocation();
                let registered = registry.verify_revocation(signed);
                let snapshot = verify_revocations(std::slice::from_ref(signed));
                let only_entry = snapshot.map(|all| all.iter().next().unwrap().1.proof.clone());
                vec![
                    ("direct", (scheme.revocation)(signed).map(|v| v.proof)),
                    ("type", verifier.verify_revocation(signed).map(|v| v.proof)),
                    ("registry", registered.map(|v| v.proof)),
                    (
                        "verify_revocation",
                        verify_revocation(signed).map(|v| v.proof),
                    ),
                    ("verify_revocations", only_entry),
                ]
            }
        }
    }

    /// What every path reports, after requiring that they agree.
    fn read(&self, scheme: &Scheme) -> Read {
        let mut reads = self.read_by(scheme);
        let (_, direct) = reads.remove(0);
        for (path, read) in reads {
            assert_eq!(read, direct, "{path} {self:?}");
        }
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
                    profile: None,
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
                let read = signed.read(&EXACT_SCHEMES[0]);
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

/// Rows that did not give their expected result. A test asserts once, after its last row, so that
/// one failing scheme does not hide another.
#[derive(Default)]
struct Mismatches(Vec<String>);

impl Mismatches {
    fn compare(&mut self, row: &str, reads: Vec<(&'static str, Read)>, expected: AnchorError) {
        for (path, actual) in reads {
            if actual != Err(expected.clone()) {
                self.0.push(format!("{row}: {actual:?} ({path})"));
            }
        }
    }

    fn assert_none(self) {
        assert!(self.0.is_empty(), "{}", self.0.join("\n"));
    }
}

/// Every scheme passes the envelope to the label parsers itself, so every one of them is asked.
#[test]
fn hf902_envelope_labels_refused() {
    let mut mismatches = Mismatches::default();
    let variable = VARIABLE_SCHEMES.map(|(scheme, _)| scheme);
    for scheme in EXACT_SCHEMES.iter().chain(&variable) {
        for act in ACTS {
            let signed = TestSigner::new(scheme.name, scheme.assurance)
                .sign(act, ActorKind::Human)
                .unwrap();
            for raw in BAD_ACTOR_KINDS {
                let edited = signed.with(|fields| fields.actor_kind = raw.to_string());
                let expected = AnchorError::InvalidActorKind(raw.to_string());
                let row = format!("{} {act:?} actor kind {raw:?}", scheme.name);
                mismatches.compare(&row, edited.read_by(scheme), expected);
            }
            for raw in BAD_ASSURANCES {
                let edited = signed.with(|fields| fields.assurance = raw.to_string());
                let expected = AnchorError::InvalidAssurance(raw.to_string());
                let row = format!("{} {act:?} assurance {raw:?}", scheme.name);
                mismatches.compare(&row, edited.read_by(scheme), expected);
            }
        }
    }
    mismatches.assert_none();
}

#[test]
fn hf902_exact_length_signature_schemes() {
    let mut mismatches = Mismatches::default();
    for scheme in &EXACT_SCHEMES {
        let name = scheme.name;
        for act in ACTS {
            let signed = TestSigner::new(name, scheme.assurance)
                .sign(act, ActorKind::Human)
                .unwrap();
            let read_by = |text: &str| signed.with_signature(text).read_by(scheme);
            let valid = signed.fields.signature_hex.clone();
            let level = signed.read(scheme).unwrap().assurance;
            assert_eq!(level, scheme.assurance, "{name} {act:?}");

            for text in [
                String::new(),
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
                format!("{valid}\0"),
                // 128 characters in 129 bytes: the length counts bytes.
                format!("\u{e9}{}", &valid[1..]),
            ] {
                let expected = format!("expected 128 lowercase hex chars, got {}", text.len());
                let row = format!("{name} {act:?} {text}");
                mismatches.compare(&row, read_by(&text), invalid_signature(expected));
            }

            let uppercased = valid.to_ascii_uppercase();
            assert_ne!(uppercased, valid);
            let non_hex = format!("g{}", &valid[1..]);
            let multibyte = format!("\u{e9}{}", &valid[2..]);
            for text in [uppercased, non_hex, multibyte] {
                assert_eq!(text.len(), 128);
                let row = format!("{name} {act:?} {text}");
                mismatches.compare(&row, read_by(&text), invalid_signature(DIGITS_ONLY));
            }
        }
    }
    mismatches.assert_none();
}

#[test]
fn hf902_variable_length_signature_schemes() {
    let mut mismatches = Mismatches::default();
    for (scheme, limit) in &VARIABLE_SCHEMES {
        for act in ACTS {
            let signed = TestSigner::new(scheme.name, scheme.assurance)
                .sign(act, ActorKind::Human)
                .unwrap();
            let mut refused = |text: &str, expected: AnchorError| {
                let reads = signed.with_signature(text).read_by(scheme);
                let shown = text.get(..8).unwrap_or(text);
                let row = format!("{} {act:?} {shown:?} of {}", scheme.name, text.len());
                mismatches.compare(&row, reads, expected);
            };
            refused(
                "",
                invalid_signature("expected non-empty lowercase hex string"),
            );
            refused("0", odd_length(1));
            refused("0G0", odd_length(3));
            refused("0A", invalid_signature(DIGITS_ONLY));
            refused("0g", invalid_signature(DIGITS_ONLY));
            // Length counts bytes: the letter is two bytes long.
            refused("0\u{e9}0", invalid_signature(DIGITS_ONLY));
            refused("\u{e9}0", odd_length(3));
            // Canonical text if the NUL were dropped.
            refused("00\0", odd_length(3));
            // Canonical text if the whitespace were trimmed.
            for padded in [" 00 ", "  00", "00\n\n"] {
                refused(padded, invalid_signature(DIGITS_ONLY));
            }

            let Some((limit, at_limit)) = *limit else {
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
