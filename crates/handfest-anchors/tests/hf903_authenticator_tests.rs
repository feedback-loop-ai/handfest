//! HF-903: the one adapter from stored revocation fields to an [`AnchorVerifier`].

use std::error::Error;

use handfest_anchors::{
    verify_revocation_with, AnchorError, AnchorRegistry, AnchorRevocationAuthenticator,
    AnchorVerifier, Ed25519Keypair, SignedMandate, SignedRevocation,
};
use handfest_core::ast::{ActorDecl, KeyId, MandateId};
use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::VerifiedMandate;
use handfest_core::revocation::{
    render_canonical_revocation, RevocationAst, RevocationTarget, VerifiedRevocation,
};
use handfest_core::revocation_auth::{RevocationAuthError, RevocationAuthenticator};
use handfest_core::ActorKind;

const EFFECTIVE: i64 = 1_795_600_000;

fn words(key: &KeyId, target: &[u8]) -> String {
    let by = ActorDecl::new(
        ActorKind::Human,
        "root".to_string(),
        key.clone(),
        std::collections::BTreeMap::new(),
    )
    .unwrap();
    let target = RevocationTarget::Mandate(MandateId::sha256(target));
    render_canonical_revocation(&RevocationAst::new(by, target, EFFECTIVE, None).unwrap())
}

fn signed() -> SignedRevocation {
    let signer = Ed25519Keypair::from_secret_bytes([3; 32]);
    signer
        .sign_revocation(
            &words(&signer.key_id(), b"target"),
            "anchor",
            EFFECTIVE,
            EFFECTIVE + 60,
        )
        .unwrap()
}

fn fields(signed: &SignedRevocation) -> RawEnvelopeFields<'_> {
    RawEnvelopeFields {
        anchor_id: &signed.anchor_id,
        assurance: &signed.assurance,
        actor_kind: &signed.actor_kind,
        signer_key: &signed.signer_key,
        valid_from: signed.valid_from,
        valid_until: signed.valid_until,
        canonical_words: &signed.canonical_words,
    }
}

fn refusal<V: AnchorVerifier>(
    authenticator: &AnchorRevocationAuthenticator<V>,
    signed: &SignedRevocation,
) -> RevocationAuthError {
    authenticator
        .authenticate_revocation(fields(signed), &signed.signature_hex)
        .unwrap_err()
}

fn anchor_source(err: &RevocationAuthError) -> &AnchorError {
    err.source()
        .and_then(|source| source.downcast_ref())
        .expect("the source is the AnchorError")
}

#[test]
fn genuine_envelopes_give_the_result_and_evidence_of_direct_registry_verification() {
    let evidenced: SignedRevocation = serde_json::from_str(include_str!(
        "../../handfest-mcp/tests/fixtures/hf105-ssh-sk-p256-revocation.json"
    ))
    .unwrap();
    let registry = AnchorRegistry::default_registry();
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    let mut attached = Vec::new();
    for signed in [signed(), evidenced] {
        let direct = verify_revocation_with(&registry, &signed).unwrap();
        let adapted = authenticator
            .authenticate_revocation(fields(&signed), &signed.signature_hex)
            .unwrap();
        assert_eq!(adapted, direct);
        assert_eq!(
            adapted.has_evidence_attachment(),
            direct.has_evidence_attachment()
        );
        attached.push(adapted.has_evidence_attachment());
        assert_eq!(
            authenticator
                .verify_fields(fields(&signed), &signed.signature_hex)
                .unwrap(),
            direct
        );
    }
    // Ed25519 returns an unattached result and ssh-sk-p256 attaches evidence.
    assert_eq!(attached, [false, true]);
}

#[test]
fn every_changed_field_and_the_signature_are_refused_with_the_exact_anchor_error() {
    type Edit = fn(&mut SignedRevocation);
    let other = Ed25519Keypair::from_secret_bytes([4; 32]).key_id();
    let edits: [(&str, Edit); 9] = [
        ("signature", |s| {
            let flipped = if s.signature_hex.starts_with('0') {
                "1"
            } else {
                "0"
            };
            s.signature_hex.replace_range(..1, flipped);
        }),
        ("anchor_id", |s| s.anchor_id = "other".to_string()),
        ("assurance", |s| s.assurance = "passkey".to_string()),
        ("actor_kind", |s| s.actor_kind = "org".to_string()),
        ("signer_key", |s| {
            s.signer_key = Ed25519Keypair::from_secret_bytes([4; 32])
                .key_id()
                .to_string();
        }),
        ("valid_from", |s| s.valid_from += 1),
        ("valid_until", |s| s.valid_until += 1),
        ("target", |s| {
            let key = KeyId::parse(&s.signer_key).unwrap();
            s.canonical_words = words(&key, b"another target");
        }),
        ("words", |s| s.canonical_words.push(' ')),
    ];
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    let registry = AnchorRegistry::default_registry();
    let genuine = signed();
    for (name, edit) in edits {
        let mut changed = genuine.clone();
        edit(&mut changed);
        assert_ne!(changed, genuine, "{name}");
        let expected = verify_revocation_with(&registry, &changed).unwrap_err();
        let refused = refusal(&authenticator, &changed);
        assert!(
            matches!(refused, RevocationAuthError::Refused(_)),
            "{name}: {refused:?}"
        );
        assert_eq!(anchor_source(&refused), &expected, "{name}");
        assert_eq!(refused.to_string(), expected.to_string(), "{name}");
        let specific = match name {
            "assurance" => matches!(expected, AnchorError::UnsupportedAssurance { .. }),
            "actor_kind" => matches!(expected, AnchorError::ActorKindMismatch { .. }),
            "signer_key" => {
                matches!(&expected, AnchorError::SignerMismatch { actual, .. } if *actual == other.to_string())
            }
            "words" => matches!(expected, AnchorError::NonCanonicalRevocation(_)),
            _ => matches!(expected, AnchorError::InvalidSignature(_)),
        };
        assert!(specific, "{name}: {expected:?}");
    }
}

#[test]
fn an_unregistered_scheme_is_unsupported_and_never_falls_back() {
    let signed = signed();
    let refused = refusal(
        &AnchorRevocationAuthenticator::new(AnchorRegistry::new()),
        &signed,
    );
    assert!(matches!(refused, RevocationAuthError::UnsupportedScheme(_)));
    let expected = AnchorError::UnsupportedKeyScheme("ed25519".to_string());
    assert_eq!(anchor_source(&refused), &expected);
    assert_eq!(refused.to_string(), expected.to_string());
}

/// Implements grants only, so revocations keep the trait's refusing default.
struct GrantsOnly;

impl AnchorVerifier for GrantsOnly {
    fn verify(&self, _: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        unreachable!("no grant is verified here")
    }
}

struct Refusing;

impl AnchorVerifier for Refusing {
    fn verify(&self, _: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        unreachable!("no grant is verified here")
    }

    fn verify_revocation(&self, _: &SignedRevocation) -> Result<VerifiedRevocation, AnchorError> {
        Err(AnchorError::InvalidConfig("refused by policy".to_string()))
    }
}

#[test]
fn a_supplied_verifier_decides_although_the_default_registry_accepts() {
    let signed = signed();
    AnchorRevocationAuthenticator::default_registry()
        .authenticate_revocation(fields(&signed), &signed.signature_hex)
        .unwrap();

    let unsupported = refusal(&AnchorRevocationAuthenticator::new(GrantsOnly), &signed);
    assert!(matches!(
        unsupported,
        RevocationAuthError::UnsupportedScheme(_)
    ));
    assert_eq!(
        anchor_source(&unsupported),
        &AnchorError::UnsupportedKeyScheme("ed25519".to_string())
    );

    let refused = refusal(&AnchorRevocationAuthenticator::new(Refusing), &signed);
    assert!(matches!(refused, RevocationAuthError::Refused(_)));
    assert_eq!(
        anchor_source(&refused),
        &AnchorError::InvalidConfig("refused by policy".to_string())
    );
}
