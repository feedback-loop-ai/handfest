//! Unit tests for private binding digests, opaque Debug redaction, and internal evidence guards.

use alloc::format;
use alloc::string::ToString;
use core::error::Error as _;

use sha2::{Digest, Sha256};

use super::*;
use crate::ast::{encode_lower_hex, KeyId};
use crate::cnl::parse_canonical;
use crate::envelope::{
    build_v1_signing_payload, RawEnvelopeFields, MANDATE_SIGNING_DOMAIN_PREFIX,
    REVOCATION_SIGNING_DOMAIN_PREFIX, VERIFIED_EVIDENCE_BINDING_DOMAIN,
};
use crate::gate::{ProofShapeError, VerifiedAnchorProof, VerifiedMandate};
use crate::revocation::{parse_canonical_revocation, VerifiedRevocation};
use crate::{ActorKind, AssuranceLevel};

const HIST_GRANT_WORDS: &str = concat!(
    "HANDFEST v1\n",
    "FROM human \"Élodie🌲\" (key: ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc)\n",
    "TO agent \"brokkr:hf107-agent\" (key: ed25519:fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565)\n",
    "DELEGATION max 1 hop\n",
    "ALLOW git.pr.merge\n",
    "ON repo \"feedback-loop-ai/*\"\n",
    "WHERE context.time >= 2026-11-24T17:00:00Z\n",
    "  AND context.time < 2026-11-25T01:00:00Z\n",
    "  AND resource.author == \"valentin\"\n",
    "LIMIT 2 calls\n",
);
const HIST_GRANT_SIG: &str = "077987016ec1d28a5692cb8f8efdf4fca3deb8007fef42665c26ec344c3c209b76060d3d49ad273c34240042784d80b6e111432c41eae6f12a1ba3e644a92200";
const HIST_GRANT_PAYLOAD_SHA256: &str =
    "97a77f1775e85ce0c6ec40d73d3180477de5e7807bfb656ba9fd80d815c26e41";
const HIST_GRANT_BINDING_SHA256: &str =
    "84d4f1ed3a4684aeff4785dddddb8162be294ac476942afcd393d71a43487d5d";

const HIST_REV_WORDS: &str = concat!(
    "HANDFEST REVOKE v1\n",
    "BY human \"Élodie🌲\" (key: ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc)\n",
    "TARGET mandate sha256:36114a7dcd1818dfe0afbcffdf888726019136b8fa878ccfbd8a418bb5928efa\n",
    "EFFECTIVE 2026-11-24T18:00:00Z\n",
    "REASON \"hf107 baseline revocation\"\n",
);
const HIST_REV_SIG: &str = "b01ffeeae887df5bc901e982fb08ea0845e4c2ea72c9b5a072e031fa3067cc60d85f511ff0689cd90960375f5842723ba001940b717bf4d5f0a58149a7710e02";
const HIST_REV_PAYLOAD_SHA256: &str =
    "3a9d4e47f9b8cee3cfb8943a1de2ab20274834cf73ddf90fdbf82af15fb5d85f";
const HIST_REV_BINDING_SHA256: &str =
    "b9ad98ef045845f7f2767ec22d1ca19bb6fbdaccd275082ea232724bd2d81513";

fn hist_signer() -> KeyId {
    KeyId::parse("ed25519:31debe55d37c722768b137131caa6087080b2e0b60b94bd785d14575cfa498bc")
        .unwrap()
}

fn hist_grant_proof() -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "hf107-anchor-é🌲".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: hist_signer(),
        actor_kind: ActorKind::Human,
        valid_from: 1_795_539_600,
        valid_until: 1_795_568_400,
    }
}

fn hist_rev_proof() -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "hf107-anchor-é🌲".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: hist_signer(),
        actor_kind: ActorKind::Human,
        valid_from: 1_795_543_200,
        valid_until: 1_795_568_400,
    }
}

fn independent_digest_without_nul(payload: &[u8], sig: &str) -> [u8; 32] {
    let domain_no_nul =
        &VERIFIED_EVIDENCE_BINDING_DOMAIN[..VERIFIED_EVIDENCE_BINDING_DOMAIN.len() - 1];
    let mut h = Sha256::new();
    h.update(domain_no_nul);
    h.update(u64::try_from(payload.len()).unwrap().to_be_bytes());
    h.update(payload);
    h.update(u64::try_from(sig.len()).unwrap().to_be_bytes());
    h.update(sig.as_bytes());
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn assert_no_digest_leaked(rendered: &str, expected_exact: &str, digest: &[u8; 32]) {
    assert_eq!(rendered, expected_exact);
    assert_eq!(rendered.len(), expected_exact.len());
    let hex_digest = encode_lower_hex(digest);
    let dec_digest = format!("{digest:?}");
    assert!(!rendered.contains(&hex_digest));
    assert!(!rendered.contains(&dec_digest));
}

#[test]
fn hf107_opaque_debug() {
    assert_eq!(
        encode_lower_hex(VERIFIED_EVIDENCE_BINDING_DOMAIN),
        "68616e64666573742d76312d76657269666965642d65766964656e636500"
    );

    let g_ast = parse_canonical(HIST_GRANT_WORDS).unwrap();
    let g_proof = hist_grant_proof();
    let g_view = CheckedMandateEnvelopeView::new(
        HIST_GRANT_WORDS,
        EnvelopeProofView::from_proof(&g_proof),
        HIST_GRANT_SIG,
    )
    .unwrap();
    let g_payload = build_v1_signing_payload(
        MANDATE_SIGNING_DOMAIN_PREFIX,
        RawEnvelopeFields {
            anchor_id: &g_proof.anchor_id,
            assurance: "local_key",
            actor_kind: "human",
            signer_key: &g_proof.signer_key.to_string(),
            valid_from: g_proof.valid_from,
            valid_until: g_proof.valid_until,
            canonical_words: HIST_GRANT_WORDS,
        },
    );
    assert_eq!(g_payload.len(), 613);
    assert_eq!(
        encode_lower_hex(&Sha256::digest(&g_payload)),
        HIST_GRANT_PAYLOAD_SHA256
    );
    let g_digest = g_view.compute_binding_digest();
    assert_eq!(encode_lower_hex(&g_digest), HIST_GRANT_BINDING_SHA256);
    assert_ne!(
        g_digest,
        independent_digest_without_nul(&g_payload, HIST_GRANT_SIG)
    );

    let r_ast = parse_canonical_revocation(HIST_REV_WORDS).unwrap();
    let r_proof = hist_rev_proof();
    let r_view = CheckedRevocationEnvelopeView::new(
        HIST_REV_WORDS,
        EnvelopeProofView::from_proof(&r_proof),
        HIST_REV_SIG,
    )
    .unwrap();
    let r_payload = build_v1_signing_payload(
        REVOCATION_SIGNING_DOMAIN_PREFIX,
        RawEnvelopeFields {
            anchor_id: &r_proof.anchor_id,
            assurance: "local_key",
            actor_kind: "human",
            signer_key: &r_proof.signer_key.to_string(),
            valid_from: r_proof.valid_from,
            valid_until: r_proof.valid_until,
            canonical_words: HIST_REV_WORDS,
        },
    );
    assert_eq!(r_payload.len(), 455);
    assert_eq!(
        encode_lower_hex(&Sha256::digest(&r_payload)),
        HIST_REV_PAYLOAD_SHA256
    );
    let r_digest = r_view.compute_binding_digest();
    assert_eq!(encode_lower_hex(&r_digest), HIST_REV_BINDING_SHA256);
    assert_ne!(
        r_digest,
        independent_digest_without_nul(&r_payload, HIST_REV_SIG)
    );

    // Legacy unattached results still format their legacy fields.
    let g_legacy = VerifiedMandate::legacy(g_ast.clone(), g_proof.clone());
    assert!(format!("{g_legacy:?}").contains("hf107-anchor"));
    let r_legacy = VerifiedRevocation::legacy(r_ast.clone(), r_proof.clone());
    assert!(format!("{r_legacy:?}").contains("hf107-anchor"));

    check_grant_opaque_debug(&g_ast, &g_proof, &g_view, &g_digest);
    check_rev_opaque_debug(&r_ast, &r_proof, &r_view, &r_digest);
}

fn check_grant_opaque_debug(
    g_ast: &HandfestAst,
    g_proof: &VerifiedAnchorProof,
    g_view: &CheckedMandateEnvelopeView<'_>,
    g_digest: &[u8; 32],
) {
    let g_legacy = VerifiedMandate::legacy(g_ast.clone(), g_proof.clone());
    let issuer =
        KeyId::parse("ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap();
    let g_actor = g_ast.from().clone();

    let cases_g = [
        (
            VerifiedProperties {
                user_presence: Some(g_actor.clone()),
                ..VerifiedProperties::default()
            },
            AuthenticatedClaims::default(),
        ),
        (
            VerifiedProperties::default(),
            AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: g_actor.clone(),
                    source: ClaimSource::AuthenticatedStatement {
                        issuer: issuer.clone(),
                    },
                }),
                ..AuthenticatedClaims::default()
            },
        ),
        (
            VerifiedProperties {
                user_presence: Some(g_actor.clone()),
                ..VerifiedProperties::default()
            },
            AuthenticatedClaims {
                user_verification: Some(ClaimedProperty {
                    subject: g_actor.clone(),
                    source: ClaimSource::SignedAuthenticatorFlag {
                        signer_key: g_proof.signer_key.clone(),
                        anchor_id: g_proof.anchor_id.clone(),
                    },
                }),
                ..AuthenticatedClaims::default()
            },
        ),
    ];
    for (v, c) in cases_g {
        let tok = seal_mandate_evidence(g_view, g_legacy.clone(), v, c).unwrap();
        assert_eq!(tok.binding_digest, *g_digest);
        assert_no_digest_leaked(
            &format!("{tok:?}"),
            "MandateEvidenceToken(<opaque>)",
            g_digest,
        );
        assert_no_digest_leaked(
            &format!("{tok:#?}"),
            "MandateEvidenceToken(<opaque>)",
            g_digest,
        );
        let attached = attach_mandate(g_view, tok).unwrap();
        assert_no_digest_leaked(
            &format!("{attached:?}"),
            "VerifiedMandate(<opaque>)",
            g_digest,
        );
        assert_no_digest_leaked(
            &format!("{attached:#?}"),
            "VerifiedMandate(<opaque>)",
            g_digest,
        );
    }
}

fn check_rev_opaque_debug(
    r_ast: &RevocationAst,
    r_proof: &VerifiedAnchorProof,
    r_view: &CheckedRevocationEnvelopeView<'_>,
    r_digest: &[u8; 32],
) {
    let r_legacy = VerifiedRevocation::legacy(r_ast.clone(), r_proof.clone());
    let issuer =
        KeyId::parse("ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .unwrap();
    let r_actor = r_ast.by().clone();
    let cases_r = [
        (
            VerifiedProperties {
                user_presence: Some(r_actor.clone()),
                ..VerifiedProperties::default()
            },
            AuthenticatedClaims::default(),
        ),
        (
            VerifiedProperties::default(),
            AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: r_actor.clone(),
                    source: ClaimSource::AuthenticatedStatement {
                        issuer: issuer.clone(),
                    },
                }),
                ..AuthenticatedClaims::default()
            },
        ),
        (
            VerifiedProperties {
                user_presence: Some(r_actor.clone()),
                ..VerifiedProperties::default()
            },
            AuthenticatedClaims {
                user_verification: Some(ClaimedProperty {
                    subject: r_actor.clone(),
                    source: ClaimSource::SignedAuthenticatorFlag {
                        signer_key: r_proof.signer_key.clone(),
                        anchor_id: r_proof.anchor_id.clone(),
                    },
                }),
                ..AuthenticatedClaims::default()
            },
        ),
    ];
    for (v, c) in cases_r {
        let tok = seal_revocation_evidence(r_view, r_legacy.clone(), v, c).unwrap();
        assert_eq!(tok.binding_digest, *r_digest);
        assert_no_digest_leaked(
            &format!("{tok:?}"),
            "RevocationEvidenceToken(<opaque>)",
            r_digest,
        );
        assert_no_digest_leaked(
            &format!("{tok:#?}"),
            "RevocationEvidenceToken(<opaque>)",
            r_digest,
        );
        let attached = attach_revocation(r_view, tok).unwrap();
        assert_no_digest_leaked(
            &format!("{attached:?}"),
            "VerifiedRevocation(<opaque>)",
            r_digest,
        );
        assert_no_digest_leaked(
            &format!("{attached:#?}"),
            "VerifiedRevocation(<opaque>)",
            r_digest,
        );
    }
}

#[test]
fn hf107_sealing_and_binding_error_display_and_sources() {
    use crate::envelope::SignatureHexError;

    let all_reqs = [
        (EvidenceRequirement::Identity, "identity"),
        (EvidenceRequirement::HumanSignature, "human_signature"),
        (
            EvidenceRequirement::QualifiedHumanSignature,
            "qualified_human_signature",
        ),
        (
            EvidenceRequirement::OrganizationalSeal,
            "organizational_seal",
        ),
        (EvidenceRequirement::UserPresence, "user_presence"),
        (EvidenceRequirement::UserVerification, "user_verification"),
    ];
    for (r, label) in all_reqs {
        assert_eq!(r.to_string(), label);
    }
    assert_eq!(EvidenceOrigin::Verified.to_string(), "verified");
    assert_eq!(EvidenceOrigin::Claimed.to_string(), "claimed");

    let errs = [
        EvidenceBindingError::Unattached,
        EvidenceBindingError::AlreadyAttached,
        EvidenceBindingError::InvalidSignatureHex(SignatureHexError::Empty),
        EvidenceBindingError::InvalidProofShape(ProofShapeError::EmptyAnchorId),
        EvidenceBindingError::InvalidEnvelopeWords,
        EvidenceBindingError::InconsistentAct,
        EvidenceBindingError::InconsistentSigner,
        EvidenceBindingError::InconsistentProof,
        EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::Identity,
            origin: EvidenceOrigin::Verified,
        },
        EvidenceBindingError::SignatureAndSeal,
        EvidenceBindingError::WrongActorKind {
            requirement: EvidenceRequirement::OrganizationalSeal,
            origin: EvidenceOrigin::Claimed,
            actual: ActorKind::Human,
        },
        EvidenceBindingError::WrongEnvelope,
    ];
    for err in &errs {
        let msg = err.to_string();
        assert!(!msg.is_empty());
        let expect_source = matches!(
            err,
            EvidenceBindingError::InvalidSignatureHex(_)
                | EvidenceBindingError::InvalidProofShape(_)
        );
        assert_eq!(err.source().is_some(), expect_source);
    }
}

#[test]
fn hf107_checked_empty_required_header_keeps_the_missing_line_and_cursor() {
    let mut at = 0;
    let error = crate::cnl::expect_exact_line(&[], &mut at, "HANDFEST v1").unwrap_err();
    assert_eq!(
        error,
        crate::cnl::ParseError::Syntax {
            line: 1,
            message: "expected 'HANDFEST v1', found end of input".into()
        }
    );
    assert_eq!(at, 0);
    crate::cnl::expect_exact_line(&["HANDFEST v1"], &mut at, "HANDFEST v1").unwrap();
    assert_eq!(at, 1);
}
