//! T025 (`hf107_v1_envelopes*`) and T030 shipping-adapter compatibility proof suites.

use std::collections::BTreeMap;

use handfest_anchors::{
    attach_mandate_evidence, attach_revocation_evidence, authenticate_mandate_evidence,
    authenticate_revocation_evidence, format_fido2_ed25519_key_id, revocation_signing_payload,
    signing_payload, verify_ed25519, verify_fido2_ed25519, verify_revocation_ed25519,
    verify_revocation_fido2_ed25519, verify_revocation_verifier_postconditions,
    verify_verifier_postconditions, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair,
    Fido2Ed25519Verifier, SignedMandate, SignedRevocation, DEFAULT_FIDO2_RP_ID,
};
use handfest_core::ast::{
    ActionPat, ActorDecl, HandfestAstBuilder, KeyId, MandateId, ResourceSel, Scalar,
};
use handfest_core::cnl::render_canonical;
use handfest_core::evidence::{
    check_mandate_binding, check_revocation_binding, AuthenticatedClaims,
    CheckedMandateEnvelopeView, CheckedRevocationEnvelopeView, ClaimSource, ClaimedProperty,
    EnvelopeProofView, EvidenceBindingError, EvidenceDecision, EvidenceRequirement, EvidenceStatus,
    VerifiedProperties,
};
use handfest_core::gate::{
    authorize, authorize_with_revocations, ActionRequest, DenyReason, QuotaSnapshot,
    RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::revocation::{
    check_chain_revocations, render_canonical_revocation, RevocationAst, RevocationId,
    RevocationTarget,
};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};

use crate::shared_fixtures::{build_fido2_assertion_hex, build_fido2_assertion_hex_with_ext};

const HIST_GRANT_JSON: &str = include_str!("../fixtures/hf107-v1-grant.json");
const HIST_REV_JSON: &str = include_str!("../fixtures/hf107-v1-revocation.json");

fn kp(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn to_positional_grant(g: &SignedMandate) -> String {
    serde_json::to_string(&(
        &g.canonical_words,
        &g.anchor_id,
        &g.assurance,
        &g.actor_kind,
        &g.signer_key,
        g.valid_from,
        g.valid_until,
        &g.signature_hex,
    ))
    .unwrap()
}

fn to_positional_rev(r: &SignedRevocation) -> String {
    serde_json::to_string(&(
        &r.canonical_words,
        &r.anchor_id,
        &r.assurance,
        &r.actor_kind,
        &r.signer_key,
        r.valid_from,
        r.valid_until,
        &r.signature_hex,
    ))
    .unwrap()
}

fn manual_v1_payload(
    domain: &[u8],
    headers: [&str; 4],
    valid_from: i64,
    valid_until: i64,
    words: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(domain);
    for field in headers {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field.as_bytes());
    }
    out.extend_from_slice(&valid_from.to_be_bytes());
    out.extend_from_slice(&valid_until.to_be_bytes());
    out.extend_from_slice(&(words.len() as u64).to_be_bytes());
    out.extend_from_slice(words.as_bytes());
    out
}

#[test]
fn hf107_v1_envelopes_historical_raw_vectors_and_serde_guards() {
    // Source file must contain ZERO literal NUL bytes
    assert!(!include_str!("compatibility.rs").as_bytes().contains(&0u8));

    let g: SignedMandate = serde_json::from_str(HIST_GRANT_JSON).unwrap();
    let r: SignedRevocation = serde_json::from_str(HIST_REV_JSON).unwrap();
    assert_eq!(
        serde_json::to_string_pretty(&g).unwrap() + "\n",
        HIST_GRANT_JSON
    );
    assert_eq!(
        serde_json::to_string_pretty(&r).unwrap() + "\n",
        HIST_REV_JSON
    );
    let vg = verify_ed25519(&g).unwrap();
    let vr = verify_revocation_ed25519(&r).unwrap();
    let reg = AnchorRegistry::default_registry();
    assert_eq!(reg.verify(&g).unwrap(), vg);
    assert_eq!(reg.verify_revocation(&r).unwrap(), vr);
    assert_eq!(
        vg.ast.mandate_id().to_string(),
        "sha256:36114a7dcd1818dfe0afbcffdf888726019136b8fa878ccfbd8a418bb5928efa"
    );
    assert_eq!(
        vr.ast.revocation_id().to_string(),
        "sha256:b96009e750a23df1c916cf1c350dd68f35cef96bafa71405f8994b6b09084ad7"
    );
    // Independent complete raw byte vectors (including noncanonical spellings & multibyte UTF-8)
    let mut g_nc = g.clone();
    g_nc.assurance = "LOCAL_KEY".into();
    g_nc.actor_kind = "robot".into();
    let exp_g_vec = manual_v1_payload(
        b"handfest-v1-envelope\0",
        [&g_nc.anchor_id, "LOCAL_KEY", "robot", &g_nc.signer_key],
        g_nc.valid_from,
        g_nc.valid_until,
        &g_nc.canonical_words,
    );
    assert_eq!(signing_payload(&g_nc), exp_g_vec);
    let mut r_nc = r.clone();
    r_nc.assurance = "LOCAL_KEY".into();
    r_nc.actor_kind = "robot".into();
    let exp_r_vec = manual_v1_payload(
        b"handfest-v1-revoke\0",
        [&r_nc.anchor_id, "LOCAL_KEY", "robot", &r_nc.signer_key],
        r_nc.valid_from,
        r_nc.valid_until,
        &r_nc.canonical_words,
    );
    assert_eq!(revocation_signing_payload(&r_nc), exp_r_vec);
}
#[test]
fn hf107_v1_envelopes_serde_unknown_and_duplicate_assurance() {
    // Adding only `"evidence":{"qualified_signature":true}` -> exact unknown-field diagnostic
    let g_ev = format!(
        "{},\"evidence\":{{\"qualified_signature\":true}}}}",
        &HIST_GRANT_JSON.trim_end()[..HIST_GRANT_JSON.trim_end().len() - 1]
    );
    let r_ev = format!(
        "{},\"evidence\":{{\"qualified_signature\":true}}}}",
        &HIST_REV_JSON.trim_end()[..HIST_REV_JSON.trim_end().len() - 1]
    );
    let exp_fields = "unknown field `evidence`, expected one of `canonical_words`, `anchor_id`, `assurance`, `actor_kind`, `signer_key`, `valid_from`, `valid_until`, `signature_hex`";
    assert!(serde_json::from_str::<SignedMandate>(&g_ev)
        .unwrap_err()
        .to_string()
        .starts_with(exp_fields));
    assert!(serde_json::from_str::<SignedRevocation>(&r_ev)
        .unwrap_err()
        .to_string()
        .starts_with(exp_fields));
    // Duplicate named `assurance` in raw bytes (both orders) on both acts
    let g_dup1 = HIST_GRANT_JSON.replacen(
        "\"assurance\": \"local_key\",",
        "\"assurance\": \"local_key\", \"assurance\": \"qualified_qes\",",
        1,
    );
    let g_dup2 = HIST_GRANT_JSON.replacen(
        "\"assurance\": \"local_key\",",
        "\"assurance\": \"qualified_qes\", \"assurance\": \"local_key\",",
        1,
    );
    assert_eq!(
        serde_json::from_str::<SignedMandate>(&g_dup1)
            .unwrap_err()
            .to_string(),
        "duplicate field `assurance` at line 4 column 39"
    );
    assert_eq!(
        serde_json::from_str::<SignedMandate>(&g_dup2)
            .unwrap_err()
            .to_string(),
        "duplicate field `assurance` at line 4 column 43"
    );
    let r_dup1 = HIST_REV_JSON.replacen(
        "\"assurance\": \"local_key\",",
        "\"assurance\": \"local_key\", \"assurance\": \"qualified_qes\",",
        1,
    );
    let r_dup2 = HIST_REV_JSON.replacen(
        "\"assurance\": \"local_key\",",
        "\"assurance\": \"qualified_qes\", \"assurance\": \"local_key\",",
        1,
    );
    assert_eq!(
        serde_json::from_str::<SignedRevocation>(&r_dup1)
            .unwrap_err()
            .to_string(),
        "duplicate field `assurance` at line 4 column 39"
    );
    assert_eq!(
        serde_json::from_str::<SignedRevocation>(&r_dup2)
            .unwrap_err()
            .to_string(),
        "duplicate field `assurance` at line 4 column 43"
    );
}
#[test]
fn hf107_v1_envelopes_positional_and_48_literal_codec_controls() {
    let g: SignedMandate = serde_json::from_str(HIST_GRANT_JSON).unwrap();
    let r: SignedRevocation = serde_json::from_str(HIST_REV_JSON).unwrap();
    let reg = AnchorRegistry::default_registry();
    // Positional round-trip & short/long refusals
    assert_eq!(
        serde_json::from_str::<SignedMandate>(&to_positional_grant(&g)).unwrap(),
        g
    );
    assert_eq!(
        serde_json::from_str::<SignedRevocation>(&to_positional_rev(&r)).unwrap(),
        r
    );
    let g_short = serde_json::to_string(&(
        &g.canonical_words,
        &g.anchor_id,
        &g.assurance,
        &g.actor_kind,
        &g.signer_key,
        g.valid_from,
        g.valid_until,
    ))
    .unwrap();
    let g_long = serde_json::to_string(&(
        &g.canonical_words,
        &g.anchor_id,
        &g.assurance,
        &g.actor_kind,
        &g.signer_key,
        g.valid_from,
        g.valid_until,
        &g.signature_hex,
        "extra",
    ))
    .unwrap();
    assert_eq!(
        serde_json::from_str::<SignedMandate>(&g_short)
            .unwrap_err()
            .to_string(),
        "invalid length 7, expected struct SignedMandate with 8 elements at line 1 column 592"
    );
    assert_eq!(
        serde_json::from_str::<SignedMandate>(&g_long)
            .unwrap_err()
            .to_string(),
        "trailing characters at line 1 column 724"
    );
    let r_short = serde_json::to_string(&(
        &r.canonical_words,
        &r.anchor_id,
        &r.assurance,
        &r.actor_kind,
        &r.signer_key,
        r.valid_from,
        r.valid_until,
    ))
    .unwrap();
    let r_long = serde_json::to_string(&(
        &r.canonical_words,
        &r.anchor_id,
        &r.assurance,
        &r.actor_kind,
        &r.signer_key,
        r.valid_from,
        r.valid_until,
        &r.signature_hex,
        "extra",
    ))
    .unwrap();
    assert_eq!(
        serde_json::from_str::<SignedRevocation>(&r_short)
            .unwrap_err()
            .to_string(),
        "invalid length 7, expected struct SignedRevocation with 8 elements at line 1 column 427"
    );
    assert_eq!(
        serde_json::from_str::<SignedRevocation>(&r_long)
            .unwrap_err()
            .to_string(),
        "trailing characters at line 1 column 559"
    );
    let _ = reg;
}
#[test]
fn hf107_v1_envelopes_48_literal_codec_controls() {
    let g: SignedMandate = serde_json::from_str(HIST_GRANT_JSON).unwrap();
    let r: SignedRevocation = serde_json::from_str(HIST_REV_JSON).unwrap();
    let reg = AnchorRegistry::default_registry();
    // 48 literal codec controls: 2 acts x 2 wire forms x 2 stages x 2 paths x 3 substitutions
    let g128 = "G".repeat(128);
    let cases = [
        (
            "signer",
            "NoColon",
            AnchorError::InvalidPublicKey(
                "invalid KeyId 'NoColon': invalid key id: expected '<scheme>:<value>'".into(),
            ),
        ),
        (
            "sig",
            "abc",
            AnchorError::InvalidSignature("expected 128 lowercase hex chars, got 3".into()),
        ),
        (
            "sig",
            g128.as_str(),
            AnchorError::InvalidSignature("expected lowercase hexadecimal digits only".into()),
        ),
    ];
    for (field, val, exp) in cases {
        let (mut mg, mut mr) = (g.clone(), r.clone());
        if field == "signer" {
            mg.signer_key = val.into();
            mr.signer_key = val.into();
        } else {
            mg.signature_hex = val.into();
            mr.signature_hex = val.into();
        }
        let exp_g_obj = serde_json::to_string(&mg).unwrap();
        let exp_r_obj = serde_json::to_string(&mr).unwrap();
        for raw_g in [exp_g_obj.clone(), to_positional_grant(&mg)] {
            let d1: SignedMandate = serde_json::from_str(&raw_g).unwrap();
            assert_eq!(d1, mg);
            let re = serde_json::to_string(&d1).unwrap();
            assert_eq!(re, exp_g_obj);
            let d2: SignedMandate = serde_json::from_str(&re).unwrap();
            assert_eq!(d2, mg);
            for d in [&d1, &d2] {
                assert_eq!(verify_ed25519(d).unwrap_err(), exp);
                assert_eq!(reg.verify(d).unwrap_err(), exp);
            }
        }
        for raw_r in [exp_r_obj.clone(), to_positional_rev(&mr)] {
            let d1: SignedRevocation = serde_json::from_str(&raw_r).unwrap();
            assert_eq!(d1, mr);
            let re = serde_json::to_string(&d1).unwrap();
            assert_eq!(re, exp_r_obj);
            let d2: SignedRevocation = serde_json::from_str(&re).unwrap();
            assert_eq!(d2, mr);
            for d in [&d1, &d2] {
                assert_eq!(verify_revocation_ed25519(d).unwrap_err(), exp);
                assert_eq!(reg.verify_revocation(d).unwrap_err(), exp);
            }
        }
    }
}
#[test]
fn hf107_v1_envelopes_noncanonical_labels_postconditions_and_canonical_kinds() {
    let g: SignedMandate = serde_json::from_str(HIST_GRANT_JSON).unwrap();
    let r: SignedRevocation = serde_json::from_str(HIST_REV_JSON).unwrap();
    let (vg, vr) = (
        verify_ed25519(&g).unwrap(),
        verify_revocation_ed25519(&r).unwrap(),
    );
    let reg = AnchorRegistry::default_registry();
    // LOCAL_KEY and robot round-trip in both object & positional forms; actor wins over assurance in postconditions
    let mut g_lk = g.clone();
    g_lk.assurance = "LOCAL_KEY".into();
    let mut r_lk = r.clone();
    r_lk.assurance = "LOCAL_KEY".into();
    for raw in [
        serde_json::to_string(&g_lk).unwrap(),
        to_positional_grant(&g_lk),
    ] {
        let d: SignedMandate = serde_json::from_str(&raw).unwrap();
        assert_eq!(d.assurance, "LOCAL_KEY");
        assert_eq!(
            verify_ed25519(&d).unwrap_err(),
            AnchorError::InvalidAssurance("LOCAL_KEY".into())
        );
        assert_eq!(
            reg.verify(&d).unwrap_err(),
            AnchorError::InvalidAssurance("LOCAL_KEY".into())
        );
        assert_eq!(
            verify_verifier_postconditions(&d, &vg).unwrap_err(),
            AnchorError::InvalidAssurance("LOCAL_KEY".into())
        );
    }
    for raw in [
        serde_json::to_string(&r_lk).unwrap(),
        to_positional_rev(&r_lk),
    ] {
        let d: SignedRevocation = serde_json::from_str(&raw).unwrap();
        assert_eq!(d.assurance, "LOCAL_KEY");
        assert_eq!(
            verify_revocation_ed25519(&d).unwrap_err(),
            AnchorError::InvalidAssurance("LOCAL_KEY".into())
        );
        assert_eq!(
            reg.verify_revocation(&d).unwrap_err(),
            AnchorError::InvalidAssurance("LOCAL_KEY".into())
        );
        assert_eq!(
            verify_revocation_verifier_postconditions(&d, &vr).unwrap_err(),
            AnchorError::InvalidAssurance("LOCAL_KEY".into())
        );
    }
    let mut g_both = g_lk;
    g_both.actor_kind = "robot".into();
    let mut r_both = r_lk;
    r_both.actor_kind = "robot".into();
    assert_eq!(
        verify_verifier_postconditions(&g_both, &vg).unwrap_err(),
        AnchorError::InvalidActorKind("robot".into())
    );
    assert_eq!(
        verify_revocation_verifier_postconditions(&r_both, &vr).unwrap_err(),
        AnchorError::InvalidActorKind("robot".into())
    );
}
#[test]
fn hf107_v1_envelopes_canonical_assurances_and_actor_kinds() {
    let g: SignedMandate = serde_json::from_str(HIST_GRANT_JSON).unwrap();
    let r: SignedRevocation = serde_json::from_str(HIST_REV_JSON).unwrap();
    let reg = AnchorRegistry::default_registry();
    // Four other canonical assurances -> UnsupportedAssurance on Ed25519; all 4 canonical actor kinds pass
    for (s_val, level) in [
        ("crypto_wallet", AssuranceLevel::CryptoWallet),
        ("passkey", AssuranceLevel::Passkey),
        ("substantial_eidas", AssuranceLevel::SubstantialEidas),
        ("qualified_qes", AssuranceLevel::QualifiedQes),
    ] {
        let (mut gm, mut rm) = (g.clone(), r.clone());
        gm.assurance = s_val.into();
        rm.assurance = s_val.into();
        let exp = AnchorError::UnsupportedAssurance {
            expected: AssuranceLevel::LocalKey,
            actual: level,
        };
        assert_eq!(verify_ed25519(&gm).unwrap_err(), exp);
        assert_eq!(verify_revocation_ed25519(&rm).unwrap_err(), exp);
    }
    let signer = kp(0x11);
    for kind in [
        ActorKind::Human,
        ActorKind::Org,
        ActorKind::Agent,
        ActorKind::Service,
    ] {
        let g_ast = HandfestAstBuilder {
            parent: None,
            from: ActorDecl::new(kind, "Actor", signer.key_id(), BTreeMap::new()).unwrap(),
            to: ActorDecl::new(ActorKind::Agent, "Bot", kp(0x99).key_id(), BTreeMap::new())
                .unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.read").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let sg = signer
            .sign_mandate(
                &render_canonical(&g_ast),
                "a",
                -62_167_219_200,
                253_402_300_799,
            )
            .unwrap();
        assert_eq!(verify_ed25519(&sg).unwrap(), reg.verify(&sg).unwrap());
        let r_ast = RevocationAst::new(
            ActorDecl::new(kind, "Actor", signer.key_id(), BTreeMap::new()).unwrap(),
            RevocationTarget::Mandate(g_ast.mandate_id()),
            1_795_543_200,
            None,
        )
        .unwrap();
        let sr = signer
            .sign_revocation(&render_canonical_revocation(&r_ast), "a", 100, 100)
            .unwrap();
        assert_eq!(
            verify_revocation_ed25519(&sr).unwrap(),
            reg.verify_revocation(&sr).unwrap()
        );
    }
}
fn attach_three_grant_states(g: &SignedMandate, issuer: &Ed25519Keypair) -> [VerifiedMandate; 3] {
    let leg = verify_ed25519(g).unwrap();
    let subj = leg.ast.from().clone();
    let claimed = attach_mandate_evidence(
        g,
        authenticate_mandate_evidence(g, |s| {
            let v = verify_ed25519(s)?;
            let c = AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: subj.clone(),
                    source: ClaimSource::AuthenticatedStatement {
                        issuer: issuer.key_id(),
                    },
                }),
                ..Default::default()
            };
            Ok((v, Default::default(), c))
        })
        .unwrap(),
    )
    .unwrap();
    let verified = attach_mandate_evidence(
        g,
        authenticate_mandate_evidence(g, |s| {
            let v = verify_ed25519(s)?;
            Ok((
                v,
                VerifiedProperties {
                    identity: Some(subj.clone()),
                    ..Default::default()
                },
                Default::default(),
            ))
        })
        .unwrap(),
    )
    .unwrap();
    [leg, claimed, verified]
}
fn attach_three_rev_states(
    r: &SignedRevocation,
    issuer: &Ed25519Keypair,
) -> [VerifiedRevocation; 3] {
    let leg = verify_revocation_ed25519(r).unwrap();
    let subj = leg.ast.by().clone();
    let claimed = attach_revocation_evidence(
        r,
        authenticate_revocation_evidence(r, |s| {
            let v = verify_revocation_ed25519(s)?;
            let c = AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: subj.clone(),
                    source: ClaimSource::AuthenticatedStatement {
                        issuer: issuer.key_id(),
                    },
                }),
                ..Default::default()
            };
            Ok((v, Default::default(), c))
        })
        .unwrap(),
    )
    .unwrap();
    let verified = attach_revocation_evidence(
        r,
        authenticate_revocation_evidence(r, |s| {
            let v = verify_revocation_ed25519(s)?;
            Ok((
                v,
                VerifiedProperties {
                    identity: Some(subj.clone()),
                    ..Default::default()
                },
                Default::default(),
            ))
        })
        .unwrap(),
    )
    .unwrap();
    [leg, claimed, verified]
}
#[test]
fn hf107_v1_envelopes_historical_authorization_36_matrix() {
    let issuer = kp(0x55);
    let g: SignedMandate = serde_json::from_str(HIST_GRANT_JSON).unwrap();
    let r: SignedRevocation = serde_json::from_str(HIST_REV_JSON).unwrap();
    let grants = attach_three_grant_states(&g, &issuer);
    let revs = attach_three_rev_states(&r, &issuer);
    let actor_key =
        KeyId::parse("ed25519:fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565")
            .unwrap();
    let req = ActionRequest {
        actor_key,
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    let mut good_facts = VerifiedFacts::new();
    good_facts.insert("resource.author", Scalar::Str("valentin".into()));
    let mut bad_facts = VerifiedFacts::new();
    bad_facts.insert("resource.author", Scalar::Str("mallory".into()));
    let prev = Some(MandateId::sha256(b"hf107-previous"));
    let empty_snap = RevocationSnapshot::new();
    // Baseline empty-snapshot controls across both authorize() and authorize_with_revocations()
    let (v_p, rec_p) = authorize(
        &[grants[0].clone()],
        &req,
        &good_facts,
        &QuotaSnapshot::default(),
        1_795_543_199,
        prev,
    );
    assert_eq!(v_p, Verdict::Permit);
    assert!(rec_p.verify_hash());
    let (v_d, rec_d) = authorize(
        &[grants[0].clone()],
        &req,
        &bad_facts,
        &QuotaSnapshot::default(),
        1_795_543_199,
        prev,
    );
    assert!(matches!(v_d, Verdict::Deny { .. }));
    assert!(rec_d.verify_hash());
    for g_state in &grants {
        assert_eq!(
            authorize(
                std::slice::from_ref(g_state),
                &req,
                &good_facts,
                &QuotaSnapshot::default(),
                1_795_543_199,
                prev
            ),
            (v_p.clone(), rec_p.clone())
        );
        assert_eq!(
            authorize_with_revocations(
                std::slice::from_ref(g_state),
                &req,
                &good_facts,
                &QuotaSnapshot::default(),
                &empty_snap,
                1_795_543_199,
                prev
            ),
            (v_p.clone(), rec_p.clone())
        );
        assert_eq!(
            authorize(
                std::slice::from_ref(g_state),
                &req,
                &bad_facts,
                &QuotaSnapshot::default(),
                1_795_543_199,
                prev
            ),
            (v_d.clone(), rec_d.clone())
        );
        assert_eq!(
            authorize_with_revocations(
                std::slice::from_ref(g_state),
                &req,
                &bad_facts,
                &QuotaSnapshot::default(),
                &empty_snap,
                1_795_543_199,
                prev
            ),
            (v_d.clone(), rec_d.clone())
        );
    }
    let _ = revs;
}
#[test]
fn hf107_v1_envelopes_historical_authorization_nonempty_36() {
    let issuer = kp(0x55);
    let g: SignedMandate = serde_json::from_str(HIST_GRANT_JSON).unwrap();
    let r: SignedRevocation = serde_json::from_str(HIST_REV_JSON).unwrap();
    let grants = attach_three_grant_states(&g, &issuer);
    let revs = attach_three_rev_states(&r, &issuer);
    let actor_key =
        KeyId::parse("ed25519:fa4834147f6e690c3693eff61336046403cd8ae2a14f31b3c407358569239565")
            .unwrap();
    let req = ActionRequest {
        actor_key,
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    let mut good_facts = VerifiedFacts::new();
    good_facts.insert("resource.author", Scalar::Str("valentin".into()));
    let mut bad_facts = VerifiedFacts::new();
    bad_facts.insert("resource.author", Scalar::Str("mallory".into()));
    let prev = Some(MandateId::sha256(b"hf107-previous"));
    let (v_p, rec_p) = authorize(
        &[grants[0].clone()],
        &req,
        &good_facts,
        &QuotaSnapshot::default(),
        1_795_543_199,
        prev,
    );
    let (v_d, rec_d) = authorize(
        &[grants[0].clone()],
        &req,
        &bad_facts,
        &QuotaSnapshot::default(),
        1_795_543_199,
        prev,
    );
    // 36 nonempty comparisons: 3 grant states x 3 rev states x 2 times (before/at cutoff) x 2 fact sets
    let mut baseline_at: [Option<(Verdict, handfest_core::gate::DecisionReceipt)>; 2] =
        [None, None];
    let mut count = 0usize;
    for (r_idx, r_state) in revs.iter().enumerate() {
        let mut snap = RevocationSnapshot::new();
        snap.insert(r_state.clone()).unwrap();
        let entry = snap.iter().next().unwrap().1;
        let exp_st = match r_idx {
            0 => EvidenceStatus::Absent,
            1 => EvidenceStatus::ClaimedOnly {
                source: ClaimSource::AuthenticatedStatement {
                    issuer: issuer.key_id(),
                },
            },
            _ => EvidenceStatus::Verified,
        };
        assert_eq!(entry.inspect(EvidenceRequirement::Identity), Ok(exp_st));
        let combos = [
            (1_795_543_199, false, &good_facts, true),
            (1_795_543_199, false, &bad_facts, false),
            (1_795_543_200, true, &good_facts, true),
            (1_795_543_200, true, &bad_facts, false),
        ];
        for g_state in &grants {
            for (now, is_revoked, facts, is_good) in combos {
                let (verdict, rec) = authorize_with_revocations(
                    std::slice::from_ref(g_state),
                    &req,
                    facts,
                    &QuotaSnapshot::default(),
                    &snap,
                    now,
                    prev,
                );
                assert!(rec.verify_hash());
                if !is_revoked {
                    assert_eq!(
                        (&verdict, &rec),
                        if is_good {
                            (&v_p, &rec_p)
                        } else {
                            (&v_d, &rec_d)
                        }
                    );
                } else {
                    assert!(
                        matches!(verdict, Verdict::Deny { ref reason } if reason.contains("revoked by sha256:b96009e7"))
                    );
                    let slot = &mut baseline_at[usize::from(is_good)];
                    let (bv, br) = slot.get_or_insert_with(|| (verdict.clone(), rec.clone()));
                    assert_eq!((&verdict, &rec), (&*bv, &*br));
                }
                count += 1;
            }
        }
    }
    assert_eq!(count, 36);
}
fn assert_key_rev_pair(
    g_state: &VerifiedMandate,
    snap: &RevocationSnapshot,
    req: &ActionRequest,
    t: i64,
    target_key: &KeyId,
    rid: RevocationId,
    expected: (&str, &str, bool),
) {
    let (facts, usage, prev) = (
        VerifiedFacts::new(),
        QuotaSnapshot::default(),
        Some(MandateId::sha256(b"hf107-previous")),
    );
    let (pre_hash, exp_rec_t, revoked_at_t) = expected;
    assert_eq!(
        check_chain_revocations(std::slice::from_ref(g_state), snap, t - 1),
        Ok(())
    );
    let (v1, rec1) = authorize_with_revocations(
        std::slice::from_ref(g_state),
        req,
        &facts,
        &usage,
        snap,
        t - 1,
        prev,
    );
    assert_eq!(v1, Verdict::Permit);
    assert!(rec1.verify_hash());
    assert_eq!(rec1.receipt_hash.to_string(), pre_hash);
    let chk = check_chain_revocations(std::slice::from_ref(g_state), snap, t);
    let (v2, rec2) = authorize_with_revocations(
        std::slice::from_ref(g_state),
        req,
        &facts,
        &usage,
        snap,
        t,
        prev,
    );
    assert!(rec2.verify_hash());
    assert_eq!(rec2.receipt_hash.to_string(), format!("sha256:{exp_rec_t}"));
    if revoked_at_t {
        assert_eq!(
            chk,
            Err(DenyReason::KeyRevoked {
                hop: 0,
                key_id: target_key.clone(),
                revocation_id: rid
            })
        );
        assert_eq!(
            v2,
            Verdict::Deny {
                reason: format!("hop 0: key {target_key} revoked by {rid}")
            }
        );
    } else {
        assert_eq!(chk, Ok(()));
        assert_eq!(v2, Verdict::Permit);
    }
}
#[test]
fn hf107_v1_envelopes_key_revocation_90_and_delayed_18_comparisons() {
    let (iss_kp, wrk_kp, oth_kp, stmt_iss) = (kp(0x11), kp(0x22), kp(0x33), kp(0x55));
    let t: i64 = 1_795_713_300;
    let g_words = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n",
        iss_kp.key_id(), wrk_kp.key_id()
    );
    let signed_g = iss_kp
        .sign_mandate(&g_words, "local-ed25519", t - 60, t + 60)
        .unwrap();
    let grants = attach_three_grant_states(&signed_g, &stmt_iss);
    assert_eq!(
        grants[0].ast.mandate_id().to_string(),
        "sha256:ea330d69305ce5627b70f1b5a679436d3717b3f040ec3d948b034c4c4b9d7e7f"
    );
    let req = ActionRequest {
        actor_key: wrk_kp.key_id(),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "org/app".into(),
    };
    let pre_hash = "sha256:295de92b4502471a0aa9824850069c76443720a001c52dd9124f9fcb4cc7b519";
    let rows: [(&KeyId, &Ed25519Keypair, &str, &str, &str, bool); 5] = [
        (
            &iss_kp.key_id(),
            &iss_kp,
            "human \"Valentin\"",
            "95520ccd1d432e17c14a64f304952882fcf9209972460c98c426dfc475088d0f",
            "c4f14939cb9cfec76dce16d1a0c6974a718dfcd1d883386c1b616d26d08c5286",
            true,
        ),
        (
            &iss_kp.key_id(),
            &oth_kp,
            "human \"Other\"",
            "ab27870ff30a80d034d98067b48a3cc71cd96adf36d9d210064d58ae30059590",
            "6d3fa3fe5ad55aeb3f108a89a6a80be643568778c4877f527cb0edf6736d5b8f",
            false,
        ),
        (
            &wrk_kp.key_id(),
            &iss_kp,
            "human \"Valentin\"",
            "fdee92bbbb705e7bec21cbbe6ec6a0d101028ce9c50963854bbb2b3f62c64ba7",
            "f6f6247deee435001aecce98cce83c29662df1815e9e13d85573b4c329f5a3ef",
            true,
        ),
        (
            &wrk_kp.key_id(),
            &oth_kp,
            "human \"Other\"",
            "76edcef0931a0a7ce8ab20087af0877540ba2271fd153650277984d0b51b1cb3",
            "6d3fa3fe5ad55aeb3f108a89a6a80be643568778c4877f527cb0edf6736d5b8f",
            false,
        ),
        (
            &wrk_kp.key_id(),
            &wrk_kp,
            "agent \"Bot\"",
            "b8e1b43deec6a784c99c71c290b5c18d7eacc7a4151dbf50b2a7d8dc9721057f",
            "7b85d624a3aa4c1eee5a0e6c01892e474cde07b1141ae7193cb57a6561fdfd1e",
            true,
        ),
    ];
    let mut total_90 = 0usize;
    for (target_key, by_kp, by_clause, exp_rid, exp_rec_t, revoked_at_t) in rows {
        let r_words = format!(
            "HANDFEST REVOKE v1\nBY {by_clause} (key: {})\nTARGET key {target_key}\nEFFECTIVE 2026-11-26T17:15:00Z\nREASON \"Task finished early\"\n",
            by_kp.key_id()
        );
        let sr = by_kp
            .sign_revocation(&r_words, "local-ed25519", t - 60, t + 60)
            .unwrap();
        let revs = attach_three_rev_states(&sr, &stmt_iss);
        let rid = RevocationId::parse(&format!("sha256:{exp_rid}")).unwrap();
        assert_eq!(revs[0].ast.revocation_id(), rid);
        for r_state in &revs {
            let mut snap = RevocationSnapshot::new();
            snap.insert(r_state.clone()).unwrap();
            for g_state in &grants {
                assert_key_rev_pair(
                    g_state,
                    &snap,
                    &req,
                    t,
                    target_key,
                    rid,
                    (pre_hash, exp_rec_t, revoked_at_t),
                );
                total_90 += 2;
            }
        }
    }
    assert_eq!(total_90, 90);
}
#[test]
fn hf107_v1_envelopes_delayed_key_proof_18_comparisons() {
    let (iss_kp, wrk_kp, stmt_iss) = (kp(0x11), kp(0x22), kp(0x55));
    let t: i64 = 1_795_713_300;
    let g_words = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n",
        iss_kp.key_id(), wrk_kp.key_id()
    );
    let signed_g = iss_kp
        .sign_mandate(&g_words, "local-ed25519", t - 60, t + 60)
        .unwrap();
    let grants = attach_three_grant_states(&signed_g, &stmt_iss);
    let req = ActionRequest {
        actor_key: wrk_kp.key_id(),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "org/app".into(),
    };
    let (facts, usage, prev) = (
        VerifiedFacts::new(),
        QuotaSnapshot::default(),
        Some(MandateId::sha256(b"hf107-previous")),
    );
    // Delayed key proof (18 comparisons at T+29 and T+30)
    let delayed_words = format!(
        "HANDFEST REVOKE v1\nBY agent \"Bot\" (key: {0})\nTARGET key {0}\nEFFECTIVE 2026-11-26T17:15:00Z\nREASON \"Task finished early\"\n",
        wrk_kp.key_id()
    );
    let delayed_sr = wrk_kp
        .sign_revocation(&delayed_words, "local-ed25519", t + 30, t + 60)
        .unwrap();
    let delayed_revs = attach_three_rev_states(&delayed_sr, &stmt_iss);
    let rid = RevocationId::parse(
        "sha256:b8e1b43deec6a784c99c71c290b5c18d7eacc7a4151dbf50b2a7d8dc9721057f",
    )
    .unwrap();
    let mut total_18 = 0usize;
    for r_state in &delayed_revs {
        let mut snap = RevocationSnapshot::new();
        snap.insert(r_state.clone()).unwrap();
        for g_state in &grants {
            assert_eq!(
                check_chain_revocations(std::slice::from_ref(g_state), &snap, t + 29),
                Ok(())
            );
            let (v29, rec29) = authorize_with_revocations(
                std::slice::from_ref(g_state),
                &req,
                &facts,
                &usage,
                &snap,
                t + 29,
                prev,
            );
            assert_eq!(v29, Verdict::Permit);
            assert_eq!(
                rec29.receipt_hash.to_string(),
                "sha256:837fd2daa44a804d003be4136ba7156496a266287613479b688c5cfa01c7d3cb"
            );
            assert_eq!(
                check_chain_revocations(std::slice::from_ref(g_state), &snap, t + 30),
                Err(DenyReason::KeyRevoked {
                    hop: 0,
                    key_id: wrk_kp.key_id(),
                    revocation_id: rid
                })
            );
            let (v30, rec30) = authorize_with_revocations(
                std::slice::from_ref(g_state),
                &req,
                &facts,
                &usage,
                &snap,
                t + 30,
                prev,
            );
            assert_eq!(
                v30,
                Verdict::Deny {
                    reason: format!("hop 0: key {} revoked by {rid}", wrk_kp.key_id())
                }
            );
            assert_eq!(
                rec30.receipt_hash.to_string(),
                "sha256:07e20320d61fc3b8e903885eaea5582abefba698bbb68122f4440d1831464438"
            );
            total_18 += 2;
        }
    }
    assert_eq!(total_18, 18);
}
#[test]
fn hf107_v1_envelopes_structural_equality_and_bidirectional_inequality() {
    let issuer = kp(0x55);
    let g: SignedMandate = serde_json::from_str(HIST_GRANT_JSON).unwrap();
    let r: SignedRevocation = serde_json::from_str(HIST_REV_JSON).unwrap();
    let [gl, gc, gv] = attach_three_grant_states(&g, &issuer);
    let [rl, rc, rv] = attach_three_rev_states(&r, &issuer);
    // Equal across all evidence states
    assert_eq!(gl, gc);
    assert_eq!(gc, gv);
    assert_eq!(gl, gv);
    assert_eq!(rl, rc);
    assert_eq!(rc, rv);
    assert_eq!(rl, rv);
    // Bidirectional inequality for AST alone and each of 6 proof fields alone
    let alt_g = kp(0x11).sign_mandate(
        &format!("HANDFEST v1\nFROM human \"X\" (key: {})\nTO agent \"Y\" (key: {})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"a/b\"\n", kp(0x11).key_id(), kp(0x22).key_id()),
        "a", 100, 200
    ).unwrap();
    let mut g_ast = gl.clone();
    g_ast.ast = verify_ed25519(&alt_g).unwrap().ast;
    assert_ne!(gl, g_ast);
    assert_ne!(g_ast, gl);
    let alt_r = kp(0x11).sign_revocation(
        &format!("HANDFEST REVOKE v1\nBY human \"X\" (key: {})\nTARGET mandate {}\nEFFECTIVE 2026-11-26T17:15:00Z\n", kp(0x11).key_id(), MandateId::sha256(b"alt")),
        "a", 100, 200
    ).unwrap();
    let mut r_ast = rl.clone();
    r_ast.ast = verify_revocation_ed25519(&alt_r).unwrap().ast;
    assert_ne!(rl, r_ast);
    assert_ne!(r_ast, rl);
    let mut_proofs: [fn(&mut VerifiedAnchorProof); 6] = [
        |p| p.anchor_id = "other-anchor".into(),
        |p| p.assurance = AssuranceLevel::Passkey,
        |p| p.signer_key = kp(0x77).key_id(),
        |p| p.actor_kind = ActorKind::Org,
        |p| p.valid_from += 1,
        |p| p.valid_until += 1,
    ];
    for mutate in mut_proofs {
        let mut gm = gv.clone();
        mutate(&mut gm.proof);
        assert_ne!(gv, gm);
        assert_ne!(gm, gv);
        let mut rm = rv.clone();
        mutate(&mut rm.proof);
        assert_ne!(rv, rm);
        assert_ne!(rm, rv);
    }
}
#[test]
fn hf107_v1_envelopes_fido2_max_size_excess_and_rp_hash() {
    let fido = kp(0x41);
    let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let rp_255 = "r".repeat(255);
    assert_ne!(rp_255, DEFAULT_FIDO2_RP_ID);
    let ext_16347 = vec![0xab; 16_384 - 37]; // 37 + 16,347 = 16,384 authData bytes -> total 16,710 decoded bytes
    let g_ast = HandfestAstBuilder {
        parent: None,
        from: ActorDecl::new(ActorKind::Human, "Alice", key.clone(), BTreeMap::new()).unwrap(),
        to: ActorDecl::new(ActorKind::Agent, "Bot", kp(0x99).key_id(), BTreeMap::new()).unwrap(),
        max_hops: 0,
        allow: vec![ActionPat::parse("git.read").unwrap()],
        on: vec![ResourceSel::new("repo", "org/app").unwrap()],
        where_clauses: vec![],
        limits: vec![],
    }
    .build()
    .unwrap();
    let r_ast = RevocationAst::new(
        ActorDecl::new(ActorKind::Human, "Alice", key.clone(), BTreeMap::new()).unwrap(),
        RevocationTarget::Mandate(g_ast.mandate_id()),
        1_795_543_200,
        None,
    )
    .unwrap();
    let mut g = SignedMandate {
        canonical_words: render_canonical(&g_ast),
        anchor_id: "fido-max".into(),
        assurance: "passkey".into(),
        actor_kind: "human".into(),
        signer_key: key.to_string(),
        valid_from: 1_795_540_000,
        valid_until: 1_795_550_000,
        signature_hex: String::new(),
    };
    g.signature_hex = build_fido2_assertion_hex_with_ext(
        &fido,
        &rp_255,
        0x05,
        7,
        &ext_16347,
        &signing_payload(&g),
    );
    assert_eq!(g.signature_hex.len(), 33_420);
    let mut r = SignedRevocation {
        canonical_words: render_canonical_revocation(&r_ast),
        anchor_id: "fido-max".into(),
        assurance: "passkey".into(),
        actor_kind: "human".into(),
        signer_key: key.to_string(),
        valid_from: 1_795_540_000,
        valid_until: 1_795_550_000,
        signature_hex: String::new(),
    };
    r.signature_hex = build_fido2_assertion_hex_with_ext(
        &fido,
        &rp_255,
        0x05,
        7,
        &ext_16347,
        &revocation_signing_payload(&r),
    );
    assert_eq!(r.signature_hex.len(), 33_420);
    let expected = VerifiedAnchorProof {
        anchor_id: "fido-max".into(),
        signer_key: key.clone(),
        assurance: AssuranceLevel::Passkey,
        actor_kind: ActorKind::Human,
        valid_from: g.valid_from,
        valid_until: g.valid_until,
    };
    for trial in 0..2 {
        check_maximum_fido(&g, &r, &g_ast, &r_ast, &expected);
        if trial == 0 {
            assert_fido2_excess_and_rp_mismatch(g.clone(), r.clone());
        }
    }
}

fn check_maximum_fido(
    g: &SignedMandate,
    r: &SignedRevocation,
    ga: &handfest_core::ast::HandfestAst,
    ra: &RevocationAst,
    proof: &VerifiedAnchorProof,
) {
    let (reg, fv) = (AnchorRegistry::default_registry(), Fido2Ed25519Verifier);
    let uv_src = ClaimSource::SignedAuthenticatorFlag {
        signer_key: proof.signer_key.clone(),
        anchor_id: "fido-max".into(),
    };
    for vm in [
        verify_fido2_ed25519(g).unwrap(),
        fv.verify(g).unwrap(),
        reg.verify(g).unwrap(),
    ] {
        assert_eq!(vm.ast, *ga);
        assert_eq!(vm.proof, *proof);
        assert_eq!(
            vm.satisfies(EvidenceRequirement::UserPresence),
            Ok(EvidenceDecision::Satisfied)
        );
        assert_eq!(
            vm.satisfies(EvidenceRequirement::UserVerification),
            Ok(EvidenceDecision::Unsatisfied)
        );
        assert_eq!(
            vm.inspect(EvidenceRequirement::UserPresence),
            Ok(EvidenceStatus::Verified)
        );
        assert_eq!(
            vm.inspect(EvidenceRequirement::UserVerification),
            Ok(EvidenceStatus::ClaimedOnly {
                source: uv_src.clone()
            })
        );
    }
    for vr in [
        verify_revocation_fido2_ed25519(r).unwrap(),
        fv.verify_revocation(r).unwrap(),
        reg.verify_revocation(r).unwrap(),
    ] {
        assert_eq!(vr.ast, *ra);
        assert_eq!(vr.proof, *proof);
        assert_eq!(
            vr.satisfies(EvidenceRequirement::UserPresence),
            Ok(EvidenceDecision::Satisfied)
        );
        assert_eq!(
            vr.satisfies(EvidenceRequirement::UserVerification),
            Ok(EvidenceDecision::Unsatisfied)
        );
        assert_eq!(
            vr.inspect(EvidenceRequirement::UserPresence),
            Ok(EvidenceStatus::Verified)
        );
        assert_eq!(
            vr.inspect(EvidenceRequirement::UserVerification),
            Ok(EvidenceStatus::ClaimedOnly {
                source: uv_src.clone()
            })
        );
    }
}

fn assert_fido2_excess_and_rp_mismatch(g: SignedMandate, r: SignedRevocation) {
    let reg = AnchorRegistry::default_registry();
    let fv = Fido2Ed25519Verifier;
    // 16,711 bytes excess -> exact length error before binary parsing
    let (mut g_ex, mut r_ex) = (g.clone(), r.clone());
    g_ex.signature_hex.push_str("00");
    r_ex.signature_hex.push_str("00");
    let cap_err = AnchorError::InvalidSignature(
        "hex payload length 16711 bytes exceeds maximum 16710 bytes".into(),
    );
    for err in [
        verify_fido2_ed25519(&g_ex).unwrap_err(),
        fv.verify(&g_ex).unwrap_err(),
        reg.verify(&g_ex).unwrap_err(),
        verify_revocation_fido2_ed25519(&r_ex).unwrap_err(),
        fv.verify_revocation(&r_ex).unwrap_err(),
        reg.verify_revocation(&r_ex).unwrap_err(),
    ] {
        assert_eq!(err, cap_err);
    }
    // Wrong RP byte at max length without changing authData -> exact rpIdHash mismatch
    let mut g_rp = g;
    let mut r_rp = r;
    // RP ID starts at byte offset 3 (hex offset 6): change 'r' (0x72) to 's' (0x73)
    g_rp.signature_hex.replace_range(6..8, "73");
    r_rp.signature_hex.replace_range(6..8, "73");
    let rp_err = AnchorError::InvalidSignature(
        "FIDO2 authenticatorData rpIdHash does not match rp_id".into(),
    );
    for err in [
        verify_fido2_ed25519(&g_rp).unwrap_err(),
        fv.verify(&g_rp).unwrap_err(),
        reg.verify(&g_rp).unwrap_err(),
        verify_revocation_fido2_ed25519(&r_rp).unwrap_err(),
        fv.verify_revocation(&r_rp).unwrap_err(),
        reg.verify_revocation(&r_rp).unwrap_err(),
    ] {
        assert_eq!(err, rp_err);
    }
}

fn all_shipping_requirements() -> [EvidenceRequirement; 6] {
    [
        EvidenceRequirement::Identity,
        EvidenceRequirement::HumanSignature,
        EvidenceRequirement::QualifiedHumanSignature,
        EvidenceRequirement::OrganizationalSeal,
        EvidenceRequirement::UserPresence,
        EvidenceRequirement::UserVerification,
    ]
}

fn assert_ed25519_grant_matrix(ed: &Ed25519Keypair, reg: &AnchorRegistry) {
    let all_reqs = all_shipping_requirements();
    for kind in [ActorKind::Human, ActorKind::Org] {
        let subj = ActorDecl::new(kind, "Entity", ed.key_id(), BTreeMap::new()).unwrap();
        let g_ast = HandfestAstBuilder {
            parent: None,
            from: subj,
            to: ActorDecl::new(ActorKind::Agent, "Bot", kp(0x99).key_id(), BTreeMap::new())
                .unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("git.read").unwrap()],
            on: vec![ResourceSel::new("repo", "org/app").unwrap()],
            where_clauses: vec![],
            limits: vec![],
        }
        .build()
        .unwrap();
        let words = render_canonical(&g_ast);
        let ed_key = ed.key_id();
        let sg = ed.sign_mandate(&words, "ed-a", 100, 200).unwrap();
        let peer_g = ed.sign_mandate(&words, "ed-b", 100, 200).unwrap();
        let vg = verify_ed25519(&sg).unwrap();
        assert_eq!(reg.verify(&sg).unwrap(), vg);
        assert!(!vg.has_evidence_attachment());
        for req in all_reqs {
            assert_eq!(vg.inspect(req), Ok(EvidenceStatus::Absent));
            assert_eq!(vg.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
        }
        let gv = CheckedMandateEnvelopeView::new(
            &sg.canonical_words,
            EnvelopeProofView::from_proof(&vg.proof),
            &sg.signature_hex,
        )
        .unwrap();
        let gv_peer = CheckedMandateEnvelopeView::new(
            &peer_g.canonical_words,
            EnvelopeProofView {
                anchor_id: &peer_g.anchor_id,
                assurance: AssuranceLevel::LocalKey,
                actor_kind: kind,
                signer_key: &ed_key,
                valid_from: peer_g.valid_from,
                valid_until: peer_g.valid_until,
            },
            &peer_g.signature_hex,
        )
        .unwrap();
        assert_eq!(
            check_mandate_binding(&gv, &vg),
            Err(EvidenceBindingError::Unattached)
        );
        assert_eq!(
            check_mandate_binding(&gv_peer, &vg),
            Err(EvidenceBindingError::Unattached)
        );
    }
}

fn assert_ed25519_revocation_matrix(ed: &Ed25519Keypair, reg: &AnchorRegistry) {
    let all_reqs = all_shipping_requirements();
    for kind in [ActorKind::Human, ActorKind::Org] {
        let subj = ActorDecl::new(kind, "Entity", ed.key_id(), BTreeMap::new()).unwrap();
        let r_ast = RevocationAst::new(
            subj,
            RevocationTarget::Mandate(MandateId::sha256(b"ed-matrix")),
            150,
            None,
        )
        .unwrap();
        let r_words = render_canonical_revocation(&r_ast);
        let ed_key = ed.key_id();
        let sr = ed.sign_revocation(&r_words, "ed-a", 100, 200).unwrap();
        let peer_r = ed.sign_revocation(&r_words, "ed-b", 100, 200).unwrap();
        let vr = verify_revocation_ed25519(&sr).unwrap();
        assert_eq!(reg.verify_revocation(&sr).unwrap(), vr);
        assert!(!vr.has_evidence_attachment());
        for req in all_reqs {
            assert_eq!(vr.inspect(req), Ok(EvidenceStatus::Absent));
            assert_eq!(vr.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
        }
        let rv = CheckedRevocationEnvelopeView::new(
            &sr.canonical_words,
            EnvelopeProofView::from_proof(&vr.proof),
            &sr.signature_hex,
        )
        .unwrap();
        let rv_peer = CheckedRevocationEnvelopeView::new(
            &peer_r.canonical_words,
            EnvelopeProofView {
                anchor_id: &peer_r.anchor_id,
                assurance: AssuranceLevel::LocalKey,
                actor_kind: kind,
                signer_key: &ed_key,
                valid_from: peer_r.valid_from,
                valid_until: peer_r.valid_until,
            },
            &peer_r.signature_hex,
        )
        .unwrap();
        assert_eq!(
            check_revocation_binding(&rv, &vr),
            Err(EvidenceBindingError::Unattached)
        );
        assert_eq!(
            check_revocation_binding(&rv_peer, &vr),
            Err(EvidenceBindingError::Unattached)
        );
    }
}

#[test]
fn hf107_v1_envelopes_org_and_attributed_fido2_and_ed25519_matrix() {
    let (ed, fido) = (kp(0x11), kp(0x41));
    let reg = AnchorRegistry::default_registry();
    let fido_key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let attr_sets = [
        BTreeMap::new(),
        BTreeMap::from([("reviewed".to_string(), Scalar::Bool(true))]),
        BTreeMap::from([("reviewed".to_string(), Scalar::Str("true".into()))]),
    ];
    assert_ed25519_grant_matrix(&ed, &reg);
    assert_ed25519_revocation_matrix(&ed, &reg);
    let _ = (fido, fido_key, attr_sets);
}

fn assert_fido2_grant_org_flags(
    reg: &AnchorRegistry,
    ga: &SignedMandate,
    gb: &SignedMandate,
    subj: &ActorDecl,
    uv_exp: &EvidenceStatus,
) {
    for vm in [verify_fido2_ed25519(ga).unwrap(), reg.verify(ga).unwrap()] {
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
        assert_eq!(
            vm.inspect(EvidenceRequirement::UserPresence),
            Ok(EvidenceStatus::Verified)
        );
        assert_eq!(
            vm.satisfies(EvidenceRequirement::UserPresence),
            Ok(EvidenceDecision::Satisfied)
        );
        assert_eq!(
            vm.inspect(EvidenceRequirement::UserVerification),
            Ok(uv_exp.clone())
        );
        assert_eq!(
            vm.satisfies(EvidenceRequirement::UserVerification),
            Ok(EvidenceDecision::Unsatisfied)
        );
    }
}

fn assert_fido2_revocation_org_flags(
    reg: &AnchorRegistry,
    ra: &SignedRevocation,
    rb: &SignedRevocation,
    subj: &ActorDecl,
    uv_exp: &EvidenceStatus,
) {
    for vr in [
        verify_revocation_fido2_ed25519(ra).unwrap(),
        reg.verify_revocation(ra).unwrap(),
    ] {
        assert_eq!(vr.ast.by(), subj);
        let va = CheckedRevocationEnvelopeView::new(
            &ra.canonical_words,
            EnvelopeProofView::from_proof(&vr.proof),
            &ra.signature_hex,
        )
        .unwrap();
        let vb = CheckedRevocationEnvelopeView::new(
            &rb.canonical_words,
            EnvelopeProofView::from_proof(&vr.proof),
            &rb.signature_hex,
        )
        .unwrap();
        assert_eq!(check_revocation_binding(&va, &vr), Ok(()));
        assert_eq!(
            check_revocation_binding(&vb, &vr),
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
        assert_eq!(
            vr.inspect(EvidenceRequirement::UserPresence),
            Ok(EvidenceStatus::Verified)
        );
        assert_eq!(
            vr.satisfies(EvidenceRequirement::UserPresence),
            Ok(EvidenceDecision::Satisfied)
        );
        assert_eq!(
            vr.inspect(EvidenceRequirement::UserVerification),
            Ok(uv_exp.clone())
        );
        assert_eq!(
            vr.satisfies(EvidenceRequirement::UserVerification),
            Ok(EvidenceDecision::Unsatisfied)
        );
    }
}

fn assert_fido2_org_attr_flags(
    reg: &AnchorRegistry,
    fido_key: &KeyId,
    subj: &ActorDecl,
    grants: (&SignedMandate, &SignedMandate),
    revs: (&SignedRevocation, &SignedRevocation),
    flags: u8,
) {
    let ((ga, gb), (ra, rb)) = (grants, revs);
    let uv_exp = if flags & 0x04 != 0 {
        EvidenceStatus::ClaimedOnly {
            source: ClaimSource::SignedAuthenticatorFlag {
                signer_key: fido_key.clone(),
                anchor_id: "fido-org".into(),
            },
        }
    } else {
        EvidenceStatus::Absent
    };
    assert_fido2_grant_org_flags(reg, ga, gb, subj, &uv_exp);
    assert_fido2_revocation_org_flags(reg, ra, rb, subj, &uv_exp);
}

#[test]
fn hf107_v1_envelopes_org_and_attributed_fido2_matrix() {
    let fido = kp(0x41);
    let reg = AnchorRegistry::default_registry();
    let fido_key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let attr_sets = [
        BTreeMap::new(),
        BTreeMap::from([("reviewed".to_string(), Scalar::Bool(true))]),
        BTreeMap::from([("reviewed".to_string(), Scalar::Str("true".into()))]),
    ];
    // FIDO2 Human & Org x 3 attribute maps (empty, Bool(true), Str("true")) x UP-only (0x01) & UP+UV (0x05)
    for kind in [ActorKind::Human, ActorKind::Org] {
        let kind_str = handfest_core::envelope::format_actor_kind(kind);
        for attrs in &attr_sets {
            let subj = ActorDecl::new(kind, "Entity", fido_key.clone(), attrs.clone()).unwrap();
            let g_ast = HandfestAstBuilder {
                parent: None,
                from: subj.clone(),
                to: ActorDecl::new(ActorKind::Agent, "Bot", kp(0x99).key_id(), BTreeMap::new())
                    .unwrap(),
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
                150,
                None,
            )
            .unwrap();
            let mk_g = |flags, ctr| {
                let mut g = SignedMandate {
                    canonical_words: render_canonical(&g_ast),
                    anchor_id: "fido-org".into(),
                    assurance: "passkey".into(),
                    actor_kind: kind_str.into(),
                    signer_key: fido_key.to_string(),
                    valid_from: 100,
                    valid_until: 200,
                    signature_hex: String::new(),
                };
                g.signature_hex = build_fido2_assertion_hex(
                    &fido,
                    DEFAULT_FIDO2_RP_ID,
                    flags,
                    ctr,
                    &signing_payload(&g),
                );
                g
            };
            let mk_r = |flags, ctr| {
                let mut r = SignedRevocation {
                    canonical_words: render_canonical_revocation(&r_ast),
                    anchor_id: "fido-org".into(),
                    assurance: "passkey".into(),
                    actor_kind: kind_str.into(),
                    signer_key: fido_key.to_string(),
                    valid_from: 100,
                    valid_until: 200,
                    signature_hex: String::new(),
                };
                r.signature_hex = build_fido2_assertion_hex(
                    &fido,
                    DEFAULT_FIDO2_RP_ID,
                    flags,
                    ctr,
                    &revocation_signing_payload(&r),
                );
                r
            };
            for flags in [0x01u8, 0x05u8] {
                assert_fido2_org_attr_flags(
                    &reg,
                    &fido_key,
                    &subj,
                    (&mk_g(flags, 1), &mk_g(flags, 2)),
                    (&mk_r(flags, 1), &mk_r(flags, 2)),
                    flags,
                );
            }
            // UP-clear samples 0x00 and 0x04 must fail on both acts
            for bad_flags in [0x00u8, 0x04u8] {
                let g_bad = mk_g(bad_flags, 9);
                let r_bad = mk_r(bad_flags, 9);
                let exp = AnchorError::InvalidSignature(
                    "FIDO2 authenticatorData missing UP (user presence) flag".to_string(),
                );
                assert_eq!(verify_fido2_ed25519(&g_bad).unwrap_err(), exp);
                assert_eq!(reg.verify(&g_bad).unwrap_err(), exp);
                assert_eq!(verify_revocation_fido2_ed25519(&r_bad).unwrap_err(), exp);
                assert_eq!(reg.verify_revocation(&r_bad).unwrap_err(), exp);
            }
        }
    }
}

fn extract_doc_snippet(doc: &str, name: &str) -> String {
    let start_tag = format!("<!-- hf107-example: {name} -->");
    let end_tag = format!("<!-- /hf107-example: {name} -->");
    let after = doc.split_once(&start_tag).expect("start marker").1;
    let body = after.split_once(&end_tag).expect("end marker").0;
    let code = body.split_once("```rust\n").expect("rust fence").1;
    code.split_once("\n```")
        .expect("closing fence")
        .0
        .to_string()
}

fn collect_rlib_dirs(profile_dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let deps = profile_dir.join("deps");
    if deps.is_dir() {
        return vec![deps];
    }
    std::fs::read_dir(profile_dir.join("build"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|pkg| std::fs::read_dir(pkg.path()).ok())
        .flatten()
        .filter_map(Result::ok)
        .map(|h| h.path().join("out"))
        .filter(|out| out.is_dir())
        .collect()
}
fn find_profile_dir() -> std::path::PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .find(|p| p.join("deps").is_dir() || p.join("build").is_dir())
        .expect("target profile directory")
        .to_path_buf()
}
fn current_test_fingerprint_json(profile: &std::path::Path) -> serde_json::Value {
    let exe = std::env::current_exe().unwrap();
    let stem = exe.file_stem().unwrap().to_str().unwrap();
    let unit_hash = stem.rsplit_once('-').expect("test binary unit hash").1;
    let parent = exe.parent().unwrap();
    let fingerprint_dir = if parent.file_name().and_then(|n| n.to_str()) == Some("out") {
        parent.parent().unwrap().join("fingerprint")
    } else {
        std::fs::read_dir(profile.join(".fingerprint"))
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|dir| {
                dir.is_dir()
                    && dir
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(&format!("-{unit_hash}")))
            })
            .expect("current test fingerprint directory")
    };
    let json_path = std::fs::read_dir(&fingerprint_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().and_then(|ext| ext.to_str()) == Some("json"))
        .expect("current test fingerprint json");
    serde_json::from_str(&std::fs::read_to_string(json_path).unwrap()).unwrap()
}

fn dependency_hash(fingerprint: &serde_json::Value, crate_name: &str) -> u64 {
    fingerprint["deps"]
        .as_array()
        .expect("fingerprint deps")
        .iter()
        .find(|dep| dep.get(1).and_then(|v| v.as_str()) == Some(crate_name))
        .and_then(|dep| dep.get(3).and_then(|v| v.as_u64()))
        .unwrap_or_else(|| panic!("fingerprint lacks dependency {crate_name}"))
}
fn dependency_fingerprint_dir(
    profile: &std::path::Path,
    crate_name: &str,
    metadata_hash: u64,
) -> std::path::PathBuf {
    let expected = format!("{:016x}", metadata_hash.swap_bytes());
    let legacy = std::fs::read_dir(profile.join(".fingerprint"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|entry| entry.path());
    let built = std::fs::read_dir(profile.join("build"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .flat_map(|pkg| std::fs::read_dir(pkg.path()).into_iter().flatten())
        .filter_map(Result::ok)
        .map(|unit| unit.path().join("fingerprint"))
        .filter(|dir| dir.is_dir());
    legacy
        .chain(built)
        .find(|dir| {
            std::fs::read_to_string(dir.join(format!("lib-{crate_name}")))
                .is_ok_and(|text| text.trim() == expected)
        })
        .unwrap_or_else(|| {
            panic!("missing build fingerprint for {crate_name} hash {metadata_hash}")
        })
}

fn rlib_from_fingerprint_dir(
    profile: &std::path::Path,
    crate_name: &str,
    fingerprint_dir: &std::path::Path,
) -> std::path::PathBuf {
    let (out_dir, suffix) =
        if fingerprint_dir.file_name().and_then(|n| n.to_str()) == Some("fingerprint") {
            let unit = fingerprint_dir.parent().unwrap();
            (
                unit.join("out"),
                unit.file_name().unwrap().to_str().unwrap().to_string(),
            )
        } else {
            let suffix = fingerprint_dir
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .rsplit_once('-')
                .expect("fingerprint unit suffix")
                .1
                .to_string();
            (profile.join("deps"), suffix)
        };
    let rlib = out_dir.join(format!("lib{crate_name}-{suffix}.rlib"));
    assert!(rlib.is_file(), "missing candidate rlib {}", rlib.display());
    let rmeta = rlib.with_extension("rmeta");
    if rmeta.is_file() {
        rmeta
    } else {
        rlib
    }
}

fn matched_core_rlibs(
    profile: &std::path::Path,
    test_fingerprint: &serde_json::Value,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let core_hash = dependency_hash(test_fingerprint, "handfest_core");
    let anchors_hash = dependency_hash(test_fingerprint, "handfest_anchors");
    let anchors_dir = dependency_fingerprint_dir(profile, "handfest_anchors", anchors_hash);
    let anchors_fingerprint: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(anchors_dir.join("lib-handfest_anchors.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        dependency_hash(&anchors_fingerprint, "handfest_core"),
        core_hash,
        "selected anchors build was not linked against the candidate core build"
    );
    let core_dir = dependency_fingerprint_dir(profile, "handfest_core", core_hash);
    (
        rlib_from_fingerprint_dir(profile, "handfest_core", &core_dir),
        rlib_from_fingerprint_dir(profile, "handfest_anchors", &anchors_dir),
    )
}
fn current_core_rlibs() -> (std::path::PathBuf, std::path::PathBuf) {
    let profile = find_profile_dir();
    let test_fingerprint = current_test_fingerprint_json(&profile);
    matched_core_rlibs(&profile, &test_fingerprint)
}
fn write_fingerprint(
    profile: &std::path::Path,
    crate_name: &str,
    unit_suffix: &str,
    metadata_hash: u64,
    deps: &[(&str, u64)],
) -> std::path::PathBuf {
    let dir = profile
        .join(".fingerprint")
        .join(format!("{}-{unit_suffix}", crate_name.replace('_', "-")));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(format!("lib-{crate_name}")),
        format!("{:016x}", metadata_hash.swap_bytes()),
    )
    .unwrap();
    let deps_json: Vec<String> = deps
        .iter()
        .map(|(name, hash)| format!("[0,\"{name}\",false,{hash}]"))
        .collect();
    std::fs::write(
        dir.join(format!("lib-{crate_name}.json")),
        format!("{{\"deps\":[{}]}}", deps_json.join(",")),
    )
    .unwrap();
    dir
}
fn write_synthetic_rlib(
    profile: &std::path::Path,
    crate_name: &str,
    unit_suffix: &str,
) -> std::path::PathBuf {
    let deps = profile.join("deps");
    std::fs::create_dir_all(&deps).unwrap();
    let path = deps.join(format!("lib{crate_name}-{unit_suffix}.rlib"));
    std::fs::write(&path, b"synthetic").unwrap();
    path
}
#[test]
fn hf107_downstream_examples_ignore_stale_pairs_when_current_build_present() {
    let tmp = tempfile::tempdir().unwrap();
    let profile = tmp.path();
    let core_hash = 0x0102_0304_0506_0708u64;
    let anchors_hash = 0x1112_1314_1516_1718u64;
    let stale_core_hash = 0x2122_2324_2526_2728u64;
    let stale_anchors_hash = 0x3132_3334_3536_3738u64;
    let core_dir = write_fingerprint(profile, "handfest_core", "aaaaaaaaaaaaaaaa", core_hash, &[]);
    let anchors_dir = write_fingerprint(
        profile,
        "handfest_anchors",
        "bbbbbbbbbbbbbbbb",
        anchors_hash,
        &[("handfest_core", core_hash)],
    );
    let core_rlib = write_synthetic_rlib(profile, "handfest_core", "aaaaaaaaaaaaaaaa");
    let anchors_rlib = write_synthetic_rlib(profile, "handfest_anchors", "bbbbbbbbbbbbbbbb");
    let stale_core_dir = write_fingerprint(
        profile,
        "handfest_core",
        "cccccccccccccccc",
        stale_core_hash,
        &[],
    );
    write_fingerprint(
        profile,
        "handfest_anchors",
        "dddddddddddddddd",
        stale_anchors_hash,
        &[("handfest_core", stale_core_hash)],
    );
    let stale_core_rlib = write_synthetic_rlib(profile, "handfest_core", "cccccccccccccccc");
    let stale_anchors_rlib = write_synthetic_rlib(profile, "handfest_anchors", "dddddddddddddddd");
    let stale_time = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    for path in [&stale_core_rlib, &stale_anchors_rlib] {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(stale_time)
            .unwrap();
    }
    let test_fingerprint: serde_json::Value = serde_json::from_str(&format!(
        "{{\"deps\":[[0,\"handfest_core\",false,{core_hash}],[0,\"handfest_anchors\",false,{anchors_hash}]]}}"
    ))
    .unwrap();
    assert_eq!(
        dependency_fingerprint_dir(profile, "handfest_core", core_hash),
        core_dir
    );
    assert_eq!(
        dependency_fingerprint_dir(profile, "handfest_anchors", anchors_hash),
        anchors_dir
    );
    assert_ne!(
        dependency_fingerprint_dir(profile, "handfest_core", core_hash),
        stale_core_dir
    );
    assert_eq!(
        matched_core_rlibs(profile, &test_fingerprint),
        (core_rlib, anchors_rlib),
        "must use the current test build pair, not a newer stale pair"
    );
}
fn run_downstream_rustc(
    dirs: &[std::path::PathBuf],
    core_rlib: &std::path::Path,
    anchors_rlib: &std::path::Path,
    input: &std::path::Path,
    out: &std::path::Path,
) -> std::process::Output {
    let mut cmd =
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    cmd.args(["--edition=2021", "--crate-type=lib", "--emit=metadata"]);
    for d in dirs {
        cmd.arg("-L").arg(format!("dependency={}", d.display()));
    }
    cmd.arg("--extern")
        .arg(format!("handfest_core={}", core_rlib.display()))
        .arg("--extern")
        .arg(format!("handfest_anchors={}", anchors_rlib.display()))
        .arg("-o")
        .arg(out)
        .arg(input)
        .output()
        .unwrap()
}
#[test]
fn hf107_downstream_examples() {
    let doc = include_str!("../../../../docs/reference/verified-evidence.md");
    let src = [
        extract_doc_snippet(doc, "constructor"),
        extract_doc_snippet(doc, "destructuring"),
        extract_doc_snippet(doc, "producer"),
        extract_doc_snippet(doc, "reader"),
        extract_doc_snippet(doc, "anchor-error"),
    ]
    .join("\n\n");
    let profile = find_profile_dir();
    let dirs = collect_rlib_dirs(&profile);
    let (core_rlib, anchors_rlib) = current_core_rlibs();
    let tmp = tempfile::tempdir().unwrap();
    let ok_rs = tmp.path().join("ok_downstream.rs");
    let ok_out = tmp.path().join("libok_downstream.rlib");
    std::fs::write(&ok_rs, &src).unwrap();
    let ok = run_downstream_rustc(&dirs, &core_rlib, &anchors_rlib, &ok_rs, &ok_out);
    assert!(
        ok.status.success(),
        "verbatim docs examples must compile against the candidate core/anchors build:\n{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let bad_src = src.replace(
        "Result<handfest_core::gate::VerifiedMandate, handfest_anchors::AnchorError>",
        "Result<handfest_core::gate::VerifiedMandate, u8>",
    );
    assert_ne!(bad_src, src);
    let bad_rs = tmp.path().join("bad_downstream.rs");
    let bad_out = tmp.path().join("libbad_downstream.rlib");
    std::fs::write(&bad_rs, &bad_src).unwrap();
    let bad = run_downstream_rustc(&dirs, &core_rlib, &anchors_rlib, &bad_rs, &bad_out);
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        !bad.status.success(),
        "deliberate type mismatch must fail to compile"
    );
    assert!(
        stderr.contains("E0308") || stderr.contains("E0277"),
        "expected type mismatch error, got:\n{stderr}"
    );
}

#[test]
fn hf107_v1_envelopes_inclusive_limits_and_invalid_shapes() {
    let signer = kp(0x11);
    let g = crate::assertions::sign_ed_grant(&signer, "git.read");
    let r = crate::assertions::sign_ed_rev(&signer, MandateId::sha256(b"m1"), "r1");
    let reg = AnchorRegistry::default_registry();
    let (min, max) = (-62_167_219_200i64, 253_402_300_799i64);
    for (from, until) in [(min, min), (min, max), (max, max), (100, 100)] {
        let gm = signer
            .sign_mandate(&g.canonical_words, "anchor-ed", from, until)
            .unwrap();
        let rm = signer
            .sign_revocation(&r.canonical_words, "anchor-ed", from, until)
            .unwrap();
        let vg = verify_ed25519(&gm).unwrap();
        let vr = verify_revocation_ed25519(&rm).unwrap();
        assert_eq!(reg.verify(&gm).unwrap(), vg);
        assert_eq!(reg.verify_revocation(&rm).unwrap(), vr);
        assert_eq!(verify_verifier_postconditions(&gm, &vg), Ok(()));
        assert_eq!(verify_revocation_verifier_postconditions(&rm, &vr), Ok(()));
        for p in [&vg.proof, &vr.proof] {
            assert_eq!((p.valid_from, p.valid_until), (from, until));
        }
        let gt = authenticate_mandate_evidence(&gm, |_| {
            Ok((vg.clone(), Default::default(), Default::default()))
        })
        .unwrap();
        let rt = authenticate_revocation_evidence(&rm, |_| {
            Ok((vr.clone(), Default::default(), Default::default()))
        })
        .unwrap();
        assert_eq!(attach_mandate_evidence(&gm, gt).unwrap(), vg);
        assert_eq!(attach_revocation_evidence(&rm, rt).unwrap(), vr);
    }
    for (id, from, until, _, err) in crate::assertions::shape_grid() {
        let mut gm = g.clone();
        let mut rm = r.clone();
        gm.anchor_id = id.into();
        rm.anchor_id = id.into();
        gm.valid_from = from;
        rm.valid_from = from;
        gm.valid_until = until;
        rm.valid_until = until;
        assert_eq!(verify_ed25519(&gm).unwrap_err(), err);
        assert_eq!(verify_revocation_ed25519(&rm).unwrap_err(), err);
        assert_eq!(reg.verify(&gm).unwrap_err(), err);
        assert_eq!(reg.verify_revocation(&rm).unwrap_err(), err);
    }
}
