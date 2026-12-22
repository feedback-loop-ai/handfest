//! Integration tests for HF-107 core evidence sealing, attachment, direct binding,
//! view-free projection checks, typed wire spellings, and CNL required-line diagnostics.

use std::collections::BTreeMap;

use handfest_core::ast::{
    ActorDecl, AstError, KeyId, MandateId, Scalar, MAX_RFC3339_TIMESTAMP, MIN_RFC3339_TIMESTAMP,
};
use handfest_core::cnl::{parse_canonical, parse_mandate, render_canonical, ParseError};
use handfest_core::envelope::{
    format_actor_kind, format_assurance, parse_actor_kind, parse_assurance, SignatureHexError,
};
use handfest_core::evidence::{
    attach_mandate, attach_revocation, check_mandate_binding, check_revocation_binding,
    seal_mandate_evidence, seal_revocation_evidence, AuthenticatedClaims,
    CheckedMandateEnvelopeView, CheckedRevocationEnvelopeView, ClaimSource, ClaimedProperty,
    ClaimedSignature, EnvelopeProofView, EvidenceBindingError, EvidenceDecision, EvidenceOrigin,
    EvidenceRequirement, EvidenceStatus, SignatureLevel, VerifiedProperties, VerifiedSignature,
};
use handfest_core::gate::{ProofShapeError, VerifiedAnchorProof, VerifiedMandate};
use handfest_core::revocation::{
    parse_canonical_revocation, parse_revocation, render_canonical_revocation, VerifiedRevocation,
};
use handfest_core::{ActorKind, AssuranceLevel};

const ALL_REQS: [EvidenceRequirement; 6] = [
    EvidenceRequirement::Identity,
    EvidenceRequirement::HumanSignature,
    EvidenceRequirement::QualifiedHumanSignature,
    EvidenceRequirement::OrganizationalSeal,
    EvidenceRequirement::UserPresence,
    EvidenceRequirement::UserVerification,
];

fn k(hex_byte: u8) -> KeyId {
    KeyId::parse(&format!("ed25519:{}", format!("{hex_byte:02x}").repeat(32))).unwrap()
}

fn grant_words(kind: &str, name: &str, from_key: &KeyId, allow: &str) -> String {
    format!(
        "HANDFEST v1\nFROM {kind} \"{name}\" (key: {from_key})\n\
         TO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW {allow}\nON repo \"org/app\"\n",
        k(0x99)
    )
}

fn rev_words(kind: &str, name: &str, by_key: &KeyId, reason: &str) -> String {
    format!(
        "HANDFEST REVOKE v1\nBY {kind} \"{name}\" (key: {by_key})\n\
         TARGET mandate {}\nEFFECTIVE 2026-11-24T18:00:00Z\nREASON \"{reason}\"\n",
        MandateId::sha256(b"target-m")
    )
}

fn proof_for(kind: ActorKind, signer_key: KeyId, vf: i64, vu: i64) -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "a1".into(),
        assurance: AssuranceLevel::Passkey,
        signer_key,
        actor_kind: kind,
        valid_from: vf,
        valid_until: vu,
    }
}

fn bad_proof_cases(signer: &KeyId) -> Vec<(VerifiedAnchorProof, ProofShapeError)> {
    let (min, max) = (MIN_RFC3339_TIMESTAMP, MAX_RFC3339_TIMESTAMP);
    let base = |vf, vu| proof_for(ActorKind::Human, signer.clone(), vf, vu);
    vec![
        (
            VerifiedAnchorProof {
                anchor_id: String::new(),
                ..base(100, 200)
            },
            ProofShapeError::EmptyAnchorId,
        ),
        (
            VerifiedAnchorProof {
                anchor_id: "bad\nid".into(),
                ..base(100, 200)
            },
            ProofShapeError::InvalidAnchorIdChars,
        ),
        (
            base(min - 1, 200),
            ProofShapeError::TimestampOutOfRange(min - 1),
        ),
        (
            base(max + 1, max),
            ProofShapeError::TimestampOutOfRange(max + 1),
        ),
        (
            base(i64::MIN, 200),
            ProofShapeError::TimestampOutOfRange(i64::MIN),
        ),
        (
            base(i64::MAX, 200),
            ProofShapeError::TimestampOutOfRange(i64::MAX),
        ),
        (
            base(100, min - 1),
            ProofShapeError::TimestampOutOfRange(min - 1),
        ),
        (
            base(100, max + 1),
            ProofShapeError::TimestampOutOfRange(max + 1),
        ),
        (
            base(100, i64::MIN),
            ProofShapeError::TimestampOutOfRange(i64::MIN),
        ),
        (
            base(100, i64::MAX),
            ProofShapeError::TimestampOutOfRange(i64::MAX),
        ),
        (
            base(201, 200),
            ProofShapeError::InvertedValidityWindow {
                valid_from: 201,
                valid_until: 200,
            },
        ),
    ]
}

fn m_view<'a>(
    w: &'a str,
    p: &'a VerifiedAnchorProof,
    sig: &'a str,
) -> CheckedMandateEnvelopeView<'a> {
    CheckedMandateEnvelopeView::new(w, EnvelopeProofView::from_proof(p), sig).unwrap()
}

fn r_view<'a>(
    w: &'a str,
    p: &'a VerifiedAnchorProof,
    sig: &'a str,
) -> CheckedRevocationEnvelopeView<'a> {
    CheckedRevocationEnvelopeView::new(w, EnvelopeProofView::from_proof(p), sig).unwrap()
}

#[test]
fn hf107_sealing_and_binding_view_hex_and_inclusive_bounds() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let ok_p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let ff = "FF".repeat(64);
    let gg = "gg".repeat(64);
    for (sig, expected) in [
        ("", SignatureHexError::Empty),
        ("0", SignatureHexError::OddLength { bytes: 1 }),
        (ff.as_str(), SignatureHexError::InvalidDigit { offset: 0 }),
        (gg.as_str(), SignatureHexError::InvalidDigit { offset: 0 }),
        ("0G", SignatureHexError::InvalidDigit { offset: 1 }),
    ] {
        let pv = EnvelopeProofView::from_proof(&ok_p);
        assert_eq!(
            CheckedMandateEnvelopeView::new(&gw, pv, sig),
            Err(EvidenceBindingError::InvalidSignatureHex(expected))
        );
        assert_eq!(
            CheckedRevocationEnvelopeView::new(&rw, pv, sig),
            Err(EvidenceBindingError::InvalidSignatureHex(expected))
        );
    }
    for (vf, vu) in [
        (MIN_RFC3339_TIMESTAMP, MIN_RFC3339_TIMESTAMP),
        (MIN_RFC3339_TIMESTAMP, MAX_RFC3339_TIMESTAMP),
        (MAX_RFC3339_TIMESTAMP, MAX_RFC3339_TIMESTAMP),
        (100, 100),
    ] {
        let p = proof_for(ActorKind::Human, sk.clone(), vf, vu);
        let gv = m_view(&gw, &p, "aa");
        let gt = seal_mandate_evidence(
            &gv,
            VerifiedMandate::legacy(g_ast.clone(), p.clone()),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        assert!(!attach_mandate(&gv, gt).unwrap().has_evidence_attachment());
        let rv = r_view(&rw, &p, "bb");
        let rt = seal_revocation_evidence(
            &rv,
            VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
            Default::default(),
            Default::default(),
        )
        .unwrap();
        assert!(!attach_revocation(&rv, rt)
            .unwrap()
            .has_evidence_attachment());
    }
}

#[test]
fn hf107_sealing_and_binding_proof_shape_and_already_attached() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let ok_p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let (ok_gv, ok_rv) = (m_view(&gw, &ok_p, "aa"), r_view(&rw, &ok_p, "bb"));

    for (bad_p, expected_err) in bad_proof_cases(&sk) {
        let (bad_gv, bad_rv) = (m_view(&gw, &bad_p, "aa"), r_view(&rw, &bad_p, "bb"));
        let exp = EvidenceBindingError::InvalidProofShape(expected_err);
        assert_eq!(
            seal_mandate_evidence(
                &bad_gv,
                VerifiedMandate::legacy(g_ast.clone(), ok_p.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            exp
        );
        assert_eq!(
            seal_mandate_evidence(
                &ok_gv,
                VerifiedMandate::legacy(g_ast.clone(), bad_p.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            exp
        );
        assert_eq!(
            seal_revocation_evidence(
                &bad_rv,
                VerifiedRevocation::legacy(r_ast.clone(), ok_p.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            exp
        );
        assert_eq!(
            seal_revocation_evidence(
                &ok_rv,
                VerifiedRevocation::legacy(r_ast.clone(), bad_p),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            exp
        );
    }
}

fn assert_sealing_already_attached(
    ok_gv: &CheckedMandateEnvelopeView<'_>,
    ok_rv: &CheckedRevocationEnvelopeView<'_>,
    bad_gv: &CheckedMandateEnvelopeView<'_>,
    bad_rv: &CheckedRevocationEnvelopeView<'_>,
    g_ast: handfest_core::ast::HandfestAst,
    r_ast: handfest_core::revocation::RevocationAst,
    ok_p: &VerifiedAnchorProof,
) {
    let g_up = VerifiedProperties {
        user_presence: Some(g_ast.from().clone()),
        ..Default::default()
    };
    let g_att = attach_mandate(
        ok_gv,
        seal_mandate_evidence(
            ok_gv,
            VerifiedMandate::legacy(g_ast, ok_p.clone()),
            g_up,
            Default::default(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        seal_mandate_evidence(bad_gv, g_att, Default::default(), Default::default()).unwrap_err(),
        EvidenceBindingError::AlreadyAttached
    );
    let r_up = VerifiedProperties {
        user_presence: Some(r_ast.by().clone()),
        ..Default::default()
    };
    let r_att = attach_revocation(
        ok_rv,
        seal_revocation_evidence(
            ok_rv,
            VerifiedRevocation::legacy(r_ast, ok_p.clone()),
            r_up,
            Default::default(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        seal_revocation_evidence(bad_rv, r_att, Default::default(), Default::default())
            .unwrap_err(),
        EvidenceBindingError::AlreadyAttached
    );
}

#[test]
fn hf107_sealing_and_binding_simultaneous_shape_and_already_attached() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let ok_p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let (ok_gv, ok_rv) = (m_view(&gw, &ok_p, "aa"), r_view(&rw, &ok_p, "bb"));
    let view_bad = VerifiedAnchorProof {
        anchor_id: String::new(),
        ..ok_p.clone()
    };
    let res_bad = proof_for(ActorKind::Human, sk, 500, 100);
    let (bad_gv, bad_rv) = (m_view(&gw, &view_bad, "aa"), r_view(&rw, &view_bad, "bb"));
    let empty_err = EvidenceBindingError::InvalidProofShape(ProofShapeError::EmptyAnchorId);
    let inv_err =
        EvidenceBindingError::InvalidProofShape(ProofShapeError::InvertedValidityWindow {
            valid_from: 500,
            valid_until: 100,
        });
    assert_eq!(
        seal_mandate_evidence(
            &bad_gv,
            VerifiedMandate::legacy(g_ast.clone(), res_bad.clone()),
            Default::default(),
            Default::default()
        )
        .unwrap_err(),
        empty_err
    );
    assert_eq!(
        seal_mandate_evidence(
            &ok_gv,
            VerifiedMandate::legacy(g_ast.clone(), res_bad.clone()),
            Default::default(),
            Default::default()
        )
        .unwrap_err(),
        inv_err
    );
    assert_eq!(
        seal_revocation_evidence(
            &bad_rv,
            VerifiedRevocation::legacy(r_ast.clone(), res_bad.clone()),
            Default::default(),
            Default::default()
        )
        .unwrap_err(),
        empty_err
    );
    assert_eq!(
        seal_revocation_evidence(
            &ok_rv,
            VerifiedRevocation::legacy(r_ast.clone(), res_bad),
            Default::default(),
            Default::default()
        )
        .unwrap_err(),
        inv_err
    );

    assert_sealing_already_attached(&ok_gv, &ok_rv, &bad_gv, &bad_rv, g_ast, r_ast, &ok_p);
}

#[test]
fn hf107_sealing_and_binding_act_signer_and_proof_fields() {
    let (sk, other_sk) = (k(0x11), k(0x22));
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let gw_alt = grant_words("human", "Alice", &sk, "git.write");
    let gw_nc = format!("{gw} ");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let rw_alt = rev_words("human", "Alice", &sk, "r2");
    let rw_nc = format!("{rw} ");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let p = proof_for(ActorKind::Human, sk.clone(), 100, 200);

    for bad_w in ["not a mandate", gw_nc.as_str()] {
        let bv = m_view(bad_w, &p, "aa");
        assert_eq!(
            seal_mandate_evidence(
                &bv,
                VerifiedMandate::legacy(g_ast.clone(), p.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            EvidenceBindingError::InvalidEnvelopeWords
        );
    }
    for bad_w in ["not a revocation", rw_nc.as_str()] {
        let bv = r_view(bad_w, &p, "bb");
        assert_eq!(
            seal_revocation_evidence(
                &bv,
                VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            EvidenceBindingError::InvalidEnvelopeWords
        );
    }
    assert_eq!(
        seal_mandate_evidence(
            &m_view(&gw_alt, &p, "aa"),
            VerifiedMandate::legacy(g_ast.clone(), p.clone()),
            Default::default(),
            Default::default()
        )
        .unwrap_err(),
        EvidenceBindingError::InconsistentAct
    );
    assert_eq!(
        seal_revocation_evidence(
            &r_view(&rw_alt, &p, "bb"),
            VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
            Default::default(),
            Default::default()
        )
        .unwrap_err(),
        EvidenceBindingError::InconsistentAct
    );

    let p_key = proof_for(ActorKind::Human, other_sk.clone(), 100, 200);
    let p_kind = proof_for(ActorKind::Org, sk, 100, 200);
    let p_both = proof_for(ActorKind::Org, other_sk, 100, 200);
    for (vp, rp, exp) in [
        (&p_key, &p, EvidenceBindingError::InconsistentSigner),
        (&p_key, &p_key, EvidenceBindingError::InconsistentSigner),
        (&p_kind, &p_kind, EvidenceBindingError::InconsistentProof),
        (&p_both, &p_both, EvidenceBindingError::InconsistentSigner),
    ] {
        assert_eq!(
            seal_mandate_evidence(
                &m_view(&gw, vp, "aa"),
                VerifiedMandate::legacy(g_ast.clone(), rp.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            exp
        );
        assert_eq!(
            seal_revocation_evidence(
                &r_view(&rw, vp, "bb"),
                VerifiedRevocation::legacy(r_ast.clone(), rp.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            exp
        );
    }
}

#[test]
fn hf107_sealing_and_binding_individual_proof_mismatches() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let p = proof_for(ActorKind::Human, sk, 100, 200);
    for diff_p in [
        VerifiedAnchorProof {
            anchor_id: "a2".into(),
            ..p.clone()
        },
        VerifiedAnchorProof {
            assurance: AssuranceLevel::LocalKey,
            ..p.clone()
        },
        VerifiedAnchorProof {
            actor_kind: ActorKind::Org,
            ..p.clone()
        },
        VerifiedAnchorProof {
            valid_from: 101,
            ..p.clone()
        },
        VerifiedAnchorProof {
            valid_until: 201,
            ..p.clone()
        },
    ] {
        assert_eq!(
            seal_mandate_evidence(
                &m_view(&gw, &diff_p, "aa"),
                VerifiedMandate::legacy(g_ast.clone(), p.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            EvidenceBindingError::InconsistentProof
        );
        assert_eq!(
            seal_revocation_evidence(
                &r_view(&rw, &diff_p, "bb"),
                VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
                Default::default(),
                Default::default()
            )
            .unwrap_err(),
            EvidenceBindingError::InconsistentProof
        );
    }
}

#[test]
fn hf107_sealing_and_binding_first_attachment_and_empty_tokens() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let p = proof_for(ActorKind::Human, sk, 100, 200);
    let bad_p = VerifiedAnchorProof {
        anchor_id: String::new(),
        ..p.clone()
    };
    let (gv, rv) = (m_view(&gw, &p, "aa"), r_view(&rw, &p, "bb"));

    let seal_g = || {
        seal_mandate_evidence(
            &gv,
            VerifiedMandate::legacy(g_ast.clone(), p.clone()),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };
    let seal_r = || {
        seal_revocation_evidence(
            &rv,
            VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
            Default::default(),
            Default::default(),
        )
        .unwrap()
    };

    assert_eq!(
        attach_mandate(&m_view("bad", &bad_p, "aa"), seal_g()).unwrap_err(),
        EvidenceBindingError::InvalidProofShape(ProofShapeError::EmptyAnchorId)
    );
    assert_eq!(
        attach_mandate(&m_view("bad", &p, "aa"), seal_g()).unwrap_err(),
        EvidenceBindingError::InvalidEnvelopeWords
    );
    assert_eq!(
        attach_mandate(&m_view(&gw, &p, "cc"), seal_g()).unwrap_err(),
        EvidenceBindingError::WrongEnvelope
    );
    let empty_g = attach_mandate(&gv, seal_g()).unwrap();
    assert!(!empty_g.has_evidence_attachment());
    assert_eq!(
        check_mandate_binding(&gv, &empty_g),
        Err(EvidenceBindingError::Unattached)
    );
    let up_g = VerifiedProperties {
        user_presence: Some(g_ast.from().clone()),
        ..Default::default()
    };
    assert!(attach_mandate(
        &gv,
        seal_mandate_evidence(&gv, empty_g, up_g, Default::default()).unwrap()
    )
    .unwrap()
    .has_evidence_attachment());

    assert_eq!(
        attach_revocation(&r_view("bad", &bad_p, "bb"), seal_r()).unwrap_err(),
        EvidenceBindingError::InvalidProofShape(ProofShapeError::EmptyAnchorId)
    );
    assert_eq!(
        attach_revocation(&r_view("bad", &p, "bb"), seal_r()).unwrap_err(),
        EvidenceBindingError::InvalidEnvelopeWords
    );
    assert_eq!(
        attach_revocation(&r_view(&rw, &p, "dd"), seal_r()).unwrap_err(),
        EvidenceBindingError::WrongEnvelope
    );
    let empty_r = attach_revocation(&rv, seal_r()).unwrap();
    assert!(!empty_r.has_evidence_attachment());
    assert_eq!(
        check_revocation_binding(&rv, &empty_r),
        Err(EvidenceBindingError::Unattached)
    );
    let up_r = VerifiedProperties {
        user_presence: Some(r_ast.by().clone()),
        ..Default::default()
    };
    assert!(attach_revocation(
        &rv,
        seal_revocation_evidence(&rv, empty_r, up_r, Default::default()).unwrap()
    )
    .unwrap()
    .has_evidence_attachment());
}

fn assert_up_only_m(vm: &VerifiedMandate) {
    assert_eq!(
        vm.inspect(EvidenceRequirement::UserPresence),
        Ok(EvidenceStatus::Verified)
    );
    assert_eq!(
        vm.satisfies(EvidenceRequirement::UserPresence),
        Ok(EvidenceDecision::Satisfied)
    );
    for req in ALL_REQS
        .into_iter()
        .filter(|r| *r != EvidenceRequirement::UserPresence)
    {
        assert_eq!(vm.inspect(req), Ok(EvidenceStatus::Absent));
        assert_eq!(vm.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
    }
}

fn assert_up_only_r(vr: &VerifiedRevocation) {
    assert_eq!(
        vr.inspect(EvidenceRequirement::UserPresence),
        Ok(EvidenceStatus::Verified)
    );
    assert_eq!(
        vr.satisfies(EvidenceRequirement::UserPresence),
        Ok(EvidenceDecision::Satisfied)
    );
    for req in ALL_REQS
        .into_iter()
        .filter(|r| *r != EvidenceRequirement::UserPresence)
    {
        assert_eq!(vr.inspect(req), Ok(EvidenceStatus::Absent));
        assert_eq!(vr.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
    }
}

#[test]
fn hf107_sealing_and_binding_direct_target_mandate() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let gw_alt = grant_words("human", "Alice", &sk, "git.write");
    let gw_nc = format!("{gw} ");
    let g_ast = parse_canonical(&gw).unwrap();
    let p = proof_for(ActorKind::Human, sk, 100, 200);
    let (va, vb) = (m_view(&gw, &p, "aa"), m_view(&gw, &p, "bb"));
    let legacy = VerifiedMandate::legacy(g_ast.clone(), p.clone());
    let empty_a = VerifiedAnchorProof {
        anchor_id: String::new(),
        ..p.clone()
    };
    assert_eq!(
        check_mandate_binding(&m_view("bad", &empty_a, "aa"), &legacy),
        Err(EvidenceBindingError::Unattached)
    );
    let up = VerifiedProperties {
        user_presence: Some(g_ast.from().clone()),
        ..Default::default()
    };
    let att_a = attach_mandate(
        &va,
        seal_mandate_evidence(&va, legacy.clone(), up.clone(), Default::default()).unwrap(),
    )
    .unwrap();
    let att_b = attach_mandate(
        &vb,
        seal_mandate_evidence(&vb, legacy, up, Default::default()).unwrap(),
    )
    .unwrap();
    assert_eq!(check_mandate_binding(&va, &att_a), Ok(()));
    assert_eq!(check_mandate_binding(&vb, &att_b), Ok(()));
    assert_eq!(
        check_mandate_binding(&vb, &att_a),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    assert_eq!(
        check_mandate_binding(&va, &att_b),
        Err(EvidenceBindingError::WrongEnvelope)
    );

    let mut edited = att_a.clone();
    edited.proof.valid_until = 199;
    assert_eq!(
        check_mandate_binding(&m_view("bad", &empty_a, "aa"), &edited),
        Err(EvidenceBindingError::InvalidProofShape(
            ProofShapeError::EmptyAnchorId
        ))
    );
    assert_eq!(
        check_mandate_binding(&m_view("bad", &p, "aa"), &att_a),
        Err(EvidenceBindingError::InvalidEnvelopeWords)
    );
    assert_eq!(
        check_mandate_binding(&m_view(&gw_nc, &p, "aa"), &edited),
        Err(EvidenceBindingError::InvalidEnvelopeWords)
    );
    assert_eq!(
        check_mandate_binding(&va, &edited),
        Err(EvidenceBindingError::InconsistentProof)
    );

    assert_direct_target_fields_mandate(&gw, &gw_alt, &p, &att_a, &mut edited);
}

fn assert_direct_target_fields_mandate(
    gw: &str,
    gw_alt: &str,
    p: &VerifiedAnchorProof,
    att_a: &VerifiedMandate,
    edited: &mut VerifiedMandate,
) {
    let v_words = m_view(gw_alt, p, "aa");
    assert_eq!(
        check_mandate_binding(&v_words, att_a),
        Err(EvidenceBindingError::InconsistentAct)
    );
    let p_sig = proof_for(ActorKind::Human, k(0x22), 100, 200);
    assert_eq!(
        check_mandate_binding(&m_view(gw, &p_sig, "aa"), att_a),
        Err(EvidenceBindingError::InconsistentSigner)
    );
    for diff_p in [
        VerifiedAnchorProof {
            anchor_id: "a2".into(),
            ..p.clone()
        },
        VerifiedAnchorProof {
            assurance: AssuranceLevel::LocalKey,
            ..p.clone()
        },
        VerifiedAnchorProof {
            actor_kind: ActorKind::Org,
            ..p.clone()
        },
        VerifiedAnchorProof {
            valid_from: 101,
            ..p.clone()
        },
        VerifiedAnchorProof {
            valid_until: 199,
            ..p.clone()
        },
    ] {
        assert_eq!(
            check_mandate_binding(&m_view(gw, &diff_p, "aa"), att_a),
            Err(EvidenceBindingError::InconsistentProof)
        );
    }
    let p_combo = VerifiedAnchorProof {
        signer_key: k(0x22),
        valid_until: 199,
        ..p.clone()
    };
    let p_end = VerifiedAnchorProof {
        valid_until: 199,
        ..p.clone()
    };
    assert_eq!(
        check_mandate_binding(&m_view(gw_alt, &p_combo, "aa"), att_a),
        Err(EvidenceBindingError::InconsistentAct)
    );
    assert_eq!(
        check_mandate_binding(&m_view(gw, &p_combo, "aa"), att_a),
        Err(EvidenceBindingError::InconsistentSigner)
    );
    assert_eq!(
        check_mandate_binding(&m_view(gw, &p_end, "aa"), att_a),
        Err(EvidenceBindingError::InconsistentProof)
    );
    assert_eq!(
        check_mandate_binding(&v_words, edited),
        Err(EvidenceBindingError::InconsistentProof)
    );
    edited.proof.valid_until = 200;
    assert_eq!(
        check_mandate_binding(&v_words, edited),
        Err(EvidenceBindingError::InconsistentAct)
    );
}

#[test]
fn hf107_sealing_and_binding_direct_target_revocation() {
    let sk = k(0x11);
    let rw = rev_words("human", "Alice", &sk, "r1");
    let rw_alt = rev_words("human", "Alice", &sk, "r2");
    let rw_nc = format!("{rw} ");
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let p = proof_for(ActorKind::Human, sk, 100, 200);
    let (va, vb) = (r_view(&rw, &p, "aa"), r_view(&rw, &p, "bb"));
    let legacy = VerifiedRevocation::legacy(r_ast.clone(), p.clone());
    let empty_a = VerifiedAnchorProof {
        anchor_id: String::new(),
        ..p.clone()
    };
    assert_eq!(
        check_revocation_binding(&r_view("bad", &empty_a, "aa"), &legacy),
        Err(EvidenceBindingError::Unattached)
    );
    let up = VerifiedProperties {
        user_presence: Some(r_ast.by().clone()),
        ..Default::default()
    };
    let att_a = attach_revocation(
        &va,
        seal_revocation_evidence(&va, legacy.clone(), up.clone(), Default::default()).unwrap(),
    )
    .unwrap();
    let att_b = attach_revocation(
        &vb,
        seal_revocation_evidence(&vb, legacy, up, Default::default()).unwrap(),
    )
    .unwrap();
    assert_eq!(check_revocation_binding(&va, &att_a), Ok(()));
    assert_eq!(check_revocation_binding(&vb, &att_b), Ok(()));
    assert_eq!(
        check_revocation_binding(&vb, &att_a),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    assert_eq!(
        check_revocation_binding(&va, &att_b),
        Err(EvidenceBindingError::WrongEnvelope)
    );

    let mut edited = att_a.clone();
    edited.proof.valid_until = 199;
    assert_eq!(
        check_revocation_binding(&r_view("bad", &empty_a, "aa"), &edited),
        Err(EvidenceBindingError::InvalidProofShape(
            ProofShapeError::EmptyAnchorId
        ))
    );
    assert_eq!(
        check_revocation_binding(&r_view("bad", &p, "aa"), &att_a),
        Err(EvidenceBindingError::InvalidEnvelopeWords)
    );
    assert_eq!(
        check_revocation_binding(&r_view(&rw_nc, &p, "aa"), &edited),
        Err(EvidenceBindingError::InvalidEnvelopeWords)
    );
    assert_eq!(
        check_revocation_binding(&va, &edited),
        Err(EvidenceBindingError::InconsistentProof)
    );

    assert_direct_target_fields_revocation(&rw, &rw_alt, &p, &att_a, &mut edited);
}

fn assert_direct_target_fields_revocation(
    rw: &str,
    rw_alt: &str,
    p: &VerifiedAnchorProof,
    att_a: &VerifiedRevocation,
    edited: &mut VerifiedRevocation,
) {
    let v_words = r_view(rw_alt, p, "aa");
    assert_eq!(
        check_revocation_binding(&v_words, att_a),
        Err(EvidenceBindingError::InconsistentAct)
    );
    let p_sig = proof_for(ActorKind::Human, k(0x22), 100, 200);
    assert_eq!(
        check_revocation_binding(&r_view(rw, &p_sig, "aa"), att_a),
        Err(EvidenceBindingError::InconsistentSigner)
    );
    for diff_p in [
        VerifiedAnchorProof {
            anchor_id: "a2".into(),
            ..p.clone()
        },
        VerifiedAnchorProof {
            assurance: AssuranceLevel::LocalKey,
            ..p.clone()
        },
        VerifiedAnchorProof {
            actor_kind: ActorKind::Org,
            ..p.clone()
        },
        VerifiedAnchorProof {
            valid_from: 101,
            ..p.clone()
        },
        VerifiedAnchorProof {
            valid_until: 199,
            ..p.clone()
        },
    ] {
        assert_eq!(
            check_revocation_binding(&r_view(rw, &diff_p, "aa"), att_a),
            Err(EvidenceBindingError::InconsistentProof)
        );
    }
    let p_combo = VerifiedAnchorProof {
        signer_key: k(0x22),
        valid_until: 199,
        ..p.clone()
    };
    let p_end = VerifiedAnchorProof {
        valid_until: 199,
        ..p.clone()
    };
    assert_eq!(
        check_revocation_binding(&r_view(rw_alt, &p_combo, "aa"), att_a),
        Err(EvidenceBindingError::InconsistentAct)
    );
    assert_eq!(
        check_revocation_binding(&r_view(rw, &p_combo, "aa"), att_a),
        Err(EvidenceBindingError::InconsistentSigner)
    );
    assert_eq!(
        check_revocation_binding(&r_view(rw, &p_end, "aa"), att_a),
        Err(EvidenceBindingError::InconsistentProof)
    );
    assert_eq!(
        check_revocation_binding(&v_words, edited),
        Err(EvidenceBindingError::InconsistentProof)
    );
    edited.proof.valid_until = 200;
    assert_eq!(
        check_revocation_binding(&v_words, edited),
        Err(EvidenceBindingError::InconsistentAct)
    );
}

#[test]
fn hf107_sealing_and_binding_view_free_projection_mandate() {
    check_mandate_projection(|result, expected| {
        for req in ALL_REQS {
            assert_eq!(result.inspect(req).as_ref(), Err(expected), "{req:?}");
        }
    });
}

#[test]
fn hf107_sealing_and_binding_view_free_projection_mandate_satisfies() {
    check_mandate_projection(|result, expected| {
        for req in ALL_REQS {
            assert_eq!(result.satisfies(req).as_ref(), Err(expected), "{req:?}");
        }
    });
}

fn check_mandate_projection(check: fn(&VerifiedMandate, &EvidenceBindingError)) {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let g_alt = parse_canonical(&grant_words("human", "Alice", &sk, "git.write")).unwrap();
    let g_ast = parse_canonical(&gw).unwrap();
    let p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let gv = m_view(&gw, &p, "aa");
    let leg = VerifiedMandate::legacy(g_ast.clone(), p.clone());
    for req in ALL_REQS {
        assert_eq!(leg.inspect(req), Ok(EvidenceStatus::Absent));
        assert_eq!(leg.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
    }
    let up = VerifiedProperties {
        user_presence: Some(g_ast.from().clone()),
        ..Default::default()
    };
    let att = attach_mandate(
        &gv,
        seal_mandate_evidence(&gv, leg, up, Default::default()).unwrap(),
    )
    .unwrap();
    assert_up_only_m(&att);

    let mut isolated = att.clone();
    isolated.ast = g_alt.clone();
    check(&isolated, &EvidenceBindingError::InconsistentAct);
    isolated = att.clone();
    isolated.proof.signer_key = k(0x22);
    check(&isolated, &EvidenceBindingError::InconsistentSigner);

    let mut gm = att.clone();
    gm.ast = g_alt;
    gm.proof.signer_key = k(0x22);
    gm.proof.anchor_id = String::new();
    check(&gm, &EvidenceBindingError::InconsistentAct);
    gm.ast = g_ast;
    check(&gm, &EvidenceBindingError::InconsistentSigner);
    gm.proof.signer_key = sk;
    check(&gm, &EvidenceBindingError::InconsistentProof);
    gm.proof.anchor_id = "a1".into();
    assert_up_only_m(&gm);

    for edit in [
        |m: &mut VerifiedMandate| m.proof.anchor_id = "a2".into(),
        |m: &mut VerifiedMandate| m.proof.assurance = AssuranceLevel::LocalKey,
        |m: &mut VerifiedMandate| m.proof.actor_kind = ActorKind::Org,
        |m: &mut VerifiedMandate| m.proof.valid_from = 101,
        |m: &mut VerifiedMandate| m.proof.valid_until = 199,
    ] {
        let mut c = att.clone();
        edit(&mut c);
        check(&c, &EvidenceBindingError::InconsistentProof);
        c.proof = p.clone();
        assert_up_only_m(&c);
    }
}

#[test]
fn hf107_sealing_and_binding_view_free_projection_revocation() {
    check_revocation_projection(|result, expected| {
        for req in ALL_REQS {
            assert_eq!(result.inspect(req).as_ref(), Err(expected), "{req:?}");
        }
    });
}

#[test]
fn hf107_sealing_and_binding_view_free_projection_revocation_satisfies() {
    check_revocation_projection(|result, expected| {
        for req in ALL_REQS {
            assert_eq!(result.satisfies(req).as_ref(), Err(expected), "{req:?}");
        }
    });
}

fn check_revocation_projection(check: fn(&VerifiedRevocation, &EvidenceBindingError)) {
    let sk = k(0x11);
    let rw = rev_words("human", "Alice", &sk, "r1");
    let r_alt = parse_canonical_revocation(&rev_words("human", "Alice", &sk, "r2")).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let rv = r_view(&rw, &p, "bb");
    let leg = VerifiedRevocation::legacy(r_ast.clone(), p.clone());
    for req in ALL_REQS {
        assert_eq!(leg.inspect(req), Ok(EvidenceStatus::Absent));
        assert_eq!(leg.satisfies(req), Ok(EvidenceDecision::Unsatisfied));
    }
    let up = VerifiedProperties {
        user_presence: Some(r_ast.by().clone()),
        ..Default::default()
    };
    let att = attach_revocation(
        &rv,
        seal_revocation_evidence(&rv, leg, up, Default::default()).unwrap(),
    )
    .unwrap();
    assert_up_only_r(&att);

    let mut isolated = att.clone();
    isolated.ast = r_alt.clone();
    check(&isolated, &EvidenceBindingError::InconsistentAct);
    isolated = att.clone();
    isolated.proof.signer_key = k(0x22);
    check(&isolated, &EvidenceBindingError::InconsistentSigner);

    let mut rm = att.clone();
    rm.ast = r_alt;
    rm.proof.signer_key = k(0x22);
    rm.proof.anchor_id = String::new();
    check(&rm, &EvidenceBindingError::InconsistentAct);
    rm.ast = r_ast;
    check(&rm, &EvidenceBindingError::InconsistentSigner);
    rm.proof.signer_key = sk;
    check(&rm, &EvidenceBindingError::InconsistentProof);
    rm.proof.anchor_id = "a1".into();
    assert_up_only_r(&rm);

    for edit in [
        |r: &mut VerifiedRevocation| r.proof.anchor_id = "a2".into(),
        |r: &mut VerifiedRevocation| r.proof.assurance = AssuranceLevel::LocalKey,
        |r: &mut VerifiedRevocation| r.proof.actor_kind = ActorKind::Org,
        |r: &mut VerifiedRevocation| r.proof.valid_from = 101,
        |r: &mut VerifiedRevocation| r.proof.valid_until = 199,
    ] {
        let mut c = att.clone();
        edit(&mut c);
        check(&c, &EvidenceBindingError::InconsistentProof);
        c.proof = p.clone();
        assert_up_only_r(&c);
    }
}

#[test]
fn hf107_sealing_and_binding_subject_order_and_wrong_kind() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let (gv, rv) = (m_view(&gw, &p, "aa"), r_view(&rw, &p, "bb"));
    let good = g_ast.from().clone();
    let w1 = ActorDecl::new(ActorKind::Human, "Bob", sk.clone(), BTreeMap::new()).unwrap();
    let w2 = ActorDecl::new(ActorKind::Human, "Carol", sk.clone(), BTreeMap::new()).unwrap();
    let src = ClaimSource::AuthenticatedStatement { issuer: k(0x55) };

    // Cross-origin order & within-origin order for Identity + HumanSignature/QualifiedHumanSignature + UP + UV.
    let v_id_bad = VerifiedProperties {
        identity: Some(w1.clone()),
        ..Default::default()
    };
    let c_uv_bad = AuthenticatedClaims {
        user_presence: Some(ClaimedProperty {
            subject: w2.clone(),
            source: src.clone(),
        }),
        user_verification: Some(ClaimedProperty {
            subject: w2.clone(),
            source: src.clone(),
        }),
        ..Default::default()
    };
    let e_vid = EvidenceBindingError::InconsistentSubject {
        requirement: EvidenceRequirement::Identity,
        origin: EvidenceOrigin::Verified,
    };
    let e_cup = EvidenceBindingError::InconsistentSubject {
        requirement: EvidenceRequirement::UserPresence,
        origin: EvidenceOrigin::Claimed,
    };
    assert_eq!(
        seal_mandate_evidence(
            &gv,
            VerifiedMandate::legacy(g_ast.clone(), p.clone()),
            v_id_bad.clone(),
            c_uv_bad.clone()
        )
        .unwrap_err(),
        e_vid
    );
    assert_eq!(
        seal_revocation_evidence(
            &rv,
            VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
            v_id_bad,
            c_uv_bad.clone()
        )
        .unwrap_err(),
        e_vid
    );
    let v_id_ok = VerifiedProperties {
        identity: Some(good.clone()),
        ..Default::default()
    };
    assert_eq!(
        seal_mandate_evidence(
            &gv,
            VerifiedMandate::legacy(g_ast.clone(), p.clone()),
            v_id_ok.clone(),
            c_uv_bad.clone()
        )
        .unwrap_err(),
        e_cup
    );
    assert_eq!(
        seal_revocation_evidence(
            &rv,
            VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
            v_id_ok,
            c_uv_bad
        )
        .unwrap_err(),
        e_cup
    );
}

#[test]
fn hf107_sealing_and_binding_within_origin_subject_order() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let (gv, rv) = (m_view(&gw, &p, "aa"), r_view(&rw, &p, "bb"));
    let good = g_ast.from().clone();
    let w1 = ActorDecl::new(ActorKind::Human, "Bob", sk.clone(), BTreeMap::new()).unwrap();
    let w2 = ActorDecl::new(ActorKind::Human, "Carol", sk, BTreeMap::new()).unwrap();
    let src = ClaimSource::AuthenticatedStatement { issuer: k(0x55) };
    let e_vid = EvidenceBindingError::InconsistentSubject {
        requirement: EvidenceRequirement::Identity,
        origin: EvidenceOrigin::Verified,
    };
    for level in [SignatureLevel::Ordinary, SignatureLevel::Qualified] {
        let sreq = if level == SignatureLevel::Ordinary {
            EvidenceRequirement::HumanSignature
        } else {
            EvidenceRequirement::QualifiedHumanSignature
        };
        let v_both = VerifiedProperties {
            identity: Some(w1.clone()),
            human_signature: Some(VerifiedSignature {
                subject: w2.clone(),
                level,
            }),
            ..Default::default()
        };
        assert_eq!(
            seal_mandate_evidence(
                &gv,
                VerifiedMandate::legacy(g_ast.clone(), p.clone()),
                v_both,
                Default::default()
            )
            .unwrap_err(),
            e_vid
        );
        let v_sig = VerifiedProperties {
            identity: Some(good.clone()),
            human_signature: Some(VerifiedSignature {
                subject: w2.clone(),
                level,
            }),
            ..Default::default()
        };
        assert_eq!(
            seal_mandate_evidence(
                &gv,
                VerifiedMandate::legacy(g_ast.clone(), p.clone()),
                v_sig.clone(),
                Default::default()
            )
            .unwrap_err(),
            EvidenceBindingError::InconsistentSubject {
                requirement: sreq,
                origin: EvidenceOrigin::Verified
            }
        );
        assert_eq!(
            seal_revocation_evidence(
                &rv,
                VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
                v_sig,
                Default::default()
            )
            .unwrap_err(),
            EvidenceBindingError::InconsistentSubject {
                requirement: sreq,
                origin: EvidenceOrigin::Verified
            }
        );
        let _ = &src;
    }
}

#[test]
fn hf107_sealing_and_binding_within_origin_claimed_subject_order() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let rw = rev_words("human", "Alice", &sk, "r1");
    let g_ast = parse_canonical(&gw).unwrap();
    let r_ast = parse_canonical_revocation(&rw).unwrap();
    let p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let (gv, rv) = (m_view(&gw, &p, "aa"), r_view(&rw, &p, "bb"));
    let good = g_ast.from().clone();
    let w2 = ActorDecl::new(ActorKind::Human, "Carol", sk, BTreeMap::new()).unwrap();
    let src = ClaimSource::AuthenticatedStatement { issuer: k(0x55) };
    for level in [SignatureLevel::Ordinary, SignatureLevel::Qualified] {
        let sreq = if level == SignatureLevel::Ordinary {
            EvidenceRequirement::HumanSignature
        } else {
            EvidenceRequirement::QualifiedHumanSignature
        };
        let c_sig = AuthenticatedClaims {
            identity: Some(ClaimedProperty {
                subject: good.clone(),
                source: src.clone(),
            }),
            human_signature: Some(ClaimedSignature {
                subject: w2.clone(),
                level,
                source: src.clone(),
            }),
            ..Default::default()
        };
        assert_eq!(
            seal_mandate_evidence(
                &gv,
                VerifiedMandate::legacy(g_ast.clone(), p.clone()),
                Default::default(),
                c_sig.clone()
            )
            .unwrap_err(),
            EvidenceBindingError::InconsistentSubject {
                requirement: sreq,
                origin: EvidenceOrigin::Claimed
            }
        );
        assert_eq!(
            seal_revocation_evidence(
                &rv,
                VerifiedRevocation::legacy(r_ast.clone(), p.clone()),
                Default::default(),
                c_sig
            )
            .unwrap_err(),
            EvidenceBindingError::InconsistentSubject {
                requirement: sreq,
                origin: EvidenceOrigin::Claimed
            }
        );
    }
}

#[test]
fn hf107_sealing_and_binding_wrong_kind_origin_precedence() {
    let sk = k(0x11);
    let src = ClaimSource::AuthenticatedStatement { issuer: k(0x55) };
    let org_gw = grant_words("org", "Acme", &sk, "git.read");
    let org_ast = parse_canonical(&org_gw).unwrap();
    let org_p = proof_for(ActorKind::Org, sk, 100, 200);
    let org_gv = m_view(&org_gw, &org_p, "aa");
    let oa = org_ast.from().clone();
    let v_ord = VerifiedProperties {
        human_signature: Some(VerifiedSignature {
            subject: oa.clone(),
            level: SignatureLevel::Ordinary,
        }),
        ..Default::default()
    };
    let c_qual = AuthenticatedClaims {
        human_signature: Some(ClaimedSignature {
            subject: oa,
            level: SignatureLevel::Qualified,
            source: src,
        }),
        ..Default::default()
    };
    assert_eq!(
        seal_mandate_evidence(
            &org_gv,
            VerifiedMandate::legacy(org_ast.clone(), org_p.clone()),
            v_ord,
            c_qual.clone()
        )
        .unwrap_err(),
        EvidenceBindingError::WrongActorKind {
            requirement: EvidenceRequirement::HumanSignature,
            origin: EvidenceOrigin::Verified,
            actual: ActorKind::Org
        }
    );
    assert_eq!(
        seal_mandate_evidence(
            &org_gv,
            VerifiedMandate::legacy(org_ast, org_p.clone()),
            Default::default(),
            c_qual
        )
        .unwrap_err(),
        EvidenceBindingError::WrongActorKind {
            requirement: EvidenceRequirement::QualifiedHumanSignature,
            origin: EvidenceOrigin::Claimed,
            actual: ActorKind::Org
        }
    );
}

#[test]
fn hf107_typed_spellings() {
    let actors = [
        (ActorKind::Human, "human"),
        (ActorKind::Org, "org"),
        (ActorKind::Agent, "agent"),
        (ActorKind::Service, "service"),
    ];
    for (kind, text) in actors {
        assert_eq!(format_actor_kind(kind), text);
        assert_eq!(parse_actor_kind(text), Some(kind));
    }
    assert_eq!(parse_actor_kind("robot"), None);
    assert_eq!(parse_actor_kind("HUMAN"), None);

    let levels = [
        (AssuranceLevel::LocalKey, "local_key"),
        (AssuranceLevel::CryptoWallet, "crypto_wallet"),
        (AssuranceLevel::Passkey, "passkey"),
        (AssuranceLevel::SubstantialEidas, "substantial_eidas"),
        (AssuranceLevel::QualifiedQes, "qualified_qes"),
    ];
    for (level, text) in levels {
        assert_eq!(format_assurance(level), text);
        assert_eq!(parse_assurance(text), Some(level));
    }
    assert_eq!(parse_assurance("LOCAL_KEY"), None);

    let (sk, tk) = (k(0x11), k(0x22));
    for (kind, text) in actors {
        let gw = format!("HANDFEST v1\nFROM {text} \"A\" (key: {sk}, reviewed: true)\nTO {text} \"B\" (key: {tk})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n");
        let ast = parse_canonical(&gw).unwrap();
        assert_eq!((ast.from().kind(), ast.to().kind()), (kind, kind));
        assert_eq!(
            ast.from().attrs().get("reviewed"),
            Some(&Scalar::Bool(true))
        );
        assert_eq!(
            parse_canonical_revocation(&rev_words(text, "A", &sk, "ok"))
                .unwrap()
                .by()
                .kind(),
            kind
        );
    }

    assert_eq!(parse_mandate(&format!("HANDFEST v1\nFROM robot \"A\" (key: {sk})\nTO human \"B\" (key: {tk})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n")).unwrap_err(), ParseError::Syntax { line: 2, message: "unknown actor kind 'robot'".into() });
    assert_eq!(parse_mandate(&format!("HANDFEST v1\nFROM human \"A\" (key: {sk})\nTO robot \"B\" (key: {tk})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n")).unwrap_err(), ParseError::Syntax { line: 3, message: "unknown actor kind 'robot'".into() });
    assert_eq!(
        parse_revocation(&rev_words("robot", "A", &sk, "ok")).unwrap_err(),
        ParseError::Syntax {
            line: 2,
            message: "unknown actor kind 'robot'".into()
        }
    );
    assert!(
        matches!(parse_mandate(&format!("HANDFEST v1\nFROM 123 \"A\" (key: {sk})\nTO human \"B\" (key: {tk})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n")), Err(ParseError::Ast { line: 2, error: AstError::InvalidIdent(ref tok) }) if tok == "123")
    );
    assert_eq!(
        parse_mandate(&format!("HANDFEST v1\nFROM human \"A\" (key: NoColon)\nTO human \"B\" (key: {tk})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n")).unwrap_err(),
        ParseError::Ast {
            line: 2,
            error: AstError::InvalidKeyId("expected '<scheme>:<value>'".into())
        }
    );
    assert_eq!(
        parse_mandate(&format!("HANDFEST v1\nFROM human \"A\" (key: {sk})\nTO human \"B\" (key: {tk})\nDELEGATION max 0 hops\nALLOW git..read\nON repo \"org/app\"\n")).unwrap_err(),
        ParseError::Ast {
            line: 5,
            error: AstError::InvalidActionPat("invalid action segment ''".into())
        }
    );
}

fn syntax(line: usize, message: &str) -> ParseError {
    ParseError::Syntax {
        line,
        message: message.into(),
    }
}

fn bad_ident(line: usize, token: &str) -> ParseError {
    ParseError::Ast {
        line,
        error: AstError::InvalidIdent(token.into()),
    }
}

fn clause_grant() -> String {
    format!("HANDFEST v1\nFROM human \"A\" (key: {})\nTO human \"B\" (key: {})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n", k(0x11), k(0x22))
}

/// Applies each single edit to a valid grant and requires exactly the stated refusal.
fn assert_clause_refusals(cases: &[(&str, &str, ParseError)]) {
    let grant = clause_grant();
    parse_mandate(&grant).unwrap();
    for (old, new, expected) in cases {
        let edited = grant.replacen(old, new, 1);
        assert_ne!(edited, grant, "{old} -> {new}");
        assert_eq!(
            parse_mandate(&edited).as_ref(),
            Err(expected),
            "{old} -> {new}"
        );
    }
}

#[test]
fn hf107_cnl_actor_clause_refusals() {
    assert_clause_refusals(&[
        ("FROM h", " h", syntax(2, "expected 'FROM'")),
        ("FROM h", "FROMh", syntax(2, "expected space")),
        ("human \"A", "human\"A", syntax(2, "expected space")),
        ("\"A\"", "A", syntax(2, "expected '\"'")),
        ("\"A\" (", "\"A\"(", syntax(2, "expected space")),
        ("(key", "[key", syntax(2, "expected '('")),
        ("(key", "(id", syntax(2, "expected 'key:'")),
        ("key: ", "key:", syntax(2, "expected space")),
        ("1)", "1 x)", syntax(2, "expected ','")),
        ("1)", "1, 1: true)", bad_ident(2, "1")),
        ("1)", "1, a true)", syntax(2, "expected ':'")),
        ("1)", "1, a:true)", syntax(2, "expected space")),
        ("1)", "1, a: ?)", syntax(2, "invalid scalar literal '?'")),
        ("1)", "1) x", syntax(2, "unexpected trailing text 'x'")),
    ]);
    let reserved = syntax(2, "duplicate reserved attribute 'key'");
    let repeated = syntax(2, "duplicate actor attribute 'a'");
    assert_clause_refusals(&[
        ("1)", "1, key: true)", reserved),
        ("1)", "1, a: true, a: true)", repeated),
    ]);
}

#[test]
fn hf107_cnl_delegation_action_and_resource_clause_refusals() {
    let unit = syntax(4, "expected 'hop' or 'hops', found 'steps'");
    assert_clause_refusals(&[
        ("DELEGATION", "DELEGATE", syntax(4, "expected 'DELEGATION'")),
        ("ION max", "IONmax", syntax(4, "expected space")),
        ("max", "min", syntax(4, "expected 'max'")),
        ("max 0", "max0", syntax(4, "expected space")),
        ("max 0", "max x", syntax(4, "expected unsigned integer")),
        ("0 hops", "0hops", syntax(4, "expected space")),
        ("0 hops", "0 9", bad_ident(4, "9")),
        ("0 hops", "0 steps", unit),
        ("hops", "hops x", syntax(4, "unexpected trailing text 'x'")),
        ("ALLOW", "PERMIT", syntax(5, "expected 'ALLOW'")),
        ("ALLOW ", "ALLOW", syntax(5, "expected space")),
        ("read", "read x", syntax(5, "unexpected trailing text 'x'")),
        ("ON r", "AT r", syntax(6, "expected 'ON'")),
        ("ON r", "ONr", syntax(6, "expected space")),
        ("ON repo", "ON 9", bad_ident(6, "9")),
        ("repo ", "repo", syntax(6, "expected space")),
        ("\"org/app\"", "org/app", syntax(6, "expected '\"'")),
        (
            "app\"",
            "app\" x",
            syntax(6, "unexpected trailing text 'x'"),
        ),
    ]);
}

/// Spaces that end a key or an action are separators, never part of the token.
#[test]
fn hf107_cnl_spaces_end_key_and_action_tokens() {
    let grant = clause_grant();
    for (old, new) in [("1)", "1 )"), ("git.read", "git.read ")] {
        let spaced = grant.replacen(old, new, 1);
        assert_ne!(spaced, grant);
        assert_eq!(parse_mandate(&spaced), parse_mandate(&grant));
        assert!(
            parse_canonical(&spaced).is_err_and(|e| matches!(e, ParseError::NonCanonical { .. }))
        );
    }
}

#[test]
fn hf107_cnl_required_lines() {
    let (sk, tk) = (k(0x11), k(0x22));
    let lines = [
        "HANDFEST v1\n".to_string(),
        format!("FROM human \"Alice\" (key: {sk})\n"),
        format!("TO agent \"Bot\" (key: {tk})\n"),
        "DELEGATION max 0 hops\n".to_string(),
        "ALLOW git.read\n".to_string(),
        "ON repo \"org/app\"\n".to_string(),
    ];
    let full_grant = lines.concat();
    assert_eq!(
        render_canonical(&parse_canonical(&full_grant).unwrap()),
        full_grant
    );
    for (keep, line, msg) in [
        (1, 2, "expected 'FROM' clause, found end of input"),
        (2, 3, "expected 'TO' clause, found end of input"),
        (3, 4, "expected 'DELEGATION max ...' clause"),
        (4, 5, "expected 'ALLOW' clause"),
        (5, 6, "expected 'ON' clause"),
    ] {
        let trunc = lines[..keep].concat();
        assert!(trunc.ends_with('\n'));
        assert_eq!(
            parse_mandate(&trunc).unwrap_err(),
            ParseError::Syntax {
                line,
                message: msg.into()
            }
        );
    }
    let full_rev = rev_words("human", "Alice", &sk, "reason");
    assert_eq!(
        render_canonical_revocation(&parse_canonical_revocation(&full_rev).unwrap()),
        full_rev
    );
    assert_eq!(
        parse_revocation("HANDFEST REVOKE v1\n").unwrap_err(),
        ParseError::Syntax {
            line: 2,
            message: "expected 'BY' clause, found end of input".into()
        }
    );
}

#[test]
fn hf107_sealing_and_binding_remaining_subject_and_sig_claim_branches() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let g_ast = parse_canonical(&gw).unwrap();
    let p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let gv = m_view(&gw, &p, "aa");
    let good = g_ast.from().clone();
    let wrong = ActorDecl::new(ActorKind::Human, "Wrong", sk.clone(), BTreeMap::new()).unwrap();
    let src = ClaimSource::AuthenticatedStatement { issuer: k(0x55) };

    // 1. Inconsistent subject on verified UP, verified UV, claimed UV, and claimed OrgSeal
    let v_up = VerifiedProperties {
        user_presence: Some(wrong.clone()),
        ..Default::default()
    };
    assert_eq!(
        seal_mandate_evidence(
            &gv,
            VerifiedMandate::legacy(g_ast.clone(), p.clone()),
            v_up,
            Default::default()
        )
        .unwrap_err(),
        EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::UserPresence,
            origin: EvidenceOrigin::Verified
        }
    );
    let v_uv = VerifiedProperties {
        user_verification: Some(wrong.clone()),
        ..Default::default()
    };
    assert_eq!(
        seal_mandate_evidence(
            &gv,
            VerifiedMandate::legacy(g_ast.clone(), p.clone()),
            v_uv,
            Default::default()
        )
        .unwrap_err(),
        EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::UserVerification,
            origin: EvidenceOrigin::Verified
        }
    );
    let c_uv = AuthenticatedClaims {
        user_verification: Some(ClaimedProperty {
            subject: wrong,
            source: src.clone(),
        }),
        ..Default::default()
    };
    assert_eq!(
        seal_mandate_evidence(
            &gv,
            VerifiedMandate::legacy(g_ast.clone(), p.clone()),
            Default::default(),
            c_uv
        )
        .unwrap_err(),
        EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::UserVerification,
            origin: EvidenceOrigin::Claimed
        }
    );

    let _ = good;
}

#[test]
fn hf107_sealing_and_binding_org_seal_and_ordinary_sig_claim() {
    let sk = k(0x11);
    let gw = grant_words("human", "Alice", &sk, "git.read");
    let g_ast = parse_canonical(&gw).unwrap();
    let p = proof_for(ActorKind::Human, sk.clone(), 100, 200);
    let gv = m_view(&gw, &p, "aa");
    let good = g_ast.from().clone();
    let src = ClaimSource::AuthenticatedStatement { issuer: k(0x55) };
    let org_gw = grant_words("org", "Acme", &sk, "git.read");
    let org_ast = parse_canonical(&org_gw).unwrap();
    let org_p = proof_for(ActorKind::Org, sk.clone(), 100, 200);
    let org_gv = m_view(&org_gw, &org_p, "cc");
    let org_wrong = ActorDecl::new(ActorKind::Org, "Other", sk, BTreeMap::new()).unwrap();
    let c_seal_bad = AuthenticatedClaims {
        organizational_seal: Some(ClaimedProperty {
            subject: org_wrong,
            source: src.clone(),
        }),
        ..Default::default()
    };
    assert_eq!(
        seal_mandate_evidence(
            &org_gv,
            VerifiedMandate::legacy(org_ast.clone(), org_p.clone()),
            Default::default(),
            c_seal_bad
        )
        .unwrap_err(),
        EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::OrganizationalSeal,
            origin: EvidenceOrigin::Claimed
        }
    );
    let c_seal_ok = AuthenticatedClaims {
        organizational_seal: Some(ClaimedProperty {
            subject: org_ast.from().clone(),
            source: src.clone(),
        }),
        ..Default::default()
    };
    let org_att = attach_mandate(
        &org_gv,
        seal_mandate_evidence(
            &org_gv,
            VerifiedMandate::legacy(org_ast, org_p.clone()),
            Default::default(),
            c_seal_ok,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        org_att.inspect(EvidenceRequirement::OrganizationalSeal),
        Ok(EvidenceStatus::ClaimedOnly {
            source: src.clone()
        })
    );

    // 2. Claimed-only Ordinary HumanSignature: HumanSignature => ClaimedOnly, QualifiedHumanSignature => Absent
    let c_ord = AuthenticatedClaims {
        human_signature: Some(ClaimedSignature {
            subject: good,
            level: SignatureLevel::Ordinary,
            source: src.clone(),
        }),
        ..Default::default()
    };
    let ord_att = attach_mandate(
        &gv,
        seal_mandate_evidence(
            &gv,
            VerifiedMandate::legacy(g_ast, p.clone()),
            Default::default(),
            c_ord,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        ord_att.inspect(EvidenceRequirement::HumanSignature),
        Ok(EvidenceStatus::ClaimedOnly { source: src })
    );
    assert_eq!(
        ord_att.inspect(EvidenceRequirement::QualifiedHumanSignature),
        Ok(EvidenceStatus::Absent)
    );
}

#[test]
fn hf107_checked_empty_claims_distinguish_presence_alone() {
    let mut claims = AuthenticatedClaims::default();
    assert!(claims.is_empty());
    let ast = parse_canonical(&grant_words("human", "Alice", &k(0x11), "git.read")).unwrap();
    claims.user_presence = Some(ClaimedProperty {
        subject: ast.from().clone(),
        source: ClaimSource::AuthenticatedStatement { issuer: k(0x55) },
    });
    assert!(!claims.is_empty());
    claims.user_verification = claims.user_presence.take();
    assert!(!claims.is_empty());
    claims.user_verification = None;
    assert!(claims.is_empty());
}
