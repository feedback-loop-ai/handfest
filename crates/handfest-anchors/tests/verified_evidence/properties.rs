//! T018 (`hf107_requirement_matrix*`) and T019 (`hf107_subject_components*`) proof suites.

use std::collections::BTreeMap;

use handfest_anchors::{
    attach_mandate_evidence, attach_revocation_evidence, authenticate_mandate_evidence,
    authenticate_revocation_evidence, format_fido2_ed25519_key_id, revocation_signing_payload,
    signing_payload, verify_ed25519, verify_fido2_ed25519, verify_revocation_ed25519,
    verify_revocation_fido2_ed25519, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair,
    MandateSigner, SignedMandate, SignedRevocation, DEFAULT_FIDO2_RP_ID,
};
use handfest_core::ast::{
    encode_lower_hex, ActionPat, ActorDecl, HandfestAstBuilder, KeyId, MandateId, ResourceSel,
    Scalar,
};
use handfest_core::cnl::render_canonical;
use handfest_core::evidence::{
    check_mandate_binding, check_revocation_binding, AuthenticatedClaims,
    CheckedMandateEnvelopeView, CheckedRevocationEnvelopeView, ClaimSource, ClaimedProperty,
    ClaimedSignature, EnvelopeProofView, EvidenceBindingError, EvidenceDecision, EvidenceOrigin,
    EvidenceRequirement, EvidenceStatus, SignatureLevel, VerifiedProperties, VerifiedSignature,
};
use handfest_core::gate::{VerifiedMandate, VerifiedRevocation};
use handfest_core::revocation::{
    check_chain_revocations, render_canonical_revocation, RevocationAst, RevocationSnapshot,
    RevocationTarget,
};
use handfest_core::{ActorKind, AssuranceLevel};

use crate::shared_fixtures::{
    authenticate_issuer_statement, build_fido2_assertion_hex, sign_issuer_statement,
    IssuerStatementPurpose,
};

const ALL_REQS: [EvidenceRequirement; 6] = [
    EvidenceRequirement::Identity,
    EvidenceRequirement::HumanSignature,
    EvidenceRequirement::QualifiedHumanSignature,
    EvidenceRequirement::OrganizationalSeal,
    EvidenceRequirement::UserPresence,
    EvidenceRequirement::UserVerification,
];

fn kp(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn actor(kind: ActorKind, name: &str, key: KeyId, attrs: BTreeMap<String, Scalar>) -> ActorDecl {
    ActorDecl::new(kind, name, key, attrs).unwrap()
}

fn sign_grant(
    signer: &Ed25519Keypair,
    kind: ActorKind,
    name: &str,
    attrs: BTreeMap<String, Scalar>,
    allow: &str,
) -> SignedMandate {
    let ast = HandfestAstBuilder {
        profile: None,
        parent: None,
        from: actor(kind, name, signer.key_id(), attrs),
        to: actor(ActorKind::Agent, "Bot", kp(0x99).key_id(), BTreeMap::new()),
        max_hops: 0,
        allow: vec![ActionPat::parse(allow).unwrap()],
        on: vec![ResourceSel::new("repo", "org/app").unwrap()],
        where_clauses: vec![],
        limits: vec![],
    }
    .build()
    .unwrap();
    signer
        .sign_mandate(
            &render_canonical(&ast),
            "anchor-ed",
            1_795_540_000,
            1_795_550_000,
        )
        .unwrap()
}

fn sign_rev(
    signer: &Ed25519Keypair,
    kind: ActorKind,
    name: &str,
    attrs: BTreeMap<String, Scalar>,
    target: MandateId,
    reason: &str,
) -> SignedRevocation {
    let ast = RevocationAst::new(
        actor(kind, name, signer.key_id(), attrs),
        RevocationTarget::Mandate(target),
        1_795_543_200,
        Some(reason.to_string()),
    )
    .unwrap();
    signer
        .sign_revocation(
            &render_canonical_revocation(&ast),
            "anchor-ed",
            1_795_540_000,
            1_795_550_000,
        )
        .unwrap()
}

fn sign_prop_stmt(
    issuer: &Ed25519Keypair,
    subject: &ActorDecl,
    prop_tag: &str,
    level_tag: &str,
    payload: &[u8],
    sig: &str,
) -> SignedMandate {
    let p_hex = encode_lower_hex(MandateId::sha256(payload).as_bytes());
    let s_hex = encode_lower_hex(MandateId::sha256(sig.as_bytes()).as_bytes());
    let ast = HandfestAstBuilder {
        profile: None,
        parent: None,
        from: actor(
            ActorKind::Human,
            "PropIssuer",
            issuer.key_id(),
            BTreeMap::new(),
        ),
        to: subject.clone(),
        max_hops: 0,
        allow: vec![ActionPat::parse("evidence.attest").unwrap()],
        on: vec![
            ResourceSel::new("prop", format!("{prop_tag}:{level_tag}:{p_hex}:{s_hex}")).unwrap(),
        ],
        where_clauses: vec![],
        limits: vec![],
    }
    .build()
    .unwrap();
    issuer
        .sign_mandate(
            &render_canonical(&ast),
            "prop-issuer",
            1_795_540_000,
            1_795_550_000,
        )
        .unwrap()
}

fn verify_prop_stmt(
    stmt: &SignedMandate,
    expected_issuer: &KeyId,
    expected_prop: &str,
    expected_level: &str,
    payload: &[u8],
    sig: &str,
) -> Result<(KeyId, ActorDecl), AnchorError> {
    let v = verify_ed25519(stmt)
        .map_err(|_| AnchorError::InvalidSignature("fixture issuer signature".into()))?;
    if &v.proof.signer_key != expected_issuer {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer mismatch".into(),
        ));
    }
    let parts: Vec<&str> = v.ast.on()[0].pattern().splitn(4, ':').collect();
    if parts.len() != 4 || parts[0] != expected_prop || parts[1] != expected_level {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer property mismatch".into(),
        ));
    }
    if parts[2] != encode_lower_hex(MandateId::sha256(payload).as_bytes()) {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer payload mismatch".into(),
        ));
    }
    if parts[3] != encode_lower_hex(MandateId::sha256(sig.as_bytes()).as_bytes()) {
        return Err(AnchorError::InvalidSignature(
            "fixture issuer assertion mismatch".into(),
        ));
    }
    Ok((v.proof.signer_key, v.ast.to().clone()))
}

fn assert_statuses_m(vm: &VerifiedMandate, expected: &[(EvidenceRequirement, EvidenceStatus)]) {
    for req in ALL_REQS {
        let exp = expected
            .iter()
            .find(|(r, _)| *r == req)
            .map_or(EvidenceStatus::Absent, |(_, s)| s.clone());
        let dec = if matches!(exp, EvidenceStatus::Verified) {
            EvidenceDecision::Satisfied
        } else {
            EvidenceDecision::Unsatisfied
        };
        assert_eq!(vm.inspect(req).unwrap(), exp, "mandate {req:?}");
        assert_eq!(vm.satisfies(req).unwrap(), dec, "mandate dec {req:?}");
    }
}

fn assert_statuses_r(vr: &VerifiedRevocation, expected: &[(EvidenceRequirement, EvidenceStatus)]) {
    for req in ALL_REQS {
        let exp = expected
            .iter()
            .find(|(r, _)| *r == req)
            .map_or(EvidenceStatus::Absent, |(_, s)| s.clone());
        let dec = if matches!(exp, EvidenceStatus::Verified) {
            EvidenceDecision::Satisfied
        } else {
            EvidenceDecision::Unsatisfied
        };
        assert_eq!(vr.inspect(req).unwrap(), exp, "rev {req:?}");
        assert_eq!(vr.satisfies(req).unwrap(), dec, "rev dec {req:?}");
    }
}

fn seal_m(
    g: &SignedMandate,
    v: VerifiedProperties,
    c: AuthenticatedClaims,
) -> Result<VerifiedMandate, AnchorError> {
    let tok = authenticate_mandate_evidence(g, |s| Ok((verify_ed25519(s)?, v, c)))?;
    attach_mandate_evidence(g, tok)
}

fn seal_r(
    r: &SignedRevocation,
    v: VerifiedProperties,
    c: AuthenticatedClaims,
) -> Result<VerifiedRevocation, AnchorError> {
    let tok = authenticate_revocation_evidence(r, |s| Ok((verify_revocation_ed25519(s)?, v, c)))?;
    attach_revocation_evidence(r, tok)
}

fn make_fido2_grant(fido: &Ed25519Keypair, flags: u8, counter: u32) -> SignedMandate {
    let fk = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let ast = HandfestAstBuilder {
        profile: None,
        parent: None,
        from: actor(ActorKind::Human, "Alice", fk.clone(), BTreeMap::new()),
        to: actor(ActorKind::Agent, "Bot", kp(0x99).key_id(), BTreeMap::new()),
        max_hops: 0,
        allow: vec![ActionPat::parse("git.read").unwrap()],
        on: vec![ResourceSel::new("repo", "org/app").unwrap()],
        where_clauses: vec![],
        limits: vec![],
    }
    .build()
    .unwrap();
    let mut m = SignedMandate {
        canonical_words: render_canonical(&ast),
        anchor_id: "fido-anchor".into(),
        assurance: "passkey".into(),
        actor_kind: "human".into(),
        signer_key: fk.to_string(),
        valid_from: 1_795_540_000,
        valid_until: 1_795_550_000,
        signature_hex: String::new(),
    };
    m.signature_hex = build_fido2_assertion_hex(
        fido,
        DEFAULT_FIDO2_RP_ID,
        flags,
        counter,
        &signing_payload(&m),
    );
    m
}

fn make_fido2_rev(fido: &Ed25519Keypair, flags: u8, counter: u32) -> SignedRevocation {
    let fk = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let ast = RevocationAst::new(
        actor(ActorKind::Human, "Alice", fk.clone(), BTreeMap::new()),
        RevocationTarget::Mandate(MandateId::sha256(b"m1")),
        1_795_543_200,
        Some("r1".into()),
    )
    .unwrap();
    let mut r = SignedRevocation {
        canonical_words: render_canonical_revocation(&ast),
        anchor_id: "fido-anchor".into(),
        assurance: "passkey".into(),
        actor_kind: "human".into(),
        signer_key: fk.to_string(),
        valid_from: 1_795_540_000,
        valid_until: 1_795_550_000,
        signature_hex: String::new(),
    };
    r.signature_hex = build_fido2_assertion_hex(
        fido,
        DEFAULT_FIDO2_RP_ID,
        flags,
        counter,
        &revocation_signing_payload(&r),
    );
    r
}

fn subj_err(requirement: EvidenceRequirement, origin: EvidenceOrigin) -> AnchorError {
    AnchorError::EvidenceBinding(EvidenceBindingError::InconsistentSubject {
        requirement,
        origin,
    })
}

fn stmt_src(issuer: &Ed25519Keypair) -> ClaimSource {
    ClaimSource::AuthenticatedStatement {
        issuer: issuer.key_id(),
    }
}

fn assert_dual_fido2_grant(
    ga: &SignedMandate,
    issuer: &Ed25519Keypair,
    st_ga: &SignedMandate,
    id_src: ClaimSource,
    uv_src: ClaimSource,
) {
    let g_dual = attach_mandate_evidence(
        ga,
        authenticate_mandate_evidence(ga, |s| {
            let vf = verify_fido2_ed25519(s)?;
            let EvidenceStatus::ClaimedOnly { source: uvs } =
                vf.inspect(EvidenceRequirement::UserVerification).unwrap()
            else {
                panic!()
            };
            let aid = authenticate_issuer_statement(
                st_ga,
                &issuer.key_id(),
                vf.ast.from(),
                IssuerStatementPurpose::IdentityClaimed,
                &signing_payload(s),
                &s.signature_hex,
            )?;
            let c = AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: aid.subject,
                    source: ClaimSource::AuthenticatedStatement { issuer: aid.issuer },
                }),
                user_verification: Some(ClaimedProperty {
                    subject: vf.ast.from().clone(),
                    source: uvs,
                }),
                ..Default::default()
            };
            Ok((
                VerifiedMandate::legacy(vf.ast, vf.proof),
                Default::default(),
                c,
            ))
        })
        .unwrap(),
    )
    .unwrap();
    let gv = CheckedMandateEnvelopeView::new(
        &ga.canonical_words,
        EnvelopeProofView::from_proof(&g_dual.proof),
        &ga.signature_hex,
    )
    .unwrap();
    assert_eq!(check_mandate_binding(&gv, &g_dual), Ok(()));
    assert_statuses_m(
        &g_dual,
        &[
            (
                EvidenceRequirement::Identity,
                EvidenceStatus::ClaimedOnly { source: id_src },
            ),
            (
                EvidenceRequirement::UserVerification,
                EvidenceStatus::ClaimedOnly { source: uv_src },
            ),
        ],
    );
}

fn assert_dual_fido2_rev(
    ra: &SignedRevocation,
    issuer: &Ed25519Keypair,
    st_ra: &SignedMandate,
    id_src: ClaimSource,
    uv_src: ClaimSource,
) {
    let r_dual = attach_revocation_evidence(
        ra,
        authenticate_revocation_evidence(ra, |s| {
            let vf = verify_revocation_fido2_ed25519(s)?;
            let EvidenceStatus::ClaimedOnly { source: uvs } =
                vf.inspect(EvidenceRequirement::UserVerification).unwrap()
            else {
                panic!()
            };
            let aid = authenticate_issuer_statement(
                st_ra,
                &issuer.key_id(),
                vf.ast.by(),
                IssuerStatementPurpose::IdentityClaimed,
                &revocation_signing_payload(s),
                &s.signature_hex,
            )?;
            let c = AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: aid.subject,
                    source: ClaimSource::AuthenticatedStatement { issuer: aid.issuer },
                }),
                user_verification: Some(ClaimedProperty {
                    subject: vf.ast.by().clone(),
                    source: uvs,
                }),
                ..Default::default()
            };
            Ok((
                VerifiedRevocation::legacy(vf.ast, vf.proof),
                Default::default(),
                c,
            ))
        })
        .unwrap(),
    )
    .unwrap();
    let rv = CheckedRevocationEnvelopeView::new(
        &ra.canonical_words,
        EnvelopeProofView::from_proof(&r_dual.proof),
        &ra.signature_hex,
    )
    .unwrap();
    assert_eq!(check_revocation_binding(&rv, &r_dual), Ok(()));
    assert_statuses_r(
        &r_dual,
        &[
            (
                EvidenceRequirement::Identity,
                EvidenceStatus::ClaimedOnly { source: id_src },
            ),
            (
                EvidenceRequirement::UserVerification,
                EvidenceStatus::ClaimedOnly { source: uv_src },
            ),
        ],
    );
}

#[test]
fn hf107_requirement_matrix_wallet_and_qes_isolation() {
    let (alice, issuer) = (kp(0x11), kp(0x55));
    let mut attrs = BTreeMap::new();
    attrs.insert("device".into(), Scalar::Str("qscd-hw".into()));
    let g1 = sign_grant(&alice, ActorKind::Human, "Alice", attrs.clone(), "git.read");
    let g2 = sign_grant(&alice, ActorKind::Human, "Alice", attrs, "git.write");
    let g1_leg = verify_ed25519(&g1).unwrap();

    let st_id = sign_prop_stmt(
        &issuer,
        g1_leg.ast.from(),
        "id",
        "none",
        &signing_payload(&g1),
        &g1.signature_hex,
    );
    let wallet_tok = authenticate_mandate_evidence(&g1, |s| {
        let leg = verify_ed25519(s)?;
        let (_, subj) = verify_prop_stmt(
            &st_id,
            &issuer.key_id(),
            "id",
            "none",
            &signing_payload(s),
            &s.signature_hex,
        )?;
        Ok((
            leg,
            VerifiedProperties {
                identity: Some(subj),
                ..Default::default()
            },
            Default::default(),
        ))
    })
    .unwrap();
    assert_statuses_m(
        &attach_mandate_evidence(&g1, wallet_tok).unwrap(),
        &[(EvidenceRequirement::Identity, EvidenceStatus::Verified)],
    );

    let st_qes = sign_prop_stmt(
        &issuer,
        g1_leg.ast.from(),
        "sig",
        "qualified",
        &signing_payload(&g1),
        &g1.signature_hex,
    );
    let qes_fn = |s: &SignedMandate| {
        let leg = verify_ed25519(s)?;
        let (_, subj) = verify_prop_stmt(
            &st_qes,
            &issuer.key_id(),
            "sig",
            "qualified",
            &signing_payload(s),
            &s.signature_hex,
        )?;
        let sig = VerifiedSignature {
            subject: subj,
            level: SignatureLevel::Qualified,
        };
        Ok((
            leg,
            VerifiedProperties {
                human_signature: Some(sig),
                ..Default::default()
            },
            Default::default(),
        ))
    };
    let qes_g1 =
        attach_mandate_evidence(&g1, authenticate_mandate_evidence(&g1, qes_fn).unwrap()).unwrap();
    assert_statuses_m(
        &qes_g1,
        &[
            (
                EvidenceRequirement::HumanSignature,
                EvidenceStatus::Verified,
            ),
            (
                EvidenceRequirement::QualifiedHumanSignature,
                EvidenceStatus::Verified,
            ),
        ],
    );
    assert_eq!(
        authenticate_mandate_evidence(&g2, qes_fn).unwrap_err(),
        AnchorError::InvalidSignature("fixture issuer payload mismatch".into())
    );
}

#[test]
fn hf107_requirement_matrix_non_signature_does_not_satisfy_signature() {
    let alice = kp(0x11);
    let g1 = sign_grant(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        "git.read",
    );
    let subj = verify_ed25519(&g1).unwrap().ast.from().clone();
    let non_sig = VerifiedProperties {
        identity: Some(subj.clone()),
        user_presence: Some(subj.clone()),
        user_verification: Some(subj),
        ..Default::default()
    };
    assert_statuses_m(
        &seal_m(&g1, non_sig, Default::default()).unwrap(),
        &[
            (EvidenceRequirement::Identity, EvidenceStatus::Verified),
            (EvidenceRequirement::UserPresence, EvidenceStatus::Verified),
            (
                EvidenceRequirement::UserVerification,
                EvidenceStatus::Verified,
            ),
        ],
    );
}

#[test]
fn hf107_requirement_matrix_revocation_sig_authority() {
    let (alice, issuer) = (kp(0x11), kp(0x55));
    let g1 = sign_grant(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        "git.read",
    );
    let g1_v = verify_ed25519(&g1).unwrap();
    let r1 = sign_rev(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        g1_v.ast.mandate_id(),
        "r1",
    );
    let r2 = sign_rev(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        g1_v.ast.mandate_id(),
        "r2",
    );
    let r1_by = verify_revocation_ed25519(&r1).unwrap().ast.by().clone();
    let st_ord = sign_prop_stmt(
        &issuer,
        &r1_by,
        "sig",
        "ordinary",
        &revocation_signing_payload(&r1),
        &r1.signature_hex,
    );
    let st_qcl = sign_prop_stmt(
        &issuer,
        &r1_by,
        "sig",
        "qualified",
        &revocation_signing_payload(&r1),
        &r1.signature_hex,
    );
    let tok = authenticate_revocation_evidence(&r1, |s| {
        let (leg, pl, hex) = (
            verify_revocation_ed25519(s)?,
            revocation_signing_payload(s),
            &s.signature_hex,
        );
        let (_, so) = verify_prop_stmt(&st_ord, &issuer.key_id(), "sig", "ordinary", &pl, hex)?;
        let (ik, sq) = verify_prop_stmt(&st_qcl, &issuer.key_id(), "sig", "qualified", &pl, hex)?;
        let v = VerifiedProperties {
            human_signature: Some(VerifiedSignature {
                subject: so,
                level: SignatureLevel::Ordinary,
            }),
            ..Default::default()
        };
        let c = AuthenticatedClaims {
            human_signature: Some(ClaimedSignature {
                subject: sq,
                level: SignatureLevel::Qualified,
                source: ClaimSource::AuthenticatedStatement { issuer: ik },
            }),
            ..Default::default()
        };
        Ok((leg, v, c))
    })
    .unwrap();
    let ord_r1 = attach_revocation_evidence(&r1, tok).unwrap();
    assert_statuses_r(
        &ord_r1,
        &[
            (
                EvidenceRequirement::HumanSignature,
                EvidenceStatus::Verified,
            ),
            (
                EvidenceRequirement::QualifiedHumanSignature,
                EvidenceStatus::ClaimedOnly {
                    source: stmt_src(&issuer),
                },
            ),
        ],
    );
    assert_eq!(
        verify_prop_stmt(
            &st_qcl,
            &issuer.key_id(),
            "sig",
            "qualified",
            &revocation_signing_payload(&r2),
            &r2.signature_hex
        )
        .unwrap_err(),
        AnchorError::InvalidSignature("fixture issuer payload mismatch".into())
    );
}

#[test]
fn hf107_requirement_matrix_revocation_seal_authority() {
    let (alice, org, issuer) = (kp(0x11), kp(0x22), kp(0x55));
    let g1 = sign_grant(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        "git.read",
    );
    let g1_v = verify_ed25519(&g1).unwrap();
    let org_r = sign_rev(
        &org,
        ActorKind::Org,
        "Acme",
        BTreeMap::new(),
        g1_v.ast.mandate_id(),
        "seal",
    );
    let org_by = verify_revocation_ed25519(&org_r).unwrap().ast.by().clone();
    let st_seal = sign_prop_stmt(
        &issuer,
        &org_by,
        "seal",
        "none",
        &revocation_signing_payload(&org_r),
        &org_r.signature_hex,
    );
    let seal_tok = authenticate_revocation_evidence(&org_r, |s| {
        let leg = verify_revocation_ed25519(s)?;
        let (_, subj) = verify_prop_stmt(
            &st_seal,
            &issuer.key_id(),
            "seal",
            "none",
            &revocation_signing_payload(s),
            &s.signature_hex,
        )?;
        Ok((
            leg,
            VerifiedProperties {
                organizational_seal: Some(subj),
                ..Default::default()
            },
            Default::default(),
        ))
    })
    .unwrap();
    let sealed_r = attach_revocation_evidence(&org_r, seal_tok).unwrap();
    assert_statuses_r(
        &sealed_r,
        &[(
            EvidenceRequirement::OrganizationalSeal,
            EvidenceStatus::Verified,
        )],
    );
    let mut snap = RevocationSnapshot::new();
    snap.insert(sealed_r).unwrap();
    assert!(check_chain_revocations(&[g1_v], &snap, 1_795_543_200).is_ok());
}

#[test]
fn hf107_requirement_matrix_dual_claims_and_swapped_issuer_statements() {
    check_dual_claims(false);
}

#[test]
fn hf107_requirement_matrix_dual_claims_and_swapped_issuer_statements_revocation() {
    check_dual_claims(true);
}

fn check_dual_claims(revocation: bool) {
    let (fido, issuer) = (kp(0x41), kp(0x55));
    let (ga, gb) = (
        make_fido2_grant(&fido, 0x05, 1),
        make_fido2_grant(&fido, 0x05, 2),
    );
    let (ra, rb) = (
        make_fido2_rev(&fido, 0x05, 1),
        make_fido2_rev(&fido, 0x05, 2),
    );
    let (fg, fr) = (
        verify_fido2_ed25519(&ga).unwrap(),
        verify_revocation_fido2_ed25519(&ra).unwrap(),
    );
    let mk_g = |s: &SignedMandate| {
        sign_issuer_statement(
            &issuer,
            fg.ast.from(),
            IssuerStatementPurpose::IdentityClaimed,
            &signing_payload(s),
            &s.signature_hex,
            1_795_540_000,
            1_795_550_000,
        )
    };
    let mk_r = |s: &SignedRevocation| {
        sign_issuer_statement(
            &issuer,
            fr.ast.by(),
            IssuerStatementPurpose::IdentityClaimed,
            &revocation_signing_payload(s),
            &s.signature_hex,
            1_795_540_000,
            1_795_550_000,
        )
    };
    let (st_ga, st_gb, st_ra, st_rb) = (mk_g(&ga), mk_g(&gb), mk_r(&ra), mk_r(&rb));
    let (uv_src, id_src) = (
        ClaimSource::SignedAuthenticatorFlag {
            signer_key: fg.proof.signer_key.clone(),
            anchor_id: "fido-anchor".into(),
        },
        stmt_src(&issuer),
    );
    if revocation {
        assert_dual_fido2_rev(&ra, &issuer, &st_ra, id_src, uv_src);
        return;
    }
    assert_dual_fido2_grant(&ga, &issuer, &st_ga, id_src, uv_src);

    assert_swapped_issuer_statements(
        &issuer,
        fg.ast.from(),
        fr.ast.by(),
        (&ga, &gb),
        (&ra, &rb),
        (&st_ga, &st_gb, &st_ra, &st_rb),
    );
}

fn assert_swapped_issuer_statements(
    issuer: &Ed25519Keypair,
    subj_g: &ActorDecl,
    subj_r: &ActorDecl,
    grants: (&SignedMandate, &SignedMandate),
    revs: (&SignedRevocation, &SignedRevocation),
    stmts: (
        &SignedMandate,
        &SignedMandate,
        &SignedMandate,
        &SignedMandate,
    ),
) {
    let ((ga, gb), (ra, rb), (st_ga, st_gb, st_ra, st_rb)) = (grants, revs, stmts);
    let mut bad_st = st_ga.clone();
    let rep = if bad_st.signature_hex.starts_with("00") {
        "01"
    } else {
        "00"
    };
    bad_st.signature_hex.replace_range(0..2, rep);
    let chk = |st, subj, pl: Vec<u8>, hex: &str, exp: &str| {
        assert_eq!(
            authenticate_issuer_statement(
                st,
                &issuer.key_id(),
                subj,
                IssuerStatementPurpose::IdentityClaimed,
                &pl,
                hex
            )
            .unwrap_err(),
            AnchorError::InvalidSignature(exp.into())
        );
    };
    chk(
        &bad_st,
        subj_g,
        signing_payload(ga),
        &ga.signature_hex,
        "fixture issuer signature",
    );
    chk(
        st_ga,
        subj_g,
        signing_payload(gb),
        &gb.signature_hex,
        "fixture issuer assertion mismatch",
    );
    chk(
        st_gb,
        subj_g,
        signing_payload(ga),
        &ga.signature_hex,
        "fixture issuer assertion mismatch",
    );
    chk(
        st_ra,
        subj_r,
        revocation_signing_payload(rb),
        &rb.signature_hex,
        "fixture issuer assertion mismatch",
    );
    chk(
        st_rb,
        subj_r,
        revocation_signing_payload(ra),
        &ra.signature_hex,
        "fixture issuer assertion mismatch",
    );
}

#[test]
fn hf107_requirement_matrix_decoded_subject_and_property_mismatch() {
    let (alice, issuer) = (kp(0x11), kp(0x55));
    let g = sign_grant(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        "git.read",
    );
    let lg = verify_ed25519(&g).unwrap();
    let st_ord = sign_prop_stmt(
        &issuer,
        lg.ast.from(),
        "sig",
        "ordinary",
        &signing_payload(&g),
        &g.signature_hex,
    );
    assert_eq!(
        verify_prop_stmt(
            &st_ord,
            &issuer.key_id(),
            "sig",
            "qualified",
            &signing_payload(&g),
            &g.signature_hex
        )
        .unwrap_err(),
        AnchorError::InvalidSignature("fixture issuer property mismatch".into())
    );
    assert_eq!(
        verify_prop_stmt(
            &st_ord,
            &issuer.key_id(),
            "id",
            "none",
            &signing_payload(&g),
            &g.signature_hex
        )
        .unwrap_err(),
        AnchorError::InvalidSignature("fixture issuer property mismatch".into())
    );
}

#[test]
fn hf107_requirement_matrix_decoded_subject_mismatch() {
    let (alice, issuer) = (kp(0x11), kp(0x55));
    let g = sign_grant(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        "git.read",
    );
    let r = sign_rev(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        MandateId::sha256(b"m1"),
        "r1",
    );
    let wrong = actor(ActorKind::Human, "Alicia", alice.key_id(), BTreeMap::new());
    let st_wg = sign_prop_stmt(
        &issuer,
        &wrong,
        "id",
        "none",
        &signing_payload(&g),
        &g.signature_hex,
    );
    let st_wr = sign_prop_stmt(
        &issuer,
        &wrong,
        "id",
        "none",
        &revocation_signing_payload(&r),
        &r.signature_hex,
    );
    let exp = subj_err(EvidenceRequirement::Identity, EvidenceOrigin::Claimed);
    assert_eq!(
        authenticate_mandate_evidence(&g, |s| {
            let leg = verify_ed25519(s)?;
            let (iss, decoded) = verify_prop_stmt(
                &st_wg,
                &issuer.key_id(),
                "id",
                "none",
                &signing_payload(s),
                &s.signature_hex,
            )?;
            assert_eq!(decoded.name(), "Alicia");
            Ok((
                leg,
                Default::default(),
                AuthenticatedClaims {
                    identity: Some(ClaimedProperty {
                        subject: decoded,
                        source: ClaimSource::AuthenticatedStatement { issuer: iss },
                    }),
                    ..Default::default()
                },
            ))
        })
        .unwrap_err(),
        exp
    );
    assert_eq!(
        authenticate_revocation_evidence(&r, |s| {
            let leg = verify_revocation_ed25519(s)?;
            let (iss, decoded) = verify_prop_stmt(
                &st_wr,
                &issuer.key_id(),
                "id",
                "none",
                &revocation_signing_payload(s),
                &s.signature_hex,
            )?;
            assert_eq!(decoded.name(), "Alicia");
            Ok((
                leg,
                Default::default(),
                AuthenticatedClaims {
                    identity: Some(ClaimedProperty {
                        subject: decoded,
                        source: ClaimSource::AuthenticatedStatement { issuer: iss },
                    }),
                    ..Default::default()
                },
            ))
        })
        .unwrap_err(),
        exp
    );
}

#[test]
fn hf107_requirement_matrix_qes_label_still_refused_on_ed25519() {
    let alice = kp(0x11);
    let mut qes_label = sign_grant(
        &alice,
        ActorKind::Human,
        "Alice",
        BTreeMap::new(),
        "git.read",
    );
    qes_label.assurance = "qualified_qes".into();
    qes_label.signature_hex =
        encode_lower_hex(&alice.sign_payload(&signing_payload(&qes_label)).unwrap());
    assert_eq!(
        verify_ed25519(&qes_label).unwrap_err(),
        AnchorError::UnsupportedAssurance {
            expected: AssuranceLevel::LocalKey,
            actual: AssuranceLevel::QualifiedQes
        }
    );
}

#[test]
fn hf107_subject_components_human_and_org_peers() {
    let (h_kp, o_kp, alt_kp) = (kp(0x11), kp(0x22), kp(0x33));
    let mut attrs = BTreeMap::new();
    attrs.insert("tier".into(), Scalar::Str("gold".into()));
    let hg = sign_grant(&h_kp, ActorKind::Human, "Alice", attrs.clone(), "git.read");
    let hr = sign_rev(
        &h_kp,
        ActorKind::Human,
        "Alice",
        attrs.clone(),
        MandateId::sha256(b"m"),
        "r",
    );
    let og = sign_grant(&o_kp, ActorKind::Org, "Acme", attrs.clone(), "git.read");
    let or = sign_rev(
        &o_kp,
        ActorKind::Org,
        "Acme",
        attrs.clone(),
        MandateId::sha256(b"m"),
        "r",
    );
    let h_good = verify_ed25519(&hg).unwrap().ast.from().clone();
    let o_good = verify_ed25519(&og).unwrap().ast.from().clone();

    let h_ok = VerifiedProperties {
        identity: Some(h_good.clone()),
        human_signature: Some(VerifiedSignature {
            subject: h_good.clone(),
            level: SignatureLevel::Ordinary,
        }),
        ..Default::default()
    };
    assert_statuses_m(
        &seal_m(&hg, h_ok.clone(), Default::default()).unwrap(),
        &[
            (EvidenceRequirement::Identity, EvidenceStatus::Verified),
            (
                EvidenceRequirement::HumanSignature,
                EvidenceStatus::Verified,
            ),
        ],
    );
    assert_statuses_r(
        &seal_r(&hr, h_ok, Default::default()).unwrap(),
        &[
            (EvidenceRequirement::Identity, EvidenceStatus::Verified),
            (
                EvidenceRequirement::HumanSignature,
                EvidenceStatus::Verified,
            ),
        ],
    );
    let o_ok = VerifiedProperties {
        identity: Some(o_good.clone()),
        organizational_seal: Some(o_good.clone()),
        ..Default::default()
    };
    assert_statuses_m(
        &seal_m(&og, o_ok.clone(), Default::default()).unwrap(),
        &[
            (EvidenceRequirement::Identity, EvidenceStatus::Verified),
            (
                EvidenceRequirement::OrganizationalSeal,
                EvidenceStatus::Verified,
            ),
        ],
    );
    assert_statuses_r(
        &seal_r(&or, o_ok, Default::default()).unwrap(),
        &[
            (EvidenceRequirement::Identity, EvidenceStatus::Verified),
            (
                EvidenceRequirement::OrganizationalSeal,
                EvidenceStatus::Verified,
            ),
        ],
    );

    assert_human_subject_field_variants(
        &hg,
        &hr,
        &h_good,
        &h_kp.key_id(),
        &alt_kp.key_id(),
        &attrs,
    );
}

#[test]
fn hf107_subject_components_org_peer_mismatch() {
    let o_kp = kp(0x22);
    let mut attrs = BTreeMap::new();
    attrs.insert("tier".into(), Scalar::Str("gold".into()));
    let og = sign_grant(&o_kp, ActorKind::Org, "Acme", attrs.clone(), "git.read");
    let or = sign_rev(
        &o_kp,
        ActorKind::Org,
        "Acme",
        attrs.clone(),
        MandateId::sha256(b"m"),
        "r",
    );
    let o_good = verify_ed25519(&og).unwrap().ast.from().clone();
    let o_bad = actor(ActorKind::Org, "Other", o_kp.key_id(), attrs.clone());
    let vo1 = VerifiedProperties {
        identity: Some(o_bad.clone()),
        organizational_seal: Some(o_good.clone()),
        ..Default::default()
    };
    let vo2 = VerifiedProperties {
        identity: Some(o_good),
        organizational_seal: Some(o_bad),
        ..Default::default()
    };
    assert_eq!(
        seal_m(&og, vo1.clone(), Default::default()).unwrap_err(),
        subj_err(EvidenceRequirement::Identity, EvidenceOrigin::Verified)
    );
    assert_eq!(
        seal_r(&or, vo1, Default::default()).unwrap_err(),
        subj_err(EvidenceRequirement::Identity, EvidenceOrigin::Verified)
    );
    assert_eq!(
        seal_m(&og, vo2.clone(), Default::default()).unwrap_err(),
        subj_err(
            EvidenceRequirement::OrganizationalSeal,
            EvidenceOrigin::Verified
        )
    );
    assert_eq!(
        seal_r(&or, vo2, Default::default()).unwrap_err(),
        subj_err(
            EvidenceRequirement::OrganizationalSeal,
            EvidenceOrigin::Verified
        )
    );
}

fn assert_human_subject_field_variants(
    hg: &SignedMandate,
    hr: &SignedRevocation,
    h_good: &ActorDecl,
    good_k: &KeyId,
    alt_k: &KeyId,
    attrs: &BTreeMap<String, Scalar>,
) {
    let src = stmt_src(&kp(0x55));
    let mut diff_a = BTreeMap::new();
    diff_a.insert("tier".into(), Scalar::Str("silver".into()));
    for bad in [
        actor(ActorKind::Human, "Bob", good_k.clone(), attrs.clone()),
        actor(ActorKind::Org, "Alice", good_k.clone(), attrs.clone()),
        actor(ActorKind::Human, "Alice", alt_k.clone(), attrs.clone()),
        actor(ActorKind::Human, "Alice", good_k.clone(), diff_a),
    ] {
        let v1 = VerifiedProperties {
            identity: Some(bad.clone()),
            human_signature: Some(VerifiedSignature {
                subject: h_good.clone(),
                level: SignatureLevel::Ordinary,
            }),
            ..Default::default()
        };
        let v2 = VerifiedProperties {
            identity: Some(h_good.clone()),
            human_signature: Some(VerifiedSignature {
                subject: bad.clone(),
                level: SignatureLevel::Ordinary,
            }),
            ..Default::default()
        };
        let v3 = VerifiedProperties {
            identity: Some(h_good.clone()),
            ..Default::default()
        };
        let c3 = AuthenticatedClaims {
            identity: Some(ClaimedProperty {
                subject: bad,
                source: src.clone(),
            }),
            ..Default::default()
        };
        let e1 = AnchorError::EvidenceBinding(EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::Identity,
            origin: EvidenceOrigin::Verified,
        });
        let e2 = AnchorError::EvidenceBinding(EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::HumanSignature,
            origin: EvidenceOrigin::Verified,
        });
        let e3 = AnchorError::EvidenceBinding(EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::Identity,
            origin: EvidenceOrigin::Claimed,
        });
        assert_eq!(seal_m(hg, v1.clone(), Default::default()).unwrap_err(), e1);
        assert_eq!(seal_r(hr, v1, Default::default()).unwrap_err(), e1);
        assert_eq!(seal_m(hg, v2.clone(), Default::default()).unwrap_err(), e2);
        assert_eq!(seal_r(hr, v2, Default::default()).unwrap_err(), e2);
        assert_eq!(seal_m(hg, v3.clone(), c3.clone()).unwrap_err(), e3);
        assert_eq!(seal_r(hr, v3, c3).unwrap_err(), e3);
    }
}

#[test]
fn hf107_subject_components_sig_seal_union_32_cases() {
    let src = stmt_src(&kp(0x55));
    let union = AnchorError::EvidenceBinding(EvidenceBindingError::SignatureAndSeal);
    for (idx, kind) in [
        ActorKind::Human,
        ActorKind::Org,
        ActorKind::Agent,
        ActorKind::Service,
    ]
    .into_iter()
    .enumerate()
    {
        let signer = kp(0x11 + u8::try_from(idx).unwrap());
        let g = sign_grant(&signer, kind, "Actor", BTreeMap::new(), "git.read");
        let r = sign_rev(
            &signer,
            kind,
            "Actor",
            BTreeMap::new(),
            MandateId::sha256(b"m"),
            "r",
        );
        let subj = verify_ed25519(&g).unwrap().ast.from().clone();
        let wrong = actor(kind, "Wrong", signer.key_id(), BTreeMap::new());
        for (level, sreq) in [
            (
                SignatureLevel::Ordinary,
                EvidenceRequirement::HumanSignature,
            ),
            (
                SignatureLevel::Qualified,
                EvidenceRequirement::QualifiedHumanSignature,
            ),
        ] {
            let v1 = VerifiedProperties {
                human_signature: Some(VerifiedSignature {
                    subject: subj.clone(),
                    level,
                }),
                ..Default::default()
            };
            let c1 = AuthenticatedClaims {
                organizational_seal: Some(ClaimedProperty {
                    subject: subj.clone(),
                    source: src.clone(),
                }),
                ..Default::default()
            };
            assert_eq!(seal_m(&g, v1.clone(), c1.clone()).unwrap_err(), union);
            assert_eq!(seal_r(&r, v1, c1.clone()).unwrap_err(), union);
            let v1b = VerifiedProperties {
                human_signature: Some(VerifiedSignature {
                    subject: wrong.clone(),
                    level,
                }),
                ..Default::default()
            };
            assert_eq!(
                seal_m(&g, v1b, c1).unwrap_err(),
                subj_err(sreq, EvidenceOrigin::Verified)
            );

            let v2 = VerifiedProperties {
                organizational_seal: Some(subj.clone()),
                ..Default::default()
            };
            let c2 = AuthenticatedClaims {
                human_signature: Some(ClaimedSignature {
                    subject: subj.clone(),
                    level,
                    source: src.clone(),
                }),
                ..Default::default()
            };
            assert_eq!(seal_m(&g, v2.clone(), c2.clone()).unwrap_err(), union);
            assert_eq!(seal_r(&r, v2, c2.clone()).unwrap_err(), union);
            let v2b = VerifiedProperties {
                organizational_seal: Some(wrong.clone()),
                ..Default::default()
            };
            assert_eq!(
                seal_m(&g, v2b, c2).unwrap_err(),
                subj_err(
                    EvidenceRequirement::OrganizationalSeal,
                    EvidenceOrigin::Verified
                )
            );
        }
    }
}

#[test]
fn hf107_subject_components_wrong_kind_and_origin_precedence() {
    let src = stmt_src(&kp(0x55));
    for (idx, kind) in [
        ActorKind::Human,
        ActorKind::Org,
        ActorKind::Agent,
        ActorKind::Service,
    ]
    .into_iter()
    .enumerate()
    {
        let signer = kp(0x11 + u8::try_from(idx).unwrap());
        let g = sign_grant(&signer, kind, "Actor", BTreeMap::new(), "git.read");
        let r = sign_rev(
            &signer,
            kind,
            "Actor",
            BTreeMap::new(),
            MandateId::sha256(b"m"),
            "r",
        );
        let subj = verify_ed25519(&g).unwrap().ast.from().clone();
        if kind != ActorKind::Human {
            for (lvl, req) in [
                (
                    SignatureLevel::Ordinary,
                    EvidenceRequirement::HumanSignature,
                ),
                (
                    SignatureLevel::Qualified,
                    EvidenceRequirement::QualifiedHumanSignature,
                ),
            ] {
                let v = VerifiedProperties {
                    human_signature: Some(VerifiedSignature {
                        subject: subj.clone(),
                        level: lvl,
                    }),
                    ..Default::default()
                };
                let c = AuthenticatedClaims {
                    human_signature: Some(ClaimedSignature {
                        subject: subj.clone(),
                        level: lvl,
                        source: src.clone(),
                    }),
                    ..Default::default()
                };
                let ev = AnchorError::EvidenceBinding(EvidenceBindingError::WrongActorKind {
                    requirement: req,
                    origin: EvidenceOrigin::Verified,
                    actual: kind,
                });
                let ec = AnchorError::EvidenceBinding(EvidenceBindingError::WrongActorKind {
                    requirement: req,
                    origin: EvidenceOrigin::Claimed,
                    actual: kind,
                });
                assert_eq!(seal_m(&g, v.clone(), Default::default()).unwrap_err(), ev);
                assert_eq!(seal_r(&r, v, Default::default()).unwrap_err(), ev);
                assert_eq!(seal_m(&g, Default::default(), c.clone()).unwrap_err(), ec);
                assert_eq!(seal_r(&r, Default::default(), c).unwrap_err(), ec);
            }
        }
        if kind != ActorKind::Org {
            let v = VerifiedProperties {
                organizational_seal: Some(subj.clone()),
                ..Default::default()
            };
            let c = AuthenticatedClaims {
                organizational_seal: Some(ClaimedProperty {
                    subject: subj,
                    source: src.clone(),
                }),
                ..Default::default()
            };
            let ev = AnchorError::EvidenceBinding(EvidenceBindingError::WrongActorKind {
                requirement: EvidenceRequirement::OrganizationalSeal,
                origin: EvidenceOrigin::Verified,
                actual: kind,
            });
            let ec = AnchorError::EvidenceBinding(EvidenceBindingError::WrongActorKind {
                requirement: EvidenceRequirement::OrganizationalSeal,
                origin: EvidenceOrigin::Claimed,
                actual: kind,
            });
            assert_eq!(seal_m(&g, v.clone(), Default::default()).unwrap_err(), ev);
            assert_eq!(seal_r(&r, v, Default::default()).unwrap_err(), ev);
            assert_eq!(seal_m(&g, Default::default(), c.clone()).unwrap_err(), ec);
            assert_eq!(seal_r(&r, Default::default(), c).unwrap_err(), ec);
        }
    }
}

#[test]
fn hf107_subject_components_org_competing_and_agent_service() {
    let src = stmt_src(&kp(0x55));
    let org_kp = kp(0x22);
    let og = sign_grant(&org_kp, ActorKind::Org, "Acme", BTreeMap::new(), "git.read");
    let or = sign_rev(
        &org_kp,
        ActorKind::Org,
        "Acme",
        BTreeMap::new(),
        MandateId::sha256(b"m"),
        "r",
    );
    let oa = verify_ed25519(&og).unwrap().ast.from().clone();
    for (vl, cl, vr, cr) in [
        (
            SignatureLevel::Ordinary,
            SignatureLevel::Qualified,
            EvidenceRequirement::HumanSignature,
            EvidenceRequirement::QualifiedHumanSignature,
        ),
        (
            SignatureLevel::Qualified,
            SignatureLevel::Ordinary,
            EvidenceRequirement::QualifiedHumanSignature,
            EvidenceRequirement::HumanSignature,
        ),
    ] {
        let v = VerifiedProperties {
            human_signature: Some(VerifiedSignature {
                subject: oa.clone(),
                level: vl,
            }),
            ..Default::default()
        };
        let c = AuthenticatedClaims {
            human_signature: Some(ClaimedSignature {
                subject: oa.clone(),
                level: cl,
                source: src.clone(),
            }),
            ..Default::default()
        };
        let ev = AnchorError::EvidenceBinding(EvidenceBindingError::WrongActorKind {
            requirement: vr,
            origin: EvidenceOrigin::Verified,
            actual: ActorKind::Org,
        });
        let ec = AnchorError::EvidenceBinding(EvidenceBindingError::WrongActorKind {
            requirement: cr,
            origin: EvidenceOrigin::Claimed,
            actual: ActorKind::Org,
        });
        assert_eq!(seal_m(&og, v.clone(), c.clone()).unwrap_err(), ev);
        assert_eq!(seal_r(&or, v, c.clone()).unwrap_err(), ev);
        assert_eq!(seal_m(&og, Default::default(), c.clone()).unwrap_err(), ec);
        assert_eq!(seal_r(&or, Default::default(), c).unwrap_err(), ec);
    }
    for (seed, kind) in [(0x31, ActorKind::Agent), (0x32, ActorKind::Service)] {
        let skp = kp(seed);
        let g = sign_grant(&skp, kind, "Principal", BTreeMap::new(), "git.read");
        let r = sign_rev(
            &skp,
            kind,
            "Principal",
            BTreeMap::new(),
            MandateId::sha256(b"m"),
            "r",
        );
        let a = verify_ed25519(&g).unwrap().ast.from().clone();
        for (id, up, uv) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (true, true, true),
        ] {
            let v = VerifiedProperties {
                identity: id.then(|| a.clone()),
                user_presence: up.then(|| a.clone()),
                user_verification: uv.then(|| a.clone()),
                ..Default::default()
            };
            let mut exp = Vec::new();
            if id {
                exp.push((EvidenceRequirement::Identity, EvidenceStatus::Verified));
            }
            if up {
                exp.push((EvidenceRequirement::UserPresence, EvidenceStatus::Verified));
            }
            if uv {
                exp.push((
                    EvidenceRequirement::UserVerification,
                    EvidenceStatus::Verified,
                ));
            }
            assert_statuses_m(&seal_m(&g, v.clone(), Default::default()).unwrap(), &exp);
            assert_statuses_r(&seal_r(&r, v, Default::default()).unwrap(), &exp);
        }
    }
}

struct ScriptedAnchor(VerifiedProperties, AuthenticatedClaims);
impl AnchorVerifier for ScriptedAnchor {
    fn verify(&self, s: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        seal_m(s, self.0.clone(), self.1.clone())
    }
    fn verify_revocation(&self, s: &SignedRevocation) -> Result<VerifiedRevocation, AnchorError> {
        seal_r(s, self.0.clone(), self.1.clone())
    }
}

fn hf107_registry_order_run(
    hg: &SignedMandate,
    hr: &SignedRevocation,
    v: VerifiedProperties,
    c: AuthenticatedClaims,
    exp: Result<(), EvidenceBindingError>,
) {
    let mut reg = AnchorRegistry::new();
    reg.register("ed25519", ScriptedAnchor(v, c));
    match exp {
        Ok(()) => {
            assert!(reg.verify(hg).unwrap().has_evidence_attachment());
            assert!(reg.verify_revocation(hr).unwrap().has_evidence_attachment());
        }
        Err(e) => {
            assert_eq!(
                reg.verify(hg).unwrap_err(),
                AnchorError::EvidenceBinding(e.clone())
            );
            assert_eq!(
                reg.verify_revocation(hr).unwrap_err(),
                AnchorError::EvidenceBinding(e)
            );
        }
    }
}

#[test]
fn hf107_subject_components_registry_qualified_order() {
    let src = stmt_src(&kp(0x55));
    let h_kp = kp(0x11);
    let (hg, hr) = (
        sign_grant(
            &h_kp,
            ActorKind::Human,
            "Alice",
            BTreeMap::new(),
            "git.read",
        ),
        sign_rev(
            &h_kp,
            ActorKind::Human,
            "Alice",
            BTreeMap::new(),
            MandateId::sha256(b"m"),
            "r",
        ),
    );
    let ha = verify_ed25519(&hg).unwrap().ast.from().clone();
    let bad = actor(ActorKind::Human, "Wrong", h_kp.key_id(), BTreeMap::new());

    let mk_v = |id, q| VerifiedProperties {
        identity: Some(id),
        human_signature: Some(VerifiedSignature {
            subject: q,
            level: SignatureLevel::Qualified,
        }),
        ..Default::default()
    };
    let mk_c = |id, q| AuthenticatedClaims {
        identity: Some(ClaimedProperty {
            subject: id,
            source: src.clone(),
        }),
        human_signature: Some(ClaimedSignature {
            subject: q,
            level: SignatureLevel::Qualified,
            source: src.clone(),
        }),
        ..Default::default()
    };
    hf107_registry_order_run(
        &hg,
        &hr,
        mk_v(bad.clone(), bad.clone()),
        Default::default(),
        Err(EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::Identity,
            origin: EvidenceOrigin::Verified,
        }),
    );
    hf107_registry_order_run(
        &hg,
        &hr,
        mk_v(ha.clone(), bad.clone()),
        Default::default(),
        Err(EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::QualifiedHumanSignature,
            origin: EvidenceOrigin::Verified,
        }),
    );
    hf107_registry_order_run(
        &hg,
        &hr,
        mk_v(ha.clone(), ha.clone()),
        Default::default(),
        Ok(()),
    );
    hf107_registry_order_run(
        &hg,
        &hr,
        Default::default(),
        mk_c(bad.clone(), bad.clone()),
        Err(EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::Identity,
            origin: EvidenceOrigin::Claimed,
        }),
    );
    hf107_registry_order_run(
        &hg,
        &hr,
        Default::default(),
        mk_c(ha.clone(), bad),
        Err(EvidenceBindingError::InconsistentSubject {
            requirement: EvidenceRequirement::QualifiedHumanSignature,
            origin: EvidenceOrigin::Claimed,
        }),
    );
    hf107_registry_order_run(&hg, &hr, Default::default(), mk_c(ha.clone(), ha), Ok(()));
}
