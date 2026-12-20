//! T020 (`hf107_assertion_binding*`), T021 (`hf107_attachment_postconditions*`),
//! and T022 (`hf107_concurrent_results*`, `hf107_bulk_and_snapshot*`) proof suites.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use handfest_anchors::{
    attach_mandate_evidence, attach_revocation_evidence, authenticate_mandate_evidence,
    authenticate_revocation_evidence, format_fido2_ed25519_key_id, revocation_signing_payload,
    signing_payload, verify_chain_with, verify_ed25519, verify_fido2_ed25519,
    verify_revocation_ed25519, verify_revocation_fido2_ed25519,
    verify_revocation_verifier_postconditions, verify_revocation_with, verify_revocations_with,
    verify_verifier_postconditions, AnchorError, AnchorRegistry, AnchorVerifier, Ed25519Keypair,
    MandateSigner, SignedMandate, SignedRevocation, DEFAULT_FIDO2_RP_ID,
};
use handfest_core::ast::{
    encode_lower_hex, ActionPat, ActorDecl, HandfestAstBuilder, KeyId, MandateId, ResourceSel,
};
use handfest_core::cnl::render_canonical;
use handfest_core::envelope::SignatureHexError;
use handfest_core::gate::ProofShapeError;

const MIN_TIMESTAMP_EPOCH_SECS: i64 = -62_167_219_200;
const MAX_TIMESTAMP_EPOCH_SECS: i64 = 253_402_300_799;
use handfest_core::evidence::{
    check_mandate_binding, check_revocation_binding, AuthenticatedClaims,
    CheckedMandateEnvelopeView, CheckedRevocationEnvelopeView, ClaimSource, ClaimedProperty,
    EnvelopeProofView, EvidenceBindingError, EvidenceDecision, EvidenceRequirement, EvidenceStatus,
    VerifiedProperties,
};
use handfest_core::gate::{VerifiedAnchorProof, VerifiedMandate, VerifiedRevocation};
use handfest_core::revocation::{
    render_canonical_revocation, RevocationAst, RevocationSnapshot, RevocationTarget,
};
use handfest_core::{ActorKind, AssuranceLevel};

use crate::shared_fixtures::{
    authenticate_issuer_statement, build_fido2_assertion_hex, sign_issuer_statement,
    IssuerStatementPurpose,
};

fn kp(seed: u8) -> Ed25519Keypair {
    Ed25519Keypair::from_secret_bytes([seed; 32])
}

fn actor(kind: ActorKind, name: &str, key: KeyId) -> ActorDecl {
    ActorDecl::new(kind, name, key, BTreeMap::new()).unwrap()
}

fn flip_first_byte_hex(hex: &str) -> String {
    let mut out = hex.to_string();
    let rep = if out.starts_with("00") { "01" } else { "00" };
    out.replace_range(0..2, rep);
    out
}

fn make_fido2_grant_full(
    fido: &Ed25519Keypair,
    parent: Option<MandateId>,
    from_name: &str,
    to: (ActorKind, &str, KeyId),
    max_hops: u32,
    flags: u8,
    counter: u32,
) -> SignedMandate {
    let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let ast = HandfestAstBuilder {
        parent,
        from: actor(ActorKind::Human, from_name, key.clone()),
        to: actor(to.0, to.1, to.2),
        max_hops,
        allow: vec![ActionPat::parse("git.read").unwrap()],
        on: vec![ResourceSel::new("repo", "org/app").unwrap()],
        where_clauses: vec![],
        limits: vec![],
    }
    .build()
    .unwrap();
    let mut g = SignedMandate {
        canonical_words: render_canonical(&ast),
        anchor_id: "fido-anchor".into(),
        assurance: "passkey".into(),
        actor_kind: "human".into(),
        signer_key: key.to_string(),
        valid_from: 1_795_540_000,
        valid_until: 1_795_550_000,
        signature_hex: String::new(),
    };
    g.signature_hex = build_fido2_assertion_hex(
        fido,
        DEFAULT_FIDO2_RP_ID,
        flags,
        counter,
        &signing_payload(&g),
    );
    g
}

fn make_fido2_grant(
    fido: &Ed25519Keypair,
    parent: Option<MandateId>,
    to_name: &str,
    to_key: KeyId,
    max_hops: u32,
    flags: u8,
    counter: u32,
) -> SignedMandate {
    make_fido2_grant_full(
        fido,
        parent,
        "Alice",
        (ActorKind::Agent, to_name, to_key),
        max_hops,
        flags,
        counter,
    )
}

fn make_fido2_rev(
    fido: &Ed25519Keypair,
    target: MandateId,
    reason: &str,
    flags: u8,
    counter: u32,
) -> SignedRevocation {
    let key = format_fido2_ed25519_key_id(&fido.public_key_bytes()).unwrap();
    let ast = RevocationAst::new(
        actor(ActorKind::Human, "Alice", key.clone()),
        RevocationTarget::Mandate(target),
        1_795_541_000,
        Some(reason.into()),
    )
    .unwrap();
    let mut r = SignedRevocation {
        canonical_words: render_canonical_revocation(&ast),
        anchor_id: "fido-anchor".into(),
        assurance: "passkey".into(),
        actor_kind: "human".into(),
        signer_key: key.to_string(),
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

fn make_custom_pair(
    signer: &Ed25519Keypair,
) -> (
    SignedMandate,
    SignedMandate,
    SignedRevocation,
    SignedRevocation,
) {
    let key = KeyId::new("hf107custom", encode_lower_hex(&signer.public_key_bytes())).unwrap();
    let g_ast = HandfestAstBuilder {
        parent: None,
        from: actor(ActorKind::Human, "Alice", key.clone()),
        to: actor(ActorKind::Agent, "Bot", kp(0x99).key_id()),
        max_hops: 0,
        allow: vec![ActionPat::parse("git.read").unwrap()],
        on: vec![ResourceSel::new("repo", "org/app").unwrap()],
        where_clauses: vec![],
        limits: vec![],
    }
    .build()
    .unwrap();
    let r_ast = RevocationAst::new(
        actor(ActorKind::Human, "Alice", key.clone()),
        RevocationTarget::Mandate(g_ast.mandate_id()),
        1_795_541_000,
        Some("custom-rev".into()),
    )
    .unwrap();
    let mk_g = |tag: u8| {
        let mut g = SignedMandate {
            canonical_words: render_canonical(&g_ast),
            anchor_id: "custom-anchor".into(),
            assurance: "local_key".into(),
            actor_kind: "human".into(),
            signer_key: key.to_string(),
            valid_from: 1_795_540_000,
            valid_until: 1_795_550_000,
            signature_hex: String::new(),
        };
        let mut pl = signing_payload(&g);
        pl.push(tag);
        let mut bytes = vec![tag];
        bytes.extend_from_slice(&signer.sign_payload(&pl).unwrap());
        g.signature_hex = encode_lower_hex(&bytes);
        g
    };
    let mk_r = |tag: u8| {
        let mut r = SignedRevocation {
            canonical_words: render_canonical_revocation(&r_ast),
            anchor_id: "custom-anchor".into(),
            assurance: "local_key".into(),
            actor_kind: "human".into(),
            signer_key: key.to_string(),
            valid_from: 1_795_540_000,
            valid_until: 1_795_550_000,
            signature_hex: String::new(),
        };
        let mut pl = revocation_signing_payload(&r);
        pl.push(tag);
        let mut bytes = vec![tag];
        bytes.extend_from_slice(&signer.sign_payload(&pl).unwrap());
        r.signature_hex = encode_lower_hex(&bytes);
        r
    };
    (mk_g(1), mk_g(2), mk_r(1), mk_r(2))
}

fn verify_custom_raw(
    signer: &Ed25519Keypair,
    payload: &[u8],
    sig_hex: &str,
) -> Result<(), AnchorError> {
    if sig_hex.len() != 130
        || !sig_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(AnchorError::InvalidSignature("custom hex".into()));
    }
    let bytes: Vec<u8> = (0..65)
        .map(|i| u8::from_str_radix(&sig_hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let tag = bytes[0];
    let mut pl = payload.to_vec();
    pl.push(tag);
    // Reuse Ed25519 strict verification via a temporary envelope signed over `pl` using the same keypair.
    let expected = signer.sign_payload(&pl).unwrap();
    if bytes[1..] != expected[..] {
        return Err(AnchorError::InvalidSignature(
            "custom signature mismatch".into(),
        ));
    }
    Ok(())
}

fn verify_custom_grant(
    signer: &Ed25519Keypair,
    signed: &SignedMandate,
    verified_id: bool,
    issuer: &Ed25519Keypair,
) -> Result<VerifiedMandate, AnchorError> {
    let tok = authenticate_mandate_evidence(signed, |s| {
        verify_custom_raw(signer, &signing_payload(s), &s.signature_hex)?;
        let ast = handfest_core::cnl::parse_canonical(&s.canonical_words)
            .map_err(AnchorError::NonCanonicalMandate)?;
        let proof = VerifiedAnchorProof {
            anchor_id: s.anchor_id.clone(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: KeyId::parse(&s.signer_key).unwrap(),
            actor_kind: ActorKind::Human,
            valid_from: s.valid_from,
            valid_until: s.valid_until,
        };
        let subj = ast.from().clone();
        let leg = VerifiedMandate::legacy(ast, proof);
        if verified_id {
            Ok((
                leg,
                VerifiedProperties {
                    identity: Some(subj),
                    ..Default::default()
                },
                Default::default(),
            ))
        } else {
            let c = AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: subj,
                    source: ClaimSource::AuthenticatedStatement {
                        issuer: issuer.key_id(),
                    },
                }),
                ..Default::default()
            };
            Ok((leg, Default::default(), c))
        }
    })?;
    attach_mandate_evidence(signed, tok)
}

fn verify_custom_rev(
    signer: &Ed25519Keypair,
    signed: &SignedRevocation,
    verified_id: bool,
    issuer: &Ed25519Keypair,
) -> Result<VerifiedRevocation, AnchorError> {
    let tok = authenticate_revocation_evidence(signed, |s| {
        verify_custom_raw(signer, &revocation_signing_payload(s), &s.signature_hex)?;
        let ast = handfest_core::revocation::parse_canonical_revocation(&s.canonical_words)
            .map_err(AnchorError::NonCanonicalRevocation)?;
        let proof = VerifiedAnchorProof {
            anchor_id: s.anchor_id.clone(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: KeyId::parse(&s.signer_key).unwrap(),
            actor_kind: ActorKind::Human,
            valid_from: s.valid_from,
            valid_until: s.valid_until,
        };
        let subj = ast.by().clone();
        let leg = VerifiedRevocation::legacy(ast, proof);
        if verified_id {
            Ok((
                leg,
                VerifiedProperties {
                    identity: Some(subj),
                    ..Default::default()
                },
                Default::default(),
            ))
        } else {
            let c = AuthenticatedClaims {
                identity: Some(ClaimedProperty {
                    subject: subj,
                    source: ClaimSource::AuthenticatedStatement {
                        issuer: issuer.key_id(),
                    },
                }),
                ..Default::default()
            };
            Ok((leg, Default::default(), c))
        }
    })?;
    attach_revocation_evidence(signed, tok)
}

struct SwappingCustomVerifier {
    signer: Ed25519Keypair,
    issuer: Ed25519Keypair,
    verified_id: bool,
    stale_grant: Option<(String, VerifiedMandate)>,
    stale_rev: Option<(String, VerifiedRevocation)>,
    calls: Arc<AtomicUsize>,
}

impl AnchorVerifier for SwappingCustomVerifier {
    fn verify(&self, signed: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let actual = verify_custom_grant(&self.signer, signed, self.verified_id, &self.issuer)?;
        if let Some((trigger_hex, stale)) = &self.stale_grant {
            if &signed.signature_hex == trigger_hex {
                return Ok(stale.clone());
            }
        }
        Ok(actual)
    }

    fn verify_revocation(
        &self,
        signed: &SignedRevocation,
    ) -> Result<VerifiedRevocation, AnchorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let actual = verify_custom_rev(&self.signer, signed, self.verified_id, &self.issuer)?;
        if let Some((trigger_hex, stale)) = &self.stale_rev {
            if &signed.signature_hex == trigger_hex {
                return Ok(stale.clone());
            }
        }
        Ok(actual)
    }
}

fn check_m_binding(s: &SignedMandate, vm: &VerifiedMandate) -> Result<(), EvidenceBindingError> {
    let key = KeyId::parse(&s.signer_key).unwrap();
    let view = CheckedMandateEnvelopeView::new(
        &s.canonical_words,
        EnvelopeProofView {
            anchor_id: &s.anchor_id,
            assurance: handfest_core::envelope::parse_assurance(&s.assurance).unwrap(),
            actor_kind: handfest_core::envelope::parse_actor_kind(&s.actor_kind).unwrap(),
            signer_key: &key,
            valid_from: s.valid_from,
            valid_until: s.valid_until,
        },
        &s.signature_hex,
    )?;
    check_mandate_binding(&view, vm)
}

fn check_r_binding(
    s: &SignedRevocation,
    vr: &VerifiedRevocation,
) -> Result<(), EvidenceBindingError> {
    let key = KeyId::parse(&s.signer_key).unwrap();
    let view = CheckedRevocationEnvelopeView::new(
        &s.canonical_words,
        EnvelopeProofView {
            anchor_id: &s.anchor_id,
            assurance: handfest_core::envelope::parse_assurance(&s.assurance).unwrap(),
            actor_kind: handfest_core::envelope::parse_actor_kind(&s.actor_kind).unwrap(),
            signer_key: &key,
            valid_from: s.valid_from,
            valid_until: s.valid_until,
        },
        &s.signature_hex,
    )?;
    check_revocation_binding(&view, vr)
}

#[test]
fn hf107_assertion_binding_fido2_and_unregistered_custom() {
    let (fido, custom, issuer) = (kp(0x41), kp(0x42), kp(0x55));
    let ga = make_fido2_grant(&fido, None, "Bot", kp(0x99).key_id(), 0, 0x05, 1);
    let gb = make_fido2_grant(&fido, None, "Bot", kp(0x99).key_id(), 0, 0x05, 2);
    assert_ne!(ga.signature_hex, gb.signature_hex);
    let (vga, vgb) = (
        verify_fido2_ed25519(&ga).unwrap(),
        verify_fido2_ed25519(&gb).unwrap(),
    );
    assert_eq!(vga, vgb);
    assert_eq!(check_m_binding(&ga, &vga), Ok(()));
    assert_eq!(
        check_m_binding(&gb, &vga),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    let mut bad_g = ga.clone();
    bad_g.signature_hex = flip_first_byte_hex(&bad_g.signature_hex);
    assert!(matches!(
        verify_fido2_ed25519(&bad_g),
        Err(AnchorError::InvalidSignature(_))
    ));

    let ra = make_fido2_rev(&fido, vga.ast.mandate_id(), "r", 0x05, 1);
    let rb = make_fido2_rev(&fido, vga.ast.mandate_id(), "r", 0x05, 2);
    assert_ne!(ra.signature_hex, rb.signature_hex);
    let (vra, vrb) = (
        verify_revocation_fido2_ed25519(&ra).unwrap(),
        verify_revocation_fido2_ed25519(&rb).unwrap(),
    );
    assert_eq!(vra, vrb);
    assert_eq!(check_r_binding(&ra, &vra), Ok(()));
    assert_eq!(
        check_r_binding(&rb, &vra),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    let mut bad_r = ra.clone();
    bad_r.signature_hex = flip_first_byte_hex(&bad_r.signature_hex);
    assert!(matches!(
        verify_revocation_fido2_ed25519(&bad_r),
        Err(AnchorError::InvalidSignature(_))
    ));

    let (cga, cgb, cra, crb) = make_custom_pair(&custom);
    let def = AnchorRegistry::default_registry();
    assert_eq!(
        def.verify(&cga).unwrap_err(),
        AnchorError::UnsupportedKeyScheme("hf107custom".into())
    );
    assert_eq!(
        def.verify_revocation(&cra).unwrap_err(),
        AnchorError::UnsupportedKeyScheme("hf107custom".into())
    );
    let vcga = verify_custom_grant(&custom, &cga, true, &issuer).unwrap();
    let vcgb = verify_custom_grant(&custom, &cgb, true, &issuer).unwrap();
    assert_eq!(vcga, vcgb);
    assert_eq!(check_m_binding(&cga, &vcga), Ok(()));
    assert_eq!(
        check_m_binding(&cgb, &vcga),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    let vcra = verify_custom_rev(&custom, &cra, true, &issuer).unwrap();
    let vcrb = verify_custom_rev(&custom, &crb, true, &issuer).unwrap();
    assert_eq!(vcra, vcrb);
    assert_eq!(check_r_binding(&cra, &vcra), Ok(()));
    assert_eq!(
        check_r_binding(&crb, &vcra),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    let mut bad_cg = cga;
    bad_cg.signature_hex = flip_first_byte_hex(&bad_cg.signature_hex);
    assert_eq!(
        verify_custom_grant(&custom, &bad_cg, true, &issuer).unwrap_err(),
        AnchorError::InvalidSignature("custom signature mismatch".into())
    );
}

#[test]
fn hf107_assertion_binding_direct_registry_matched_and_stale() {
    let (custom, issuer) = (kp(0x42), kp(0x55));
    let (ga, gb, ra, rb) = make_custom_pair(&custom);
    for verified_id in [true, false] {
        let va = verify_custom_grant(&custom, &ga, verified_id, &issuer).unwrap();
        let vb = verify_custom_grant(&custom, &gb, verified_id, &issuer).unwrap();
        let rva = verify_custom_rev(&custom, &ra, verified_id, &issuer).unwrap();
        let rvb = verify_custom_rev(&custom, &rb, verified_id, &issuer).unwrap();
        let exp_st = if verified_id {
            EvidenceStatus::Verified
        } else {
            EvidenceStatus::ClaimedOnly {
                source: ClaimSource::AuthenticatedStatement {
                    issuer: issuer.key_id(),
                },
            }
        };
        let exp_dec = if verified_id {
            EvidenceDecision::Satisfied
        } else {
            EvidenceDecision::Unsatisfied
        };

        for (dir_name, g_in, g_stale, r_in, r_stale) in [
            ("B->A", &gb, va.clone(), &rb, rva.clone()),
            ("A->B", &ga, vb.clone(), &ra, rvb.clone()),
        ] {
            let calls = Arc::new(AtomicUsize::new(0));
            let mut reg = AnchorRegistry::new();
            reg.register(
                "hf107custom",
                SwappingCustomVerifier {
                    signer: kp(0x42),
                    issuer: kp(0x55),
                    verified_id,
                    stale_grant: None,
                    stale_rev: None,
                    calls: Arc::clone(&calls),
                },
            );
            let ok_g = AnchorVerifier::verify(&reg, g_in).unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1, "{dir_name}");
            assert!(ok_g.has_evidence_attachment());
            assert_eq!(check_m_binding(g_in, &ok_g), Ok(()));
            assert_eq!(
                ok_g.inspect(EvidenceRequirement::Identity),
                Ok(exp_st.clone())
            );
            assert_eq!(ok_g.satisfies(EvidenceRequirement::Identity), Ok(exp_dec));
            let ok_r = AnchorVerifier::verify_revocation(&reg, r_in).unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 2, "{dir_name}");
            assert!(ok_r.has_evidence_attachment());
            assert_eq!(check_r_binding(r_in, &ok_r), Ok(()));
            assert_eq!(
                ok_r.inspect(EvidenceRequirement::Identity),
                Ok(exp_st.clone())
            );
            assert_eq!(ok_r.satisfies(EvidenceRequirement::Identity), Ok(exp_dec));

            let mut stale_reg = AnchorRegistry::new();
            stale_reg.register(
                "hf107custom",
                SwappingCustomVerifier {
                    signer: kp(0x42),
                    issuer: kp(0x55),
                    verified_id,
                    stale_grant: Some((g_in.signature_hex.clone(), g_stale)),
                    stale_rev: Some((r_in.signature_hex.clone(), r_stale)),
                    calls: Arc::new(AtomicUsize::new(0)),
                },
            );
            let exp_err = AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope);
            assert_eq!(
                AnchorVerifier::verify(&stale_reg, g_in).unwrap_err(),
                exp_err
            );
            assert_eq!(
                AnchorVerifier::verify_revocation(&stale_reg, r_in).unwrap_err(),
                exp_err
            );
        }
    }
}

struct FidoStale {
    stale_g: Option<(String, VerifiedMandate)>,
    stale_r: Option<(String, VerifiedRevocation)>,
}
impl AnchorVerifier for FidoStale {
    fn verify(&self, s: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        let v = verify_fido2_ed25519(s)?;
        if let Some((hex, stale)) = &self.stale_g {
            if &s.signature_hex == hex {
                return Ok(stale.clone());
            }
        }
        Ok(v)
    }
    fn verify_revocation(&self, s: &SignedRevocation) -> Result<VerifiedRevocation, AnchorError> {
        let v = verify_revocation_fido2_ed25519(s)?;
        if let Some((hex, stale)) = &self.stale_r {
            if &s.signature_hex == hex {
                return Ok(stale.clone());
            }
        }
        Ok(v)
    }
}

#[test]
fn hf107_assertion_binding_outer_chain_and_revocation_paths() {
    let (root_kp, mid_kp, issuer) = (kp(0x41), kp(0x43), kp(0x55));
    let mid_key = format_fido2_ed25519_key_id(&mid_kp.public_key_bytes()).unwrap();
    let root_a = make_fido2_grant_full(
        &root_kp,
        None,
        "Alice",
        (ActorKind::Human, "Mid", mid_key.clone()),
        1,
        0x05,
        1,
    );
    let root_b = make_fido2_grant_full(
        &root_kp,
        None,
        "Alice",
        (ActorKind::Human, "Mid", mid_key),
        1,
        0x05,
        2,
    );
    let root_id = verify_fido2_ed25519(&root_a).unwrap().ast.mandate_id();
    let leaf_a = make_fido2_grant_full(
        &mid_kp,
        Some(root_id),
        "Mid",
        (ActorKind::Agent, "Leaf", kp(0x99).key_id()),
        0,
        0x05,
        10,
    );
    let leaf_b = make_fido2_grant_full(
        &mid_kp,
        Some(root_id),
        "Mid",
        (ActorKind::Agent, "Leaf", kp(0x99).key_id()),
        0,
        0x05,
        11,
    );
    let rev_a = make_fido2_rev(&root_kp, root_id, "rev", 0x05, 1);
    let rev_b = make_fido2_rev(&root_kp, root_id, "rev", 0x05, 2);

    let ok_v = FidoStale {
        stale_g: None,
        stale_r: None,
    };
    let chain = verify_chain_with(&ok_v, &[root_a.clone(), leaf_a.clone()]).unwrap();
    assert_eq!(check_m_binding(&root_a, &chain[0]), Ok(()));
    assert_eq!(check_m_binding(&leaf_a, &chain[1]), Ok(()));
    let _ = issuer; // keep helper parity

    let stale_hop0 = FidoStale {
        stale_g: Some((
            root_b.signature_hex.clone(),
            verify_fido2_ed25519(&root_a).unwrap(),
        )),
        stale_r: None,
    };
    assert_eq!(
        verify_chain_with(&stale_hop0, &[root_b.clone(), leaf_a.clone()]).unwrap_err(),
        AnchorError::ChainHop {
            hop: 0,
            source: Box::new(AnchorError::EvidenceBinding(
                EvidenceBindingError::WrongEnvelope
            )),
        }
    );
    let stale_hop1 = FidoStale {
        stale_g: Some((
            leaf_b.signature_hex.clone(),
            verify_fido2_ed25519(&leaf_a).unwrap(),
        )),
        stale_r: None,
    };
    assert_eq!(
        verify_chain_with(&stale_hop1, &[root_a, leaf_b]).unwrap_err(),
        AnchorError::ChainHop {
            hop: 1,
            source: Box::new(AnchorError::EvidenceBinding(
                EvidenceBindingError::WrongEnvelope
            )),
        }
    );
    let stale_rev = FidoStale {
        stale_g: None,
        stale_r: Some((
            rev_b.signature_hex.clone(),
            verify_revocation_fido2_ed25519(&rev_a).unwrap(),
        )),
    };
    assert_eq!(
        verify_revocation_with(&stale_rev, &rev_b).unwrap_err(),
        AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope)
    );
    assert_eq!(
        verify_revocations_with(&stale_rev, &[rev_a, rev_b]).unwrap_err(),
        AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope)
    );
}

fn sign_ed_grant(signer: &Ed25519Keypair, allow: &str) -> SignedMandate {
    let ast = HandfestAstBuilder {
        parent: None,
        from: actor(ActorKind::Human, "Alice", signer.key_id()),
        to: actor(ActorKind::Agent, "Bot", kp(0x99).key_id()),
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

fn sign_ed_rev(signer: &Ed25519Keypair, target: MandateId, reason: &str) -> SignedRevocation {
    let ast = RevocationAst::new(
        actor(ActorKind::Human, "Alice", signer.key_id()),
        RevocationTarget::Mandate(target),
        1_795_541_000,
        Some(reason.into()),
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

#[test]
fn hf107_attachment_postconditions_callback_and_syntax_errors() {
    let (alice, issuer) = (kp(0x11), kp(0x55));
    let g = sign_ed_grant(&alice, "git.read");
    let r = sign_ed_rev(&alice, MandateId::sha256(b"m1"), "r1");
    let issuer_err = AnchorError::InvalidSignature("fixture issuer signature".into());
    assert_eq!(
        authenticate_mandate_evidence(&g, |_| Err(issuer_err.clone())).unwrap_err(),
        issuer_err
    );
    assert_eq!(
        authenticate_revocation_evidence(&r, |_| Err(issuer_err.clone())).unwrap_err(),
        issuer_err
    );

    let mk_rt = || {
        authenticate_revocation_evidence(&r, |s| {
            Ok((
                verify_revocation_ed25519(s)?,
                Default::default(),
                Default::default(),
            ))
        })
        .unwrap()
    };

    // First revocation attachment syntax checks (signer, actor, assurance) independently
    let mut bad_signer = r.clone();
    bad_signer.signer_key = "nocolon".into();
    assert!(matches!(
        attach_revocation_evidence(&bad_signer, authenticate_revocation_evidence(&r, |s| Ok((verify_revocation_ed25519(s)?, Default::default(), Default::default()))).unwrap()),
        Err(AnchorError::InvalidPublicKey(msg)) if msg.contains("nocolon")
    ));
    let mut bad_actor = r.clone();
    bad_actor.actor_kind = "robot".into();
    assert_eq!(
        attach_revocation_evidence(
            &bad_actor,
            authenticate_revocation_evidence(&r, |s| Ok((
                verify_revocation_ed25519(s)?,
                Default::default(),
                Default::default()
            )))
            .unwrap()
        )
        .unwrap_err(),
        AnchorError::InvalidActorKind("robot".into())
    );
    let mut bad_assur = r.clone();
    bad_assur.assurance = "LOCAL_KEY".into();
    assert_eq!(
        attach_revocation_evidence(&bad_assur, mk_rt()).unwrap_err(),
        AnchorError::InvalidAssurance("LOCAL_KEY".into())
    );

    let _ = issuer;
}

#[test]
fn hf107_attachment_postconditions_malformed_hex_stages() {
    let (alice, issuer) = (kp(0x11), kp(0x55));
    let g = sign_ed_grant(&alice, "git.read");
    let r = sign_ed_rev(&alice, MandateId::sha256(b"m1"), "r1");
    let mk_gt = || {
        authenticate_mandate_evidence(&g, |s| {
            Ok((verify_ed25519(s)?, Default::default(), Default::default()))
        })
        .unwrap()
    };
    let mk_rt = || {
        authenticate_revocation_evidence(&r, |s| {
            Ok((
                verify_revocation_ed25519(s)?,
                Default::default(),
                Default::default(),
            ))
        })
        .unwrap()
    };
    // Same malformed signature hex ("0G" at offset 1) across core view, first attach, and postconditions
    let bad_hex = format!("0G{}", "a".repeat(126));
    let hex_err =
        EvidenceBindingError::InvalidSignatureHex(SignatureHexError::InvalidDigit { offset: 1 });
    let mut g_hex = g.clone();
    g_hex.signature_hex = bad_hex.clone();
    let mut r_hex = r.clone();
    r_hex.signature_hex = bad_hex;
    assert_eq!(
        attach_mandate_evidence(&g_hex, mk_gt()).unwrap_err(),
        AnchorError::EvidenceBinding(hex_err.clone())
    );
    assert_eq!(
        attach_revocation_evidence(&r_hex, mk_rt()).unwrap_err(),
        AnchorError::EvidenceBinding(hex_err.clone())
    );

    // Unattached legacy postconditions SUCCEED even with malformed signature hex; attached FAILS
    let leg_g = verify_ed25519(&g).unwrap();
    let leg_r = verify_revocation_ed25519(&r).unwrap();
    assert_eq!(verify_verifier_postconditions(&g_hex, &leg_g), Ok(()));
    assert_eq!(
        verify_revocation_verifier_postconditions(&r_hex, &leg_r),
        Ok(())
    );
    // Empty sets yield ordinary legacy result (unattached, resealable, passes unattached legacy postconditions)
    let empty_g = attach_mandate_evidence(&g, mk_gt()).unwrap();
    let empty_r = attach_revocation_evidence(&r, mk_rt()).unwrap();
    assert!(!empty_g.has_evidence_attachment());
    assert!(!empty_r.has_evidence_attachment());
    assert_eq!(verify_verifier_postconditions(&g_hex, &empty_g), Ok(()));
    assert_eq!(
        verify_revocation_verifier_postconditions(&r_hex, &empty_r),
        Ok(())
    );
    // Non-empty attachment (verified-only, claims-only, mixed) fails postconditions on malformed signature hex
    let id_g = leg_g.ast.from().clone();
    let id_r = leg_r.ast.by().clone();
    let src = ClaimSource::AuthenticatedStatement {
        issuer: issuer.key_id(),
    };
    let triples = |subj: ActorDecl| {
        let vp = VerifiedProperties {
            identity: Some(subj.clone()),
            ..Default::default()
        };
        let ac = AuthenticatedClaims {
            identity: Some(ClaimedProperty {
                subject: subj,
                source: src.clone(),
            }),
            ..Default::default()
        };
        [
            (vp.clone(), Default::default()),
            (Default::default(), ac.clone()),
            (vp, ac),
        ]
    };
    for (v, c) in triples(id_g) {
        let att = attach_mandate_evidence(
            &g,
            authenticate_mandate_evidence(&g, |s| Ok((verify_ed25519(s)?, v, c))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            verify_verifier_postconditions(&g_hex, &att).unwrap_err(),
            AnchorError::EvidenceBinding(hex_err.clone())
        );
    }
    for (v, c) in triples(id_r) {
        let att = attach_revocation_evidence(
            &r,
            authenticate_revocation_evidence(&r, |s| Ok((verify_revocation_ed25519(s)?, v, c)))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            verify_revocation_verifier_postconditions(&r_hex, &att).unwrap_err(),
            AnchorError::EvidenceBinding(hex_err.clone())
        );
    }
}

#[test]
fn hf107_attachment_postconditions_shape_vs_words_and_bounds() {
    let alice = kp(0x11);
    let g = sign_ed_grant(&alice, "git.read");
    let r = sign_ed_rev(&alice, MandateId::sha256(b"m1"), "r1");
    let mk_gt = || {
        authenticate_mandate_evidence(&g, |s| {
            Ok((verify_ed25519(s)?, Default::default(), Default::default()))
        })
        .unwrap()
    };
    let mk_rt = || {
        authenticate_revocation_evidence(&r, |s| {
            Ok((
                verify_revocation_ed25519(s)?,
                Default::default(),
                Default::default(),
            ))
        })
        .unwrap()
    };

    let shape_cases: Vec<(&str, i64, i64, ProofShapeError)> = vec![
        (
            "",
            1_795_540_000,
            1_795_550_000,
            ProofShapeError::EmptyAnchorId,
        ),
        (
            "bad\nid",
            1_795_540_000,
            1_795_550_000,
            ProofShapeError::InvalidAnchorIdChars,
        ),
        (
            "anchor-ed",
            MIN_TIMESTAMP_EPOCH_SECS - 1,
            1_795_550_000,
            ProofShapeError::TimestampOutOfRange(MIN_TIMESTAMP_EPOCH_SECS - 1),
        ),
        (
            "anchor-ed",
            i64::MIN,
            0,
            ProofShapeError::TimestampOutOfRange(i64::MIN),
        ),
        (
            "anchor-ed",
            0,
            MAX_TIMESTAMP_EPOCH_SECS + 1,
            ProofShapeError::TimestampOutOfRange(MAX_TIMESTAMP_EPOCH_SECS + 1),
        ),
        (
            "anchor-ed",
            0,
            i64::MAX,
            ProofShapeError::TimestampOutOfRange(i64::MAX),
        ),
        (
            "anchor-ed",
            1_795_550_000,
            1_795_540_000,
            ProofShapeError::InvertedValidityWindow {
                valid_from: 1_795_550_000,
                valid_until: 1_795_540_000,
            },
        ),
    ];
    for (aid, vf, vu, cause) in shape_cases {
        let mut gm = g.clone();
        gm.anchor_id = aid.into();
        gm.valid_from = vf;
        gm.valid_until = vu;
        gm.canonical_words = "not valid words".into();
        assert_eq!(
            attach_mandate_evidence(&gm, mk_gt()).unwrap_err(),
            AnchorError::EvidenceBinding(EvidenceBindingError::InvalidProofShape(cause))
        );
        let mut rm = r.clone();
        rm.anchor_id = aid.into();
        rm.valid_from = vf;
        rm.valid_until = vu;
        rm.canonical_words = "not valid words".into();
        assert_eq!(
            attach_revocation_evidence(&rm, mk_rt()).unwrap_err(),
            AnchorError::EvidenceBinding(EvidenceBindingError::InvalidProofShape(cause))
        );
    }
}

#[test]
fn hf107_attachment_postconditions_words_and_wrong_envelope() {
    let alice = kp(0x11);
    let g = sign_ed_grant(&alice, "git.read");
    let r = sign_ed_rev(&alice, MandateId::sha256(b"m1"), "r1");
    let mk_gt = || {
        authenticate_mandate_evidence(&g, |s| {
            Ok((verify_ed25519(s)?, Default::default(), Default::default()))
        })
        .unwrap()
    };
    let mk_rt = || {
        authenticate_revocation_evidence(&r, |s| {
            Ok((
                verify_revocation_ed25519(s)?,
                Default::default(),
                Default::default(),
            ))
        })
        .unwrap()
    };
    // Repair shape only -> InvalidEnvelopeWords; alternate canonical act -> WrongEnvelope
    let mut g_bad_words = g.clone();
    g_bad_words.canonical_words = "not valid words".into();
    assert_eq!(
        attach_mandate_evidence(&g_bad_words, mk_gt()).unwrap_err(),
        AnchorError::EvidenceBinding(EvidenceBindingError::InvalidEnvelopeWords)
    );
    let mut r_bad_words = r.clone();
    r_bad_words.canonical_words = "not valid words".into();
    assert_eq!(
        attach_revocation_evidence(&r_bad_words, mk_rt()).unwrap_err(),
        AnchorError::EvidenceBinding(EvidenceBindingError::InvalidEnvelopeWords)
    );

    let g_alt = sign_ed_grant(&alice, "git.write");
    let r_alt = sign_ed_rev(&alice, MandateId::sha256(b"m1"), "r2");
    assert_eq!(
        attach_mandate_evidence(&g_alt, mk_gt()).unwrap_err(),
        AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope)
    );
    assert_eq!(
        attach_revocation_evidence(&r_alt, mk_rt()).unwrap_err(),
        AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope)
    );
}

#[test]
fn hf107_attachment_postconditions_legacy_precedence_and_pre_reseal() {
    let (custom, issuer) = (kp(0x42), kp(0x55));
    let (ga, gb, ra, rb) = make_custom_pair(&custom);
    for verified_id in [true, false] {
        let att_ga = verify_custom_grant(&custom, &ga, verified_id, &issuer).unwrap();
        let att_ra = verify_custom_rev(&custom, &ra, verified_id, &issuer).unwrap();

        // Legacy postcondition wins over attachment mismatch when header disagrees
        let mut wrong_aid_g = gb.clone();
        wrong_aid_g.anchor_id = "other-anchor".into();
        assert!(matches!(
            verify_verifier_postconditions(&wrong_aid_g, &att_ga),
            Err(AnchorError::InvalidAnchorId(_))
        ));
        let mut wrong_aid_r = rb.clone();
        wrong_aid_r.anchor_id = "other-anchor".into();
        assert!(matches!(
            verify_revocation_verifier_postconditions(&wrong_aid_r, &att_ra),
            Err(AnchorError::InvalidAnchorId(_))
        ));

        // Pre-resealing at authenticate_*_evidence: attached A for incoming B -> WrongEnvelope;
        // attached A for incoming A -> AlreadyAttached!
        assert_eq!(
            authenticate_mandate_evidence(&gb, |_| Ok((
                att_ga.clone(),
                Default::default(),
                Default::default()
            )))
            .unwrap_err(),
            AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope)
        );
        assert_eq!(
            authenticate_mandate_evidence(&ga, |_| Ok((
                att_ga.clone(),
                Default::default(),
                Default::default()
            )))
            .unwrap_err(),
            AnchorError::EvidenceBinding(EvidenceBindingError::AlreadyAttached)
        );
        assert_eq!(
            authenticate_revocation_evidence(&rb, |_| Ok((
                att_ra.clone(),
                Default::default(),
                Default::default()
            )))
            .unwrap_err(),
            AnchorError::EvidenceBinding(EvidenceBindingError::WrongEnvelope)
        );
        assert_eq!(
            authenticate_revocation_evidence(&ra, |_| Ok((
                att_ra.clone(),
                Default::default(),
                Default::default()
            )))
            .unwrap_err(),
            AnchorError::EvidenceBinding(EvidenceBindingError::AlreadyAttached)
        );
    }
}

struct BoundedRendezvous {
    state: Mutex<(usize, usize, bool)>,
    cvar: Condvar,
    target: usize,
}

impl BoundedRendezvous {
    fn new(target: usize) -> Self {
        Self {
            state: Mutex::new((0, 0, false)),
            cvar: Condvar::new(),
            target,
        }
    }

    fn arrive(&self, deadline: Instant) -> Result<(usize, usize), &'static str> {
        let mut guard = self.state.lock().unwrap();
        guard.0 += 1;
        if guard.0 > guard.1 {
            guard.1 = guard.0;
        }
        self.cvar.notify_all();
        while guard.1 < self.target && !guard.2 {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                guard.0 -= 1;
                return Err("rendezvous deadline exceeded");
            };
            let (g, res) = self.cvar.wait_timeout(guard, rem).unwrap();
            guard = g;
            if res.timed_out() && guard.1 < self.target && !guard.2 {
                guard.0 -= 1;
                return Err("rendezvous timed out");
            }
        }
        let result = if guard.2 {
            Err("rendezvous aborted by early failure")
        } else {
            Ok((guard.0, guard.1))
        };
        guard.0 -= 1;
        result
    }

    fn abort(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.2 = true;
        self.cvar.notify_all();
    }
}

struct ConcurrentIdentityVerifier {
    issuer_key: KeyId,
    stmt_a: SignedMandate,
    stmt_b: SignedMandate,
    sig_a: String,
    rendezvous: Arc<BoundedRendezvous>,
    deadline: Instant,
    fail_on_sig: Option<String>,
}

impl AnchorVerifier for ConcurrentIdentityVerifier {
    fn verify(&self, s: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
        if self.fail_on_sig.as_deref() == Some(s.signature_hex.as_str()) {
            self.rendezvous.abort();
            return Err(AnchorError::InvalidSignature(
                "early verifier failure".into(),
            ));
        }
        let (_active, peak) = self
            .rendezvous
            .arrive(self.deadline)
            .map_err(|e| AnchorError::InvalidSignature(e.into()))?;
        assert_eq!(peak, 2);
        let is_a = s.signature_hex == self.sig_a;
        let purpose = if is_a {
            IssuerStatementPurpose::IdentityVerified
        } else {
            IssuerStatementPurpose::IdentityClaimed
        };
        let stmt = if is_a { &self.stmt_a } else { &self.stmt_b };
        let tok = authenticate_mandate_evidence(s, |m| {
            let vf = verify_fido2_ed25519(m)?;
            let auth = authenticate_issuer_statement(
                stmt,
                &self.issuer_key,
                vf.ast.from(),
                purpose,
                &signing_payload(m),
                &m.signature_hex,
            )?;
            let leg = VerifiedMandate::legacy(vf.ast, vf.proof);
            if is_a {
                Ok((
                    leg,
                    VerifiedProperties {
                        identity: Some(auth.subject),
                        ..Default::default()
                    },
                    Default::default(),
                ))
            } else {
                let c = AuthenticatedClaims {
                    identity: Some(ClaimedProperty {
                        subject: auth.subject,
                        source: ClaimSource::AuthenticatedStatement {
                            issuer: auth.issuer,
                        },
                    }),
                    ..Default::default()
                };
                Ok((leg, Default::default(), c))
            }
        })?;
        attach_mandate_evidence(s, tok)
    }

    fn verify_revocation(&self, s: &SignedRevocation) -> Result<VerifiedRevocation, AnchorError> {
        if self.fail_on_sig.as_deref() == Some(s.signature_hex.as_str()) {
            self.rendezvous.abort();
            return Err(AnchorError::InvalidSignature(
                "early verifier failure".into(),
            ));
        }
        let (_active, peak) = self
            .rendezvous
            .arrive(self.deadline)
            .map_err(|e| AnchorError::InvalidSignature(e.into()))?;
        assert_eq!(peak, 2);
        let is_a = s.signature_hex == self.sig_a;
        let purpose = if is_a {
            IssuerStatementPurpose::IdentityVerified
        } else {
            IssuerStatementPurpose::IdentityClaimed
        };
        let stmt = if is_a { &self.stmt_a } else { &self.stmt_b };
        let tok = authenticate_revocation_evidence(s, |r| {
            let vf = verify_revocation_fido2_ed25519(r)?;
            let auth = authenticate_issuer_statement(
                stmt,
                &self.issuer_key,
                vf.ast.by(),
                purpose,
                &revocation_signing_payload(r),
                &r.signature_hex,
            )?;
            let leg = VerifiedRevocation::legacy(vf.ast, vf.proof);
            if is_a {
                Ok((
                    leg,
                    VerifiedProperties {
                        identity: Some(auth.subject),
                        ..Default::default()
                    },
                    Default::default(),
                ))
            } else {
                let c = AuthenticatedClaims {
                    identity: Some(ClaimedProperty {
                        subject: auth.subject,
                        source: ClaimSource::AuthenticatedStatement {
                            issuer: auth.issuer,
                        },
                    }),
                    ..Default::default()
                };
                Ok((leg, Default::default(), c))
            }
        })?;
        attach_revocation_evidence(s, tok)
    }
}

fn assert_concurrent_grant_pair(
    ga: &SignedMandate,
    gb: &SignedMandate,
    a: &VerifiedMandate,
    b: &VerifiedMandate,
    id_claim: &EvidenceStatus,
) {
    assert_eq!(a, b);
    assert_eq!(
        a.inspect(EvidenceRequirement::Identity),
        Ok(EvidenceStatus::Verified)
    );
    assert_eq!(
        a.satisfies(EvidenceRequirement::Identity),
        Ok(EvidenceDecision::Satisfied)
    );
    assert_eq!(
        b.inspect(EvidenceRequirement::Identity),
        Ok(id_claim.clone())
    );
    assert_eq!(
        b.satisfies(EvidenceRequirement::Identity),
        Ok(EvidenceDecision::Unsatisfied)
    );
    assert_eq!(check_m_binding(ga, a), Ok(()));
    assert_eq!(
        check_m_binding(gb, a),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    assert_eq!(check_m_binding(gb, b), Ok(()));
    assert_eq!(
        check_m_binding(ga, b),
        Err(EvidenceBindingError::WrongEnvelope)
    );
}

#[test]
fn hf107_concurrent_results_grants() {
    let (fido, issuer) = (kp(0x41), kp(0x55));
    let ga = make_fido2_grant(&fido, None, "Bot", kp(0x99).key_id(), 0, 0x05, 1);
    let gb = make_fido2_grant(&fido, None, "Bot", kp(0x99).key_id(), 0, 0x05, 2);
    let fg = verify_fido2_ed25519(&ga).unwrap();
    let st_ga = sign_issuer_statement(
        &issuer,
        fg.ast.from(),
        IssuerStatementPurpose::IdentityVerified,
        &signing_payload(&ga),
        &ga.signature_hex,
        1_795_540_000,
        1_795_550_000,
    );
    let st_gb = sign_issuer_statement(
        &issuer,
        fg.ast.from(),
        IssuerStatementPurpose::IdentityClaimed,
        &signing_payload(&gb),
        &gb.signature_hex,
        1_795_540_000,
        1_795_550_000,
    );
    let id_claim = EvidenceStatus::ClaimedOnly {
        source: ClaimSource::AuthenticatedStatement {
            issuer: issuer.key_id(),
        },
    };
    let mk = |target| {
        Arc::new(ConcurrentIdentityVerifier {
            issuer_key: issuer.key_id(),
            stmt_a: st_ga.clone(),
            stmt_b: st_gb.clone(),
            sig_a: ga.signature_hex.clone(),
            rendezvous: Arc::new(BoundedRendezvous::new(target)),
            deadline: Instant::now() + Duration::from_secs(5),
            fail_on_sig: None,
        })
    };
    // Concurrent pair with active=2, peak=2 inside verifier; check BOTH post-join read orders
    let rv_conc = mk(2);
    let (v1, v2, g1, g2) = (
        Arc::clone(&rv_conc),
        Arc::clone(&rv_conc),
        ga.clone(),
        gb.clone(),
    );
    let t1 = thread::spawn(move || v1.verify(&g1));
    let t2 = thread::spawn(move || v2.verify(&g2));
    let (res_a, res_b) = (t1.join().unwrap().unwrap(), t2.join().unwrap().unwrap());
    assert_eq!(rv_conc.rendezvous.state.lock().unwrap().1, 2);
    assert_concurrent_grant_pair(&ga, &gb, &res_a, &res_b, &id_claim);
    // Read B before A as well
    assert_eq!(
        res_b.satisfies(EvidenceRequirement::Identity),
        Ok(EvidenceDecision::Unsatisfied)
    );
    assert_eq!(
        res_a.satisfies(EvidenceRequirement::Identity),
        Ok(EvidenceDecision::Satisfied)
    );
}

#[test]
fn hf107_concurrent_results_revocations() {
    let (fido, issuer) = (kp(0x41), kp(0x55));
    let ra = make_fido2_rev(&fido, MandateId::sha256(b"m1"), "rev", 0x05, 1);
    let rb = make_fido2_rev(&fido, MandateId::sha256(b"m1"), "rev", 0x05, 2);
    let fr = verify_revocation_fido2_ed25519(&ra).unwrap();
    let st_ra = sign_issuer_statement(
        &issuer,
        fr.ast.by(),
        IssuerStatementPurpose::IdentityVerified,
        &revocation_signing_payload(&ra),
        &ra.signature_hex,
        1_795_540_000,
        1_795_550_000,
    );
    let st_rb = sign_issuer_statement(
        &issuer,
        fr.ast.by(),
        IssuerStatementPurpose::IdentityClaimed,
        &revocation_signing_payload(&rb),
        &rb.signature_hex,
        1_795_540_000,
        1_795_550_000,
    );
    let id_claim = EvidenceStatus::ClaimedOnly {
        source: ClaimSource::AuthenticatedStatement {
            issuer: issuer.key_id(),
        },
    };
    let rr_conc = Arc::new(ConcurrentIdentityVerifier {
        issuer_key: issuer.key_id(),
        stmt_a: st_ra,
        stmt_b: st_rb,
        sig_a: ra.signature_hex.clone(),
        rendezvous: Arc::new(BoundedRendezvous::new(2)),
        deadline: Instant::now() + Duration::from_secs(5),
        fail_on_sig: None,
    });
    let (v1, v2, r1, r2) = (
        Arc::clone(&rr_conc),
        Arc::clone(&rr_conc),
        ra.clone(),
        rb.clone(),
    );
    let t1 = thread::spawn(move || v1.verify_revocation(&r1));
    let t2 = thread::spawn(move || v2.verify_revocation(&r2));
    let (r_b, r_a) = (t2.join().unwrap().unwrap(), t1.join().unwrap().unwrap());
    assert_eq!(rr_conc.rendezvous.state.lock().unwrap().1, 2);
    assert_eq!(r_a, r_b);
    assert_eq!(r_b.inspect(EvidenceRequirement::Identity), Ok(id_claim));
    assert_eq!(
        r_b.satisfies(EvidenceRequirement::Identity),
        Ok(EvidenceDecision::Unsatisfied)
    );
    assert_eq!(
        r_a.inspect(EvidenceRequirement::Identity),
        Ok(EvidenceStatus::Verified)
    );
    assert_eq!(
        r_a.satisfies(EvidenceRequirement::Identity),
        Ok(EvidenceDecision::Satisfied)
    );
    assert_eq!(check_r_binding(&ra, &r_a), Ok(()));
    assert_eq!(
        check_r_binding(&rb, &r_a),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    assert_eq!(check_r_binding(&rb, &r_b), Ok(()));
    assert_eq!(
        check_r_binding(&ra, &r_b),
        Err(EvidenceBindingError::WrongEnvelope)
    );
}

#[test]
fn hf107_concurrent_results_early_failure_and_stuck_child_deadline() {
    if std::env::var_os("HF107_STUCK_CHILD").is_some() {
        thread::sleep(Duration::from_secs(60));
        return;
    }
    let (fido, issuer) = (kp(0x41), kp(0x55));
    let ga = make_fido2_grant(&fido, None, "Bot", kp(0x99).key_id(), 0, 0x05, 1);
    let gb = make_fido2_grant(&fido, None, "Bot", kp(0x99).key_id(), 0, 0x05, 2);
    let fg = verify_fido2_ed25519(&ga).unwrap();
    let st_ga = sign_issuer_statement(
        &issuer,
        fg.ast.from(),
        IssuerStatementPurpose::IdentityVerified,
        &signing_payload(&ga),
        &ga.signature_hex,
        1_795_540_000,
        1_795_550_000,
    );
    let st_gb = sign_issuer_statement(
        &issuer,
        fg.ast.from(),
        IssuerStatementPurpose::IdentityClaimed,
        &signing_payload(&gb),
        &gb.signature_hex,
        1_795_540_000,
        1_795_550_000,
    );
    let failing = Arc::new(ConcurrentIdentityVerifier {
        issuer_key: issuer.key_id(),
        stmt_a: st_ga,
        stmt_b: st_gb,
        sig_a: ga.signature_hex.clone(),
        rendezvous: Arc::new(BoundedRendezvous::new(2)),
        deadline: Instant::now() + Duration::from_secs(3),
        fail_on_sig: Some(gb.signature_hex.clone()),
    });
    let (v1, v2) = (Arc::clone(&failing), Arc::clone(&failing));
    let t1 = thread::spawn(move || v1.verify(&ga));
    let t2 = thread::spawn(move || v2.verify(&gb));
    assert_eq!(
        t2.join().unwrap().unwrap_err(),
        AnchorError::InvalidSignature("early verifier failure".into())
    );
    assert_eq!(
        t1.join().unwrap().unwrap_err(),
        AnchorError::InvalidSignature("rendezvous aborted by early failure".into())
    );

    let exe = std::env::current_exe().unwrap();
    let mut child = Command::new(exe)
        .env("HF107_STUCK_CHILD", "1")
        .arg("--exact")
        .arg("assertions::hf107_concurrent_results_early_failure_and_stuck_child_deadline")
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_millis(150);
    while Instant::now() < deadline {
        if child.try_wait().unwrap().is_some() {
            panic!("stuck child exited before parent deadline");
        }
        thread::sleep(Duration::from_millis(15));
    }
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert!(!status.success());
}

fn snap_get<'a>(
    snap: &'a RevocationSnapshot,
    id: &handfest_core::revocation::RevocationId,
) -> &'a VerifiedRevocation {
    snap.iter().find(|(k, _)| *k == id).unwrap().1
}

#[test]
fn hf107_bulk_and_snapshot_distinct_and_same_id_orders() {
    let fido = kp(0x41);
    let r_up = make_fido2_rev(&fido, MandateId::sha256(b"m1"), "up-only", 0x01, 1);
    let r_uv = make_fido2_rev(&fido, MandateId::sha256(b"m2"), "up-uv", 0x05, 2);
    let reg = AnchorRegistry::default_registry();
    let id_up = verify_revocation_fido2_ed25519(&r_up)
        .unwrap()
        .ast
        .revocation_id();
    let id_uv = verify_revocation_fido2_ed25519(&r_uv)
        .unwrap()
        .ast
        .revocation_id();
    assert_ne!(id_up, id_uv);
    let bulk = verify_revocations_with(&reg, &[r_up.clone(), r_uv.clone()]).unwrap();
    assert_eq!(bulk.len(), 2);
    let (e_up, e_uv) = (snap_get(&bulk, &id_up), snap_get(&bulk, &id_uv));
    assert_eq!(check_r_binding(&r_up, e_up), Ok(()));
    assert_eq!(check_r_binding(&r_uv, e_uv), Ok(()));
    assert_eq!(
        e_up.inspect(EvidenceRequirement::UserPresence),
        Ok(EvidenceStatus::Verified)
    );
    assert_eq!(
        e_up.inspect(EvidenceRequirement::UserVerification),
        Ok(EvidenceStatus::Absent)
    );
    assert_eq!(
        e_up.satisfies(EvidenceRequirement::UserVerification),
        Ok(EvidenceDecision::Unsatisfied)
    );
    let uv_src = ClaimSource::SignedAuthenticatorFlag {
        signer_key: e_uv.proof.signer_key.clone(),
        anchor_id: "fido-anchor".into(),
    };
    assert_eq!(
        e_uv.inspect(EvidenceRequirement::UserPresence),
        Ok(EvidenceStatus::Verified)
    );
    assert_eq!(
        e_uv.inspect(EvidenceRequirement::UserVerification),
        Ok(EvidenceStatus::ClaimedOnly { source: uv_src })
    );
    assert_eq!(
        e_uv.satisfies(EvidenceRequirement::UserVerification),
        Ok(EvidenceDecision::Unsatisfied)
    );

    let mut r_bad = r_uv;
    r_bad.signature_hex = flip_first_byte_hex(&r_bad.signature_hex);
    assert!(matches!(
        verify_revocations_with(&reg, &[r_up, r_bad]),
        Err(AnchorError::InvalidSignature(_))
    ));
}

#[test]
fn hf107_bulk_and_snapshot_same_id_replacement_and_merge() {
    let fido = kp(0x41);
    let same_up = make_fido2_rev(&fido, MandateId::sha256(b"same"), "same", 0x01, 10);
    let same_uv = make_fido2_rev(&fido, MandateId::sha256(b"same"), "same", 0x05, 11);
    let reg = AnchorRegistry::default_registry();
    let v_up = verify_revocation_fido2_ed25519(&same_up).unwrap();
    let v_uv = verify_revocation_fido2_ed25519(&same_uv).unwrap();
    let uv_src = ClaimSource::SignedAuthenticatorFlag {
        signer_key: v_uv.proof.signer_key.clone(),
        anchor_id: "fido-anchor".into(),
    };
    struct CountingFido(Arc<AtomicUsize>);
    impl AnchorVerifier for CountingFido {
        fn verify(&self, s: &SignedMandate) -> Result<VerifiedMandate, AnchorError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            verify_fido2_ed25519(s)
        }
        fn verify_revocation(
            &self,
            s: &SignedRevocation,
        ) -> Result<VerifiedRevocation, AnchorError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            verify_revocation_fido2_ed25519(s)
        }
    }
    for (first, second, expect_uv) in [(&same_up, &same_uv, true), (&same_uv, &same_up, false)] {
        let calls = Arc::new(AtomicUsize::new(0));
        let snap = verify_revocations_with(
            &CountingFido(Arc::clone(&calls)),
            &[first.clone(), second.clone()],
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let id = v_up.ast.revocation_id();
        let winner = snap_get(&snap, &id);
        assert_eq!(check_r_binding(second, winner), Ok(()));
        assert_eq!(
            check_r_binding(first, winner),
            Err(EvidenceBindingError::WrongEnvelope)
        );
        let exp_uv = if expect_uv {
            EvidenceStatus::ClaimedOnly {
                source: uv_src.clone(),
            }
        } else {
            EvidenceStatus::Absent
        };
        assert_eq!(
            winner.inspect(EvidenceRequirement::UserVerification),
            Ok(exp_uv)
        );
    }
    let mut bad_second = same_uv.clone();
    bad_second.signature_hex = flip_first_byte_hex(&bad_second.signature_hex);
    assert!(matches!(
        verify_revocations_with(&reg, &[same_up.clone(), bad_second]),
        Err(AnchorError::InvalidSignature(_))
    ));

    let id = v_up.ast.revocation_id();
    let (mut s_up, mut s_uv) = (RevocationSnapshot::new(), RevocationSnapshot::new());
    s_up.insert(v_up).unwrap();
    s_uv.insert(v_uv).unwrap();
    let mut m1 = s_up.clone();
    m1.extend_from(&s_uv);
    assert_eq!(check_r_binding(&same_uv, snap_get(&m1, &id)), Ok(()));
    assert_eq!(
        check_r_binding(&same_up, snap_get(&m1, &id)),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    let mut m2 = s_uv.clone();
    m2.extend_from(&s_up);
    assert_eq!(check_r_binding(&same_up, snap_get(&m2, &id)), Ok(()));
    assert_eq!(
        check_r_binding(&same_uv, snap_get(&m2, &id)),
        Err(EvidenceBindingError::WrongEnvelope)
    );
    assert_eq!(check_r_binding(&same_up, snap_get(&s_up, &id)), Ok(()));
    assert_eq!(
        snap_get(&s_up, &id).inspect(EvidenceRequirement::UserVerification),
        Ok(EvidenceStatus::Absent)
    );
    assert_eq!(check_r_binding(&same_uv, snap_get(&s_uv, &id)), Ok(()));
    assert_eq!(
        snap_get(&s_uv, &id).inspect(EvidenceRequirement::UserVerification),
        Ok(EvidenceStatus::ClaimedOnly { source: uv_src })
    );
}
