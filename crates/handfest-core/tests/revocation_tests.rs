//! Comprehensive unit, boundary, authority, and cascade tests for `HANDFEST REVOKE v1`.

use std::collections::BTreeMap;
use std::error::Error as _;

use handfest_core::ast::{
    parse_rfc3339_utc, ActionPat, ActorDecl, AstError, Decimal, HandfestAstBuilder, KeyId,
    MandateId, ResourceSel, Scalar, MAX_RFC3339_TIMESTAMP, MIN_RFC3339_TIMESTAMP,
};
use handfest_core::cnl::ParseError;
use handfest_core::gate::{
    authorize_with_revocations, check_chain_revocations, ActionRequest, DenyReason,
    ProofShapeError, QuotaSnapshot, RevocationProofError, RevocationSnapshot, VerifiedAnchorProof,
    VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::revocation::{
    parse_canonical_revocation, parse_revocation, render_canonical_revocation,
    try_render_canonical_revocation, RevocationAst, RevocationId, RevocationTarget,
};
use handfest_core::{ActorKind, AssuranceLevel, Verdict, REVOCATION_VERSION};

fn ts(s: &str) -> i64 {
    parse_rfc3339_utc(s).expect("valid RFC 3339 UTC timestamp")
}

fn key(hex_char: char) -> KeyId {
    KeyId::new("ed25519", hex_char.to_string().repeat(64)).expect("valid key")
}

fn actor(kind: ActorKind, name: &str, key: KeyId) -> ActorDecl {
    ActorDecl::new(kind, name, key, BTreeMap::new()).expect("valid actor")
}

fn proof_for(actor: &ActorDecl, valid_from: i64, valid_until: i64) -> VerifiedAnchorProof {
    VerifiedAnchorProof {
        anchor_id: "local-ed25519".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: actor.key().clone(),
        actor_kind: actor.kind(),
        valid_from,
        valid_until,
    }
}

fn make_mandate(
    parent: Option<MandateId>,
    from: ActorDecl,
    to: ActorDecl,
    max_hops: u32,
    valid_from: i64,
    valid_until: i64,
) -> VerifiedMandate {
    let proof = proof_for(&from, valid_from, valid_until);
    let ast = HandfestAstBuilder {
        profile: None,
        parent,
        from,
        to,
        max_hops,
        allow: vec![ActionPat::parse("git.pr.merge").unwrap()],
        on: vec![ResourceSel::new("repo", "feedback-loop-ai/*").unwrap()],
        where_clauses: vec![],
        limits: vec![],
    }
    .build()
    .expect("valid mandate");
    VerifiedMandate::legacy(ast, proof)
}

fn make_revocation(
    by: ActorDecl,
    target: RevocationTarget,
    effective_at: i64,
    reason: Option<&str>,
    valid_from: i64,
    valid_until: i64,
) -> VerifiedRevocation {
    let proof = proof_for(&by, valid_from, valid_until);
    let ast = RevocationAst::new(by, target, effective_at, reason.map(str::to_string))
        .expect("valid revocation");
    VerifiedRevocation::legacy(ast, proof)
}

fn sample_three_hop_chain() -> (
    ActorDecl,
    ActorDecl,
    ActorDecl,
    ActorDecl,
    Vec<VerifiedMandate>,
) {
    let alice = actor(ActorKind::Human, "Alice", key('a'));
    let bob = actor(ActorKind::Org, "Bob", key('b'));
    let carol = actor(ActorKind::Service, "Carol", key('c'));
    let agent = actor(ActorKind::Agent, "Agent", key('d'));
    let vf = ts("2026-11-26T10:00:00Z");
    let vu = ts("2026-11-26T20:00:00Z");

    let m0 = make_mandate(None, alice.clone(), bob.clone(), 2, vf, vu);
    let m1 = make_mandate(
        Some(m0.ast.mandate_id()),
        bob.clone(),
        carol.clone(),
        1,
        vf,
        vu,
    );
    let m2 = make_mandate(
        Some(m1.ast.mandate_id()),
        carol.clone(),
        agent.clone(),
        0,
        vf,
        vu,
    );
    (alice, bob, carol, agent, vec![m0, m1, m2])
}

#[test]
fn canonical_round_trip_mandate_and_key_with_and_without_reason() {
    assert_eq!(REVOCATION_VERSION, "HANDFEST REVOKE v1");
    let mid = MandateId::sha256(b"mandate-1");
    let alice_key = key('a');
    let compromised_key = key('f');

    let with_reason = format!(
        "HANDFEST REVOKE v1\n\
         BY human \"Valentin \\\"V\\\" \\\\ Admin\" (key: {alice_key})\n\
         TARGET mandate {mid}\n\
         EFFECTIVE 2026-11-26T17:15:00Z\n\
         REASON \"Task \\\"finished\\\" early \\\\ done\"\n"
    );
    let ast = parse_canonical_revocation(&with_reason).expect("canonical parse");
    assert_eq!(render_canonical_revocation(&ast), with_reason);
    assert_eq!(try_render_canonical_revocation(&ast).unwrap(), with_reason);
    assert_eq!(ast.target(), &RevocationTarget::Mandate(mid));
    assert_eq!(ast.effective_at(), ts("2026-11-26T17:15:00Z"));
    assert_eq!(ast.reason(), Some("Task \"finished\" early \\ done"));

    let rev_id = ast.try_revocation_id().unwrap();
    assert_eq!(rev_id, ast.revocation_id());
    assert_eq!(rev_id, RevocationId::sha256(with_reason.as_bytes()));
    assert_eq!(RevocationId::parse(&rev_id.to_string()).unwrap(), rev_id);
    assert_eq!(rev_id.to_string().parse::<RevocationId>().unwrap(), rev_id);
    assert_eq!(rev_id.as_bytes().len(), 32);
    assert!(format!("{rev_id:?}").starts_with("RevocationId(\"sha256:"));

    let key_rev = format!(
        "HANDFEST REVOKE v1\n\
         BY human \"Valentin\" (key: {alice_key})\n\
         TARGET key {compromised_key}\n\
         EFFECTIVE 0000-01-01T00:00:00Z\n"
    );
    let key_ast = parse_canonical_revocation(&key_rev).expect("canonical key revocation");
    assert_eq!(render_canonical_revocation(&key_ast), key_rev);
    assert_eq!(key_ast.target(), &RevocationTarget::Key(compromised_key));
    assert_eq!(key_ast.effective_at(), MIN_RFC3339_TIMESTAMP);
    assert_eq!(key_ast.reason(), None);

    let max_rev = format!(
        "HANDFEST REVOKE v1\n\
         BY human \"Valentin\" (key: {alice_key})\n\
         TARGET mandate {mid}\n\
         EFFECTIVE 9999-12-31T23:59:59Z\n"
    );
    let max_ast = parse_canonical_revocation(&max_rev).expect("max timestamp");
    assert_eq!(max_ast.effective_at(), MAX_RFC3339_TIMESTAMP);
}

#[test]
fn revocation_grammar_and_canonicality_reject_invalid_inputs() {
    let mid = MandateId::sha256(b"m");
    let k = key('a');

    assert!(matches!(
        parse_revocation(""),
        Err(ParseError::Syntax { line: 1, .. })
    ));
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET mandate {mid}\nEFFECTIVE 2026-11-26T17:15:00Z"
        )),
        Err(ParseError::Syntax { .. })
    ));
    assert!(matches!(
        parse_revocation("HANDFEST v1\n"),
        Err(ParseError::Syntax { line: 1, .. })
    ));
    assert!(matches!(
        parse_revocation("HANDFEST REVOKE v1\n"),
        Err(ParseError::Syntax { line: 2, .. })
    ));
    assert!(matches!(
        parse_revocation(&format!("HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\n")),
        Err(ParseError::Syntax { line: 3, .. })
    ));
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET mandate {mid}\n"
        )),
        Err(ParseError::Syntax { line: 4, .. })
    ));
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET user foo\nEFFECTIVE 2026-11-26T17:15:00Z\n"
        )),
        Err(ParseError::Syntax { line: 3, .. })
    ));
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET mandate sha256:ZZZZ\nEFFECTIVE 2026-11-26T17:15:00Z\n"
        )),
        Err(ParseError::Ast {
            line: 3,
            error: AstError::InvalidMandateId(_)
        })
    ));
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET key badkey\nEFFECTIVE 2026-11-26T17:15:00Z\n"
        )),
        Err(ParseError::Ast {
            line: 3,
            error: AstError::InvalidKeyId(_)
        })
    ));
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET mandate {mid}\nEFFECTIVE 2026-02-29T00:00:00Z\n"
        )),
        Err(ParseError::Ast {
            line: 4,
            error: AstError::InvalidTimestamp(_)
        })
    ));
}

#[test]
fn revocation_reason_canonicality_and_id_validation() {
    let mid = MandateId::sha256(b"m");
    let k = key('a');
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET mandate {mid}\nEFFECTIVE 2026-11-26T17:15:00Z\nREASON \"\"\n"
        )),
        Err(ParseError::Ast {
            error: AstError::InvalidString(_),
            ..
        })
    ));
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET mandate {mid}\nEFFECTIVE 2026-11-26T17:15:00Z\nREASON \"bad\tctrl\"\n"
        )),
        Err(ParseError::Syntax { line: 5, .. })
    ));
    assert!(matches!(
        parse_revocation(&format!(
            "HANDFEST REVOKE v1\nBY human \"A\" (key: {k})\nTARGET mandate {mid}\nEFFECTIVE 2026-11-26T17:15:00Z\nEXTRA line\n"
        )),
        Err(ParseError::Syntax { line: 5, .. })
    ));

    let crlf = format!(
        "HANDFEST REVOKE v1\r\nBY human \"A\" (key: {k})\r\nTARGET mandate {mid}\r\nEFFECTIVE 2026-11-26T17:15:00Z\r\n"
    );
    assert!(parse_revocation(&crlf).is_ok());
    assert!(matches!(
        parse_canonical_revocation(&crlf),
        Err(ParseError::NonCanonical { .. })
    ));

    let non_canon_attr = format!(
        "HANDFEST REVOKE v1\nBY human \"A\" (key: {k}, score: 10.00)\nTARGET mandate {mid}\nEFFECTIVE 2026-11-26T17:15:00Z\n"
    );
    let parsed_attr = parse_revocation(&non_canon_attr).expect("non-canonical parses");
    assert_eq!(
        parsed_attr.by().attrs().get("score"),
        Some(&Scalar::Decimal(Decimal::parse("10.0").unwrap()))
    );
    assert!(matches!(
        parse_canonical_revocation(&non_canon_attr),
        Err(ParseError::NonCanonical { .. })
    ));

    let by = actor(ActorKind::Human, "Alice", k);
    assert!(matches!(
        RevocationAst::new(
            by.clone(),
            RevocationTarget::Mandate(mid),
            MIN_RFC3339_TIMESTAMP - 1,
            None
        ),
        Err(AstError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        RevocationAst::new(
            by,
            RevocationTarget::Mandate(mid),
            MAX_RFC3339_TIMESTAMP + 1,
            None
        ),
        Err(AstError::InvalidTimestamp(_))
    ));
    assert!(matches!(
        RevocationId::parse("md5:0000"),
        Err(AstError::InvalidRevocationId(_))
    ));
    assert!(matches!(
        RevocationId::parse("sha256:abcd"),
        Err(AstError::InvalidRevocationId(_))
    ));
    assert!(matches!(
        RevocationId::parse(&format!("sha256:{}", "A".repeat(64))),
        Err(AstError::InvalidRevocationId(_))
    ));
}

#[test]
fn revocation_snapshot_validates_proof_bindings_and_rejects_mismatches() {
    let alice = actor(ActorKind::Human, "Alice", key('a'));
    let bob = actor(ActorKind::Org, "Bob", key('b'));
    let mid = MandateId::sha256(b"target");
    let eff = ts("2026-11-26T12:00:00Z");

    let mut snap = RevocationSnapshot::new();
    assert!(snap.is_empty());

    let mut bad_signer = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(mid),
        eff,
        None,
        eff,
        eff + 60,
    );
    bad_signer.proof.signer_key = bob.key().clone();
    let err = snap.insert(bad_signer).unwrap_err();
    assert!(matches!(err, RevocationProofError::SignerMismatch { .. }));
    assert!(err.source().is_none());
    assert!(err.to_string().contains("does not match BY key"));

    let mut bad_kind = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(mid),
        eff,
        None,
        eff,
        eff + 60,
    );
    bad_kind.proof.actor_kind = ActorKind::Agent;
    let err = snap.insert(bad_kind).unwrap_err();
    assert!(matches!(
        err,
        RevocationProofError::ActorKindMismatch { .. }
    ));
    assert!(err.to_string().contains("does not match BY kind"));

    let mut bad_anchor = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(mid),
        eff,
        None,
        eff,
        eff + 60,
    );
    bad_anchor.proof.anchor_id = String::new();
    let err = snap.insert(bad_anchor).unwrap_err();
    assert!(matches!(
        err,
        RevocationProofError::ProofShape(ProofShapeError::EmptyAnchorId)
    ));
    assert!(err.source().is_some());

    let mut inverted = make_revocation(
        alice,
        RevocationTarget::Mandate(mid),
        eff,
        None,
        eff + 10,
        eff,
    );
    inverted.proof.valid_from = eff + 10;
    inverted.proof.valid_until = eff;
    let err = snap.insert(inverted).unwrap_err();
    assert!(matches!(
        err,
        RevocationProofError::ProofShape(ProofShapeError::InvertedValidityWindow { .. })
    ));
    assert!(snap.is_empty());
}

#[test]
fn mandate_revocation_authority_cascade_and_effective_time() {
    let (alice, _bob, _carol, agent, chain) = sample_three_hop_chain();
    let m0_id = chain[0].ast.mandate_id();
    let eff = ts("2026-11-26T14:00:00Z");
    let req = ActionRequest {
        actor_key: agent.key().clone(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    };

    // 1. Root principal Alice revoking root m_0 denies [m_0, m_1, m_2] once now >= eff,
    //    permits before eff, and stays denied even after rev.proof.valid_until passes.
    let mut snap = RevocationSnapshot::new();
    let rev_m0 = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("compromised"),
        eff - 60,
        eff + 60,
    );
    let rev_m0_id = snap.insert(rev_m0).unwrap();

    assert!(check_chain_revocations(&chain, &snap, eff - 1).is_ok());
    let (verdict_before, _) = authorize_with_revocations(
        &chain,
        &req,
        &VerifiedFacts::new(),
        &QuotaSnapshot::new(),
        &snap,
        eff - 1,
        None,
    );
    assert_eq!(verdict_before, Verdict::Permit);

    let deny = check_chain_revocations(&chain, &snap, eff).unwrap_err();
    assert_eq!(
        deny,
        DenyReason::MandateRevoked {
            hop: 0,
            mandate_id: m0_id,
            revocation_id: rev_m0_id,
        }
    );
    let (verdict_at, receipt) = authorize_with_revocations(
        &chain,
        &req,
        &VerifiedFacts::new(),
        &QuotaSnapshot::new(),
        &snap,
        eff,
        None,
    );
    assert_eq!(
        verdict_at,
        Verdict::Deny {
            reason: deny.to_string()
        }
    );
    assert!(receipt.verify_hash());

    // After rev.proof.valid_until -> STILL DENIED (no resurrection).
    assert_eq!(
        check_chain_revocations(&chain, &snap, eff + 3600).unwrap_err(),
        deny
    );
}

#[test]
fn child_revocation_self_renunciation_and_third_party_dos_defense() {
    let (alice, bob, _carol, agent, chain) = sample_three_hop_chain();
    let m0_id = chain[0].ast.mandate_id();
    let m1_id = chain[1].ast.mandate_id();
    let m2_id = chain[2].ast.mandate_id();
    let eff = ts("2026-11-26T14:00:00Z");
    // 2. Root principal Alice revoking child m_1 denies [m_0, m_1] and [m_0, m_1, m_2].
    let mut snap_m1 = RevocationSnapshot::new();
    let rev_m1_id = snap_m1
        .insert(make_revocation(
            alice,
            RevocationTarget::Mandate(m1_id),
            eff,
            None,
            eff,
            eff + 3600,
        ))
        .unwrap();
    assert_eq!(
        check_chain_revocations(&chain[..2], &snap_m1, eff).unwrap_err(),
        DenyReason::MandateRevoked {
            hop: 1,
            mandate_id: m1_id,
            revocation_id: rev_m1_id,
        }
    );
    assert_eq!(
        check_chain_revocations(&chain, &snap_m1, eff).unwrap_err(),
        DenyReason::MandateRevoked {
            hop: 1,
            mandate_id: m1_id,
            revocation_id: rev_m1_id,
        }
    );

    // 3. Self-renunciation by grantee Bob (on m_0) and Agent (on m_2) both deny.
    let mut snap_self_bob = RevocationSnapshot::new();
    let bob_rev_id = snap_self_bob
        .insert(make_revocation(
            bob,
            RevocationTarget::Mandate(m0_id),
            eff,
            Some("self-renounce"),
            eff,
            eff + 60,
        ))
        .unwrap();
    assert_eq!(
        check_chain_revocations(&chain, &snap_self_bob, eff).unwrap_err(),
        DenyReason::MandateRevoked {
            hop: 0,
            mandate_id: m0_id,
            revocation_id: bob_rev_id,
        }
    );

    let mut snap_self_agent = RevocationSnapshot::new();
    let agent_rev_id = snap_self_agent
        .insert(make_revocation(
            agent.clone(),
            RevocationTarget::Mandate(m2_id),
            eff,
            None,
            eff,
            eff + 60,
        ))
        .unwrap();
    assert_eq!(
        check_chain_revocations(&chain, &snap_self_agent, eff).unwrap_err(),
        DenyReason::MandateRevoked {
            hop: 2,
            mandate_id: m2_id,
            revocation_id: agent_rev_id,
        }
    );
}

#[test]
fn unauthorized_third_party_and_downstream_mandate_revocations_are_ignored() {
    let (_alice, _bob, carol, agent, chain) = sample_three_hop_chain();
    let eve = actor(ActorKind::Human, "Eve", key('e'));
    let m0_id = chain[0].ast.mandate_id();
    let m1_id = chain[1].ast.mandate_id();
    let eff = ts("2026-11-26T14:00:00Z");
    let req = ActionRequest {
        actor_key: agent.key().clone(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    };
    let mut unauth_snap = RevocationSnapshot::new();
    unauth_snap
        .insert(make_revocation(
            eve,
            RevocationTarget::Mandate(m0_id),
            eff,
            Some("dos attempt"),
            eff,
            eff + 60,
        ))
        .unwrap();
    unauth_snap
        .insert(make_revocation(
            carol,
            RevocationTarget::Mandate(m0_id),
            eff,
            Some("downstream attempt"),
            eff,
            eff + 60,
        ))
        .unwrap();
    unauth_snap
        .insert(make_revocation(
            agent,
            RevocationTarget::Mandate(m1_id),
            eff,
            Some("leaf targeting parent"),
            eff,
            eff + 60,
        ))
        .unwrap();
    assert_eq!(check_chain_revocations(&chain, &unauth_snap, eff), Ok(()));
    let (verdict_unauth, _) = authorize_with_revocations(
        &chain,
        &req,
        &VerifiedFacts::new(),
        &QuotaSnapshot::new(),
        &unauth_snap,
        eff,
        None,
    );
    assert_eq!(verdict_unauth, Verdict::Permit);
}

#[test]
fn key_kill_switch_authority_cascade_and_cycle_defense() {
    let (alice, bob, carol, agent, chain) = sample_three_hop_chain();
    let eve = actor(ActorKind::Human, "Eve", key('e'));
    let eff = ts("2026-11-26T14:00:00Z");

    let mut snap = RevocationSnapshot::new();
    let id = snap
        .insert(make_revocation(
            alice.clone(),
            RevocationTarget::Key(alice.key().clone()),
            eff,
            Some("lost yubikey"),
            eff,
            eff + 60,
        ))
        .unwrap();
    assert_eq!(
        check_chain_revocations(&chain, &snap, eff).unwrap_err(),
        DenyReason::KeyRevoked {
            hop: 0,
            key_id: alice.key().clone(),
            revocation_id: id,
        }
    );

    let mut snap_agent = RevocationSnapshot::new();
    let id_agent = snap_agent
        .insert(make_revocation(
            alice.clone(),
            RevocationTarget::Key(agent.key().clone()),
            eff,
            None,
            eff,
            eff + 60,
        ))
        .unwrap();
    assert_eq!(
        check_chain_revocations(&chain, &snap_agent, eff).unwrap_err(),
        DenyReason::KeyRevoked {
            hop: 2,
            key_id: agent.key().clone(),
            revocation_id: id_agent,
        }
    );

    let mut unauth = RevocationSnapshot::new();
    unauth
        .insert(make_revocation(
            carol,
            RevocationTarget::Key(bob.key().clone()),
            eff,
            None,
            eff,
            eff + 60,
        ))
        .unwrap();
    unauth
        .insert(make_revocation(
            bob.clone(),
            RevocationTarget::Key(alice.key().clone()),
            eff,
            None,
            eff,
            eff + 60,
        ))
        .unwrap();
    unauth
        .insert(make_revocation(
            eve,
            RevocationTarget::Key(agent.key().clone()),
            eff,
            None,
            eff,
            eff + 60,
        ))
        .unwrap();
    assert_eq!(check_chain_revocations(&chain, &unauth, eff), Ok(()));
}

#[test]
fn key_kill_switch_defends_against_cyclic_delegation() {
    let alice = actor(ActorKind::Human, "Alice", key('a'));
    let bob = actor(ActorKind::Org, "Bob", key('b'));
    let eff = ts("2026-11-26T14:00:00Z");
    let vf = ts("2026-11-26T10:00:00Z");
    let vu = ts("2026-11-26T20:00:00Z");
    let c0 = make_mandate(None, alice.clone(), bob.clone(), 1, vf, vu);
    let c1 = make_mandate(
        Some(c0.ast.mandate_id()),
        bob.clone(),
        alice.clone(),
        0,
        vf,
        vu,
    );
    let cyclic_chain = vec![c0, c1];
    let mut bob_revokes_alice = RevocationSnapshot::new();
    let rev_id = bob_revokes_alice
        .insert(make_revocation(
            bob,
            RevocationTarget::Key(alice.key().clone()),
            eff,
            None,
            eff,
            eff + 60,
        ))
        .unwrap();
    // Bob is upstream of Alice at hop 1 (Bob -> Alice), so Bob's key revocation of Alice MUST deny at hop 1.
    assert_eq!(
        check_chain_revocations(&cyclic_chain, &bob_revokes_alice, eff),
        Err(DenyReason::KeyRevoked {
            hop: 1,
            key_id: alice.key().clone(),
            revocation_id: rev_id,
        })
    );
    // Out-of-range evaluation timestamp fails closed.
    assert_eq!(
        check_chain_revocations(
            &cyclic_chain,
            &bob_revokes_alice,
            handfest_core::ast::MIN_RFC3339_TIMESTAMP - 1
        ),
        Err(DenyReason::InvalidTimestamp(
            handfest_core::ast::MIN_RFC3339_TIMESTAMP - 1
        ))
    );
}

fn us1_times() -> [i64; 6] {
    [
        ts("2026-11-26T10:04:59Z"),
        ts("2026-11-26T10:05:00Z"),
        ts("2026-11-26T10:08:00Z"),
        ts("2026-11-26T10:10:00Z"),
        ts("2026-11-26T10:15:00Z"),
        ts("2026-11-26T10:25:00Z"),
    ]
}

fn singleton_snapshot(rev: VerifiedRevocation) -> RevocationSnapshot {
    let mut snap = RevocationSnapshot::new();
    snap.insert(rev).expect("valid revocation");
    snap
}

fn build_order_and_grouping_variants(
    early: &VerifiedRevocation,
    late: &VerifiedRevocation,
    third: &VerifiedRevocation,
) -> Vec<RevocationSnapshot> {
    let mut direct_early_late = RevocationSnapshot::new();
    direct_early_late.insert(early.clone()).unwrap();
    direct_early_late.insert(late.clone()).unwrap();

    let mut direct_late_early = RevocationSnapshot::new();
    direct_late_early.insert(late.clone()).unwrap();
    direct_late_early.insert(early.clone()).unwrap();

    let mut ext_early_late = singleton_snapshot(early.clone());
    ext_early_late.extend_from(&singleton_snapshot(late.clone()));

    let mut ext_late_early = singleton_snapshot(late.clone());
    ext_late_early.extend_from(&singleton_snapshot(early.clone()));

    let mut group_left = singleton_snapshot(late.clone());
    group_left.extend_from(&singleton_snapshot(third.clone()));
    group_left.extend_from(&singleton_snapshot(early.clone()));

    let mut inner = singleton_snapshot(third.clone());
    inner.extend_from(&singleton_snapshot(early.clone()));
    let mut group_right = singleton_snapshot(late.clone());
    group_right.extend_from(&inner);

    let mut group_early_first = singleton_snapshot(early.clone());
    group_early_first.extend_from(&singleton_snapshot(late.clone()));
    group_early_first.extend_from(&singleton_snapshot(third.clone()));

    vec![
        direct_early_late,
        direct_late_early,
        ext_early_late,
        ext_late_early,
        group_left,
        group_right,
        group_early_first,
    ]
}

fn assert_us1_matrix_for_target(
    chain: &[VerifiedMandate],
    req: &ActionRequest,
    early: &VerifiedRevocation,
    late: &VerifiedRevocation,
    third: &VerifiedRevocation,
    expected_deny: &DenyReason,
) {
    let times = us1_times();
    let expected_reason = expected_deny.to_string();
    let variants = build_order_and_grouping_variants(early, late, third);

    for snap in &variants {
        assert_eq!(
            snap.len(),
            1,
            "expected one representative per RevocationId"
        );
        let (_, retained) = snap.iter().next().expect("non-empty snapshot");
        assert_eq!(retained.proof.valid_from, early.proof.valid_from);

        assert_eq!(check_chain_revocations(chain, snap, times[0]), Ok(()));
        let (v0, _) = authorize_with_revocations(
            chain,
            req,
            &VerifiedFacts::new(),
            &QuotaSnapshot::default(),
            snap,
            times[0],
            None,
        );
        assert_eq!(v0, Verdict::Permit);

        for &t in &times[1..] {
            assert_eq!(
                check_chain_revocations(chain, snap, t),
                Err(expected_deny.clone())
            );
            let (v, _) = authorize_with_revocations(
                chain,
                req,
                &VerifiedFacts::new(),
                &QuotaSnapshot::default(),
                snap,
                t,
                None,
            );
            assert_eq!(
                v,
                Verdict::Deny {
                    reason: expected_reason.clone()
                }
            );
        }

        // Rewind to 10:04:59Z after 10:25:00Z with the same evidence and initial quotas -> Permit.
        assert_eq!(check_chain_revocations(chain, snap, times[0]), Ok(()));
        let (v_rewind, _) = authorize_with_revocations(
            chain,
            req,
            &VerifiedFacts::new(),
            &QuotaSnapshot::default(),
            snap,
            times[0],
            None,
        );
        assert_eq!(v_rewind, Verdict::Permit);
    }
}

#[test]
fn earliest_cutoff_mandate_and_key_targets_all_us1_times_orders_and_rewind() {
    let (alice, _bob, _carol, agent, chain) = sample_three_hop_chain();
    let m0_id = chain[0].ast.mandate_id();
    let req = ActionRequest {
        actor_key: agent.key().clone(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    };
    let eff = ts("2026-11-26T10:00:00Z");

    let m_early = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("stop mandate"),
        ts("2026-11-26T10:05:00Z"),
        ts("2026-11-26T10:08:00Z"),
    );
    let m_late = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("stop mandate"),
        ts("2026-11-26T10:15:00Z"),
        ts("2026-11-26T10:25:00Z"),
    );
    let m_third = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("stop mandate"),
        ts("2026-11-26T10:20:00Z"),
        ts("2026-11-26T10:30:00Z"),
    );
    let m_rev_id = m_early.ast.revocation_id();
    assert_eq!(m_rev_id, m_late.ast.revocation_id());
    assert_eq!(m_rev_id, m_third.ast.revocation_id());
    assert_us1_matrix_for_target(
        &chain,
        &req,
        &m_early,
        &m_late,
        &m_third,
        &DenyReason::MandateRevoked {
            hop: 0,
            mandate_id: m0_id,
            revocation_id: m_rev_id,
        },
    );

    let k_early = make_revocation(
        alice.clone(),
        RevocationTarget::Key(agent.key().clone()),
        eff,
        Some("stop key"),
        ts("2026-11-26T10:05:00Z"),
        ts("2026-11-26T10:08:00Z"),
    );
    let k_late = make_revocation(
        alice.clone(),
        RevocationTarget::Key(agent.key().clone()),
        eff,
        Some("stop key"),
        ts("2026-11-26T10:15:00Z"),
        ts("2026-11-26T10:25:00Z"),
    );
    let k_third = make_revocation(
        alice,
        RevocationTarget::Key(agent.key().clone()),
        eff,
        Some("stop key"),
        ts("2026-11-26T10:20:00Z"),
        ts("2026-11-26T10:30:00Z"),
    );
    let k_rev_id = k_early.ast.revocation_id();
    assert_eq!(k_rev_id, k_late.ast.revocation_id());
    assert_us1_matrix_for_target(
        &chain,
        &req,
        &k_early,
        &k_late,
        &k_third,
        &DenyReason::KeyRevoked {
            hop: 2,
            key_id: agent.key().clone(),
            revocation_id: k_rev_id,
        },
    );
}

fn assert_tie_control_pair(
    chain: &[VerifiedMandate],
    first: &VerifiedRevocation,
    second: &VerifiedRevocation,
    cutoff: i64,
    expected_deny: &DenyReason,
) {
    let single = singleton_snapshot(first.clone());
    assert_eq!(check_chain_revocations(chain, &single, cutoff - 1), Ok(()));
    assert_eq!(
        check_chain_revocations(chain, &single, cutoff),
        Err(expected_deny.clone())
    );

    let mut direct = RevocationSnapshot::new();
    direct.insert(first.clone()).unwrap();
    direct.insert(second.clone()).unwrap();
    assert_eq!(direct.len(), 1);
    assert_eq!(direct.iter().next().unwrap().1.proof, first.proof);

    let mut merged = singleton_snapshot(first.clone());
    merged.extend_from(&singleton_snapshot(second.clone()));
    assert_eq!(merged.len(), 1);
    assert_eq!(merged.iter().next().unwrap().1.proof, first.proof);

    for snap in [&direct, &merged] {
        assert_eq!(check_chain_revocations(chain, snap, cutoff - 1), Ok(()));
        assert_eq!(
            check_chain_revocations(chain, snap, cutoff),
            Err(expected_deny.clone())
        );
    }
}

#[test]
fn tied_cutoffs_retain_incumbent_and_match_single_statement_controls() {
    let (alice, _bob, _carol, agent, chain) = sample_three_hop_chain();
    let m0_id = chain[0].ast.mandate_id();

    let eff = ts("2026-11-26T10:00:00Z");
    let vf = ts("2026-11-26T10:05:00Z");
    let vu = ts("2026-11-26T10:08:00Z");
    let exact = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("tie-exact"),
        vf,
        vu,
    );
    let exact_deny = DenyReason::MandateRevoked {
        hop: 0,
        mandate_id: m0_id,
        revocation_id: exact.ast.revocation_id(),
    };
    assert_tie_control_pair(&chain, &exact, &exact, vf, &exact_deny);

    let mut eq_a = exact.clone();
    eq_a.proof.anchor_id = "anchor-incumbent".to_string();
    let mut eq_b = exact;
    eq_b.proof.anchor_id = "anchor-incoming".to_string();
    assert_tie_control_pair(&chain, &eq_a, &eq_b, vf, &exact_deny);
    assert_tie_control_pair(&chain, &eq_b, &eq_a, vf, &exact_deny);

    let common_eff = ts("2026-11-26T10:12:00Z");
    let mut early_start = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        common_eff,
        Some("common-eff"),
        ts("2026-11-26T10:05:00Z"),
        ts("2026-11-26T10:20:00Z"),
    );
    early_start.proof.anchor_id = "anchor-early-start".to_string();
    let mut later_start = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        common_eff,
        Some("common-eff"),
        ts("2026-11-26T10:09:00Z"),
        ts("2026-11-26T10:25:00Z"),
    );
    later_start.proof.anchor_id = "anchor-later-start".to_string();
    let eff_deny = DenyReason::MandateRevoked {
        hop: 0,
        mandate_id: m0_id,
        revocation_id: early_start.ast.revocation_id(),
    };
    assert_tie_control_pair(&chain, &early_start, &later_start, common_eff, &eff_deny);
    assert_tie_control_pair(&chain, &later_start, &early_start, common_eff, &eff_deny);

    let mut key_early_start = make_revocation(
        alice.clone(),
        RevocationTarget::Key(agent.key().clone()),
        common_eff,
        Some("common-eff-key"),
        ts("2026-11-26T10:05:00Z"),
        ts("2026-11-26T10:20:00Z"),
    );
    key_early_start.proof.anchor_id = "anchor-key-early-start".to_string();
    let mut key_later_start = make_revocation(
        alice,
        RevocationTarget::Key(agent.key().clone()),
        common_eff,
        Some("common-eff-key"),
        ts("2026-11-26T10:09:00Z"),
        ts("2026-11-26T10:25:00Z"),
    );
    key_later_start.proof.anchor_id = "anchor-key-later-start".to_string();
    let key_eff_deny = DenyReason::KeyRevoked {
        hop: 2,
        key_id: agent.key().clone(),
        revocation_id: key_early_start.ast.revocation_id(),
    };
    assert_tie_control_pair(
        &chain,
        &key_early_start,
        &key_later_start,
        common_eff,
        &key_eff_deny,
    );
    assert_tie_control_pair(
        &chain,
        &key_later_start,
        &key_early_start,
        common_eff,
        &key_eff_deny,
    );
}

#[test]
fn unrelated_unauthorized_and_separate_applicable_ids() {
    let (alice, bob, _carol, _agent, chain) = sample_three_hop_chain();
    let eve = actor(ActorKind::Human, "Eve", key('e'));
    let m0_id = chain[0].ast.mandate_id();
    let m1_id = chain[1].ast.mandate_id();
    let t_before = ts("2026-11-26T10:04:59Z");
    let t_at = ts("2026-11-26T10:05:00Z");

    let dup_early = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        ts("2026-11-26T10:00:00Z"),
        Some("dup"),
        t_at,
        ts("2026-11-26T10:08:00Z"),
    );
    let dup_late = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        ts("2026-11-26T10:00:00Z"),
        Some("dup"),
        ts("2026-11-26T10:15:00Z"),
        ts("2026-11-26T10:25:00Z"),
    );
    let unrelated = make_revocation(
        alice,
        RevocationTarget::Mandate(MandateId::sha256(b"unrelated-mandate")),
        ts("2026-11-26T10:00:00Z"),
        None,
        ts("2026-11-26T10:00:00Z"),
        ts("2026-11-26T10:03:00Z"),
    );
    let unauthorized = make_revocation(
        eve,
        RevocationTarget::Mandate(m0_id),
        ts("2026-11-26T10:00:00Z"),
        None,
        ts("2026-11-26T10:00:00Z"),
        ts("2026-11-26T10:03:00Z"),
    );

    let mut snap = RevocationSnapshot::new();
    let dup_id = snap.insert(dup_late).unwrap();
    snap.insert(dup_early).unwrap();
    snap.insert(unrelated).unwrap();
    snap.insert(unauthorized).unwrap();
    assert_eq!(snap.len(), 3);
    assert_eq!(check_chain_revocations(&chain, &snap, t_before), Ok(()));
    assert_eq!(
        check_chain_revocations(&chain, &snap, t_at),
        Err(DenyReason::MandateRevoked {
            hop: 0,
            mandate_id: m0_id,
            revocation_id: dup_id,
        })
    );

    // Separate applicable ID revokes chain while duplicated ID is ineligible at 10:04:59Z.
    let separate_m1 = make_revocation(
        bob,
        RevocationTarget::Mandate(m1_id),
        ts("2026-11-26T10:00:00Z"),
        Some("early-hop1"),
        ts("2026-11-26T10:00:00Z"),
        ts("2026-11-26T10:03:00Z"),
    );
    let separate_m1_id = snap.insert(separate_m1).unwrap();
    assert_eq!(
        check_chain_revocations(&chain, &snap, t_before),
        Err(DenyReason::MandateRevoked {
            hop: 1,
            mandate_id: m1_id,
            revocation_id: separate_m1_id,
        })
    );
    // At 10:05:00Z root-first hop order puts hop 0 ahead of hop 1.
    assert_eq!(
        check_chain_revocations(&chain, &snap, t_at),
        Err(DenyReason::MandateRevoked {
            hop: 0,
            mandate_id: m0_id,
            revocation_id: dup_id,
        })
    );
}

fn assert_competing_id_orders(
    chain: &[VerifiedMandate],
    base: &RevocationSnapshot,
    a: &VerifiedRevocation,
    b: &VerifiedRevocation,
    now: i64,
    expected: &DenyReason,
) -> RevocationSnapshot {
    assert_ne!(a.ast.revocation_id(), b.ast.revocation_id());
    let mut last = base.clone();
    for (first, second) in [(a.clone(), b.clone()), (b.clone(), a.clone())] {
        let mut s = base.clone();
        s.insert(first).unwrap();
        s.insert(second).unwrap();
        assert_eq!(
            check_chain_revocations(chain, &s, now),
            Err(expected.clone())
        );
        last = s;
    }
    last
}

#[test]
fn competing_applicable_distinct_ids_pin_hop_target_and_id_precedence() {
    let (alice, bob, _carol, _agent, chain) = sample_three_hop_chain();
    let m0_id = chain[0].ast.mandate_id();
    let t_at = ts("2026-11-26T10:05:00Z");
    let t_end = ts("2026-11-26T10:10:00Z");
    let eff = ts("2026-11-26T10:00:00Z");

    let to_key_rev = make_revocation(
        alice.clone(),
        RevocationTarget::Key(bob.key().clone()),
        eff,
        None,
        t_at,
        t_end,
    );
    let mut to_base = RevocationSnapshot::new();
    let to_key_id = to_base.insert(to_key_rev).unwrap();
    assert_eq!(
        check_chain_revocations(&chain, &to_base, t_at),
        Err(DenyReason::KeyRevoked {
            hop: 0,
            key_id: bob.key().clone(),
            revocation_id: to_key_id,
        })
    );

    let from_key_a = make_revocation(
        alice.clone(),
        RevocationTarget::Key(alice.key().clone()),
        eff,
        Some("from-key-alpha"),
        t_at,
        t_end,
    );
    let from_key_b = make_revocation(
        alice.clone(),
        RevocationTarget::Key(alice.key().clone()),
        eff,
        Some("from-key-beta"),
        t_at,
        t_end,
    );
    let min_from_key_id = from_key_a
        .ast
        .revocation_id()
        .min(from_key_b.ast.revocation_id());
    let base = assert_competing_id_orders(
        &chain,
        &to_base,
        &from_key_a,
        &from_key_b,
        t_at,
        &DenyReason::KeyRevoked {
            hop: 0,
            key_id: alice.key().clone(),
            revocation_id: min_from_key_id,
        },
    );

    let mandate_a = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("reason-alpha"),
        t_at,
        t_end,
    );
    let mandate_b = make_revocation(
        alice,
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("reason-beta"),
        t_at,
        t_end,
    );
    let min_id = mandate_a
        .ast
        .revocation_id()
        .min(mandate_b.ast.revocation_id());
    assert_competing_id_orders(
        &chain,
        &base,
        &mandate_a,
        &mandate_b,
        t_at,
        &DenyReason::MandateRevoked {
            hop: 0,
            mandate_id: m0_id,
            revocation_id: min_id,
        },
    );
}

#[test]
fn same_id_admission_validates_before_lookup_and_preserves_snapshot() {
    let (alice, _bob, _carol, _agent, chain) = sample_three_hop_chain();
    let m0_id = chain[0].ast.mandate_id();
    let eff = ts("2026-11-26T10:00:00Z");
    let t_earlier = ts("2026-11-26T10:02:00Z");

    let valid = make_revocation(
        alice.clone(),
        RevocationTarget::Mandate(m0_id),
        eff,
        Some("admission-check"),
        ts("2026-11-26T10:05:00Z"),
        ts("2026-11-26T10:08:00Z"),
    );

    let mut empty_window = valid.clone();
    empty_window.proof.valid_from = t_earlier;
    empty_window.proof.valid_until = t_earlier;

    let wrong_key = key('e');
    let mut bad_signer = valid.clone();
    bad_signer.proof.valid_from = t_earlier;
    bad_signer.proof.signer_key = wrong_key.clone();

    let mut bad_kind = valid.clone();
    bad_kind.proof.valid_from = t_earlier;
    bad_kind.proof.actor_kind = ActorKind::Agent;

    let cases = [
        (
            empty_window,
            RevocationProofError::ProofShape(ProofShapeError::InvertedValidityWindow {
                valid_from: t_earlier,
                valid_until: t_earlier,
            }),
        ),
        (
            bad_signer,
            RevocationProofError::SignerMismatch {
                proof_key: wrong_key,
                by_key: alice.key().clone(),
            },
        ),
        (
            bad_kind,
            RevocationProofError::ActorKindMismatch {
                proof_kind: ActorKind::Agent,
                by_kind: ActorKind::Human,
            },
        ),
    ];

    for (invalid, expected_err) in cases {
        assert_eq!(invalid.ast.revocation_id(), valid.ast.revocation_id());

        let mut with_valid = singleton_snapshot(valid.clone());
        let before = with_valid.clone();
        assert_eq!(
            with_valid.insert(invalid.clone()),
            Err(expected_err.clone())
        );
        assert_eq!(with_valid, before);

        let mut empty = RevocationSnapshot::new();
        assert_eq!(empty.insert(invalid), Err(expected_err));
        assert!(empty.is_empty());
        assert_eq!(empty.insert(valid.clone()), Ok(valid.ast.revocation_id()));
        assert_eq!(empty.len(), 1);
    }
}
