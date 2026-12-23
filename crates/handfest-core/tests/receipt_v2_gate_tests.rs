use handfest_core as fixture_types;

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared test fixtures and wire vectors"
)]
#[path = "common/receipt_v2_oracle.rs"]
mod support;
use support::fixtures::{
    dec, emit_prepare_row_decoded, emit_prepare_row_verified, frame_v2, hex32, k,
    make_verified_mandate, proof_for, seat_child_ast, ts, valentin_root_ast, IndepEvidence,
};
use support::refusals::{deny, permit, pinned_genesis, verify_linked_denial_case, DenialCase};
use support::wire as oracle;

use std::collections::{BTreeMap, BTreeSet};

use handfest_core::ast::{
    ActionPat, ActorDecl, AstError, Decimal, HandfestAstBuilder, KeyId, MandateId, Predicate,
    Quota, ResourceSel, Scalar, MAX_RFC3339_TIMESTAMP, MIN_RFC3339_TIMESTAMP,
};
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::gate::{
    authorize, authorize_v2, authorize_v2_with_reason, authorize_v2_with_revocations,
    authorize_with_revocations, build_denial_receipt, build_denial_receipt_v2,
    check_receipt_timestamp, ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedAnchorProof,
    VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::{
    ChargeKnowledge, EvidenceDigest, EvidenceKnowledge, EvidenceState, ReceiptCursor, ReceiptError,
    ReceiptField, ReceiptInput, ReceiptResource, ReceiptV2, ReceiptVersion, RefusalCode, VerdictV2,
    VerifiedReceipt, VerifiedVerdict,
};
use handfest_core::revocation::{
    check_chain_revocations, DenyReason, RevocationAst, RevocationTarget,
};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};

fn merge_req() -> ActionRequest {
    ActionRequest {
        actor_key: k("ed25519:7f01aa99"),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    }
}

fn fixture_req() -> ActionRequest {
    ActionRequest {
        actor_key: KeyId::new("ed25519", "fixture").unwrap(),
        action: "repo.read".into(),
        resource_kind: "repo".into(),
        resource_id: "sample".into(),
    }
}

fn two_sum_genesis_frame() -> (Vec<u8>, MandateId) {
    let req = fixture_req();
    let id11 = MandateId([0x11; 32]);
    let id22 = MandateId([0x22; 32]);
    frame_v2(
        None,
        &[id22, id11],
        &req,
        1_800_000_000,
        VerdictV2::Permit,
        &[
            (
                id11,
                1,
                vec![
                    ("EUR", "resource.total", "2.0"),
                    ("USD", "resource.amount", "0.0000000000000000000000000001"),
                ],
            ),
            (id22, 1, vec![]),
        ],
        EvidenceState::Evaluated(EvidenceDigest([0x33; 32])),
    )
}

type TwoHopFixture = (
    Vec<VerifiedMandate>,
    MandateId,
    MandateId,
    ActionRequest,
    VerifiedFacts,
    i64,
);

fn make_two_hop_sum_chain(root_limits: Vec<Quota>, child_limits: Vec<Quota>) -> TwoHopFixture {
    let mut rb = valentin_root_ast().into_builder();
    rb.where_clauses.clear();
    rb.limits = root_limits;
    let root = rb.build().unwrap();
    let root_id = root.mandate_id();

    let mut cb = seat_child_ast(root_id).into_builder();
    cb.where_clauses.clear();
    cb.limits = child_limits;
    let child = cb.build().unwrap();
    let child_id = child.mandate_id();

    let chain = vec![
        make_verified_mandate(
            proof_for(
                &root,
                AssuranceLevel::QualifiedQes,
                "2026-11-24T17:00:00Z",
                "2026-11-25T02:00:00Z",
            ),
            root,
        ),
        make_verified_mandate(
            proof_for(
                &child,
                AssuranceLevel::LocalKey,
                "2026-11-24T17:59:00Z",
                "2026-11-24T18:05:00Z",
            ),
            child,
        ),
    ];
    let req = merge_req();
    let facts = VerifiedFacts::new();
    let now = ts("2026-11-24T18:01:30Z");
    (chain, root_id, child_id, req, facts, now)
}

/// `(hop, ordinal, prior)` for each call limit that is read.
type CallRead = (u64, u64, Option<u64>);
/// `(hop, ordinal, unit, field, fact, prior)` for each sum limit that is read.
type SumRead<'a> = (u64, u64, &'a str, &'a str, &'a str, Option<&'a str>);

/// Every observation of a request that reaches the listed quota reads.
fn quota_evidence(
    (chain, req, now): (&[VerifiedMandate], &ActionRequest, i64),
    calls: &[CallRead],
    sums: &[SumRead<'_>],
) -> Vec<oracle::OracleObservation> {
    let mut ev = IndepEvidence::default();
    ev.add_valid_preamble(chain, req, now, true);
    for &(hop, ordinal, prior) in calls {
        ev.push(oracle::obs_call_prior(hop, ordinal, prior));
    }
    for &(hop, ordinal, unit, field, fact, prior) in sums {
        ev.put(
            IndepEvidence::sum_key(19, hop, ordinal, unit, field),
            IndepEvidence::val_dec(fact),
        );
        ev.push(oracle::obs_sum_prior(hop, ordinal, unit, field, prior));
    }
    ev.observations()
}

#[test]
fn t013_mixed_quotas_28_place_delta_zero_vs_absent_and_scale_invariance() {
    let delta_28 = dec("0.0000000000000000000000000001");
    let (chain, root_id, child_id, req, _, now) = make_two_hop_sum_chain(
        vec![
            Quota::sum(dec("100.0"), "USD", "resource.amount").unwrap(),
            Quota::sum(dec("50.0"), "EUR", "resource.amount").unwrap(),
            Quota::sum(dec("20.0"), "USD", "resource.fee").unwrap(),
        ],
        vec![
            Quota::Calls(5),
            Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap(),
            Quota::sum(dec("50.0"), "EUR", "resource.amount").unwrap(),
            Quota::sum(dec("20.0"), "USD", "resource.fee").unwrap(),
        ],
    );

    let facts_a = VerifiedFacts::new()
        .with("resource.amount", Scalar::Decimal(delta_28))
        .with("resource.fee", Scalar::Decimal(Decimal::ZERO));
    let facts_b = VerifiedFacts::new()
        .with("resource.fee", Scalar::Decimal(Decimal::new(0, 6).unwrap()))
        .with(
            "resource.amount",
            Scalar::Decimal(Decimal::new(1, 28).unwrap()),
        );

    let mut usage = QuotaSnapshot::new();
    usage.set_calls(root_id, 3);
    usage.set_sum(root_id, "USD", "resource.amount", dec("1.5"));
    usage.set_sum(child_id, "USD", "resource.amount", dec("0.25"));

    // Canonical limits sort calls first, then by bound. The child row exists, so its unset call
    // count is a present zero.
    let tiny = "0.0000000000000000000000000001";
    let observed = quota_evidence(
        (&chain, &req, now),
        &[(1, 0, Some(0))],
        &[
            (0, 0, "USD", "resource.fee", "0.0", None),
            (0, 1, "EUR", "resource.amount", tiny, None),
            (0, 2, "USD", "resource.amount", tiny, Some("1.5")),
            (1, 1, "USD", "resource.amount", tiny, Some("0.25")),
            (1, 2, "USD", "resource.fee", "0.0", None),
            (1, 3, "EUR", "resource.amount", tiny, None),
        ],
    );
    let sums = vec![
        ("EUR", "resource.amount", tiny),
        ("USD", "resource.amount", tiny),
        ("USD", "resource.fee", "0.0"),
    ];
    let groups = [(root_id, 1, sums.clone()), (child_id, 1, sums)];
    let [frame_a, frame_b] = [&facts_a, &facts_b]
        .map(|facts| permit(&chain, &req, facts, &usage, now, (&groups, &observed)));
    assert_eq!(frame_a, frame_b);

    let decoded = ReceiptV2::decode(&frame_a).unwrap();
    assert_eq!(decoded.chain_ids(), &[root_id, child_id]);
    assert_eq!(decoded.charges().len(), 2);
    let mut expected_ids = [root_id, child_id];
    expected_ids.sort();
    for (idx, &mid) in expected_ids.iter().enumerate() {
        let g = &decoded.charges()[idx];
        assert_eq!(g.mandate_id(), mid);
        assert_eq!(g.calls(), 1);
        let sums: Vec<(&str, &str, Decimal)> = g
            .sums()
            .iter()
            .map(|s| (s.unit(), s.field(), s.amount()))
            .collect();
        assert_eq!(
            sums,
            vec![
                ("EUR", "resource.amount", delta_28),
                ("USD", "resource.amount", delta_28),
                ("USD", "resource.fee", Decimal::ZERO),
            ]
        );
    }

    let (call_chain, call_root, call_child, req, _, now) =
        make_two_hop_sum_chain(vec![Quota::Calls(5)], vec![Quota::Calls(2)]);
    let call_frame = permit(
        &call_chain,
        &req,
        &VerifiedFacts::new(),
        &QuotaSnapshot::new(),
        now,
        (
            &[(call_root, 1, vec![]), (call_child, 1, vec![])],
            &quota_evidence((&call_chain, &req, now), &[(0, 0, None), (1, 0, None)], &[]),
        ),
    );
    let d_call = ReceiptV2::decode(&call_frame).unwrap();
    assert_eq!(d_call.charges().len(), 2);
    for g in d_call.charges() {
        assert_eq!(g.calls(), 1);
        assert!(g.sums().is_empty());
    }
}

#[test]
fn t013_asymmetric_two_hop_and_distinct_same_key_priors() {
    let (chain, root_id, child_id, req, _, now) = make_two_hop_sum_chain(
        vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()],
        vec![
            Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap(),
            Quota::sum(dec("3.0"), "EUR", "resource.fee").unwrap(),
        ],
    );
    let facts = VerifiedFacts::new()
        .with("resource.amount", Scalar::Decimal(dec("2.0")))
        .with("resource.fee", Scalar::Decimal(dec("1.5")));
    let usd = ("USD", "resource.amount", "2.0");
    let groups = [
        (root_id, 1, vec![usd]),
        (child_id, 1, vec![("EUR", "resource.fee", "1.5"), usd]),
    ];
    let observed = quota_evidence(
        (&chain, &req, now),
        &[],
        &[
            (0, 0, "USD", "resource.amount", "2.0", None),
            (1, 0, "EUR", "resource.fee", "1.5", None),
            (1, 1, "USD", "resource.amount", "2.0", None),
        ],
    );
    let usage = QuotaSnapshot::new();
    let frame = permit(&chain, &req, &facts, &usage, now, (&groups, &observed));
    let d = ReceiptV2::decode(&frame).unwrap();
    assert_eq!(d.charges().len(), 2);
    for g in d.charges() {
        assert_eq!(g.calls(), 1);
        let sums: Vec<(&str, &str, Decimal)> = g
            .sums()
            .iter()
            .map(|s| (s.unit(), s.field(), s.amount()))
            .collect();
        if g.mandate_id() == root_id {
            assert_eq!(sums, vec![("USD", "resource.amount", dec("2.0"))]);
        } else {
            assert_eq!(g.mandate_id(), child_id);
            assert_eq!(
                sums,
                vec![
                    ("EUR", "resource.fee", dec("1.5")),
                    ("USD", "resource.amount", dec("2.0"))
                ]
            );
        }
    }

    let (chain2, r2_id, c2_id, req2, _, now2) = make_two_hop_sum_chain(
        vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()],
        vec![Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap()],
    );
    let facts2 = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("2.0")));
    let mut usage2 = QuotaSnapshot::new();
    usage2.set_sum(r2_id, "USD", "resource.amount", dec("4.0"));
    usage2.set_sum(c2_id, "USD", "resource.amount", dec("3.0"));

    let groups = [(r2_id, 1, vec![usd]), (c2_id, 1, vec![usd])];
    let observed = quota_evidence(
        (&chain2, &req2, now2),
        &[],
        &[
            (0, 0, "USD", "resource.amount", "2.0", Some("4.0")),
            (1, 0, "USD", "resource.amount", "2.0", Some("3.0")),
        ],
    );
    permit(&chain2, &req2, &facts2, &usage2, now2, (&groups, &observed));
}

#[test]
fn t013_t014_repeated_sum_bounds_three_sum_priors_and_raw_evaluated_requests() {
    let mut base_b = valentin_root_ast().into_builder();
    base_b.where_clauses.clear();
    let req_root = ActionRequest {
        actor_key: k("ed25519:3c8d19f2"),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    let now = ts("2026-11-24T18:01:30Z");

    let q5 = Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap();
    let q10 = Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap();
    let chain_with = |limits: Vec<Quota>| {
        let mut b = base_b.clone();
        b.limits = limits;
        let ast = b.build().unwrap();
        let proof = proof_for(
            &ast,
            AssuranceLevel::QualifiedQes,
            "2026-11-24T17:00:00Z",
            "2026-11-25T02:00:00Z",
        );
        (ast.mandate_id(), vec![make_verified_mandate(proof, ast)])
    };
    let evidence = |chain: &[VerifiedMandate], amount: &str, ordinals: u64| {
        let mut ev = IndepEvidence::default();
        ev.add_valid_preamble(chain, &req_root, now, true);
        for ord in 0..ordinals {
            ev.put(
                IndepEvidence::sum_key(19, 0, ord, "USD", "resource.amount"),
                IndepEvidence::val_dec(amount),
            );
            ev.put(
                IndepEvidence::sum_key(20, 0, ord, "USD", "resource.amount"),
                IndepEvidence::val_absent(),
            );
        }
        ev.observations()
    };
    let facts = |amount| VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec(amount)));
    let run_permit = |chain: &[VerifiedMandate], id, amount, ordinals| {
        permit(
            chain,
            &req_root,
            &facts(amount),
            &QuotaSnapshot::new(),
            now,
            (
                &[(id, 1, vec![("USD", "resource.amount", amount)])],
                &evidence(chain, amount, ordinals),
            ),
        )
    };

    let mut frames = Vec::new();
    for limits in [vec![q5.clone(), q10.clone()], vec![q10.clone(), q5.clone()]] {
        let (id, chain) = chain_with(limits);
        assert_eq!(chain[0].ast.limits().len(), 2);
        let at_5 = run_permit(&chain, id, "5.0", 2);
        // The tighter bound sorts first, so the second ordinal is never read.
        let over = deny(
            &chain,
            &req_root,
            &facts("6.0"),
            &QuotaSnapshot::new(),
            now,
            (
                RefusalCode::SumQuotaExceeded,
                &format!(
                    "hop 0 ({id}): sum quota exceeded for 'resource.amount' (6.0 USD > 5.0 USD)"
                ),
                &evidence(&chain, "6.0", 1),
            ),
        );
        assert_eq!(run_permit(&chain, id, "5.0", 2), at_5);
        frames.push((at_5, over));
    }
    assert_eq!(frames[0], frames[1]);

    let (loose_id, chain_loose) = chain_with(vec![q10]);
    run_permit(&chain_loose, loose_id, "6.0", 1);
}

fn three_sum_mandate_fixture() -> (
    Vec<VerifiedMandate>,
    MandateId,
    ActionRequest,
    VerifiedFacts,
    QuotaSnapshot,
) {
    let leaf_base = seat_child_ast(valentin_root_ast().mandate_id());
    let mut b3 = leaf_base.into_builder();
    b3.parent = None;
    b3.where_clauses.clear();
    b3.limits = vec![
        Quota::sum(dec("10.0"), "EUR", "resource.amount").unwrap(),
        Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap(),
        Quota::sum(dec("10.0"), "USD", "resource.fee").unwrap(),
    ];
    let ast3 = b3.build().unwrap();
    let id3 = ast3.mandate_id();
    assert_eq!(
        id3.to_string(),
        "sha256:e7712d98fd035776eeca2553deb9018a2b7ed515ab6e974c6cba7e8947b43933"
    );
    let chain3 = vec![make_verified_mandate(
        proof_for(
            &ast3,
            AssuranceLevel::LocalKey,
            "2026-11-24T17:59:00Z",
            "2026-11-24T18:05:00Z",
        ),
        ast3,
    )];
    let req3 = merge_req();
    let facts3 = VerifiedFacts::new()
        .with("resource.amount", Scalar::Decimal(dec("2.0")))
        .with("resource.fee", Scalar::Decimal(dec("1.5")));
    let mut usage3 = QuotaSnapshot::new();
    usage3.set_sum(id3, "EUR", "resource.amount", dec("8.0"));
    usage3.set_sum(id3, "USD", "resource.amount", dec("7.0"));
    usage3.set_sum(id3, "USD", "resource.fee", dec("5.0"));
    (chain3, id3, req3, facts3, usage3)
}

#[test]
fn t013_three_sum_priors_in_one_mandate_permit() {
    let (chain3, id3, req3, facts3, usage3) = three_sum_mandate_fixture();
    let now = 1_795_543_290;
    let snap = usage3.clone();
    let observed = quota_evidence(
        (&chain3, &req3, now),
        &[],
        &[
            (0, 0, "EUR", "resource.amount", "2.0", Some("8.0")),
            (0, 1, "USD", "resource.amount", "2.0", Some("7.0")),
            (0, 2, "USD", "resource.fee", "1.5", Some("5.0")),
        ],
    );
    let sums = vec![
        ("EUR", "resource.amount", "2.0"),
        ("USD", "resource.amount", "2.0"),
        ("USD", "resource.fee", "1.5"),
    ];
    let expected = (&[(id3, 1, sums)][..], &observed[..]);
    permit(&chain3, &req3, &facts3, &usage3, now, expected);
    assert_eq!(usage3, snap);
}

#[test]
fn t014_three_sum_priors_isolated_limit_crossings_and_restore() {
    let (chain3, id3, req3, facts3, usage3_snap) = three_sum_mandate_fixture();
    let baseline =
        authorize_v2(&chain3, &req3, &facts3, &usage3_snap, 1_795_543_290, None).encode();
    for (fail_ord, unit, field, totals) in [
        (0u64, "EUR", "resource.amount", "11.0 EUR > 10.0 EUR"),
        (1u64, "USD", "resource.amount", "11.0 USD > 10.0 USD"),
        (2u64, "USD", "resource.fee", "10.5 USD > 10.0 USD"),
    ] {
        let mut u = usage3_snap.clone();
        u.set_sum(id3, unit, field, dec("9.0"));
        let mut ev_d = IndepEvidence::default();
        ev_d.add_valid_preamble(&chain3, &req3, 1_795_543_290, true);
        for (ord, uu, ff, fv, pv) in [
            (
                0u64,
                "EUR",
                "resource.amount",
                "2.0",
                if fail_ord == 0 { "9.0" } else { "8.0" },
            ),
            (
                1u64,
                "USD",
                "resource.amount",
                "2.0",
                if fail_ord == 1 { "9.0" } else { "7.0" },
            ),
            (
                2u64,
                "USD",
                "resource.fee",
                "1.5",
                if fail_ord == 2 { "9.0" } else { "5.0" },
            ),
        ] {
            if ord <= fail_ord {
                ev_d.put(
                    IndepEvidence::sum_key(19, 0, ord, uu, ff),
                    IndepEvidence::val_dec(fv),
                );
                ev_d.put(
                    IndepEvidence::sum_key(20, 0, ord, uu, ff),
                    IndepEvidence::val_dec(pv),
                );
            }
        }
        let untouched = u.clone();
        deny(
            &chain3,
            &req3,
            &facts3,
            &u,
            1_795_543_290,
            (
                RefusalCode::SumQuotaExceeded,
                &format!("hop 0 ({id3}): sum quota exceeded for '{field}' ({totals})"),
                &ev_d.observations(),
            ),
        );
        assert_eq!(u, untouched);
    }
    assert_eq!(
        authorize_v2(&chain3, &req3, &facts3, &usage3_snap, 1_795_543_290, None).encode(),
        baseline
    );
}

fn raw_request_root_fixture() -> (Vec<VerifiedMandate>, MandateId, ActionRequest, i64) {
    let mut raw_b = valentin_root_ast().into_builder();
    raw_b.where_clauses.clear();
    raw_b.limits.clear();
    let raw_ast = raw_b.build().unwrap();
    let raw_id = raw_ast.mandate_id();
    let raw_chain = vec![make_verified_mandate(
        proof_for(
            &raw_ast,
            AssuranceLevel::QualifiedQes,
            "2026-11-24T17:00:00Z",
            "2026-11-25T02:00:00Z",
        ),
        raw_ast,
    )];
    let lit_req = ActionRequest {
        actor_key: k("ed25519:3c8d19f2"),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/a\"b\\c".into(),
    };
    (raw_chain, raw_id, lit_req, ts("2026-11-24T18:01:30Z"))
}

#[test]
fn t013_raw_evaluated_request_fields_on_permit() {
    let (raw_chain, raw_id, lit_req, now) = raw_request_root_fixture();
    let (_, v1_lit) = authorize(
        &raw_chain,
        &lit_req,
        &VerifiedFacts::new(),
        &QuotaSnapshot::new(),
        now,
        None,
    );
    assert_eq!(v1_lit.resource, "repo \"feedback-loop-ai/a\\\"b\\\\c\"");
    let observed = quota_evidence((&raw_chain, &lit_req, now), &[], &[]);
    let frame = permit(
        &raw_chain,
        &lit_req,
        &VerifiedFacts::new(),
        &QuotaSnapshot::new(),
        now,
        (&[(raw_id, 1, vec![])], &observed),
    );
    for r_lit in [
        authorize_v2(
            &raw_chain,
            &lit_req,
            &VerifiedFacts::new(),
            &QuotaSnapshot::new(),
            now,
            None,
        ),
        authorize_v2_with_revocations(
            &raw_chain,
            &lit_req,
            &VerifiedFacts::new(),
            &QuotaSnapshot::new(),
            &RevocationSnapshot::new(),
            now,
            None,
        ),
    ] {
        assert_eq!(r_lit.encode(), frame);
        assert_eq!(
            (r_lit.verdict(), r_lit.resource_id()),
            (VerdictV2::Permit, "feedback-loop-ai/a\"b\\c")
        );
        assert_eq!(
            (
                r_lit.charges().len(),
                r_lit.charges()[0].mandate_id(),
                r_lit.charges()[0].calls()
            ),
            (1, raw_id, 1)
        );
        assert!(r_lit.charges()[0].sums().is_empty());
        let mut c = ReceiptCursor::new();
        let v = c.append(ReceiptInput::V2(&r_lit.encode())).unwrap();
        assert_eq!(
            v.resource(),
            ReceiptResource::Structured {
                kind: "repo",
                id: "feedback-loop-ai/a\"b\\c"
            }
        );
    }
}

#[test]
fn t014_raw_evaluated_request_fields_on_three_reached_denials() {
    let (_, _, mut req, _) = raw_request_root_fixture();
    req.action.push('\n');
    check_request_denial(
        &req,
        RefusalCode::InvalidAction,
        9,
        r"invalid concrete action 'git.pr.merge\n'",
    );
    req.action.pop();
    req.resource_kind.push('\n');
    check_request_denial(
        &req,
        RefusalCode::InvalidResourceKind,
        10,
        r"invalid resource kind 'repo\n'",
    );
    req.resource_kind.pop();
    req.resource_id.push('\n');
    check_request_denial(
        &req,
        RefusalCode::InvalidResourceId,
        11,
        r#"invalid resource id "feedback-loop-ai/a\"b\\c\n""#,
    );
}

#[test]
fn marked_request_fields_survive_the_wire_but_never_appear_in_diagnostics() {
    let (_, _, req, _) = raw_request_root_fixture();
    for (bad, code, scope, reason) in [
        (
            ActionRequest {
                action: "hf109action.private\n".into(),
                ..req.clone()
            },
            RefusalCode::InvalidAction,
            9,
            r"invalid concrete action 'hf109action.private\n'",
        ),
        (
            ActionRequest {
                resource_kind: "hf109kind\n".into(),
                ..req.clone()
            },
            RefusalCode::InvalidResourceKind,
            10,
            r"invalid resource kind 'hf109kind\n'",
        ),
        (
            ActionRequest {
                resource_id: "feedback-loop-ai/hf109id\n".into(),
                ..req
            },
            RefusalCode::InvalidResourceId,
            11,
            r#"invalid resource id "feedback-loop-ai/hf109id\n""#,
        ),
    ] {
        check_request_denial(&bad, code, scope, reason);
    }
}

fn check_request_denial(req: &ActionRequest, code: RefusalCode, stop_scope: u8, reason: &str) {
    let (chain, id, _, now) = raw_request_root_fixture();
    let mut ev = IndepEvidence::default();
    ev.add_valid_preamble(&chain, req, now, true);
    ev.0.retain(|key, _| !matches!(key.as_slice(), [scope @ (10 | 11)] if *scope > stop_scope));
    let observed = EvidenceState::Evaluated(ev.seal().1);
    let facts = VerifiedFacts::new();
    let usage = QuotaSnapshot::new();
    let empty = RevocationSnapshot::new();
    for (verdict, legacy) in [
        authorize(&chain, req, &facts, &usage, now, None),
        authorize_with_revocations(&chain, req, &facts, &usage, &empty, now, None),
    ] {
        assert!(
            matches!(&verdict, Verdict::Deny { reason: actual } if actual == reason),
            "wrong legacy reason"
        );
        assert!(legacy.verify_hash());
    }
    let plain = authorize_v2(&chain, req, &facts, &usage, now, None);
    let explicit = authorize_v2_with_revocations(&chain, req, &facts, &usage, &empty, now, None);
    let early = build_denial_receipt_v2(vec![id], req, now, None).unwrap();
    for (r, denial, evidence) in [
        (plain, code, observed),
        (explicit, code, observed),
        (early, RefusalCode::PreGate, EvidenceState::NotEvaluated),
    ] {
        let verdict = VerdictV2::Deny(denial);
        assert_eq!(r.verdict(), verdict);
        assert!(r.charges().is_empty());
        assert_eq!(r.evidence(), evidence);
        let (frame, tip) = frame_v2(None, &[id], req, now, verdict, &[], evidence);
        assert!(r.encode() == frame, "wrong request frame");
        let decoded = ReceiptV2::decode(&frame).unwrap();
        let mut c = ReceiptCursor::new();
        let input = ReceiptInput::V2(&frame);
        let view = c.append(input).unwrap();
        c.verify_tip(Some(tip)).unwrap();
        assert!(view.action() == req.action);
        assert!(
            matches!(view.resource(), ReceiptResource::Structured { kind, id }
                if kind == req.resource_kind && id == req.resource_id)
        );
        let inner = view.as_v2().unwrap();
        for typed in [&r, &decoded, inner] {
            assert!(
                typed.action() == req.action
                    && typed.resource_kind() == req.resource_kind
                    && typed.resource_id() == req.resource_id
            );
        }
        for marker in ["hf109action", "hf109kind", "hf109id"] {
            if ![&req.action, &req.resource_kind, &req.resource_id]
                .iter()
                .any(|field| field.contains(marker))
            {
                continue;
            }
            assert!(frame.windows(marker.len()).any(|w| w == marker.as_bytes()));
            for diagnostic in [
                &r as &dyn std::fmt::Debug,
                &decoded,
                &view,
                inner,
                &view.resource(),
                &input,
            ] {
                assert!(
                    !format!("{diagnostic:?}").contains(marker),
                    "request field in Debug"
                );
                assert!(
                    !format!("{diagnostic:#?}").contains(marker),
                    "request field in alternate Debug"
                );
            }
        }
    }
}

#[test]
fn t013_t014_max_decimal_and_repeated_call_bounds() {
    let leaf_base = seat_child_ast(valentin_root_ast().mandate_id());
    let req = merge_req();
    let now = ts("2026-11-24T18:01:30Z");

    // Repeated call limits in both source orders (ID 28cf6c67...d18c4).
    let expected_call_id = MandateId(hex32(
        "28cf6c673685425c79ef90f6e41ea94a7898e52d0529e1d948389db24e6d18c4",
    ));
    for (order_idx, limits) in [
        vec![Quota::Calls(1), Quota::Calls(5)],
        vec![Quota::Calls(5), Quota::Calls(1)],
    ]
    .into_iter()
    .enumerate()
    {
        let mut b = leaf_base.clone().into_builder();
        b.parent = None;
        b.where_clauses.clear();
        b.limits = limits;
        let ast = b.build().unwrap();
        assert_eq!(ast.mandate_id(), expected_call_id);
        let chain = vec![make_verified_mandate(
            proof_for(
                &ast,
                AssuranceLevel::LocalKey,
                "2026-11-24T17:59:00Z",
                "2026-11-24T18:05:00Z",
            ),
            ast,
        )];

        let mut u0 = QuotaSnapshot::new();
        u0.set_calls(expected_call_id, 0);
        let facts = VerifiedFacts::new();
        let at_zero = quota_evidence(
            (&chain, &req, now),
            &[(0, 0, Some(0)), (0, 1, Some(0))],
            &[],
        );
        let groups = [(expected_call_id, 1, vec![])];
        let permitted = permit(&chain, &req, &facts, &u0, now, (&groups, &at_zero));
        let v0 = pinned_genesis(
            &[expected_call_id],
            &permitted,
            &at_zero,
            (
                17,
                620,
                287,
                "0f52a01827fb83e7fd5ac882478764651da86efd08791efa17708cba02a386a1",
                "a6ae910e0c93a2134ab9953964b39dd6c6a8afc3e4215a785f999d53d421a0d6",
            ),
        );

        let mut u1 = QuotaSnapshot::new();
        u1.set_calls(expected_call_id, 1);
        let at_one = quota_evidence((&chain, &req, now), &[(0, 0, Some(1))], &[]);
        let reason = format!("hop 0 ({expected_call_id}): call quota exhausted (1/1)");
        let expected = (
            RefusalCode::CallQuotaExhausted,
            reason.as_str(),
            &at_one[..],
        );
        let denied = deny(&chain, &req, &facts, &u1, now, expected).4;
        let v1 = pinned_genesis(
            &[expected_call_id],
            &denied,
            &at_one,
            (
                16,
                586,
                240,
                "925bd398d0883cc15287883cbd62875552a29a0cda133ecc19b853b05759c7a8",
                "ff15bb3d451e5e5788603b341faf2fc262c55c4669df0cad4af287a01a1b9799",
            ),
        );
        if order_idx == 0 {
            emit_prepare_row_verified("P21_calls_prior_zero", &permitted, &v0);
            emit_prepare_row_verified("P22_calls_prior_one", &denied, &v1);
        }
    }
}

#[test]
fn t013_max_positive_i128_decimal_scale_zero_permit() {
    let leaf_base = seat_child_ast(valentin_root_ast().mandate_id());
    let req = merge_req();
    let now = ts("2026-11-24T18:01:30Z");
    // Maximum positive i128 decimal (ID 19e23515...4c5a242).
    let max_lit = "170141183460469231731687303715884105727.0";
    let max_dec = dec(max_lit);
    let fixed_max_id = MandateId(hex32(
        "19e23515a374d7c96a6feb1e69451c727746c3830b71da2e3acbf21be4c5a242",
    ));
    let mut bs = leaf_base.into_builder();
    bs.parent = None;
    bs.where_clauses.clear();
    bs.limits = vec![Quota::sum(max_dec, "USD", "resource.amount").unwrap()];
    let ast_max = bs.build().unwrap();
    assert_eq!(ast_max.mandate_id(), fixed_max_id);
    let chain_max = vec![make_verified_mandate(
        proof_for(
            &ast_max,
            AssuranceLevel::LocalKey,
            "2026-11-24T17:59:00Z",
            "2026-11-24T18:05:00Z",
        ),
        ast_max,
    )];
    let mut u_zero = QuotaSnapshot::new();
    u_zero.set_sum(fixed_max_id, "USD", "resource.amount", Decimal::ZERO);
    let facts_max = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(max_dec));
    let observed = quota_evidence(
        (&chain_max, &req, now),
        &[],
        &[(0, 0, "USD", "resource.amount", max_lit, Some("0.0"))],
    );
    let groups = [(fixed_max_id, 1, vec![("USD", "resource.amount", max_lit)])];
    let f_max = permit(
        &chain_max,
        &req,
        &facts_max,
        &u_zero,
        now,
        (&groups, &observed),
    );
    let v_max = pinned_genesis(
        &[fixed_max_id],
        &f_max,
        &observed,
        (
            17,
            732,
            370,
            "f429eb4ba27754c34d8f1539edd2d3b4e60b84de3f8446ea75306e35a7fa43c8",
            "5ee08bed9b930792c9221d94b2c99e91164f4138c17235a178546f1d475d61d6",
        ),
    );
    let d_max = ReceiptV2::decode(&f_max).unwrap();
    assert_eq!(d_max.charges()[0].sums()[0].amount().mantissa(), i128::MAX);
    assert_eq!(d_max.charges()[0].sums()[0].amount().scale(), 0);
    emit_prepare_row_verified("P23_maximum_amount", &f_max, &v_max);
}

fn assert_linked_pregate_successor(
    gen_frame: &[u8],
    gen_tip: MandateId,
    chain_ids: &[MandateId],
    req: &ActionRequest,
    ts: i64,
    pinned_tip: Option<MandateId>,
) -> (Vec<u8>, VerifiedReceipt) {
    let receipt = build_denial_receipt_v2(chain_ids.to_vec(), req, ts, Some(gen_tip)).unwrap();
    let bytes = receipt.encode();
    let (exp_frame, exp_tip) = frame_v2(
        Some(gen_tip),
        chain_ids,
        req,
        ts,
        VerdictV2::Deny(RefusalCode::PreGate),
        &[],
        EvidenceState::NotEvaluated,
    );
    if let Some(tip) = pinned_tip {
        assert_eq!(exp_tip, tip);
    }
    assert_eq!((&bytes, receipt.receipt_hash()), (&exp_frame, exp_tip));
    assert_eq!(receipt.action(), req.action);
    assert_eq!(receipt.resource_kind(), req.resource_kind);
    assert_eq!(receipt.resource_id(), req.resource_id);
    assert_eq!(receipt.verdict(), VerdictV2::Deny(RefusalCode::PreGate));
    assert_eq!(receipt.prev_receipt_hash(), Some(gen_tip));
    assert_eq!(receipt.chain_ids(), chain_ids);
    assert!(receipt.charges().is_empty());
    assert_eq!(receipt.evidence(), EvidenceState::NotEvaluated);

    let mut cur = ReceiptCursor::new();
    cur.append(ReceiptInput::V2(gen_frame)).unwrap();
    cur.verify_tip(Some(gen_tip)).unwrap();
    let view = cur.append(ReceiptInput::V2(&bytes)).unwrap();
    assert_eq!(
        view.verdict(),
        VerifiedVerdict::V2(VerdictV2::Deny(RefusalCode::PreGate))
    );
    assert_eq!(view.prev_receipt_hash(), Some(gen_tip));
    assert_eq!(view.chain_ids(), chain_ids);
    assert_eq!(view.action(), req.action);
    assert_eq!(
        view.resource(),
        ReceiptResource::Structured {
            kind: &req.resource_kind,
            id: &req.resource_id,
        }
    );
    assert_eq!(view.timestamp(), ts);
    assert_eq!(view.charges(), ChargeKnowledge::Known(&[]));
    assert_eq!(view.evidence(), EvidenceKnowledge::NotEvaluated);
    cur.verify_tip(Some(exp_tip)).unwrap();
    (bytes, view)
}

#[test]
fn t014_linked_pregate_rejected_text_inclusive_timestamps_and_empty_chain_clocks() {
    let (gen_frame, gen_tip) = two_sum_genesis_frame();
    assert_eq!(gen_frame.len(), 460);
    assert_eq!(
        gen_tip,
        MandateId(hex32(
            "a9ab0b08c00737638d6bf2b39d12784df317c6f382f972d2e760f17eb6128a59"
        ))
    );

    let id11 = MandateId([0x11; 32]);
    let id22 = MandateId([0x22; 32]);
    let req = fixture_req();

    // Linked pre-gate denial [22, 11] -> 249 bytes, hash cb5f9d27...d47ce9.
    let linked_tip = MandateId(hex32(
        "cb5f9d27f5dbc6599e4834fcd7802d97a56caba1dea668099fc526c4f8d47ce9",
    ));
    let (linked_bytes, lv) = assert_linked_pregate_successor(
        &gen_frame,
        gen_tip,
        &[id22, id11],
        &req,
        1_800_000_000,
        Some(linked_tip),
    );
    assert_eq!(linked_bytes.len(), 249);
    emit_prepare_row_verified("P13_linked_pre_gate", &linked_bytes, &lv);

    // Reversed IDs [11, 22] -> 249 bytes, ca299dca...ab361c5.
    let rev_tip = MandateId(hex32(
        "ca299dca5719ce34659413ac51dde8b294183afa13ccf37085d059026ab361c5",
    ));
    let (rev_bytes, rv) = assert_linked_pregate_successor(
        &gen_frame,
        gen_tip,
        &[id11, id22],
        &req,
        1_800_000_000,
        Some(rev_tip),
    );
    assert_eq!(rev_bytes.len(), 249);
    emit_prepare_row_verified("P14_reversed_ids", &rev_bytes, &rv);

    // Omitted predecessor -> 217 bytes, 8da47cc2...d0ed524, rejected on occupied cursor.
    let unlinked = build_denial_receipt_v2(vec![id22, id11], &req, 1_800_000_000, None).unwrap();
    let unlinked_bytes = unlinked.encode();
    let unlinked_tip = MandateId(hex32(
        "8da47cc27264d8f0c1a8ff5a346ba75406c04342077a1eb9cecc8e933d0ed524",
    ));
    let (exp_unlinked, exp_unlinked_tip) = frame_v2(
        None,
        &[id22, id11],
        &req,
        1_800_000_000,
        VerdictV2::Deny(RefusalCode::PreGate),
        &[],
        EvidenceState::NotEvaluated,
    );
    assert_eq!(unlinked_bytes.len(), 217);
    assert_eq!(exp_unlinked_tip, unlinked_tip);
    assert_eq!(
        (&unlinked_bytes, unlinked.receipt_hash()),
        (&exp_unlinked, exp_unlinked_tip)
    );
    let mut cur2 = ReceiptCursor::new();
    cur2.append(ReceiptInput::V2(&gen_frame)).unwrap();
    assert_eq!(
        cur2.append(ReceiptInput::V2(&unlinked_bytes)),
        Err(ReceiptError::PredecessorMismatch)
    );
    cur2.verify_tip(Some(gen_tip)).unwrap();
    assert_eq!(cur2.last_version(), Some(ReceiptVersion::V2));
    let unlinked_dec = ReceiptV2::decode(&unlinked_bytes).unwrap();
    assert_eq!(unlinked_dec.receipt_hash(), unlinked_tip);
    assert_eq!(unlinked_dec.prev_receipt_hash(), None);
    assert_eq!(unlinked_dec.chain_ids(), &[id22, id11]);
    assert_eq!(
        unlinked_dec.verdict(),
        VerdictV2::Deny(RefusalCode::PreGate)
    );
    assert!(unlinked_dec.charges().is_empty());
    assert_eq!(unlinked_dec.evidence(), EvidenceState::NotEvaluated);
    emit_prepare_row_decoded("P15_missing_link", &unlinked_bytes, &unlinked_dec);

    // Empty genesis pre-gate -> 153 bytes, 51961cc9...9eb959e.
    let pg_empty = build_denial_receipt_v2(vec![], &req, 1_800_000_000, None).unwrap();
    assert_eq!(pg_empty.encode().len(), 153);
    assert_eq!(
        pg_empty.receipt_hash(),
        MandateId(hex32(
            "51961cc9efcc96c0e4b66ec20adf89d970abde17beed8d7e1e13b44ea9eb959e"
        ))
    );
}

#[test]
fn t014_pregate_inclusive_timestamps_and_exact_rejected_text() {
    let (gen_frame, gen_tip) = two_sum_genesis_frame();
    let id11 = MandateId([0x11; 32]);
    let id22 = MandateId([0x22; 32]);
    let req = fixture_req();
    // Inclusive producer timestamps & paired out-of-range same-cursor recovery.
    for (case_id, edge_ts, bad_ts, exp_hex) in [
        (
            "P19_time_min",
            MIN_RFC3339_TIMESTAMP,
            MIN_RFC3339_TIMESTAMP - 1,
            "1b911e661fd283e4cf2987c448febd2d1849cedc52e1e26a02767c855536dd45",
        ),
        (
            "P20_time_max",
            MAX_RFC3339_TIMESTAMP,
            MAX_RFC3339_TIMESTAMP + 1,
            "deb743ee41d3c526c7a0c325bd3c559fa6d70447debedd54881064da0cd399a9",
        ),
    ] {
        let exp_tip = MandateId(hex32(exp_hex));
        let (b, v) = assert_linked_pregate_successor(
            &gen_frame,
            gen_tip,
            &[id22, id11],
            &req,
            edge_ts,
            Some(exp_tip),
        );
        assert_eq!(b.len(), 249);

        let mut recovery_cursor = ReceiptCursor::new();
        recovery_cursor
            .append(ReceiptInput::V2(&gen_frame))
            .unwrap();
        recovery_cursor.verify_tip(Some(gen_tip)).unwrap();
        assert_eq!(recovery_cursor.last_version(), Some(ReceiptVersion::V2));

        let err =
            build_denial_receipt_v2(vec![id22, id11], &req, bad_ts, Some(gen_tip)).unwrap_err();
        assert_eq!(
            err,
            ReceiptError::InvalidReceiptField(ReceiptField::Timestamp)
        );
        assert_eq!(err.to_string(), "invalid receipt timestamp");
        recovery_cursor.verify_tip(Some(gen_tip)).unwrap();
        assert_eq!(recovery_cursor.last_hash(), Some(gen_tip));
        assert_eq!(recovery_cursor.last_version(), Some(ReceiptVersion::V2));

        let recovered = recovery_cursor.append(ReceiptInput::V2(&b)).unwrap();
        assert_eq!(recovered.timestamp(), edge_ts);
        assert_eq!(
            recovered.verdict(),
            VerifiedVerdict::V2(VerdictV2::Deny(RefusalCode::PreGate))
        );
        assert_eq!(recovered.prev_receipt_hash(), Some(gen_tip));
        assert_eq!(recovered.chain_ids(), &[id22, id11]);
        assert_eq!(recovered.charges(), ChargeKnowledge::Known(&[]));
        assert_eq!(recovered.evidence(), EvidenceKnowledge::NotEvaluated);
        recovery_cursor.verify_tip(Some(exp_tip)).unwrap();
        assert_eq!(recovery_cursor.last_version(), Some(ReceiptVersion::V2));

        emit_prepare_row_verified(case_id, &b, &v);
    }
}

#[test]
fn t014_pregate_exact_rejected_request_text_six_trials() {
    let (gen_frame, gen_tip) = two_sum_genesis_frame();
    let (id11, id22) = (MandateId([0x11; 32]), MandateId([0x22; 32]));
    let req = fixture_req();
    let linked_tip = MandateId(hex32(
        "cb5f9d27f5dbc6599e4834fcd7802d97a56caba1dea668099fc526c4f8d47ce9",
    ));
    // Exact rejected request text: 6 raw LF (0x0a) and literal \n (5c 6e) suffix trials.
    let mut seen_hashes = std::collections::BTreeSet::new();
    seen_hashes.insert(linked_tip);
    let six_trials = [
        (
            ActionRequest {
                action: "repo.read\n".into(),
                ..req.clone()
            },
            Some((
                "P16_action_lf",
                250usize,
                "8e804b68b1c16f12e9dd86703489cf8bd73f543f8e83efac2010988f6ae97d29",
            )),
        ),
        (
            ActionRequest {
                action: "repo.read\\n".into(),
                ..req.clone()
            },
            Some((
                "P17_action_backslash_n",
                251usize,
                "7a71960c9d08822895079a93c6ab82eb0767df8d97de1e64b390282d39fab0bd",
            )),
        ),
        (
            ActionRequest {
                resource_kind: "repo\n".into(),
                ..req.clone()
            },
            None,
        ),
        (
            ActionRequest {
                resource_kind: "repo\\n".into(),
                ..req.clone()
            },
            None,
        ),
        (
            ActionRequest {
                resource_id: "sample\n".into(),
                ..req.clone()
            },
            None,
        ),
        (
            ActionRequest {
                resource_id: "sample\\n".into(),
                ..req.clone()
            },
            None,
        ),
    ];
    for (sr, pinned) in six_trials {
        let pinned_tip = pinned.map(|(_, _, h)| MandateId(hex32(h)));
        let (r_bytes, v) = assert_linked_pregate_successor(
            &gen_frame,
            gen_tip,
            &[id22, id11],
            &sr,
            1_800_000_000,
            pinned_tip,
        );
        assert!(seen_hashes.insert(v.receipt_hash()));
        if let Some((case_id, exp_len, _)) = pinned {
            assert_eq!(r_bytes.len(), exp_len);
            emit_prepare_row_verified(case_id, &r_bytes, &v);
        }
    }
    assert_eq!(seen_hashes.len(), 7);
}

#[test]
fn t014_empty_chain_clock_cases_on_real_gate() {
    let req = fixture_req();
    // Four empty-chain clock cases + 1_800_000_000 on real gate.
    let (_, empty_ev) = IndepEvidence::for_empty_chain().seal();
    assert_eq!(
        empty_ev,
        EvidenceDigest(hex32(
            "8cf1d3916975310809a80812d8726750d2c24b18660bb6708cf7163611b54aad",
        ))
    );
    for (clock, pinned_hex) in [
        (
            1_800_000_000,
            Some("81550ddda311f0ec71612b2680c14dcb8c5121bd8cb79e4e9dc980bd82736888"),
        ),
        (
            MIN_RFC3339_TIMESTAMP - 1,
            Some("2961842f2b6dd401ee938f457fa37cf5544c83158142c9cd2db82cbe519e58a7"),
        ),
        (
            MAX_RFC3339_TIMESTAMP + 1,
            Some("f966da8707eee96ff0ad6eebf07c139198405695f06d229cf30dae312e60fda0"),
        ),
        (i64::MIN, None),
        (i64::MAX, None),
    ] {
        let observed = IndepEvidence::for_empty_chain().observations();
        let expected = (
            RefusalCode::EmptyChain,
            "empty mandate chain",
            &observed[..],
        );
        let (facts, usage) = (VerifiedFacts::new(), QuotaSnapshot::new());
        let (_, _, _, digest, r_bytes, tip) = deny(&[], &req, &facts, &usage, clock, expected);
        assert_eq!(EvidenceDigest(digest), empty_ev);
        let eh = MandateId(tip);
        assert_eq!(r_bytes.len(), 185);
        if let Some(h) = pinned_hex {
            assert_eq!(eh, MandateId(hex32(h)));
        }
        let mut c = ReceiptCursor::new();
        let v = c.append(ReceiptInput::V2(&r_bytes)).unwrap();
        assert_eq!(v.timestamp(), clock);
        c.verify_tip(Some(eh)).unwrap();
        if clock == MIN_RFC3339_TIMESTAMP - 1 {
            emit_prepare_row_verified("P09_empty_below_min", &r_bytes, &v);
        } else if clock == MAX_RFC3339_TIMESTAMP + 1 {
            emit_prepare_row_verified("P10_empty_above_max", &r_bytes, &v);
        }
    }
}

#[test]
fn t014_linked_evaluated_denial_and_two_hop_root_vs_child_failures() {
    let (chain, root_id, child_id, req, _, now) = make_two_hop_sum_chain(
        vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()],
        vec![Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap()],
    );
    let evidence = |rows: &[(u8, u64, Option<&str>)]| {
        let mut ev = IndepEvidence::default();
        ev.add_valid_preamble(&chain, &req, now, true);
        for (scope, hop, value) in rows {
            ev.put(
                IndepEvidence::sum_key(*scope, *hop, 0, "USD", "resource.amount"),
                value.map_or_else(IndepEvidence::val_absent, IndepEvidence::val_dec),
            );
        }
        ev.observations()
    };
    let facts = |amount| VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec(amount)));
    let usage = QuotaSnapshot::new();

    deny(
        &chain,
        &req,
        &VerifiedFacts::new(),
        &usage,
        now,
        (
            RefusalCode::MissingSumFact,
            &format!("hop 0 ({root_id}): missing required fact 'resource.amount' for sum quota"),
            &evidence(&[(19, 0, None)]),
        ),
    );

    let both_hops = |amount| {
        evidence(&[
            (19, 0, Some(amount)),
            (20, 0, None),
            (19, 1, Some(amount)),
            (20, 1, None),
        ])
    };
    deny(
        &chain,
        &req,
        &facts("6.0"),
        &usage,
        now,
        (
            RefusalCode::SumQuotaExceeded,
            &format!(
                "hop 1 ({child_id}): sum quota exceeded for 'resource.amount' (6.0 USD > 5.0 USD)"
            ),
            &both_hops("6.0"),
        ),
    );

    let sums = vec![("USD", "resource.amount", "5.0")];
    permit(
        &chain,
        &req,
        &facts("5.0"),
        &usage,
        now,
        (
            &[(root_id, 1, sums.clone()), (child_id, 1, sums)],
            &both_hops("5.0"),
        ),
    );
}

#[test]
fn t014_linked_evaluated_denial_after_two_sum_genesis_and_recovery() {
    let (chain, root_id, child_id, req, _, now) = make_two_hop_sum_chain(
        vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()],
        vec![Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap()],
    );
    // Linked evaluated denial with distinct priors (root 4.0, child 5.0, delta 2.0) after two-sum genesis.
    let (gen_frame, gen_tip) = two_sum_genesis_frame();
    let f2 = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("2.0")));
    let mut usage = QuotaSnapshot::new();
    usage.set_sum(root_id, "USD", "resource.amount", dec("4.0"));
    usage.set_sum(child_id, "USD", "resource.amount", dec("5.0"));

    let observed = quota_evidence(
        (&chain, &req, now),
        &[],
        &[
            (0, 0, "USD", "resource.amount", "2.0", Some("4.0")),
            (1, 0, "USD", "resource.amount", "2.0", Some("5.0")),
        ],
    );
    let reason =
        format!("hop 1 ({child_id}): sum quota exceeded for 'resource.amount' (7.0 USD > 5.0 USD)");
    let (_, _, _, digest, linked, tip) = verify_linked_denial_case(
        &DenialCase {
            chain: &chain,
            req: &req,
            facts: &f2,
            usage: &usage,
            now,
            v1_reason: &reason,
            code: RefusalCode::SumQuotaExceeded,
            obs: &observed,
        },
        Some(&gen_frame),
    );
    let evidence = EvidenceState::Evaluated(EvidenceDigest(digest));
    let verdict = VerdictV2::Deny(RefusalCode::SumQuotaExceeded);

    let (ids, empty) = ([root_id, child_id], RevocationSnapshot::new());
    for bad_prev in [None, Some(MandateId([0xEE; 32]))] {
        let expected = frame_v2(bad_prev, &ids, &req, now, verdict, &[], evidence);
        for bad in [
            authorize_v2(&chain, &req, &f2, &usage, now, bad_prev),
            authorize_v2_with_revocations(&chain, &req, &f2, &usage, &empty, now, bad_prev),
        ] {
            assert_eq!((bad.verdict(), bad.evidence()), (verdict, evidence));
            assert!(bad.charges().is_empty());
            assert_eq!((bad.encode(), bad.receipt_hash()), expected);

            let mut cur = ReceiptCursor::new();
            cur.append(ReceiptInput::V2(&gen_frame)).unwrap();
            assert_eq!(
                cur.append(ReceiptInput::V2(&bad.encode())),
                Err(ReceiptError::PredecessorMismatch)
            );
            cur.verify_tip(Some(gen_tip)).unwrap();
            let view = cur.append(ReceiptInput::V2(&linked)).unwrap();
            assert_eq!(view.prev_receipt_hash(), Some(gen_tip));
            assert_eq!(view.verdict(), VerifiedVerdict::V2(verdict));
            cur.verify_tip(Some(MandateId(tip))).unwrap();
        }
    }
}

fn mixed_asymmetric_fixture() -> (
    Vec<VerifiedMandate>,
    MandateId,
    MandateId,
    ActionRequest,
    i64,
) {
    let now = ts("2026-11-24T18:01:30Z");
    let root = HandfestAstBuilder {
        profile: None,
        parent: None,
        from: ActorDecl::new(
            ActorKind::Human,
            "alice",
            k("ed25519:1111aaaa"),
            BTreeMap::new(),
        )
        .unwrap(),
        to: ActorDecl::new(
            ActorKind::Org,
            "ops",
            k("ed25519:2222bbbb"),
            BTreeMap::new(),
        )
        .unwrap(),
        max_hops: 1,
        allow: vec![ActionPat::parse("payment.transfer").unwrap()],
        on: vec![ResourceSel::new("account", "*").unwrap()],
        where_clauses: vec![],
        limits: vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()],
    }
    .build()
    .unwrap();
    let root_id = root.mandate_id();
    let child = HandfestAstBuilder {
        profile: None,
        parent: Some(root_id),
        from: ActorDecl::new(
            ActorKind::Org,
            "ops",
            k("ed25519:2222bbbb"),
            BTreeMap::new(),
        )
        .unwrap(),
        to: ActorDecl::new(
            ActorKind::Agent,
            "bot",
            k("ed25519:3333cccc"),
            BTreeMap::new(),
        )
        .unwrap(),
        max_hops: 0,
        allow: vec![ActionPat::parse("payment.transfer").unwrap()],
        on: vec![ResourceSel::new("account", "acct-1").unwrap()],
        where_clauses: vec![],
        limits: vec![
            Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap(),
            Quota::sum(dec("3.0"), "EUR", "resource.fee").unwrap(),
        ],
    }
    .build()
    .unwrap();
    let child_id = child.mandate_id();
    let p_root = proof_for(
        &root,
        AssuranceLevel::LocalKey,
        "2026-11-24T17:00:00Z",
        "2026-11-25T02:00:00Z",
    );
    let p_child = proof_for(
        &child,
        AssuranceLevel::LocalKey,
        "2026-11-24T17:00:00Z",
        "2026-11-25T02:00:00Z",
    );
    let chain = vec![
        make_verified_mandate(p_root, root),
        make_verified_mandate(p_child, child),
    ];
    let req = ActionRequest {
        actor_key: k("ed25519:3333cccc"),
        action: "payment.transfer".into(),
        resource_kind: "account".into(),
        resource_id: "acct-1".into(),
    };
    (chain, root_id, child_id, req, now)
}

fn build_mixed_asymmetric_and_denial_frames(
    v1_mixed_tip: MandateId,
) -> Vec<(&'static str, Vec<u8>)> {
    let (chain, root_id, child_id, req, now) = mixed_asymmetric_fixture();
    let mut ev_perm = IndepEvidence::default();
    ev_perm.add_valid_preamble(&chain, &req, now, true);
    for (sc, hop, ord, u, f, v) in [
        (19, 0, 0, "USD", "resource.amount", Some("2.0")),
        (20, 0, 0, "USD", "resource.amount", None),
        (19, 1, 0, "EUR", "resource.fee", Some("1.5")),
        (20, 1, 0, "EUR", "resource.fee", None),
        (19, 1, 1, "USD", "resource.amount", Some("2.0")),
        (20, 1, 1, "USD", "resource.amount", None),
    ] {
        ev_perm.put(
            IndepEvidence::sum_key(sc, hop, ord, u, f),
            v.map_or_else(IndepEvidence::val_absent, IndepEvidence::val_dec),
        );
    }
    let perm_ev = EvidenceState::Evaluated(ev_perm.seal().1);
    let mut perm_groups = vec![
        (root_id, 1, vec![("USD", "resource.amount", "2.0")]),
        (
            child_id,
            1,
            vec![
                ("EUR", "resource.fee", "1.5"),
                ("USD", "resource.amount", "2.0"),
            ],
        ),
    ];
    perm_groups.sort_by_key(|g| g.0);
    let (mixed_perm, _) = frame_v2(
        Some(v1_mixed_tip),
        &[root_id, child_id],
        &req,
        now,
        VerdictV2::Permit,
        &perm_groups,
        perm_ev,
    );
    let (mixed_perm_gen, _) = frame_v2(
        None,
        &[root_id, child_id],
        &req,
        now,
        VerdictV2::Permit,
        &perm_groups,
        perm_ev,
    );

    let mut rb = chain[0].ast.clone().into_builder();
    rb.limits = vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()];
    let d_root = rb.build().unwrap();
    let d_rid = d_root.mandate_id();
    let mut cb = chain[1].ast.clone().into_builder();
    cb.parent = Some(d_rid);
    cb.limits = vec![Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap()];
    let d_child = cb.build().unwrap();
    let d_cid = d_child.mandate_id();
    let d_chain = vec![
        make_verified_mandate(chain[0].proof.clone(), d_root),
        make_verified_mandate(chain[1].proof.clone(), d_child),
    ];
    let mut ev_d = IndepEvidence::default();
    ev_d.add_valid_preamble(&d_chain, &req, now, true);
    for (sc, hop, v) in [
        (19, 0, "2.0"),
        (20, 0, "4.0"),
        (19, 1, "2.0"),
        (20, 1, "5.0"),
    ] {
        ev_d.put(
            IndepEvidence::sum_key(sc, hop, 0, "USD", "resource.amount"),
            IndepEvidence::val_dec(v),
        );
    }
    let evidence = EvidenceState::Evaluated(ev_d.seal().1);
    let denial = |prev| {
        let verdict = VerdictV2::Deny(RefusalCode::SumQuotaExceeded);
        frame_v2(prev, &[d_rid, d_cid], &req, now, verdict, &[], evidence).0
    };
    vec![
        ("mixed_asymmetric_permit", mixed_perm),
        ("mixed_asymmetric_permit_genesis", mixed_perm_gen),
        ("mixed_evaluated_denial", denial(Some(v1_mixed_tip))),
        ("mixed_evaluated_denial_genesis", denial(None)),
        (
            "mixed_evaluated_denial_wrong_link",
            denial(Some(MandateId([0xDD; 32]))),
        ),
    ]
}

#[test]
fn hf109_mixed_reference_frames() {
    let v1_mixed_tip = MandateId(hex32(
        "4e453393f45c021a881cb260ea49de66cebb7134e82ab513ac943988eed4b070",
    ));
    let v1_empty_tip = MandateId(hex32(
        "ef98307bd69483ce71ec8ef73752ded20f952956f69c2bcf675c7ef636f1d157",
    ));
    let dummy_req = fixture_req();
    let id11 = MandateId([0x11; 32]);
    let id22 = MandateId([0x22; 32]);
    let ev33 = EvidenceState::Evaluated(EvidenceDigest([0x33; 32]));

    let (cursor_empty_id_v1_successor, _) = frame_v2(
        Some(v1_empty_tip),
        &[id11],
        &dummy_req,
        1_800_000_010,
        VerdictV2::Permit,
        &[(id11, 1, vec![])],
        ev33,
    );
    let (cursor_v1_wrong_link_permit, _) = frame_v2(
        Some(MandateId([0x99; 32])),
        &[id11],
        &dummy_req,
        1_800_000_000,
        VerdictV2::Permit,
        &[(id11, 1, vec![])],
        ev33,
    );
    let (cursor_v2_genesis_permit, _) = frame_v2(
        None,
        &[id11],
        &dummy_req,
        1_800_000_000,
        VerdictV2::Permit,
        &[(id11, 1, vec![])],
        ev33,
    );
    let (cursor_v2_successor_1, tip_v2_1) = frame_v2(
        Some(v1_mixed_tip),
        &[id11],
        &dummy_req,
        1_800_000_000,
        VerdictV2::Permit,
        &[(id11, 1, vec![("USD", "resource.amount", "1.0")])],
        ev33,
    );
    let (cursor_v2_successor_2, _) = frame_v2(
        Some(tip_v2_1),
        &[id11],
        &dummy_req,
        1_800_000_005,
        VerdictV2::Deny(RefusalCode::PreGate),
        &[],
        EvidenceState::NotEvaluated,
    );
    let (cursor_v2_second_wrong_link, _) = frame_v2(
        Some(MandateId([0xAA; 32])),
        &[id11],
        &dummy_req,
        1_800_000_005,
        VerdictV2::Deny(RefusalCode::PreGate),
        &[],
        EvidenceState::NotEvaluated,
    );
    let pre_gate = |prev| {
        let verdict = VerdictV2::Deny(RefusalCode::PreGate);
        let (ids, state) = ([id22, id11], EvidenceState::NotEvaluated);
        frame_v2(prev, &ids, &dummy_req, 1_800_000_000, verdict, &[], state).0
    };

    let mut rows = BTreeMap::new();
    let mut all = vec![
        ("cursor_empty_id_v1_successor", cursor_empty_id_v1_successor),
        ("cursor_v1_wrong_link_permit", cursor_v1_wrong_link_permit),
        ("cursor_v2_genesis_permit", cursor_v2_genesis_permit),
        ("cursor_v2_second_wrong_link", cursor_v2_second_wrong_link),
        ("cursor_v2_successor_1", cursor_v2_successor_1),
        ("cursor_v2_successor_2", cursor_v2_successor_2),
        ("mixed_pre_gate_denial", pre_gate(Some(v1_mixed_tip))),
        ("mixed_pre_gate_denial_genesis", pre_gate(None)),
    ];
    all.extend(build_mixed_asymmetric_and_denial_frames(v1_mixed_tip));
    for (name, frame) in all {
        ReceiptV2::decode(&frame).expect("every golden reference frame must decode");
        assert!(rows.insert(name, oracle::to_lower_hex(&frame)).is_none());
    }
    for (name, hex) in rows {
        println!("HF109 {name} {hex}");
    }
}

#[test]
fn t014_constructor_and_revocation_clock_boundaries() {
    // Negative Quota::Sum rejected by BOTH HandfestAstBuilder::build directly AND Quota::sum
    let neg_q = Quota::Sum {
        max: dec("-1.0"),
        unit: "USD".into(),
        field: "resource.amount".into(),
    };
    let mut b = valentin_root_ast().into_builder();
    b.limits = vec![neg_q];
    assert_eq!(
        b.build().unwrap_err(),
        AstError::InvalidQuota("sum quota bound must be non-negative".into())
    );
    assert_eq!(
        Quota::sum(dec("-1.0"), "USD", "resource.amount").unwrap_err(),
        AstError::InvalidQuota("sum quota bound must be non-negative".into())
    );

    // Zero control succeeds via both routes and round-trips canonically
    let zero_lit = Quota::Sum {
        max: dec("0.0"),
        unit: "USD".into(),
        field: "resource.amount".into(),
    };
    let zero_ctor = Quota::sum(dec("0.0"), "USD", "resource.amount").unwrap();
    let mut b1 = valentin_root_ast().into_builder();
    b1.limits = vec![zero_lit];
    let ast1 = b1.build().unwrap();
    let mut b2 = valentin_root_ast().into_builder();
    b2.limits = vec![zero_ctor];
    let ast2 = b2.build().unwrap();
    assert_eq!(ast1, ast2);
    assert_eq!(parse_mandate(&render_canonical(&ast1)).unwrap(), ast1);

    // Empty IN set rejected at construction; singleton succeeds
    assert_eq!(
        Predicate::in_set("resource.refusal_probe", BTreeSet::new()).unwrap_err(),
        AstError::InvalidPredicate("IN set cannot be empty".into())
    );
    let one = BTreeSet::from([Scalar::Int(1)]);
    let singleton = Predicate::in_set("resource.refusal_probe", one.clone()).unwrap();
    assert_eq!(singleton.field_path(), "resource.refusal_probe");
    assert_eq!(singleton.op(), &handfest_core::ast::PredicateOp::In(one));

    // Empty ALLOW and empty ON rejected by HandfestAstBuilder::build
    let mut ba = valentin_root_ast().into_builder();
    ba.allow.clear();
    assert_eq!(ba.build().unwrap_err(), AstError::EmptyActions);
    let mut bo = valentin_root_ast().into_builder();
    bo.on.clear();
    assert_eq!(bo.build().unwrap_err(), AstError::EmptyResources);

    // Public check_chain_revocations rejects invalid clock at both neighbors even on empty snapshot
    let root = valentin_root_ast();
    let chain = vec![make_verified_mandate(
        proof_for(
            &root,
            AssuranceLevel::QualifiedQes,
            "2026-11-24T17:00:00Z",
            "2026-11-25T02:00:00Z",
        ),
        root,
    )];
    let empty_revs = RevocationSnapshot::new();
    for bad_ts in [MIN_RFC3339_TIMESTAMP - 1, MAX_RFC3339_TIMESTAMP + 1] {
        assert_eq!(
            check_chain_revocations(&chain, &empty_revs, bad_ts),
            Err(DenyReason::InvalidTimestamp(bad_ts))
        );
    }
}

#[test]
fn t014_facts_from_gt_predicate_and_zero_width_revocation_proof() {
    use handfest_core::gate::{evaluate_predicate_if_known, ProofShapeError, VerifiedRevocation};
    use handfest_core::revocation::{
        validate_verified_revocation, RevocationAst, RevocationProofError, RevocationTarget,
    };

    let now = 1_795_543_290i64;
    let facts = VerifiedFacts::from(BTreeMap::from([(
        "resource.score".to_string(),
        Scalar::Int(5),
    )]));
    let gt_pass = Predicate::gt("resource.score", Scalar::Int(4)).unwrap();
    let gt_fail = Predicate::gt("resource.score", Scalar::Int(5)).unwrap();
    assert_eq!(
        evaluate_predicate_if_known(&gt_pass, &facts, now),
        Some(true)
    );
    assert_eq!(
        evaluate_predicate_if_known(&gt_fail, &facts, now),
        Some(false)
    );

    let make_rev = |proof, ast| VerifiedRevocation::legacy(ast, proof);
    let root = valentin_root_ast();
    let by = root.from().clone();
    let rev_ast = RevocationAst::new(
        by.clone(),
        RevocationTarget::Mandate(root.mandate_id()),
        now,
        None,
    )
    .unwrap();
    let rev = make_rev(
        VerifiedAnchorProof {
            anchor_id: "test-anchor".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: by.key().clone(),
            actor_kind: by.kind(),
            valid_from: now,
            valid_until: now,
        },
        rev_ast,
    );
    let err = validate_verified_revocation(&rev).unwrap_err();
    assert_eq!(
        err,
        RevocationProofError::ProofShape(ProofShapeError::InvertedValidityWindow {
            valid_from: now,
            valid_until: now,
        })
    );
    assert!(err.to_string().contains("invalid revocation proof shape:"));
    assert!(core::error::Error::source(&err).is_some());
}

#[test]
fn string_prefix_is_evaluated_after_the_fact_type_check() {
    use handfest_core::gate::evaluate_predicate_if_known;
    let field = "resource.path";
    let pred = Predicate::prefix(field, "docs/").unwrap();
    let (chain, _, req, now) = raw_request_root_fixture();
    let mut builder = chain[0].ast.clone().into_builder();
    builder.where_clauses = vec![pred.clone()];
    let ast = builder.build().unwrap();
    let id = ast.mandate_id();
    let chain = [make_verified_mandate(chain[0].proof.clone(), ast)];
    let usage = QuotaSnapshot::new();
    for (value, matched) in [("docs/readme", true), ("other/docs/readme", false)] {
        let facts = VerifiedFacts::new().with(field, Scalar::Str(value.into()));
        assert_eq!(
            evaluate_predicate_if_known(&pred, &facts, now),
            Some(matched)
        );
        let mut observed = quota_evidence((&chain, &req, now), &[], &[]);
        let fact = oracle::OracleEvValue::Str(value.into());
        observed.push(oracle::obs_predicate_fact(0, 0, field, fact));
        if matched {
            let expected = (&[(id, 1, vec![])][..], &observed[..]);
            permit(&chain, &req, &facts, &usage, now, expected);
        } else {
            let reason =
                "hop 0: predicate on 'resource.path' failed for value \"other/docs/readme\"";
            let expected = (RefusalCode::PredicateFailed, reason, &observed[..]);
            deny(&chain, &req, &facts, &usage, now, expected);
        }
    }
}

/// Every input of one decision, so that a case changes only what its refusal class needs.
struct ReasonCase {
    chain: Vec<VerifiedMandate>,
    req: ActionRequest,
    facts: VerifiedFacts,
    usage: QuotaSnapshot,
    revoked: RevocationSnapshot,
    now: i64,
}

impl ReasonCase {
    fn new() -> Self {
        let sum = Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap();
        let limits = vec![Quota::Calls(5), sum];
        let (chain, _, _, req, _, now) = make_two_hop_sum_chain(limits.clone(), limits);
        Self {
            chain,
            req,
            facts: VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("1.0"))),
            usage: QuotaSnapshot::new(),
            revoked: RevocationSnapshot::new(),
            now,
        }
    }

    /// Leaves the root alone with one predicate, and gives the request that fact or none.
    fn probe(&mut self, predicate: Predicate, fact: Option<Scalar>) {
        let mut root = self.chain[0].ast.clone().into_builder();
        root.where_clauses = vec![predicate];
        root.to = self.chain[1].ast.to().clone();
        self.chain[0].ast = root.build().unwrap();
        self.chain.truncate(1);
        self.facts = VerifiedFacts::new();
        if let Some(fact) = fact {
            self.facts.insert("resource.probe", fact);
        }
    }

    fn usage(&mut self, calls: u64, prior: &str, amount: Scalar) {
        let root = self.chain[0].ast.mandate_id();
        self.usage.set_calls(root, calls);
        let (unit, field) = ("USD", "resource.amount");
        self.usage.set_sum(root, unit, field, dec(prior));
        self.facts = VerifiedFacts::new().with(field, amount);
    }

    fn revoke(&mut self, target: RevocationTarget) {
        let root = &self.chain[0];
        let ast = RevocationAst::new(root.ast.from().clone(), target, self.now - 60, None).unwrap();
        let verified = VerifiedRevocation::legacy(ast, root.proof.clone());
        self.revoked.insert(verified).unwrap();
    }

    /// Returns the refusal code after requiring that the three entry points agree.
    fn agreed_code(&self) -> Option<RefusalCode> {
        let (c, r, f, u) = (&self.chain, &self.req, &self.facts, &self.usage);
        let (v, now, prev) = (&self.revoked, self.now, Some(MandateId([0x7a; 32])));
        let (verdict, receipt) = authorize_v2_with_reason(c, r, f, u, v, now, prev);
        assert_eq!(
            verdict,
            authorize_with_revocations(c, r, f, u, v, now, prev).0
        );
        let frame = authorize_v2_with_revocations(c, r, f, u, v, now, prev);
        assert_eq!(receipt.encode(), frame.encode());
        match receipt.verdict() {
            VerdictV2::Permit => assert_eq!(verdict, Verdict::Permit),
            VerdictV2::Deny(code) => {
                assert!(matches!(verdict, Verdict::Deny { reason } if !reason.is_empty()));
                return Some(code);
            }
        }
        None
    }
}

#[test]
fn authorize_v2_with_reason_agrees_with_v1_for_every_reachable_class_and_permits() {
    use RefusalCode as R;
    const LATE: Scalar = Scalar::Timestamp(MAX_RFC3339_TIMESTAMP + 1);
    let five = || Predicate::eq("resource.probe", Scalar::Int(5)).unwrap();
    let after = |at| Predicate::gte("resource.probe", Scalar::Timestamp(at)).unwrap();
    let one = Scalar::Decimal(dec("1.0"));
    for (code, class) in (3..=29).filter_map(|byte| Some((byte, R::from_u8(byte)?))) {
        let mut c = ReasonCase::new();
        assert_eq!(c.agreed_code(), None);
        match class {
            R::EmptyChain => c.chain.clear(),
            R::InvalidTime => c.now = MAX_RFC3339_TIMESTAMP + 1,
            R::InvalidRoot => drop(c.chain.remove(0)),
            R::InvalidProof => c.chain[1].proof.valid_until = 0,
            R::Attenuation => {
                let mut child = c.chain[1].ast.clone().into_builder();
                child.limits = vec![Quota::Calls(6)];
                c.chain[1].ast = child.build().unwrap();
            }
            R::ActorMismatch => c.req.actor_key = k("ed25519:00ff"),
            R::RevokedMandate => c.revoke(RevocationTarget::Mandate(c.chain[0].ast.mandate_id())),
            R::RevokedKey => c.revoke(RevocationTarget::Key(c.chain[1].ast.from().key().clone())),
            R::InvalidAction => c.req.action = "Not An Action".into(),
            R::InvalidResourceKind => c.req.resource_kind = "Bad Kind".into(),
            R::InvalidResourceId => c.req.resource_id = "a\nb".into(),
            R::ActionOutsideMandate => c.req.action = "git.branch.delete".into(),
            R::ResourceOutsideMandate => c.req.resource_id = "elsewhere/app".into(),
            R::MissingPredicateFact => c.probe(five(), None),
            R::InvalidPredicateFactType => c.probe(five(), Some(Scalar::Bool(true))),
            R::InvalidPredicateTimestamp => c.probe(after(c.now), Some(LATE)),
            R::PredicateFailed => c.probe(five(), Some(Scalar::Int(4))),
            R::CallCounterOverflow => c.usage(u64::MAX, "0.0", one.clone()),
            R::CallQuotaExhausted => c.usage(5, "0.0", one.clone()),
            R::MissingSumFact => c.facts = VerifiedFacts::new(),
            R::InvalidSumFactType => c.usage(0, "0.0", Scalar::Int(2)),
            R::NegativeSumFact => c.usage(0, "0.0", Scalar::Decimal(dec("-1.0"))),
            R::NegativePriorSum => c.usage(0, "-0.5", one.clone()),
            R::SumOverflow => c.usage(
                0,
                "1.0",
                Scalar::Decimal(Decimal::new(i128::MAX, 0).unwrap()),
            ),
            R::SumQuotaExceeded => c.usage(0, "9.5", one.clone()),
            // No constructor yields an invalid mandate or sum limit, no evaluation is pre-gate, and
            // only a trust policy, which this evaluator takes none of, gives its own code.
            R::PreGate | R::InvalidMandate | R::InvalidSumLimit | R::TrustPolicy => continue,
        }
        assert_eq!(c.agreed_code(), Some(class), "class {code}");
    }
}

#[test]
fn receipt_timestamp_check_is_the_error_of_the_denial_builder() {
    let (key, text) = (merge_req().actor_key, || String::from("x"));
    for at in [MIN_RFC3339_TIMESTAMP - 1, MAX_RFC3339_TIMESTAMP + 1] {
        let expected = AstError::InvalidTimestamp(format!(
            "timestamp {at} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
        ));
        let (kind, id, why) = (text(), text(), text());
        let built = build_denial_receipt(vec![], key.clone(), text(), kind, id, at, why, None);
        assert_eq!(built.unwrap_err(), expected);
        assert_eq!(check_receipt_timestamp(at), Err(expected));
    }
    for at in [MIN_RFC3339_TIMESTAMP, 0, MAX_RFC3339_TIMESTAMP] {
        assert_eq!(check_receipt_timestamp(at), Ok(()));
    }
}
