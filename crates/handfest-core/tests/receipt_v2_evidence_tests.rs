use handfest_core as fixture_types;

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared test fixtures and wire vectors"
)]
#[path = "common/receipt_v2_oracle.rs"]
mod support;
use support::fixtures::{
    dec, emit_prepare_row_verified, frame_v2, hex32, k, make_verified_mandate,
    make_verified_revocation, prepared_two_hop, proof_for, seat_child_ast as seat_child, ts,
    valentin_root_ast as valentin_root, GroupSpec, IndepEvidence,
};

use std::collections::BTreeMap;

use handfest_core::ast::{
    ActionPat, ActorDecl, Decimal, HandfestAstBuilder, KeyId, MandateId, Predicate, Quota,
    ResourceSel, Scalar,
};
use handfest_core::gate::{
    authorize, authorize_v2, authorize_v2_with_revocations, authorize_with_revocations,
    build_denial_receipt_v2, ActionRequest, QuotaSnapshot, RevocationSnapshot, VerifiedAnchorProof,
    VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::{
    EvidenceDigest, EvidenceState, ReceiptCursor, ReceiptInput, ReceiptV2, RefusalCode, VerdictV2,
    VerifiedReceipt,
};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};

fn add_prepared_two_hop_preds(
    ev: &mut IndepEvidence,
    chain: &[VerifiedMandate],
    facts: &VerifiedFacts,
    now: i64,
    c0: Option<u64>,
    c1: Option<u64>,
) {
    for (hop, vm) in chain.iter().enumerate() {
        for (ord, pred) in vm.ast.where_clauses().iter().enumerate() {
            if pred.field_path() == "context.time" {
                ev.put(
                    IndepEvidence::pred_key(17, hop as u64, ord as u64, "context.time"),
                    IndepEvidence::val_ts(now),
                );
            } else if let Scalar::Str(s) = facts.get(pred.field_path()).unwrap() {
                ev.put(
                    IndepEvidence::pred_key(16, hop as u64, ord as u64, pred.field_path()),
                    IndepEvidence::val_str(s),
                );
            } else if let Scalar::Int(n) = facts.get(pred.field_path()).unwrap() {
                ev.put(
                    IndepEvidence::pred_key(16, hop as u64, ord as u64, pred.field_path()),
                    IndepEvidence::val_i64(*n),
                );
            }
        }
        let calls = if hop == 0 { c0 } else { c1 };
        let val = match calls {
            None => IndepEvidence::val_absent(),
            Some(n) => IndepEvidence::val_u64(n),
        };
        ev.put(IndepEvidence::call_key(hop as u64, 0), val);
    }
}

#[test]
fn t015_multi_item_permit_denial_empty_pregate_and_consulted_sensitivity() {
    let (chain, root_id, child_id, req, facts, now) = prepared_two_hop();
    let facts_rev_order = VerifiedFacts::new()
        .with("resource.pr_number", Scalar::Int(42))
        .with("resource.ci_status", Scalar::Str("passing".into()))
        .with("resource.author", Scalar::Str("valentin".into()));

    let r1 = authorize_v2(&chain, &req, &facts, &QuotaSnapshot::new(), now, None);
    let r2 = authorize_v2(
        &chain,
        &req,
        &facts_rev_order,
        &QuotaSnapshot::new(),
        now,
        None,
    );
    assert_eq!(r1.verdict(), VerdictV2::Permit);
    assert_eq!(r1.encode(), r2.encode());

    let mut ev = IndepEvidence::default();
    ev.add_valid_preamble(&chain, &req, now, true);
    add_prepared_two_hop_preds(&mut ev, &chain, &facts, now, None, None);
    let (_, exp_digest) = ev.seal();
    assert_eq!(r1.evidence(), EvidenceState::Evaluated(exp_digest));

    let mut groups = vec![(root_id, 1, vec![]), (child_id, 1, vec![])];
    groups.sort_by_key(|g| g.0);
    let (exp_frame, exp_hash) = frame_v2(
        None,
        &[root_id, child_id],
        &req,
        now,
        VerdictV2::Permit,
        &groups,
        EvidenceState::Evaluated(exp_digest),
    );
    assert_eq!((r1.encode(), r1.receipt_hash()), (exp_frame, exp_hash));

    let fix_req = ActionRequest {
        actor_key: KeyId::new("ed25519", "fixture").unwrap(),
        action: "repo.read".into(),
        resource_kind: "repo".into(),
        resource_id: "sample".into(),
    };
    let r_empty = authorize_v2(
        &[],
        &fix_req,
        &VerifiedFacts::new(),
        &QuotaSnapshot::new(),
        1_800_000_000,
        None,
    );
    let (_, empty_ev) = IndepEvidence::for_empty_chain().seal();
    assert_eq!(
        empty_ev,
        EvidenceDigest(hex32(
            "8cf1d3916975310809a80812d8726750d2c24b18660bb6708cf7163611b54aad"
        ))
    );
    assert_eq!(r_empty.evidence(), EvidenceState::Evaluated(empty_ev));
    assert_empty_genesis_row(
        "P06_empty_chain",
        &r_empty,
        &fix_req,
        VerdictV2::Deny(RefusalCode::EmptyChain),
        EvidenceState::Evaluated(empty_ev),
        (
            185,
            "81550ddda311f0ec71612b2680c14dcb8c5121bd8cb79e4e9dc980bd82736888",
        ),
    );

    let r_pg = build_denial_receipt_v2(vec![], &fix_req, 1_800_000_000, None).unwrap();
    assert_eq!(r_pg.evidence(), EvidenceState::NotEvaluated);
    assert_empty_genesis_row(
        "P07_empty_pre_gate",
        &r_pg,
        &fix_req,
        VerdictV2::Deny(RefusalCode::PreGate),
        EvidenceState::NotEvaluated,
        (
            153,
            "51961cc9efcc96c0e4b66ec20adf89d970abde17beed8d7e1e13b44ea9eb959e",
        ),
    );
}

fn assert_empty_genesis_row(
    case_id: &str,
    receipt: &ReceiptV2,
    req: &ActionRequest,
    verdict: VerdictV2,
    evidence: EvidenceState,
    spec: (usize, &str),
) {
    let (exp_len, exp_hex) = spec;
    let bytes = receipt.encode();
    let (ef, eh) = frame_v2(None, &[], req, 1_800_000_000, verdict, &[], evidence);
    assert_eq!((ef.len(), eh), (exp_len, MandateId(hex32(exp_hex))));
    assert_eq!((&bytes, receipt.receipt_hash()), (&ef, eh));
    let mut c = ReceiptCursor::new();
    let view = c.append(ReceiptInput::V2(&bytes)).unwrap();
    c.verify_tip(Some(eh)).unwrap();
    emit_prepare_row_verified(case_id, &bytes, &view);
}

#[test]
fn t015_consulted_value_and_identity_mutation_changes_digest() {
    let now = ts("2026-11-24T18:01:30Z");
    let make_prefix_chain = |field: &str| {
        let ast = HandfestAstBuilder {
            parent: None,
            from: ActorDecl::new(
                ActorKind::Human,
                "alice",
                k("ed25519:1111aaaa"),
                BTreeMap::new(),
            )
            .unwrap(),
            to: ActorDecl::new(
                ActorKind::Agent,
                "bot",
                k("ed25519:2222bbbb"),
                BTreeMap::new(),
            )
            .unwrap(),
            max_hops: 0,
            allow: vec![ActionPat::parse("doc.read").unwrap()],
            on: vec![ResourceSel::new("doc", "*").unwrap()],
            where_clauses: vec![Predicate::prefix(field, "ok-").unwrap()],
            limits: vec![],
        }
        .build()
        .unwrap();
        vec![make_verified_mandate(
            proof_for(
                &ast,
                AssuranceLevel::LocalKey,
                "2026-11-24T17:00:00Z",
                "2026-11-25T02:00:00Z",
            ),
            ast,
        )]
    };
    let doc_req = ActionRequest {
        actor_key: k("ed25519:2222bbbb"),
        action: "doc.read".into(),
        resource_kind: "doc".into(),
        resource_id: "d1".into(),
    };
    let c_tag = make_prefix_chain("resource.tag");
    let c_label = make_prefix_chain("resource.label");
    let ra = authorize_v2(
        &c_tag,
        &doc_req,
        &VerifiedFacts::new().with("resource.tag", Scalar::Str("ok-alpha".into())),
        &QuotaSnapshot::new(),
        now,
        None,
    );
    let rb = authorize_v2(
        &c_tag,
        &doc_req,
        &VerifiedFacts::new().with("resource.tag", Scalar::Str("ok-beta".into())),
        &QuotaSnapshot::new(),
        now,
        None,
    );
    let rc = authorize_v2(
        &c_label,
        &doc_req,
        &VerifiedFacts::new().with("resource.label", Scalar::Str("ok-alpha".into())),
        &QuotaSnapshot::new(),
        now,
        None,
    );
    assert_eq!(
        (ra.verdict(), rb.verdict(), rc.verdict()),
        (VerdictV2::Permit, VerdictV2::Permit, VerdictV2::Permit)
    );
    assert_eq!(ra.charges(), rb.charges());
    assert_ne!(ra.evidence(), rb.evidence());
    assert_ne!(ra.evidence(), rc.evidence());
}

#[test]
fn t015_isolated_scope_18_and_scope_20_absence_vs_explicit_zero() {
    let now = ts("2026-11-24T18:01:30Z");
    let req = ActionRequest {
        actor_key: k("ed25519:2222bbbb"),
        action: "pay.send".into(),
        resource_kind: "acct".into(),
        resource_id: "a1".into(),
    };

    let call_ast = HandfestAstBuilder {
        parent: None,
        from: ActorDecl::new(
            ActorKind::Human,
            "alice",
            k("ed25519:1111aaaa"),
            BTreeMap::new(),
        )
        .unwrap(),
        to: ActorDecl::new(
            ActorKind::Agent,
            "bot",
            k("ed25519:2222bbbb"),
            BTreeMap::new(),
        )
        .unwrap(),
        max_hops: 0,
        allow: vec![ActionPat::parse("pay.send").unwrap()],
        on: vec![ResourceSel::new("acct", "*").unwrap()],
        where_clauses: vec![],
        limits: vec![Quota::Calls(5)],
    }
    .build()
    .unwrap();
    let cid = call_ast.mandate_id();
    let call_chain = vec![make_verified_mandate(
        proof_for(
            &call_ast,
            AssuranceLevel::LocalKey,
            "2026-11-24T17:00:00Z",
            "2026-11-25T02:00:00Z",
        ),
        call_ast,
    )];
    let u_absent = QuotaSnapshot::new();
    let mut u_zero = QuotaSnapshot::new();
    u_zero.set_calls(cid, 0);

    let r_abs = authorize_v2(
        &call_chain,
        &req,
        &VerifiedFacts::new(),
        &u_absent,
        now,
        None,
    );
    let r_zer = authorize_v2(&call_chain, &req, &VerifiedFacts::new(), &u_zero, now, None);
    assert_eq!(r_abs.charges(), r_zer.charges());
    assert_ne!(r_abs.evidence(), r_zer.evidence());

    let mut ev_abs = IndepEvidence::default();
    ev_abs.add_valid_preamble(&call_chain, &req, now, true);
    ev_abs.put(IndepEvidence::call_key(0, 0), IndepEvidence::val_absent());
    let mut ev_zer = ev_abs.clone();
    ev_zer.put(IndepEvidence::call_key(0, 0), IndepEvidence::val_u64(0));
    assert_eq!(r_abs.evidence(), EvidenceState::Evaluated(ev_abs.seal().1));
    assert_eq!(r_zer.evidence(), EvidenceState::Evaluated(ev_zer.seal().1));
}

fn scope20_fixture() -> (
    ActionRequest,
    Vec<VerifiedMandate>,
    MandateId,
    VerifiedFacts,
    QuotaSnapshot,
    QuotaSnapshot,
    i64,
) {
    let now = ts("2026-11-24T18:01:30Z");
    let req = ActionRequest {
        actor_key: k("ed25519:2222bbbb"),
        action: "pay.send".into(),
        resource_kind: "acct".into(),
        resource_id: "a1".into(),
    };
    let mixed_ast = HandfestAstBuilder {
        parent: None,
        from: ActorDecl::new(
            ActorKind::Human,
            "alice",
            k("ed25519:1111aaaa"),
            BTreeMap::new(),
        )
        .unwrap(),
        to: ActorDecl::new(
            ActorKind::Agent,
            "bot",
            k("ed25519:2222bbbb"),
            BTreeMap::new(),
        )
        .unwrap(),
        max_hops: 0,
        allow: vec![ActionPat::parse("pay.send").unwrap()],
        on: vec![ResourceSel::new("acct", "*").unwrap()],
        where_clauses: vec![],
        limits: vec![
            Quota::Calls(5),
            Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap(),
        ],
    }
    .build()
    .unwrap();
    let mid = mixed_ast.mandate_id();
    let mixed_chain = vec![make_verified_mandate(
        proof_for(
            &mixed_ast,
            AssuranceLevel::LocalKey,
            "2026-11-24T17:00:00Z",
            "2026-11-25T02:00:00Z",
        ),
        mixed_ast,
    )];
    let facts = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("2.0")));
    let mut u_sum_abs = QuotaSnapshot::new();
    u_sum_abs.set_calls(mid, 2);
    let mut u_sum_zer = QuotaSnapshot::new();
    u_sum_zer.set_calls(mid, 2);
    u_sum_zer.set_sum(mid, "USD", "resource.amount", Decimal::ZERO);
    (req, mixed_chain, mid, facts, u_sum_abs, u_sum_zer, now)
}

fn scope20_expected_evidence(
    chain: &[VerifiedMandate],
    req: &ActionRequest,
    now: i64,
) -> (EvidenceDigest, EvidenceDigest) {
    let call_key = IndepEvidence::call_key(0, 0);
    let sum19_key = IndepEvidence::sum_key(19, 0, 1, "USD", "resource.amount");
    let sum20_key = IndepEvidence::sum_key(20, 0, 1, "USD", "resource.amount");
    assert_eq!(sum19_key.len(), 51);
    assert_eq!(sum20_key.len(), 51);
    assert_eq!(sum20_key[0], 20);

    let absent_value = vec![0x00];
    let zero_value = vec![
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'0', b'.', b'0',
    ];
    let call_value = vec![0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02];
    let sum19_value = vec![
        0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, b'2', b'.', b'0',
    ];

    let mut evs_abs = IndepEvidence::default();
    evs_abs.add_valid_preamble(chain, req, now, true);
    evs_abs.put(call_key.clone(), call_value.clone());
    evs_abs.put(sum19_key.clone(), sum19_value.clone());
    evs_abs.put(sum20_key.clone(), absent_value.clone());
    let mut evs_zer = evs_abs.clone();
    evs_zer.put(sum20_key.clone(), zero_value.clone());

    let keys_abs: Vec<Vec<u8>> = evs_abs.0.keys().cloned().collect();
    let keys_zer: Vec<Vec<u8>> = evs_zer.0.keys().cloned().collect();
    assert_eq!(keys_abs, keys_zer);
    assert_eq!(evs_abs.0[&call_key], call_value);
    assert_eq!(evs_zer.0[&call_key], call_value);
    assert_eq!(evs_abs.0[&sum19_key], sum19_value);
    assert_eq!(evs_zer.0[&sum19_key], sum19_value);
    assert_eq!(evs_abs.0[&sum20_key], absent_value);
    assert_eq!(evs_zer.0[&sum20_key], zero_value);
    for key in &keys_abs {
        if key != &sum20_key {
            assert_eq!(evs_abs.0[key], evs_zer.0[key]);
        }
    }

    let (pre_abs, dig_abs) = evs_abs.seal();
    let (pre_zer, dig_zer) = evs_zer.seal();
    assert_ne!(dig_abs, dig_zer);
    let common = pre_abs.len() - absent_value.len();
    assert_eq!(&pre_abs[..common], &pre_zer[..common]);
    assert_eq!(&pre_abs[common..], absent_value.as_slice());
    assert_eq!(&pre_zer[common..], zero_value.as_slice());
    assert_eq!(
        pre_zer.len(),
        pre_abs.len() - absent_value.len() + zero_value.len()
    );
    (dig_abs, dig_zer)
}

fn scope20_assert_decoded(
    encoded: &[u8],
    expected_frame: &[u8],
    mid: MandateId,
    expected_digest: EvidenceDigest,
) {
    assert_eq!(encoded, expected_frame);
    let decoded = ReceiptV2::decode(encoded).unwrap();
    assert_eq!(decoded.encode(), encoded);
    assert_eq!(decoded.verdict(), VerdictV2::Permit);
    assert_eq!(decoded.chain_ids(), &[mid]);
    assert_eq!(
        decoded.evidence(),
        EvidenceState::Evaluated(expected_digest)
    );
    assert_eq!(decoded.charges().len(), 1);
    let group = &decoded.charges()[0];
    assert_eq!(group.mandate_id(), mid);
    assert_eq!(group.calls(), 1);
    assert_eq!(group.sums().len(), 1);
    let sum = &group.sums()[0];
    assert_eq!(sum.unit(), "USD");
    assert_eq!(sum.field(), "resource.amount");
    assert_eq!(sum.amount(), dec("2.0"));
}

#[test]
fn t015_isolated_scope_20_sum_absence_vs_explicit_zero() {
    let (req, mixed_chain, mid, facts, u_sum_abs, u_sum_zer, now) = scope20_fixture();
    let rs_abs = authorize_v2(&mixed_chain, &req, &facts, &u_sum_abs, now, None);
    let rs_zer = authorize_v2(&mixed_chain, &req, &facts, &u_sum_zer, now, None);
    assert_eq!(rs_abs.verdict(), VerdictV2::Permit);
    assert_eq!(rs_zer.verdict(), VerdictV2::Permit);
    assert_eq!(rs_abs.charges(), rs_zer.charges());
    assert_ne!(rs_abs.evidence(), rs_zer.evidence());

    let (dig_abs, dig_zer) = scope20_expected_evidence(&mixed_chain, &req, now);
    assert_eq!(rs_abs.evidence(), EvidenceState::Evaluated(dig_abs));
    assert_eq!(rs_zer.evidence(), EvidenceState::Evaluated(dig_zer));

    let groups: Vec<GroupSpec<'_>> = vec![(mid, 1, vec![("USD", "resource.amount", "2.0")])];
    let (frame_abs, tip_abs) = frame_v2(
        None,
        &[mid],
        &req,
        now,
        VerdictV2::Permit,
        &groups,
        EvidenceState::Evaluated(dig_abs),
    );
    let (frame_zer, tip_zer) = frame_v2(
        None,
        &[mid],
        &req,
        now,
        VerdictV2::Permit,
        &groups,
        EvidenceState::Evaluated(dig_zer),
    );
    assert_ne!(frame_abs, frame_zer);
    let encoded_abs = rs_abs.encode();
    let encoded_zer = rs_zer.encode();
    assert_eq!(
        (encoded_abs.as_slice(), rs_abs.receipt_hash()),
        (frame_abs.as_slice(), tip_abs)
    );
    assert_eq!(
        (encoded_zer.as_slice(), rs_zer.receipt_hash()),
        (frame_zer.as_slice(), tip_zer)
    );
    assert_eq!(&frame_abs[frame_abs.len() - 32..], tip_abs.as_bytes());
    assert_eq!(&frame_zer[frame_zer.len() - 32..], tip_zer.as_bytes());
    assert_eq!(&encoded_abs[encoded_abs.len() - 32..], tip_abs.as_bytes());
    assert_eq!(&encoded_zer[encoded_zer.len() - 32..], tip_zer.as_bytes());

    scope20_assert_decoded(&encoded_abs, &frame_abs, mid, dig_abs);
    scope20_assert_decoded(&encoded_zer, &frame_zer, mid, dig_zer);
    let dec_abs = ReceiptV2::decode(&encoded_abs).unwrap();
    let dec_zer = ReceiptV2::decode(&encoded_zer).unwrap();
    assert_eq!(dec_abs.charges(), dec_zer.charges());
    let decoded_both = [&dec_abs, &dec_zer];
    let expected = [(dig_abs, VerdictV2::Permit), (dig_zer, VerdictV2::Permit)];
    for (decoded, (digest, verdict)) in decoded_both.iter().zip(expected) {
        assert_eq!(decoded.verdict(), verdict);
        assert_eq!(decoded.evidence(), EvidenceState::Evaluated(digest));
        assert_eq!(decoded.chain_ids(), &[mid]);
        assert_eq!(decoded.charges().len(), 1);
        let group = &decoded.charges()[0];
        assert_eq!(group.mandate_id(), mid);
        assert_eq!(group.calls(), 1);
        assert_eq!(group.sums().len(), 1);
        let sum = &group.sums()[0];
        assert_eq!(sum.unit(), "USD");
        assert_eq!(sum.field(), "resource.amount");
        assert_eq!(sum.amount(), dec("2.0"));
    }
}

fn asymmetric_sum_chain() -> (Vec<VerifiedMandate>, ActionRequest, i64) {
    let mut rb = valentin_root().into_builder();
    rb.where_clauses.clear();
    rb.limits = vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()];
    let parent = rb.build().unwrap();
    let mut cb = seat_child(parent.mandate_id()).into_builder();
    cb.where_clauses.clear();
    cb.limits = vec![
        Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap(),
        Quota::sum(dec("3.0"), "EUR", "resource.fee").unwrap(),
    ];
    let child = cb.build().unwrap();
    let chain = vec![
        make_verified_mandate(
            proof_for(
                &parent,
                AssuranceLevel::QualifiedQes,
                "2026-11-24T17:00:00Z",
                "2026-11-25T02:00:00Z",
            ),
            parent,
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
    let req = ActionRequest {
        actor_key: k("ed25519:7f01aa99"),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    (chain, req, ts("2026-11-24T18:01:30Z"))
}

#[test]
fn t015_wrong_type_tag_isolation_int_ts_and_bool() {
    let (chain, req, now) = asymmetric_sum_chain();
    let prev = Some(MandateId([0x44; 32]));

    let key19 = IndepEvidence::sum_key(19, 0, 0, "USD", "resource.amount");
    assert_eq!(key19.len(), 51);
    let mut base_ev = IndepEvidence::default();
    base_ev.add_valid_preamble(&chain, &req, now, true);

    let run_pair =
        |s1: Scalar, v1: Vec<u8>, s2: Scalar, v2: Vec<u8>, exp_obs_len: usize, diff_off: usize| {
            let f1 = VerifiedFacts::new()
                .with("resource.amount", s1)
                .with("resource.fee", Scalar::Decimal(dec("1.5")));
            let f2 = VerifiedFacts::new()
                .with("resource.amount", s2)
                .with("resource.fee", Scalar::Decimal(dec("1.5")));
            assert!(matches!(
                authorize(&chain, &req, &f1, &QuotaSnapshot::new(), now, prev).0,
                Verdict::Deny { .. }
            ));
            assert!(matches!(
                authorize(&chain, &req, &f2, &QuotaSnapshot::new(), now, prev).0,
                Verdict::Deny { .. }
            ));
            let r1 = authorize_v2(&chain, &req, &f1, &QuotaSnapshot::new(), now, prev);
            let r2 = authorize_v2(&chain, &req, &f2, &QuotaSnapshot::new(), now, prev);
            assert_eq!(
                (r1.verdict(), r2.verdict()),
                (
                    VerdictV2::Deny(RefusalCode::InvalidSumFactType),
                    VerdictV2::Deny(RefusalCode::InvalidSumFactType)
                )
            );
            assert!(r1.charges().is_empty() && r2.charges().is_empty());

            let mut o1 = Vec::new();
            o1.extend_from_slice(&(key19.len() as u64).to_be_bytes());
            o1.extend_from_slice(&key19);
            o1.extend_from_slice(&v1);
            let mut o2 = Vec::new();
            o2.extend_from_slice(&(key19.len() as u64).to_be_bytes());
            o2.extend_from_slice(&key19);
            o2.extend_from_slice(&v2);
            assert_eq!((o1.len(), o2.len()), (exp_obs_len, exp_obs_len));
            let diffs: Vec<usize> = (0..o1.len()).filter(|&i| o1[i] != o2[i]).collect();
            assert_eq!(diffs, vec![diff_off]);

            let mut e1 = base_ev.clone();
            e1.put(key19.clone(), v1);
            let mut e2 = base_ev.clone();
            e2.put(key19.clone(), v2);
            let (d1, d2) = (e1.seal().1, e2.seal().1);
            assert_ne!(d1, d2);
            assert_eq!(
                (r1.evidence(), r2.evidence()),
                (EvidenceState::Evaluated(d1), EvidenceState::Evaluated(d2))
            );
        };
    run_pair(
        Scalar::Int(0),
        IndepEvidence::val_i64(0),
        Scalar::Timestamp(0),
        IndepEvidence::val_ts(0),
        68,
        59,
    );
    run_pair(
        Scalar::Bool(false),
        IndepEvidence::val_bool(false),
        Scalar::Bool(true),
        IndepEvidence::val_bool(true),
        61,
        60,
    );
}

fn single_limit_chain(limits: Vec<Quota>, expected_id: MandateId) -> Vec<VerifiedMandate> {
    let mut builder = seat_child(valentin_root().mandate_id()).into_builder();
    builder.parent = None;
    builder.where_clauses.clear();
    builder.limits = limits;
    let ast = builder.build().unwrap();
    assert_eq!(ast.mandate_id(), expected_id);
    vec![make_verified_mandate(
        proof_for(
            &ast,
            AssuranceLevel::LocalKey,
            "2026-11-24T17:59:00Z",
            "2026-11-24T18:05:00Z",
        ),
        ast,
    )]
}

struct GenesisVectorExpected<'a> {
    chain_ids: &'a [MandateId],
    verdict: VerdictV2,
    groups: &'a [GroupSpec<'a>],
    ev_len: usize,
    ev_hex: &'a str,
    frame_len: usize,
    trailer_hex: &'a str,
}

fn assert_genesis_vector(
    r: &ReceiptV2,
    req: &ActionRequest,
    now: i64,
    ev: IndepEvidence,
    exp: &GenesisVectorExpected<'_>,
) -> VerifiedReceipt {
    let (pb, ed) = ev.seal();
    assert_eq!(
        (pb.len(), ed),
        (exp.ev_len, EvidenceDigest(hex32(exp.ev_hex)))
    );
    let (ef, eh) = frame_v2(
        None,
        exp.chain_ids,
        req,
        now,
        exp.verdict,
        exp.groups,
        EvidenceState::Evaluated(ed),
    );
    assert_eq!(
        (ef.len(), eh),
        (exp.frame_len, MandateId(hex32(exp.trailer_hex)))
    );
    let bytes = r.encode();
    assert_eq!((&bytes, r.receipt_hash()), (&ef, eh));
    let mut c = ReceiptCursor::new();
    let view = c.append(ReceiptInput::V2(&bytes)).unwrap();
    assert_eq!(view.chain_ids(), exp.chain_ids);
    c.verify_tip(Some(eh)).unwrap();
    view
}

#[test]
fn t015_five_final_genesis_evidence_and_frame_vectors() {
    let req = ActionRequest {
        actor_key: k("ed25519:7f01aa99"),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    let now = ts("2026-11-24T18:01:30Z");
    // Five final genesis vectors.
    let fixed_call_id = MandateId(hex32(
        "28cf6c673685425c79ef90f6e41ea94a7898e52d0529e1d948389db24e6d18c4",
    ));
    let ch_calls = single_limit_chain(vec![Quota::Calls(1), Quota::Calls(5)], fixed_call_id);

    let mut u0 = QuotaSnapshot::new();
    u0.set_calls(fixed_call_id, 0);
    let mut ev1 = IndepEvidence::default();
    ev1.add_valid_preamble(&ch_calls, &req, now, true);
    ev1.put(IndepEvidence::call_key(0, 0), IndepEvidence::val_u64(0));
    ev1.put(IndepEvidence::call_key(0, 1), IndepEvidence::val_u64(0));
    let r0 = authorize_v2(&ch_calls, &req, &VerifiedFacts::new(), &u0, now, None);
    assert_genesis_vector(
        &r0,
        &req,
        now,
        ev1,
        &GenesisVectorExpected {
            chain_ids: &[fixed_call_id],
            verdict: VerdictV2::Permit,
            groups: &[(fixed_call_id, 1, vec![])],
            ev_len: 620,
            ev_hex: "0f52a01827fb83e7fd5ac882478764651da86efd08791efa17708cba02a386a1",
            frame_len: 287,
            trailer_hex: "a6ae910e0c93a2134ab9953964b39dd6c6a8afc3e4215a785f999d53d421a0d6",
        },
    );

    let mut u1 = QuotaSnapshot::new();
    u1.set_calls(fixed_call_id, 1);
    let mut ev2 = IndepEvidence::default();
    ev2.add_valid_preamble(&ch_calls, &req, now, true);
    ev2.put(IndepEvidence::call_key(0, 0), IndepEvidence::val_u64(1));
    let r1 = authorize_v2(&ch_calls, &req, &VerifiedFacts::new(), &u1, now, None);
    assert_genesis_vector(
        &r1,
        &req,
        now,
        ev2,
        &GenesisVectorExpected {
            chain_ids: &[fixed_call_id],
            verdict: VerdictV2::Deny(RefusalCode::CallQuotaExhausted),
            groups: &[],
            ev_len: 586,
            ev_hex: "925bd398d0883cc15287883cbd62875552a29a0cda133ecc19b853b05759c7a8",
            frame_len: 240,
            trailer_hex: "ff15bb3d451e5e5788603b341faf2fc262c55c4669df0cad4af287a01a1b9799",
        },
    );
}

#[test]
fn t015_final_genesis_max_decimal_and_boolean_vectors() {
    let req = ActionRequest {
        actor_key: k("ed25519:7f01aa99"),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    let now = ts("2026-11-24T18:01:30Z");
    let max_lit = "170141183460469231731687303715884105727.0";
    let fixed_sum_id = MandateId(hex32(
        "19e23515a374d7c96a6feb1e69451c727746c3830b71da2e3acbf21be4c5a242",
    ));
    let ch_sum = single_limit_chain(
        vec![Quota::sum(dec(max_lit), "USD", "resource.amount").unwrap()],
        fixed_sum_id,
    );
    let mut uz = QuotaSnapshot::new();
    uz.set_sum(fixed_sum_id, "USD", "resource.amount", Decimal::ZERO);
    let mut ev3 = IndepEvidence::default();
    ev3.add_valid_preamble(&ch_sum, &req, now, true);
    ev3.put(
        IndepEvidence::sum_key(19, 0, 0, "USD", "resource.amount"),
        IndepEvidence::val_dec(max_lit),
    );
    ev3.put(
        IndepEvidence::sum_key(20, 0, 0, "USD", "resource.amount"),
        IndepEvidence::val_dec("0.0"),
    );
    let r_max = authorize_v2(
        &ch_sum,
        &req,
        &VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec(max_lit))),
        &uz,
        now,
        None,
    );
    assert_genesis_vector(
        &r_max,
        &req,
        now,
        ev3,
        &GenesisVectorExpected {
            chain_ids: &[fixed_sum_id],
            verdict: VerdictV2::Permit,
            groups: &[(fixed_sum_id, 1, vec![("USD", "resource.amount", max_lit)])],
            ev_len: 732,
            ev_hex: "f429eb4ba27754c34d8f1539edd2d3b4e60b84de3f8446ea75306e35a7fa43c8",
            frame_len: 370,
            trailer_hex: "5ee08bed9b930792c9221d94b2c99e91164f4138c17235a178546f1d475d61d6",
        },
    );

    for (case_id, b, ev_hex, tr_hex) in [
        (
            "P24_bool_false",
            false,
            "d4654f6f9c916b4d7abed8b25032f8574dd0cb55309322b3735013d2f9f97f1b",
            "ab2dbc3cdf7f7cb771e3183193dc2f7915422ab3e85d06e2392efda1dcce37a7",
        ),
        (
            "P25_bool_true",
            true,
            "01d1c6d73eca761bb177896d9dc62f8149b28347887eb125ea0e9fed96db2f95",
            "d74a5370ae7dc9f019542e3b96d90fe02c6973bdc5912251c90e55f64732dfa6",
        ),
    ] {
        let mut ev = IndepEvidence::default();
        ev.add_valid_preamble(&ch_sum, &req, now, true);
        ev.put(
            IndepEvidence::sum_key(19, 0, 0, "USD", "resource.amount"),
            IndepEvidence::val_bool(b),
        );
        let f = VerifiedFacts::new().with("resource.amount", Scalar::Bool(b));
        let receipt = authorize_v2(&ch_sum, &req, &f, &uz, now, None);
        let bytes = receipt.encode();
        let verified = assert_genesis_vector(
            &receipt,
            &req,
            now,
            ev,
            &GenesisVectorExpected {
                chain_ids: &[fixed_sum_id],
                verdict: VerdictV2::Deny(RefusalCode::InvalidSumFactType),
                groups: &[],
                ev_len: 613,
                ev_hex,
                frame_len: 240,
                trailer_hex: tr_hex,
            },
        );
        emit_prepare_row_verified(case_id, &bytes, &verified);
    }
}

#[test]
fn t015_t016_per_hop_call_priors_and_all_four_proof_actor_kinds() {
    let (chain, root_id, child_id, req, facts, now) = prepared_two_hop();

    let build_full_pred_ev = |c0: u64, c1: u64| {
        let mut ev = IndepEvidence::default();
        ev.add_valid_preamble(&chain, &req, now, true);
        add_prepared_two_hop_preds(&mut ev, &chain, &facts, now, Some(c0), Some(c1));
        ev
    };
    // Call priors (4, 0) -> Permit, (4, 1) -> hop 1 CallQuotaExhausted, restore (4, 0).
    let mut u40 = QuotaSnapshot::new();
    u40.set_calls(root_id, 4);
    u40.set_calls(child_id, 0);
    let mut u41 = QuotaSnapshot::new();
    u41.set_calls(root_id, 4);
    u41.set_calls(child_id, 1);

    let r40_a = authorize_v2(&chain, &req, &facts, &u40, now, None);
    let r40_b = authorize_v2_with_revocations(
        &chain,
        &req,
        &facts,
        &u40,
        &RevocationSnapshot::new(),
        now,
        None,
    );
    assert_eq!(r40_a.encode(), r40_b.encode());
    assert_eq!(r40_a.verdict(), VerdictV2::Permit);
    let ev40 = build_full_pred_ev(4, 0).seal().1;
    let ev44 = build_full_pred_ev(4, 4).seal().1;
    assert_eq!(r40_a.evidence(), EvidenceState::Evaluated(ev40));
    assert_ne!(ev40, ev44);

    let (v1_41, _) = authorize(&chain, &req, &facts, &u41, now, None);
    let Verdict::Deny { reason } = v1_41 else {
        panic!("expected v1 deny")
    };
    assert!(reason.contains("(1/1)"), "reason={reason}");
    let r41_a = authorize_v2(&chain, &req, &facts, &u41, now, None);
    let r41_b = authorize_v2_with_revocations(
        &chain,
        &req,
        &facts,
        &u41,
        &RevocationSnapshot::new(),
        now,
        None,
    );
    assert_eq!(r41_a.encode(), r41_b.encode());
    assert_eq!(
        r41_a.verdict(),
        VerdictV2::Deny(RefusalCode::CallQuotaExhausted)
    );
    assert!(r41_a.charges().is_empty());
    let ev41 = build_full_pred_ev(4, 1).seal().1;
    assert_eq!(r41_a.evidence(), EvidenceState::Evaluated(ev41));
    assert_ne!(ev41, ev44);
    assert_eq!(
        authorize_v2(&chain, &req, &facts, &u40, now, None).encode(),
        r40_a.encode()
    );
}

#[test]
fn t015_t016_all_four_root_proof_actor_kinds_and_human_restore() {
    let (chain, root_id, child_id, req, facts, now) = prepared_two_hop();
    let mut u40 = QuotaSnapshot::new();
    u40.set_calls(root_id, 4);
    u40.set_calls(child_id, 0);
    let r40_a = authorize_v2(&chain, &req, &facts, &u40, now, None);
    // All four proof actor kinds at hop 0 (holding (4, 0) fixed).
    let mut bad_digests = Vec::new();
    for bad_kind in [ActorKind::Org, ActorKind::Agent, ActorKind::Service] {
        let mut ch = chain.clone();
        ch[0].proof.actor_kind = bad_kind;
        let (v1_k, _) = authorize(&ch, &req, &facts, &u40, now, None);
        let Verdict::Deny { reason } = v1_k else {
            panic!("expected v1 kind mismatch")
        };
        assert!(
            reason.contains(&format!("{bad_kind:?}")) && reason.contains("Human"),
            "reason={reason}"
        );

        let rk_a = authorize_v2(&ch, &req, &facts, &u40, now, None);
        let rk_b = authorize_v2_with_revocations(
            &ch,
            &req,
            &facts,
            &u40,
            &RevocationSnapshot::new(),
            now,
            None,
        );
        assert_eq!(rk_a.encode(), rk_b.encode());
        assert_eq!(rk_a.verdict(), VerdictV2::Deny(RefusalCode::InvalidProof));
        assert!(rk_a.charges().is_empty());

        // Only reached observations up through scope 4 at hop 0 (pre-pass scope 1 for hops 0 & 1, scope 0, 2, 3@0, 4@0).
        let mut ev = IndepEvidence::default();
        ev.put(vec![0], IndepEvidence::val_bool(true));
        ev.put(IndepEvidence::hop_key(1, 0), IndepEvidence::val_id(root_id));
        ev.put(
            IndepEvidence::hop_key(1, 1),
            IndepEvidence::val_id(child_id),
        );
        ev.put(vec![2], IndepEvidence::val_ts(now));
        ev.put(
            IndepEvidence::hop_key(3, 0),
            IndepEvidence::val_key(&ch[0].proof.signer_key),
        );
        ev.put(
            IndepEvidence::hop_key(4, 0),
            IndepEvidence::val_kind(bad_kind),
        );
        let d = ev.seal().1;
        assert_eq!(rk_a.evidence(), EvidenceState::Evaluated(d));
        let (ef, eh) = frame_v2(
            None,
            &[root_id, child_id],
            &req,
            now,
            VerdictV2::Deny(RefusalCode::InvalidProof),
            &[],
            EvidenceState::Evaluated(d),
        );
        assert_eq!((rk_a.encode(), rk_a.receipt_hash()), (ef, eh));
        bad_digests.push(d);
    }
    assert_ne!(bad_digests[0], bad_digests[1]);
    assert_ne!(bad_digests[0], bad_digests[2]);
    assert_ne!(bad_digests[1], bad_digests[2]);
    // Restore Human recovers identical permit bytes.
    assert_eq!(
        authorize_v2(&chain, &req, &facts, &u40, now, None).encode(),
        r40_a.encode()
    );
}

#[test]
fn t015_t016_distinct_prior_substitution_and_unused_input_invariance() {
    let mut rb = valentin_root().into_builder();
    rb.where_clauses.clear();
    rb.limits = vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()];
    let root = rb.build().unwrap();
    let root_id = root.mandate_id();
    let mut cb = seat_child(root_id).into_builder();
    cb.where_clauses.clear();
    cb.limits = vec![Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap()];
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
    let req = ActionRequest {
        actor_key: k("ed25519:7f01aa99"),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    let now = ts("2026-11-24T18:01:30Z");
    let facts = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("2.0")));

    let mut u_perm = QuotaSnapshot::new();
    u_perm.set_sum(root_id, "USD", "resource.amount", dec("4.0"));
    u_perm.set_sum(child_id, "USD", "resource.amount", dec("3.0"));
    let mut u_deny = QuotaSnapshot::new();
    u_deny.set_sum(root_id, "USD", "resource.amount", dec("4.0"));
    u_deny.set_sum(child_id, "USD", "resource.amount", dec("5.0"));

    let rp = authorize_v2(&chain, &req, &facts, &u_perm, now, None);
    let rd = authorize_v2(&chain, &req, &facts, &u_deny, now, None);

    let make_ev = |p0: &str, p1: &str| {
        let mut ev = IndepEvidence::default();
        ev.add_valid_preamble(&chain, &req, now, true);
        ev.put(
            IndepEvidence::sum_key(19, 0, 0, "USD", "resource.amount"),
            IndepEvidence::val_dec("2.0"),
        );
        ev.put(
            IndepEvidence::sum_key(20, 0, 0, "USD", "resource.amount"),
            IndepEvidence::val_dec(p0),
        );
        ev.put(
            IndepEvidence::sum_key(19, 1, 0, "USD", "resource.amount"),
            IndepEvidence::val_dec("2.0"),
        );
        ev.put(
            IndepEvidence::sum_key(20, 1, 0, "USD", "resource.amount"),
            IndepEvidence::val_dec(p1),
        );
        ev.seal().1
    };
    let (d_perm, d_deny, d_sub) = (
        make_ev("4.0", "3.0"),
        make_ev("4.0", "5.0"),
        make_ev("4.0", "4.0"),
    );
    assert_eq!(rp.evidence(), EvidenceState::Evaluated(d_perm));
    assert_eq!(rd.evidence(), EvidenceState::Evaluated(d_deny));
    assert_ne!(d_perm, d_sub);
    assert_ne!(d_deny, d_sub);
    assert_ne!(d_perm, d_deny);

    let _ = rd;
}

#[test]
fn t016_unused_facts_priors_assurance_and_disjoint_revocations_invariance() {
    let mut rb = valentin_root().into_builder();
    rb.where_clauses.clear();
    rb.limits = vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()];
    let root = rb.build().unwrap();
    let root_id = root.mandate_id();
    let mut cb = seat_child(root_id).into_builder();
    cb.where_clauses.clear();
    cb.limits = vec![Quota::sum(dec("5.0"), "USD", "resource.amount").unwrap()];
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
    let req = ActionRequest {
        actor_key: k("ed25519:7f01aa99"),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    let now = ts("2026-11-24T18:01:30Z");
    let facts = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("2.0")));
    let mut u_perm = QuotaSnapshot::new();
    u_perm.set_sum(root_id, "USD", "resource.amount", dec("4.0"));
    u_perm.set_sum(child_id, "USD", "resource.amount", dec("3.0"));
    let rp = authorize_v2(&chain, &req, &facts, &u_perm, now, None);
    let mut noisy_chain = chain.clone();
    noisy_chain[0].proof.assurance = AssuranceLevel::Passkey;
    noisy_chain[1].proof.assurance = AssuranceLevel::CryptoWallet;

    let noisy_facts = facts
        .clone()
        .with(
            "resource.unrelated_secret",
            Scalar::Str("CONFIDENTIAL_UNUSED_992".into()),
        )
        .with(
            "context.time",
            Scalar::Timestamp(ts("2020-01-01T00:00:00Z")),
        );

    let mut noisy_usage = u_perm.clone();
    noisy_usage.set_calls(MandateId([0xEE; 32]), 999);
    noisy_usage.set_sum(root_id, "EUR", "resource.unused", dec("123.45"));
    noisy_usage.set_calls(root_id, 77);

    let mut disjoint_revs = RevocationSnapshot::new();
    let other_actor = ActorDecl::new(
        ActorKind::Human,
        "other",
        k("ed25519:aaaaaaaa"),
        BTreeMap::new(),
    )
    .unwrap();
    let disj_ast = RevocationAst::new(
        other_actor.clone(),
        RevocationTarget::Mandate(MandateId([0xFE; 32])),
        ts("2026-11-01T00:00:00Z"),
        None,
    )
    .unwrap();
    disjoint_revs
        .insert(make_verified_revocation(
            VerifiedAnchorProof {
                anchor_id: "disjoint-anchor".into(),
                assurance: AssuranceLevel::LocalKey,
                signer_key: other_actor.key().clone(),
                actor_kind: ActorKind::Human,
                valid_from: ts("2026-10-01T00:00:00Z"),
                valid_until: ts("2027-01-01T00:00:00Z"),
            },
            disj_ast,
        ))
        .unwrap();

    let r_noisy = authorize_v2_with_revocations(
        &noisy_chain,
        &req,
        &noisy_facts,
        &noisy_usage,
        &disjoint_revs,
        now,
        None,
    );
    assert_eq!(r_noisy.encode(), rp.encode());
}

fn make_rev(
    by: &ActorDecl,
    target: RevocationTarget,
    eff: &str,
    vf: &str,
    reason: Option<&str>,
) -> VerifiedRevocation {
    let ast = RevocationAst::new(by.clone(), target, ts(eff), reason.map(String::from)).unwrap();
    make_verified_revocation(
        VerifiedAnchorProof {
            anchor_id: "rev-anchor".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: by.key().clone(),
            actor_kind: by.kind(),
            valid_from: ts(vf),
            valid_until: ts("2026-12-01T00:00:00Z"),
        },
        ast,
    )
}

#[test]
fn t016_empty_and_disjoint_revocations_and_pre_revocation_actor_refusal() {
    let (chain, _root_id, _child_id, req, facts, now) = prepared_two_hop();
    let other_actor = ActorDecl::new(
        ActorKind::Human,
        "stranger",
        k("ed25519:deadc0de"),
        BTreeMap::new(),
    )
    .unwrap();
    let mut disj = RevocationSnapshot::new();
    disj.insert(make_rev(
        &other_actor,
        RevocationTarget::Mandate(MandateId([0x99; 32])),
        "2026-11-01T00:00:00Z",
        "2026-11-01T00:00:00Z",
        None,
    ))
    .unwrap();

    let r_imp = authorize_v2(&chain, &req, &facts, &QuotaSnapshot::new(), now, None);
    assert_eq!(
        r_imp.encode(),
        authorize_v2_with_revocations(
            &chain,
            &req,
            &facts,
            &QuotaSnapshot::new(),
            &RevocationSnapshot::new(),
            now,
            None
        )
        .encode()
    );
    assert_eq!(
        r_imp.encode(),
        authorize_v2_with_revocations(
            &chain,
            &req,
            &facts,
            &QuotaSnapshot::new(),
            &disj,
            now,
            None
        )
        .encode()
    );

    let bad_facts = facts
        .clone()
        .with("resource.author", Scalar::Str("bob".into()))
        .with(
            "context.time",
            Scalar::Timestamp(ts("2020-01-01T00:00:00Z")),
        );
    let rd_imp = authorize_v2(&chain, &req, &bad_facts, &QuotaSnapshot::new(), now, None);
    assert_eq!(
        rd_imp.verdict(),
        VerdictV2::Deny(RefusalCode::PredicateFailed)
    );
    assert_eq!(
        rd_imp.encode(),
        authorize_v2_with_revocations(
            &chain,
            &req,
            &bad_facts,
            &QuotaSnapshot::new(),
            &RevocationSnapshot::new(),
            now,
            None
        )
        .encode()
    );
    assert_eq!(
        rd_imp.encode(),
        authorize_v2_with_revocations(
            &chain,
            &req,
            &bad_facts,
            &QuotaSnapshot::new(),
            &disj,
            now,
            None
        )
        .encode()
    );
}

#[test]
fn t016_pre_revocation_actor_refusal_omits_scope_12_for_all_snapshots() {
    let (chain, _root_id, _child_id, req, facts, now) = prepared_two_hop();
    let other_actor = ActorDecl::new(
        ActorKind::Human,
        "stranger",
        k("ed25519:deadc0de"),
        BTreeMap::new(),
    )
    .unwrap();
    let mut disj = RevocationSnapshot::new();
    disj.insert(make_rev(
        &other_actor,
        RevocationTarget::Mandate(MandateId([0x99; 32])),
        "2026-11-01T00:00:00Z",
        "2026-11-01T00:00:00Z",
        None,
    ))
    .unwrap();
    let bad_actor_req = ActionRequest {
        actor_key: k("ed25519:00000001"),
        ..req
    };
    let ra_imp = authorize_v2(
        &chain,
        &bad_actor_req,
        &facts,
        &QuotaSnapshot::new(),
        now,
        None,
    );
    assert_eq!(
        ra_imp.verdict(),
        VerdictV2::Deny(RefusalCode::ActorMismatch)
    );
    assert_eq!(
        ra_imp.encode(),
        authorize_v2_with_revocations(
            &chain,
            &bad_actor_req,
            &facts,
            &QuotaSnapshot::new(),
            &RevocationSnapshot::new(),
            now,
            None
        )
        .encode()
    );
    assert_eq!(
        ra_imp.encode(),
        authorize_v2_with_revocations(
            &chain,
            &bad_actor_req,
            &facts,
            &QuotaSnapshot::new(),
            &disj,
            now,
            None
        )
        .encode()
    );

    let mut ev_actor = IndepEvidence::default();
    ev_actor.add_valid_preamble(&chain, &bad_actor_req, now, false);
    for sc in [9u8, 10, 11] {
        ev_actor.0.remove(&vec![sc]);
    }
    assert_eq!(
        ra_imp.evidence(),
        EvidenceState::Evaluated(ev_actor.seal().1)
    );
}

#[test]
fn t016_revocation_non_authoritative_and_competing_authoritative_parity() {
    let (chain, root_id, _child_id, req, facts, now) = prepared_two_hop();
    let root_from = chain[0].ast.from().clone();
    let other_actor = ActorDecl::new(
        ActorKind::Human,
        "stranger",
        k("ed25519:deadc0de"),
        BTreeMap::new(),
    )
    .unwrap();

    let mut snap_na = RevocationSnapshot::new();
    let id_fe = snap_na
        .insert(make_rev(
            &root_from,
            RevocationTarget::Mandate(root_id),
            "2026-11-24T19:00:00Z",
            "2026-11-24T17:00:00Z",
            Some("future-eff"),
        ))
        .unwrap();
    let id_fv = snap_na
        .insert(make_rev(
            &root_from,
            RevocationTarget::Mandate(root_id),
            "2026-11-24T17:30:00Z",
            "2026-11-24T19:00:00Z",
            Some("future-vf"),
        ))
        .unwrap();
    let id_ua = snap_na
        .insert(make_rev(
            &other_actor,
            RevocationTarget::Mandate(root_id),
            "2026-11-24T17:30:00Z",
            "2026-11-24T17:00:00Z",
            Some("unauth"),
        ))
        .unwrap();
    assert_eq!(
        authorize_with_revocations(
            &chain,
            &req,
            &facts,
            &QuotaSnapshot::new(),
            &snap_na,
            now,
            None
        )
        .0,
        Verdict::Permit
    );
    let r_na = authorize_v2_with_revocations(
        &chain,
        &req,
        &facts,
        &QuotaSnapshot::new(),
        &snap_na,
        now,
        None,
    );
    assert_eq!(r_na.verdict(), VerdictV2::Permit);

    let mut ev_na = IndepEvidence::default();
    ev_na.add_valid_preamble(&chain, &req, now, true);
    ev_na.put(
        IndepEvidence::rev_key(12, 0, 0, root_id.as_bytes(), None),
        IndepEvidence::val_bool(true),
    );
    ev_na.put(
        IndepEvidence::rev_key(13, 0, 0, root_id.as_bytes(), Some(id_fe)),
        IndepEvidence::val_ts(ts("2026-11-24T19:00:00Z")),
    );
    ev_na.put(
        IndepEvidence::rev_key(13, 0, 0, root_id.as_bytes(), Some(id_fv)),
        IndepEvidence::val_ts(ts("2026-11-24T17:30:00Z")),
    );
    ev_na.put(
        IndepEvidence::rev_key(14, 0, 0, root_id.as_bytes(), Some(id_fv)),
        IndepEvidence::val_ts(ts("2026-11-24T19:00:00Z")),
    );
    ev_na.put(
        IndepEvidence::rev_key(13, 0, 0, root_id.as_bytes(), Some(id_ua)),
        IndepEvidence::val_ts(ts("2026-11-24T17:30:00Z")),
    );
    ev_na.put(
        IndepEvidence::rev_key(14, 0, 0, root_id.as_bytes(), Some(id_ua)),
        IndepEvidence::val_ts(ts("2026-11-24T17:00:00Z")),
    );
    ev_na.put(
        IndepEvidence::rev_key(15, 0, 0, root_id.as_bytes(), Some(id_ua)),
        IndepEvidence::val_key(other_actor.key()),
    );
    add_prepared_two_hop_preds(&mut ev_na, &chain, &facts, now, None, None);
    assert_eq!(r_na.evidence(), EvidenceState::Evaluated(ev_na.seal().1));
}

#[test]
fn t016_competing_authoritative_revocations_parity_and_short_circuit() {
    let (chain, root_id, _child_id, req, facts, now) = prepared_two_hop();
    let root_from = chain[0].ast.from().clone();
    let mut snap_comp = RevocationSnapshot::new();
    let id_a = snap_comp
        .insert(make_rev(
            &root_from,
            RevocationTarget::Mandate(root_id),
            "2026-11-24T17:20:00Z",
            "2026-11-24T17:00:00Z",
            Some("auth-a"),
        ))
        .unwrap();
    let id_b = snap_comp
        .insert(make_rev(
            &root_from,
            RevocationTarget::Mandate(root_id),
            "2026-11-24T17:25:00Z",
            "2026-11-24T17:00:00Z",
            Some("auth-b"),
        ))
        .unwrap();
    let (win_id, win_eff) = if id_a < id_b {
        (id_a, ts("2026-11-24T17:20:00Z"))
    } else {
        (id_b, ts("2026-11-24T17:25:00Z"))
    };
    let (v1_c, _) = authorize_with_revocations(
        &chain,
        &req,
        &facts,
        &QuotaSnapshot::new(),
        &snap_comp,
        now,
        None,
    );
    let Verdict::Deny { reason } = v1_c else {
        panic!("expected v1 revocation deny")
    };
    assert!(reason.contains(&win_id.to_string()));

    let r_c = authorize_v2_with_revocations(
        &chain,
        &req,
        &facts,
        &QuotaSnapshot::new(),
        &snap_comp,
        now,
        None,
    );
    assert_eq!(r_c.verdict(), VerdictV2::Deny(RefusalCode::RevokedMandate));
    let mut ev_c = IndepEvidence::default();
    ev_c.add_valid_preamble(&chain, &req, now, false);
    for sc in [9u8, 10, 11] {
        ev_c.0.remove(&vec![sc]);
    }
    ev_c.put(
        IndepEvidence::rev_key(12, 0, 0, root_id.as_bytes(), None),
        IndepEvidence::val_bool(true),
    );
    ev_c.put(
        IndepEvidence::rev_key(13, 0, 0, root_id.as_bytes(), Some(win_id)),
        IndepEvidence::val_ts(win_eff),
    );
    ev_c.put(
        IndepEvidence::rev_key(14, 0, 0, root_id.as_bytes(), Some(win_id)),
        IndepEvidence::val_ts(ts("2026-11-24T17:00:00Z")),
    );
    ev_c.put(
        IndepEvidence::rev_key(15, 0, 0, root_id.as_bytes(), Some(win_id)),
        IndepEvidence::val_key(root_from.key()),
    );
    assert_eq!(r_c.evidence(), EvidenceState::Evaluated(ev_c.seal().1));
}

#[test]
fn t016_confidential_markers_absent_from_encoded_bytes_and_diagnostics() {
    let now = ts("2026-11-24T18:01:30Z");
    let (sc, su, sa) = (
        "CONFIDENTIAL_FACT_SECRET_991",
        "CONFIDENTIAL_UNUSED_SECRET_992",
        "CONFIDENTIAL_ANCHOR_PROOF_993",
    );
    let priv_ast = HandfestAstBuilder {
        parent: None,
        from: ActorDecl::new(
            ActorKind::Human,
            "alice",
            k("ed25519:1111aaaa"),
            BTreeMap::new(),
        )
        .unwrap(),
        to: ActorDecl::new(
            ActorKind::Agent,
            "bot",
            k("ed25519:2222bbbb"),
            BTreeMap::new(),
        )
        .unwrap(),
        max_hops: 0,
        allow: vec![ActionPat::parse("doc.read").unwrap()],
        on: vec![ResourceSel::new("doc", "*").unwrap()],
        where_clauses: vec![Predicate::prefix("resource.secret_token", "CONFIDENTIAL_").unwrap()],
        limits: vec![],
    }
    .build()
    .unwrap();
    let priv_chain = vec![make_verified_mandate(
        VerifiedAnchorProof {
            anchor_id: sa.into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: k("ed25519:1111aaaa"),
            actor_kind: ActorKind::Human,
            valid_from: ts("2026-11-24T17:00:00Z"),
            valid_until: ts("2026-11-25T02:00:00Z"),
        },
        priv_ast,
    )];
    let priv_req = ActionRequest {
        actor_key: k("ed25519:2222bbbb"),
        action: "doc.read".into(),
        resource_kind: "doc".into(),
        resource_id: "public-id".into(),
    };
    let priv_permit = authorize_v2(
        &priv_chain,
        &priv_req,
        &VerifiedFacts::new()
            .with("resource.secret_token", Scalar::Str(sc.into()))
            .with("resource.unused", Scalar::Str(su.into())),
        &QuotaSnapshot::new(),
        now,
        None,
    );
    let priv_deny = authorize_v2(
        &priv_chain,
        &priv_req,
        &VerifiedFacts::new()
            .with("resource.secret_token", Scalar::Str(format!("FAIL_{sc}")))
            .with("resource.unused", Scalar::Str(su.into())),
        &QuotaSnapshot::new(),
        now,
        None,
    );
    assert_eq!(
        (priv_permit.verdict(), priv_deny.verdict()),
        (
            VerdictV2::Permit,
            VerdictV2::Deny(RefusalCode::PredicateFailed)
        )
    );
    for receipt in [&priv_permit, &priv_deny] {
        let bytes = receipt.encode();
        let decoded = ReceiptV2::decode(&bytes).unwrap();
        let mut cursor = ReceiptCursor::new();
        let view = cursor.append(ReceiptInput::V2(&bytes)).unwrap();
        let dbg_prod = format!("{receipt:?}");
        let dbg_dec = format!("{decoded:?}");
        let dbg_view = format!("{view:?}");
        for marker in [sc, su, sa] {
            assert!(!bytes.windows(marker.len()).any(|w| w == marker.as_bytes()));
            assert!(!dbg_prod.contains(marker));
            assert!(!dbg_dec.contains(marker));
            assert!(!dbg_view.contains(marker));
        }
    }
}

#[test]
fn t016_expired_revocation_proof_parity_and_unread_expiry() {
    let (chain, root_id, _child_id, req, facts, now) = prepared_two_hop();
    let root_from = chain[0].ast.from().clone();
    let eff = "2026-11-24T17:20:00Z";
    let vf = "2026-11-24T17:00:00Z";

    // Build an effective authoritative revocation whose proof valid_until expired BEFORE `now`.
    let mut rev_expired = make_rev(
        &root_from,
        RevocationTarget::Mandate(root_id),
        eff,
        vf,
        Some("expired-proof-still-effective"),
    );
    rev_expired.proof.valid_until = ts("2026-11-24T17:30:00Z");
    assert!(rev_expired.proof.valid_until < now);

    let mut snap_expired = RevocationSnapshot::new();
    let rev_id = snap_expired.insert(rev_expired.clone()).unwrap();

    // Also build a snapshot with a different valid_until after `now` to prove the unread proof
    // expiry does not alter the v1 refusal or the v2 commitment.
    let mut rev_unexpired = rev_expired;
    rev_unexpired.proof.valid_until = ts("2026-12-01T00:00:00Z");
    let mut snap_unexpired = RevocationSnapshot::new();
    let rev_id_same = snap_unexpired.insert(rev_unexpired).unwrap();
    assert_eq!(rev_id, rev_id_same);

    let (v1_verdict, _) = authorize_with_revocations(
        &chain,
        &req,
        &facts,
        &QuotaSnapshot::new(),
        &snap_expired,
        now,
        None,
    );
    assert_eq!(
        v1_verdict,
        Verdict::Deny {
            reason: format!("hop 0: mandate {root_id} revoked by {rev_id}")
        }
    );

    let v2_expired = authorize_v2_with_revocations(
        &chain,
        &req,
        &facts,
        &QuotaSnapshot::new(),
        &snap_expired,
        now,
        None,
    );
    let v2_unexpired = authorize_v2_with_revocations(
        &chain,
        &req,
        &facts,
        &QuotaSnapshot::new(),
        &snap_unexpired,
        now,
        None,
    );
    assert_eq!(
        v2_expired.verdict(),
        VerdictV2::Deny(RefusalCode::RevokedMandate)
    );
    assert!(v2_expired.charges().is_empty());

    let mut expected_ev = IndepEvidence::default();
    expected_ev.add_valid_preamble(&chain, &req, now, false);
    for sc in [9u8, 10, 11] {
        expected_ev.0.remove(&vec![sc]);
    }
    expected_ev.put(
        IndepEvidence::rev_key(12, 0, 0, root_id.as_bytes(), None),
        IndepEvidence::val_bool(true),
    );
    expected_ev.put(
        IndepEvidence::rev_key(13, 0, 0, root_id.as_bytes(), Some(rev_id)),
        IndepEvidence::val_ts(ts(eff)),
    );
    expected_ev.put(
        IndepEvidence::rev_key(14, 0, 0, root_id.as_bytes(), Some(rev_id)),
        IndepEvidence::val_ts(ts(vf)),
    );
    expected_ev.put(
        IndepEvidence::rev_key(15, 0, 0, root_id.as_bytes(), Some(rev_id)),
        IndepEvidence::val_key(root_from.key()),
    );
    let (_, expected_digest) = expected_ev.seal();
    let (expected_frame, expected_hash) = frame_v2(
        None,
        &[root_id, chain[1].ast.mandate_id()],
        &req,
        now,
        VerdictV2::Deny(RefusalCode::RevokedMandate),
        &[],
        EvidenceState::Evaluated(expected_digest),
    );

    assert_eq!(
        v2_expired.evidence(),
        EvidenceState::Evaluated(expected_digest)
    );
    assert_eq!(v2_expired.encode(), expected_frame);
    assert_eq!(v2_expired.receipt_hash(), expected_hash);
    assert_eq!(v2_expired.encode(), v2_unexpired.encode());
}
