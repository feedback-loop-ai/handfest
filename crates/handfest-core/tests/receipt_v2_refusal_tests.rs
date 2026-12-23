//! Complete first-refusal matrix (T014, SC-006) and exact key/mandate revocation observations
//! (T016, SC-007), independently framed through the single shared test oracle.

use handfest_core as fixture_types;

#[expect(
    dead_code,
    reason = "each integration target uses a subset of the shared test fixtures and wire vectors"
)]
#[path = "common/receipt_v2_oracle.rs"]
mod support;
use support::fixtures::{
    dec, k, kind_tag, make_verified_mandate, prepared_two_hop, proof_at as proof_for,
    seat_child_ast, ts, FIXTURE_NOW,
};
use support::refusals::{
    build_five_series, check_pins, deny, expected_permit_frame, key_sub, local_mandate,
    make_local_rev, permit, push_absent_revs_before, push_full_preamble, push_mandate_ids,
    push_proof_obs, push_rev_cand, push_skipped_0_1_2, push_two_hop_preds_and_calls, rep_key,
    set_obs, snap_from, three_hop_fixture, verify_denial_case, DenialCase, FramePin, RevCtx,
};
use support::wire as oracle;

use std::collections::{BTreeMap, BTreeSet};

use handfest_core::ast::{
    encode_lower_hex, ActionPat, ActorDecl, Decimal, HandfestAst, HandfestAstBuilder, MandateId,
    Predicate, Quota, ResourceSel, Scalar, MAX_RFC3339_TIMESTAMP, MIN_RFC3339_TIMESTAMP,
};
use handfest_core::cnl::{parse_mandate, render_canonical};
use handfest_core::gate::{
    authorize, authorize_v2, authorize_v2_with_revocations, ActionRequest, QuotaSnapshot,
    RevocationSnapshot, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate,
};
use handfest_core::receipt::{RefusalCode, VerdictV2};
use handfest_core::revocation::{check_chain_revocations, DenyReason, RevocationTarget};
use handfest_core::{ActorKind, AssuranceLevel, Verdict};

#[test]
fn t014_runtime_structure_clock_and_actor_refusals() {
    let (chain, _, _, req, facts, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();

    // Code 3: EmptyChain before reading clock
    verify_denial_case(&DenialCase {
        chain: &[],
        req: &req,
        facts: &facts,
        usage: &empty_u,
        now,
        v1_reason: "empty mandate chain",
        code: RefusalCode::EmptyChain,
        obs: &[oracle::obs_chain_presence(false)],
    });

    // Code 4: InvalidTime at both RFC 3339 neighbors
    for bad_now in [MIN_RFC3339_TIMESTAMP - 1, MAX_RFC3339_TIMESTAMP + 1] {
        let mut obs = Vec::new();
        push_mandate_ids(&mut obs, &chain);
        obs.push(oracle::obs_chain_presence(true));
        obs.push(oracle::obs_clock(bad_now));
        let reason =
            format!("timestamp {bad_now} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z");
        verify_denial_case(&DenialCase {
            chain: &chain,
            req: &req,
            facts: &facts,
            usage: &empty_u,
            now: bad_now,
            v1_reason: &reason,
            code: RefusalCode::InvalidTime,
            obs: &obs,
        });
    }

    // Code 5: InvalidRoot (root mandate has PARENT)
    let mut rb = chain[0].ast.clone().into_builder();
    rb.parent = Some(MandateId([0xAA; 32]));
    let bad_root = rb.build().unwrap();
    let bad_root_chain = vec![make_verified_mandate(chain[0].proof.clone(), bad_root)];
    let mut obs5 = Vec::new();
    push_mandate_ids(&mut obs5, &bad_root_chain);
    obs5.push(oracle::obs_chain_presence(true));
    obs5.push(oracle::obs_clock(now));
    verify_denial_case(&DenialCase {
        chain: &bad_root_chain,
        req: &req,
        facts: &facts,
        usage: &empty_u,
        now,
        v1_reason: "root mandate must not declare a PARENT digest",
        code: RefusalCode::InvalidRoot,
        obs: &obs5,
    });

    // Code 8: ActorMismatch (after proofs and attenuation pass, before revocations)
    let wrong_req = ActionRequest {
        actor_key: k("ed25519:deadbeef"),
        ..req.clone()
    };
    let mut obs8 = Vec::new();
    push_full_preamble(&mut obs8, &chain, &wrong_req, now, false, false);
    let reason8 = format!(
        "request actor key {} does not match leaf mandate TO key {}",
        wrong_req.actor_key,
        chain[1].ast.to().key()
    );
    verify_denial_case(&DenialCase {
        chain: &chain,
        req: &wrong_req,
        facts: &facts,
        usage: &empty_u,
        now,
        v1_reason: &reason8,
        code: RefusalCode::ActorMismatch,
        obs: &obs8,
    });
}

fn run_hop1_proof_case(mutate: &dyn Fn(&mut VerifiedAnchorProof), stage: u8, reason: String) {
    let (mut ch, _, _, req, facts, now) = prepared_two_hop();
    mutate(&mut ch[1].proof);
    let p = &ch[1].proof;
    let mut obs = Vec::new();
    push_mandate_ids(&mut obs, &ch);
    obs.push(oracle::obs_chain_presence(true));
    obs.push(oracle::obs_clock(now));
    push_proof_obs(&mut obs, 0, &ch[0].proof);
    obs.push(oracle::obs_proof_signer(
        1,
        p.signer_key.scheme(),
        p.signer_key.value(),
    ));
    if stage >= 2 {
        obs.push(oracle::obs_proof_actor_kind(1, kind_tag(p.actor_kind)));
    }
    if stage >= 3 {
        obs.push(oracle::obs_proof_valid_from(1, p.valid_from));
        obs.push(oracle::obs_proof_valid_until(1, p.valid_until));
    }
    if stage >= 4 {
        obs.push(oracle::obs_proof_anchor_id(1, &p.anchor_id));
    }
    verify_denial_case(&DenialCase {
        chain: &ch,
        req: &req,
        facts: &facts,
        usage: &QuotaSnapshot::new(),
        now,
        v1_reason: &reason,
        code: RefusalCode::InvalidProof,
        obs: &obs,
    });
}

#[test]
fn t014_proof_metadata_and_validity_all_ten_subbranches() {
    let (base_chain, _, _, _, _, now) = prepared_two_hop();

    run_hop1_proof_case(
        &|p| p.signer_key = k("ed25519:deadbeef"),
        1,
        "hop 1: proof signer key ed25519:deadbeef does not match mandate FROM key ed25519:3c8d19f2"
            .into(),
    );
    run_hop1_proof_case(
        &|p| p.actor_kind = ActorKind::Human,
        2,
        "hop 1: proof actor kind Human does not match mandate FROM kind Agent".into(),
    );
    let vf = base_chain[1].proof.valid_from;
    run_hop1_proof_case(
        &|p| p.valid_until = vf,
        3,
        format!("hop 1: invalid anchor proof validity window [{vf}..{vf})"),
    );
    run_hop1_proof_case(
        &|p| p.valid_until = vf - 1,
        3,
        format!(
            "hop 1: invalid anchor proof validity window [{vf}..{})",
            vf - 1
        ),
    );
    run_hop1_proof_case(
        &|p| p.anchor_id.clear(),
        4,
        "hop 1: invalid anchor proof anchor_id (must be non-empty without control characters)"
            .into(),
    );
    run_hop1_proof_case(
        &|p| p.anchor_id = "bad\nanchor".into(),
        4,
        "hop 1: invalid anchor proof anchor_id (must be non-empty without control characters)"
            .into(),
    );
    run_hop1_proof_case(
        &|p| p.valid_from = MIN_RFC3339_TIMESTAMP - 1,
        4,
        format!(
            "hop 1: anchor proof validity window [{}..{}) outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z",
            MIN_RFC3339_TIMESTAMP - 1,
            base_chain[1].proof.valid_until
        ),
    );
    run_hop1_proof_case(
        &|p| p.valid_until = MAX_RFC3339_TIMESTAMP + 1,
        4,
        format!(
            "hop 1: anchor proof validity window [{}..{}) outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z",
            base_chain[1].proof.valid_from,
            MAX_RFC3339_TIMESTAMP + 1
        ),
    );
    run_hop1_proof_case(
        &|p| {
            p.valid_from = now + 1;
            p.valid_until = now + 60;
        },
        4,
        format!(
            "hop 1: timestamp {now} outside anchor proof validity window [{}..{})",
            now + 1,
            now + 60
        ),
    );
    run_hop1_proof_case(
        &|p| {
            p.valid_from = now - 60;
            p.valid_until = now;
        },
        4,
        format!(
            "hop 1: timestamp {now} outside anchor proof validity window [{}..{now})",
            now - 60
        ),
    );
}

#[test]
fn t014_attenuation_structural_and_hop_overflow_refusals() {
    let (base_chain, root_id, _child_id, req, facts, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();

    let check_atten = |root_ast: HandfestAst, child_ast: HandfestAst, reason: String| {
        let p0 = proof_for(
            &root_ast,
            AssuranceLevel::QualifiedQes,
            ts("2026-11-24T17:00:00Z"),
            ts("2026-11-25T02:00:00Z"),
        );
        let p1 = proof_for(
            &child_ast,
            AssuranceLevel::LocalKey,
            ts("2026-11-24T17:59:00Z"),
            ts("2026-11-24T18:05:00Z"),
        );
        let ch = vec![
            make_verified_mandate(p0, root_ast),
            make_verified_mandate(p1, child_ast),
        ];
        let mut obs = Vec::new();
        push_mandate_ids(&mut obs, &ch);
        obs.push(oracle::obs_chain_presence(true));
        obs.push(oracle::obs_clock(now));
        push_proof_obs(&mut obs, 0, &ch[0].proof);
        push_proof_obs(&mut obs, 1, &ch[1].proof);
        verify_denial_case(&DenialCase {
            chain: &ch,
            req: &req,
            facts: &facts,
            usage: &empty_u,
            now,
            v1_reason: &reason,
            code: RefusalCode::Attenuation,
            obs: &obs,
        });
    };

    // 1. Missing parent digest
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.parent = None;
    check_atten(
        base_chain[0].ast.clone(),
        cb.build().unwrap(),
        "hop 0 -> 1: attenuation check failed: child mandate is missing PARENT digest".into(),
    );

    // 2. Wrong parent digest
    let wrong_p = MandateId([0xBB; 32]);
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.parent = Some(wrong_p);
    check_atten(base_chain[0].ast.clone(), cb.build().unwrap(),
        format!("hop 0 -> 1: attenuation check failed: PARENT digest mismatch: expected {root_id}, got {wrong_p}"));

    // 3. Handoff key mismatch
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.from = ActorDecl::new(
        ActorKind::Agent,
        "brokkr:dispatcher",
        k("ed25519:deadbeef"),
        BTreeMap::new(),
    )
    .unwrap();
    check_atten(base_chain[0].ast.clone(), cb.build().unwrap(),
        "hop 0 -> 1: attenuation check failed: handoff key mismatch: parent TO is ed25519:3c8d19f2, child FROM is ed25519:deadbeef".into());

    // 4. Handoff kind mismatch
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.from = ActorDecl::new(
        ActorKind::Human,
        "brokkr:dispatcher",
        k("ed25519:3c8d19f2"),
        BTreeMap::new(),
    )
    .unwrap();
    check_atten(base_chain[0].ast.clone(), cb.build().unwrap(),
        "hop 0 -> 1: attenuation check failed: handoff actor kind mismatch: parent TO is Agent, child FROM is Human".into());

    // 5. Delegation hop overflow after valid handoff (parent max_hops=0, child max_hops=0)
    let mut rb = base_chain[0].ast.clone().into_builder();
    rb.max_hops = 0;
    let r0 = rb.build().unwrap();
    let r0_id = r0.mandate_id();
    let mut cb = seat_child_ast(r0_id).into_builder();
    cb.max_hops = 0;
    check_atten(
        r0,
        cb.build().unwrap(),
        "hop 0 -> 1: attenuation check failed: delegation hop overflow: parent allows max 0, child claims 0".into(),
    );

    // 6. Widened action
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.allow.push(ActionPat::parse("git.pr.close").unwrap());
    check_atten(base_chain[0].ast.clone(), cb.build().unwrap(),
        "hop 0 -> 1: attenuation check failed: action 'git.pr.close' is not subsumed by parent ALLOW list".into());

    // 7. Widened resource
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.on = vec![ResourceSel::new("repo", "other/*").unwrap()];
    check_atten(base_chain[0].ast.clone(), cb.build().unwrap(),
        "hop 0 -> 1: attenuation check failed: resource 'repo \"other/*\"' is not subsumed by parent ON list".into());

    // 8. Absent / insufficient predicate implication
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.where_clauses
        .retain(|p| p.field_path() != "resource.author");
    check_atten(base_chain[0].ast.clone(), cb.build().unwrap(),
        "hop 0 -> 1: attenuation check failed: parent predicate on 'resource.author' is not implied by child WHERE clauses".into());

    // 9. Widened call quota
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.limits = vec![Quota::Calls(6)];
    check_atten(
        base_chain[0].ast.clone(),
        cb.build().unwrap(),
        "hop 0 -> 1: attenuation check failed: parent quota Calls(5) is not tightened by child LIMIT clauses"
            .into(),
    );

    // 10. Widened sum quota
    let mut rb = base_chain[0].ast.clone().into_builder();
    rb.limits = vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()];
    let r_sum = rb.build().unwrap();
    let mut cb = seat_child_ast(r_sum.mandate_id()).into_builder();
    cb.limits = vec![Quota::sum(dec("11.0"), "USD", "resource.amount").unwrap()];
    check_atten(r_sum, cb.build().unwrap(),
        format!("hop 0 -> 1: attenuation check failed: parent quota {:?} is not tightened by child LIMIT clauses", Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()));
}

type ContradictionCase<'a> = (
    Vec<Predicate>,
    &'a str,
    &'a str,
    Option<(&'a str, &'a str, &'a str)>,
);

#[test]
fn t014_predicate_contradictions_at_attenuation() {
    let (base_chain, root_id, _child_id, req, facts, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();
    assert_eq!(
        authorize_v2(&base_chain, &req, &facts, &empty_u, now, None).verdict(),
        VerdictV2::Permit
    );
    assert_eq!(
        encode_lower_hex(root_id.as_bytes()),
        "e79fe64e6a6a34a1f433b91081b46e429d018f2cb8b54b28222271dd21c5fbfd"
    );

    let f = "resource.refusal_probe";
    let cases: Vec<ContradictionCase<'_>> = vec![
        (
            vec![Predicate::eq(f, Scalar::Int(1)).unwrap(), Predicate::eq(f, Scalar::Int(2)).unwrap()],
            "  AND resource.refusal_probe == 1\n  AND resource.refusal_probe == 2\n",
            "conflicting == values",
            Some((
                "4181e030654b1ef499a4ae79e171e2a1b3013f2245fa90acdc642c222fd5a196",
                "29979e7bace87bfcd93ca0f7d0c75df9831160c501dc2ea9612bc3269a81bf02",
                "46bc30e446bf253cb40400242c017e6fb94c68870430eb4e37edc8aa4f60365e",
            )),
        ),
        (
            vec![
                Predicate::in_set(f, BTreeSet::from([Scalar::Int(1)])).unwrap(),
                Predicate::in_set(f, BTreeSet::from([Scalar::Int(2)])).unwrap(),
            ],
            "  AND resource.refusal_probe IN {1}\n  AND resource.refusal_probe IN {2}\n",
            "disjoint IN sets",
            Some((
                "553b4ce88aea4191f59c95c0903a4e105444c35357f472f86d839c06301863d1",
                "b3ce12ab55c4fa7b41c7e2d61d6e95a292f7ac32bf0b4c09d23667bd9b42f8ad",
                "6a581f3323e0a5b06b9fbbdc76c3e96237a3a9df90b548703950dbcdb84a239e",
            )),
        ),
        (
            vec![Predicate::eq(f, Scalar::Int(1)).unwrap(), Predicate::gte(f, Scalar::Str("a".into())).unwrap()],
            "  AND resource.refusal_probe == 1\n  AND resource.refusal_probe >= \"a\"\n",
            "conflicting scalar types Int vs Str", None,
        ),
        (
            vec![Predicate::prefix(f, "a").unwrap(), Predicate::prefix(f, "z").unwrap()],
            "  AND resource.refusal_probe PREFIX \"a\"\n  AND resource.refusal_probe PREFIX \"z\"\n",
            "incompatible PREFIX 'a' and 'z'", None,
        ),
        (
            vec![Predicate::gte(f, Scalar::Int(2)).unwrap(), Predicate::lte(f, Scalar::Int(1)).unwrap()],
            "  AND resource.refusal_probe >= 2\n  AND resource.refusal_probe <= 1\n",
            "empty numeric/timestamp interval", None,
        ),
        (
            vec![Predicate::gte(f, Scalar::Str("b".into())).unwrap(), Predicate::lt(f, Scalar::Str("b".into())).unwrap()],
            "  AND resource.refusal_probe >= \"b\"\n  AND resource.refusal_probe < \"b\"\n",
            "empty numeric/timestamp interval", None,
        ),
        (
            vec![Predicate::eq(f, Scalar::Int(1)).unwrap(), Predicate::in_set(f, BTreeSet::from([Scalar::Int(2)])).unwrap()],
            "  AND resource.refusal_probe == 1\n  AND resource.refusal_probe IN {2}\n",
            "no element in IN set satisfies combined constraints", None,
        ),
        (vec![Predicate::gte(f, Scalar::Bool(true)).unwrap()], "  AND resource.refusal_probe >= true\n", "ordering operator is not valid on boolean values", None),
        (vec![Predicate::gt(f, Scalar::Bool(true)).unwrap()], "  AND resource.refusal_probe > true\n", "ordering operator is not valid on boolean values", None),
        (vec![Predicate::lte(f, Scalar::Bool(true)).unwrap()], "  AND resource.refusal_probe <= true\n", "ordering operator is not valid on boolean values", None),
        (vec![Predicate::lt(f, Scalar::Bool(true)).unwrap()], "  AND resource.refusal_probe < true\n", "ordering operator is not valid on boolean values", None),
        (vec![Predicate::gt(f, Scalar::Int(i64::MAX)).unwrap()], "  AND resource.refusal_probe > 9223372036854775807\n", "integer > MAX is unsatisfiable", None),
        (vec![Predicate::lt(f, Scalar::Int(i64::MIN)).unwrap()], "  AND resource.refusal_probe < -9223372036854775808\n", "integer < MIN is unsatisfiable", None),
        (vec![Predicate::gt(f, Scalar::Timestamp(MAX_RFC3339_TIMESTAMP)).unwrap()], "  AND resource.refusal_probe > 9999-12-31T23:59:59Z\n", "timestamp > MAX is unsatisfiable", None),
        (vec![Predicate::lt(f, Scalar::Timestamp(MIN_RFC3339_TIMESTAMP)).unwrap()], "  AND resource.refusal_probe < 0000-01-01T00:00:00Z\n", "timestamp < MIN is unsatisfiable", None),
        (vec![Predicate::gt(f, Scalar::Decimal(dec("170141183460469231731687303715884105727.0"))).unwrap()], "  AND resource.refusal_probe > 170141183460469231731687303715884105727.0\n", "decimal > MAX is unsatisfiable", None),
        (vec![Predicate::lt(f, Scalar::Decimal(dec("-170141183460469231731687303715884105728.0"))).unwrap()], "  AND resource.refusal_probe < -170141183460469231731687303715884105728.0\n", "decimal < MIN is unsatisfiable", None),
        (vec![Predicate::lt(f, Scalar::Str(String::new())).unwrap()], "  AND resource.refusal_probe < \"\"\n", "string < \"\" is unsatisfiable", None),
        (vec![Predicate::prefix(f, "a").unwrap(), Predicate::lte(f, Scalar::Str("0".into())).unwrap()], "  AND resource.refusal_probe <= \"0\"\n  AND resource.refusal_probe PREFIX \"a\"\n", "empty numeric/timestamp interval", None),
        (vec![Predicate::prefix(f, "a").unwrap(), Predicate::gte(f, Scalar::Str("b".into())).unwrap()], "  AND resource.refusal_probe >= \"b\"\n  AND resource.refusal_probe PREFIX \"a\"\n", "empty numeric/timestamp interval", None),
        (vec![Predicate::prefix(f, "a").unwrap(), Predicate::eq(f, Scalar::Str("z".into())).unwrap()], "  AND resource.refusal_probe == \"z\"\n  AND resource.refusal_probe PREFIX \"a\"\n", "empty numeric/timestamp interval", None),
    ];

    for case in cases {
        verify_contradiction_case(&base_chain, root_id, &req, &facts, now, case);
    }
}

fn verify_contradiction_case(
    base_chain: &[VerifiedMandate],
    root_id: MandateId,
    req: &ActionRequest,
    facts: &VerifiedFacts,
    now: i64,
    (extra_preds, cnl_extra, detail, pinned): ContradictionCase<'_>,
) {
    let empty_u = QuotaSnapshot::new();
    let mut cb = base_chain[1].ast.clone().into_builder();
    cb.where_clauses.extend(extra_preds);
    let child_ast = cb.build().unwrap();
    let canonical = render_canonical(&child_ast);
    assert_eq!(parse_mandate(&canonical).unwrap(), child_ast);
    let expected_cnl = format!(
        concat!(
            "HANDFEST v1\nPARENT {root_id}\n",
            "FROM agent \"brokkr:dispatcher\" (key: ed25519:3c8d19f2)\n",
            "TO agent \"brokkr:seat:ship\" (key: ed25519:7f01aa99)\n",
            "DELEGATION max 0 hops\nALLOW git.pr.merge\n",
            "ON repo \"feedback-loop-ai/handfest\"\n",
            "WHERE context.time >= 2026-11-24T18:00:00Z\n",
            "  AND context.time < 2026-11-24T18:03:00Z\n",
            "  AND resource.author == \"valentin\"\n",
            "  AND resource.ci_status == \"passing\"\n",
            "  AND resource.pr_number == 42\n{cnl_extra}LIMIT 1 call\n",
        ),
        root_id = root_id,
        cnl_extra = cnl_extra
    );
    let derived_child_id = oracle::sha256(expected_cnl.as_bytes());
    assert_eq!(child_ast.mandate_id(), MandateId(derived_child_id));

    let ch = vec![
        base_chain[0].clone(),
        make_verified_mandate(base_chain[1].proof.clone(), child_ast),
    ];
    let mut obs = Vec::new();
    push_mandate_ids(&mut obs, &ch);
    obs.push(oracle::obs_chain_presence(true));
    obs.push(oracle::obs_clock(now));
    push_proof_obs(&mut obs, 0, &ch[0].proof);
    push_proof_obs(&mut obs, 1, &ch[1].proof);

    let reason = format!(
            "hop 0 -> 1: attenuation check failed: contradictory predicates on 'resource.refusal_probe': {detail}"
        );
    let (_, _, pre_len, ev_dig, frame, tr) = verify_denial_case(&DenialCase {
        chain: &ch,
        req,
        facts,
        usage: &empty_u,
        now,
        v1_reason: &reason,
        code: RefusalCode::Attenuation,
        obs: &obs,
    });
    if let Some((cid_h, ev_h, tr_h)) = pinned {
        assert_eq!(encode_lower_hex(&derived_child_id), cid_h);
        assert_eq!(pre_len, 472);
        assert_eq!(encode_lower_hex(&ev_dig), ev_h);
        assert_eq!(frame.len(), 272);
        assert_eq!(encode_lower_hex(&tr), tr_h);
    }
}

#[test]
fn t014_request_shape_and_selector_precedence() {
    let (chain, _, _, req, facts, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();

    let bad_act = ActionRequest {
        action: "bad action".into(),
        ..req.clone()
    };
    let mut obs11 = Vec::new();
    push_full_preamble(&mut obs11, &chain, &bad_act, now, true, false);
    obs11.push(oracle::obs_request_action(&bad_act.action));
    verify_denial_case(&DenialCase {
        chain: &chain,
        req: &bad_act,
        facts: &facts,
        usage: &empty_u,
        now,
        v1_reason: "invalid concrete action 'bad action'",
        code: RefusalCode::InvalidAction,
        obs: &obs11,
    });

    let bad_kind = ActionRequest {
        resource_kind: "bad kind".into(),
        ..req.clone()
    };
    let mut obs12 = Vec::new();
    push_full_preamble(&mut obs12, &chain, &bad_kind, now, true, false);
    obs12.push(oracle::obs_request_action(&bad_kind.action));
    obs12.push(oracle::obs_request_resource_kind(&bad_kind.resource_kind));
    verify_denial_case(&DenialCase {
        chain: &chain,
        req: &bad_kind,
        facts: &facts,
        usage: &empty_u,
        now,
        v1_reason: "invalid resource kind 'bad kind'",
        code: RefusalCode::InvalidResourceKind,
        obs: &obs12,
    });

    let bad_rid = ActionRequest {
        resource_id: "bad\nid".into(),
        ..req.clone()
    };
    let mut obs13 = Vec::new();
    push_full_preamble(&mut obs13, &chain, &bad_rid, now, true, true);
    verify_denial_case(&DenialCase {
        chain: &chain,
        req: &bad_rid,
        facts: &facts,
        usage: &empty_u,
        now,
        v1_reason: "invalid resource id \"bad\\nid\"",
        code: RefusalCode::InvalidResourceId,
        obs: &obs13,
    });
}

#[test]
fn t014_selector_precedence_five_rows() {
    let (chain, root_id, child_id, req, facts, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();
    let mut perm_obs = Vec::new();
    push_full_preamble(&mut perm_obs, &chain, &req, now, true, true);
    for hop in [0u64, 1u64] {
        perm_obs.push(oracle::obs_predicate_clock(hop, 0, "context.time", now));
        perm_obs.push(oracle::obs_predicate_clock(hop, 1, "context.time", now));
        perm_obs.push(oracle::obs_predicate_fact(
            hop,
            2,
            "resource.author",
            oracle::OracleEvValue::Str("valentin".into()),
        ));
        perm_obs.push(oracle::obs_predicate_fact(
            hop,
            3,
            "resource.ci_status",
            oracle::OracleEvValue::Str("passing".into()),
        ));
        perm_obs.push(oracle::obs_call_prior(hop, 0, None));
    }
    perm_obs.push(oracle::obs_predicate_fact(
        1,
        4,
        "resource.pr_number",
        oracle::OracleEvValue::Int(42),
    ));
    let (pcnt, ppre, pev, pframe, ptr) = expected_permit_frame(
        &chain,
        &req,
        now,
        vec![
            oracle::OracleChargeGroup {
                mandate_id: *root_id.as_bytes(),
                calls: 1,
                sums: vec![],
            },
            oracle::OracleChargeGroup {
                mandate_id: *child_id.as_bytes(),
                calls: 1,
                sums: vec![],
            },
        ],
        &perm_obs,
    );
    assert_eq!((pcnt, ppre, pframe.len()), (35, 1502, 367));
    assert_eq!(
        encode_lower_hex(&pev),
        "ee33df7312c25fbfc1531038d2bd33ec50e5d26aa7e4d810c9ab99aa8a99caee"
    );
    assert_eq!(
        encode_lower_hex(&ptr),
        "aaa11f4af4697b81c862008fd0b1486eb3e1cbb21e4446ce806fca37c2e1ef75"
    );
    let (v1p, r1p) = authorize(&chain, &req, &facts, &empty_u, now, None);
    assert_eq!(v1p, Verdict::Permit);
    assert_eq!(
        encode_lower_hex(r1p.receipt_hash.as_bytes()),
        "b04c3f8af62b37dcfdf806dddf2b9ce3d248ac78d6d63b67e818fba24c34f747"
    );
    let groups = [(root_id, 1, vec![]), (child_id, 1, vec![])];
    let expected = (&groups[..], &perm_obs[..]);
    assert_eq!(
        permit(&chain, &req, &facts, &empty_u, now, expected),
        pframe
    );
}

#[test]
fn t014_selector_precedence_four_refusals() {
    let (chain, _, _, req, facts, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();
    let sel_rows = [
        (
            "git.pr.close",
            "repo",
            "feedback-loop-ai/handfest",
            RefusalCode::ActionOutsideMandate,
            "hop 0: action 'git.pr.close' not allowed",
            "29d77bfbe40626b962d6c6154f510d384e8dee07343b22e696371370294474f3",
            910,
            "d5417581485d1501ba5922efac5663da8b6c170ed977e480675feb650e850d6f",
            272,
            "a026e20c422128824646391881801e531c2c39eeb5f3a2e00f189b115e1aa999",
        ),
        (
            "git.pr.merge",
            "repo",
            "external/handfest",
            RefusalCode::ResourceOutsideMandate,
            "hop 0: resource 'repo \"external/handfest\"' not matched",
            "dc1587c3adb023f9cb8c09d3380a9df46f965702f18c54a5fd1d3dcec0d8f4f0",
            902,
            "a66419b69ab3d57e70fa6a559f5087fc0709fbec259b8ea72381159a2ac54dbc",
            264,
            "00ca941dec80f08456311b28645ec3189c72d8598f7c2ded290d574e1fde29e5",
        ),
        (
            "git.pr.close",
            "repo",
            "external/handfest",
            RefusalCode::ActionOutsideMandate,
            "hop 0: action 'git.pr.close' not allowed",
            "fa9537873bc01a67cc0415d7007fc14d607895458cd0e0bc2c4bfbdf425022b6",
            902,
            "135b9e121b10989f2f80166435333d9efc7c74d0f6bd89eaf312484159dc9e02",
            264,
            "c0f57cc9f05fde46c52d6cee3f06ea6cdff548b7a929b4726029af54a682ea17",
        ),
        (
            "git.pr.merge",
            "issue",
            "feedback-loop-ai/handfest",
            RefusalCode::ResourceOutsideMandate,
            "hop 0: resource 'issue \"feedback-loop-ai/handfest\"' not matched",
            "fcc6fdac39327222739c64f10b978b96a943481813b42807477be35d2fe6b83e",
            911,
            "fd9d88bfaa571f5e9ddff5ba37ca901e6de35630cb5398a519b8797a88965418",
            273,
            "425a492a956949ce8921b469c54da34918968dc55b1816b61209b95afbc13f43",
        ),
    ];
    for (act, rk, rid, code, reason, v1h, pre_b, evh, flen, trh) in sel_rows {
        let sreq = ActionRequest {
            actor_key: req.actor_key.clone(),
            action: act.into(),
            resource_kind: rk.into(),
            resource_id: rid.into(),
        };
        let mut obs = Vec::new();
        push_full_preamble(&mut obs, &chain, &sreq, now, true, true);
        let (r1h, cnt, pre_len, ev_dig, frame, tr) = verify_denial_case(&DenialCase {
            chain: &chain,
            req: &sreq,
            facts: &facts,
            usage: &empty_u,
            now,
            v1_reason: reason,
            code,
            obs: &obs,
        });
        assert_eq!(encode_lower_hex(r1h.as_bytes()), v1h);
        assert_eq!((cnt, pre_len, frame.len()), (24, pre_b, flen));
        assert_eq!(encode_lower_hex(&ev_dig), evh);
        assert_eq!(encode_lower_hex(&tr), trh);
    }
}

#[test]
fn t014_child_resource_and_action_selector_refusals() {
    let (chain, _root_id, _child_id, req, facts, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();

    let other_req = ActionRequest {
        resource_id: "feedback-loop-ai/other".into(),
        ..req.clone()
    };
    let mut obs_cr = Vec::new();
    push_full_preamble(&mut obs_cr, &chain, &other_req, now, true, true);
    obs_cr.push(oracle::obs_predicate_clock(0, 0, "context.time", now));
    obs_cr.push(oracle::obs_predicate_clock(0, 1, "context.time", now));
    obs_cr.push(oracle::obs_predicate_fact(
        0,
        2,
        "resource.author",
        oracle::OracleEvValue::Str("valentin".into()),
    ));
    obs_cr.push(oracle::obs_predicate_fact(
        0,
        3,
        "resource.ci_status",
        oracle::OracleEvValue::Str("passing".into()),
    ));
    obs_cr.push(oracle::obs_call_prior(0, 0, None));
    let (r1h, cnt, pre_len, ev_dig, frame, tr) = verify_denial_case(&DenialCase {
        chain: &chain,
        req: &other_req,
        facts: &facts,
        usage: &empty_u,
        now,
        v1_reason: "hop 1: resource 'repo \"feedback-loop-ai/other\"' not matched",
        code: RefusalCode::ResourceOutsideMandate,
        obs: &obs_cr,
    });
    assert_eq!(
        encode_lower_hex(r1h.as_bytes()),
        "c5c39aa97ca7f50e6bbb5dffa0a7464b0254881bab9dcefa7650519789be8753"
    );
    assert_eq!((cnt, pre_len, frame.len()), (29, 1173, 269));
    assert_eq!(
        encode_lower_hex(&ev_dig),
        "da4b36fe9677e5386c108c945e841b972a784cd2ca6a572124861762bd2df125"
    );
    assert_eq!(
        encode_lower_hex(&tr),
        "a8725c8fb6459dbdffd8c286055b50dd72a17cbe793fb3bc8730786fdbda36ce"
    );
}

#[test]
fn t014_child_action_selector_refusal_and_merge_permit() {
    let (chain, _, _, req, facts, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();
    let mut rb = chain[0].ast.clone().into_builder();
    rb.allow = vec![
        ActionPat::parse("git.pr.merge").unwrap(),
        ActionPat::parse("git.pr.close").unwrap(),
    ];
    let broad_root = rb.build().unwrap();
    let broad_root_id = broad_root.mandate_id();
    assert_eq!(
        encode_lower_hex(broad_root_id.as_bytes()),
        "636a854efc56e4f4f17355e5fde5ebd13d94c135a1d80f8f34990b285e385a9d"
    );
    let narrow_child = seat_child_ast(broad_root_id);
    let narrow_child_id = narrow_child.mandate_id();
    assert_eq!(
        encode_lower_hex(narrow_child_id.as_bytes()),
        "a46906f04e1e6974800df458f6193a7838e345540abff9f654b56c869707cbde"
    );
    let broad_chain = vec![
        make_verified_mandate(chain[0].proof.clone(), broad_root),
        make_verified_mandate(chain[1].proof.clone(), narrow_child),
    ];

    let close_req = ActionRequest {
        action: "git.pr.close".into(),
        ..req.clone()
    };
    let mut obs_ca = Vec::new();
    push_full_preamble(&mut obs_ca, &broad_chain, &close_req, now, true, true);
    obs_ca.push(oracle::obs_predicate_clock(0, 0, "context.time", now));
    obs_ca.push(oracle::obs_predicate_clock(0, 1, "context.time", now));
    obs_ca.push(oracle::obs_predicate_fact(
        0,
        2,
        "resource.author",
        oracle::OracleEvValue::Str("valentin".into()),
    ));
    obs_ca.push(oracle::obs_predicate_fact(
        0,
        3,
        "resource.ci_status",
        oracle::OracleEvValue::Str("passing".into()),
    ));
    obs_ca.push(oracle::obs_call_prior(0, 0, None));
    let (r1h2, cnt2, pre2, ev2, f2, tr2) = verify_denial_case(&DenialCase {
        chain: &broad_chain,
        req: &close_req,
        facts: &facts,
        usage: &empty_u,
        now,
        v1_reason: "hop 1: action 'git.pr.close' not allowed",
        code: RefusalCode::ActionOutsideMandate,
        obs: &obs_ca,
    });
    assert_eq!(
        encode_lower_hex(r1h2.as_bytes()),
        "bfd6ed0a2f1a91f3fdbccf44bddde7a0b50ccda1459636444e2ef9ef07ea65a0"
    );
    assert_eq!((cnt2, pre2, f2.len()), (29, 1176, 272));
    assert_eq!(
        encode_lower_hex(&ev2),
        "039d57b82949e216b09ce1866cb01a4c7b6f5fa9a7f31a56ade51175ce9d7f9d"
    );
    assert_eq!(
        encode_lower_hex(&tr2),
        "09a548e3cbfa03830726014dcb05c9ef012d2f5603c66a77d509cefa8bb32ea5"
    );

    verify_broad_merge_permit(
        &broad_chain,
        broad_root_id,
        narrow_child_id,
        &req,
        &facts,
        now,
    );
}

fn verify_broad_merge_permit(
    broad_chain: &[VerifiedMandate],
    broad_root_id: MandateId,
    narrow_child_id: MandateId,
    req: &ActionRequest,
    facts: &VerifiedFacts,
    now: i64,
) {
    let empty_u = QuotaSnapshot::new();
    let (v1m, r1m) = authorize(broad_chain, req, facts, &empty_u, now, None);
    assert_eq!(v1m, Verdict::Permit);
    assert_eq!(
        encode_lower_hex(r1m.receipt_hash.as_bytes()),
        "7dec93ab78aae6737f87bf25e74fed50a50f385f369478b917a14ef51571ff6c"
    );
    let mut obs_m = Vec::new();
    push_full_preamble(&mut obs_m, broad_chain, req, now, true, true);
    for hop in [0u64, 1u64] {
        obs_m.push(oracle::obs_predicate_clock(hop, 0, "context.time", now));
        obs_m.push(oracle::obs_predicate_clock(hop, 1, "context.time", now));
        obs_m.push(oracle::obs_predicate_fact(
            hop,
            2,
            "resource.author",
            oracle::OracleEvValue::Str("valentin".into()),
        ));
        obs_m.push(oracle::obs_predicate_fact(
            hop,
            3,
            "resource.ci_status",
            oracle::OracleEvValue::Str("passing".into()),
        ));
        obs_m.push(oracle::obs_call_prior(hop, 0, None));
    }
    obs_m.push(oracle::obs_predicate_fact(
        1,
        4,
        "resource.pr_number",
        oracle::OracleEvValue::Int(42),
    ));
    let (_, _, _, mf, mtr) = expected_permit_frame(
        broad_chain,
        req,
        now,
        vec![
            oracle::OracleChargeGroup {
                mandate_id: *broad_root_id.as_bytes(),
                calls: 1,
                sums: vec![],
            },
            oracle::OracleChargeGroup {
                mandate_id: *narrow_child_id.as_bytes(),
                calls: 1,
                sums: vec![],
            },
        ],
        &obs_m,
    );
    assert_eq!(mf.len(), 367);
    assert_eq!(
        encode_lower_hex(&mtr),
        "2db61f919a87d42d0ef24c61735b1d08c4ae81e338ac3e4974d1e8865d1291f1"
    );
    let groups = [(broad_root_id, 1, vec![]), (narrow_child_id, 1, vec![])];
    let expected = (&groups[..], &obs_m[..]);
    assert_eq!(permit(broad_chain, req, facts, &empty_u, now, expected), mf);
}

fn single_mandate_with(
    preds: Vec<Predicate>,
    limits: Vec<Quota>,
) -> (Vec<VerifiedMandate>, MandateId, ActionRequest) {
    let ast = HandfestAstBuilder {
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
            ActorKind::Agent,
            "bot",
            k("ed25519:2222bbbb"),
            BTreeMap::new(),
        )
        .unwrap(),
        max_hops: 0,
        allow: vec![ActionPat::parse("payment.transfer").unwrap()],
        on: vec![ResourceSel::new("account", "acct-1").unwrap()],
        where_clauses: preds,
        limits,
    }
    .build()
    .unwrap();
    let id = ast.mandate_id();
    let p = proof_for(
        &ast,
        AssuranceLevel::LocalKey,
        FIXTURE_NOW - 100,
        FIXTURE_NOW + 100,
    );
    let req = ActionRequest {
        actor_key: k("ed25519:2222bbbb"),
        action: "payment.transfer".into(),
        resource_kind: "account".into(),
        resource_id: "acct-1".into(),
    };
    (vec![make_verified_mandate(p, ast)], id, req)
}

#[test]
fn t014_predicate_first_refusals_codes_16_through_19() {
    let empty_u = QuotaSnapshot::new();
    let f = "resource.probe";
    let pred_cases: Vec<(Predicate, Option<Scalar>, oracle::OracleEvValue, RefusalCode, String)> = vec![
        (Predicate::eq(f, Scalar::Int(5)).unwrap(), None, oracle::OracleEvValue::Absent, RefusalCode::MissingPredicateFact, "hop 0: missing required verified fact 'resource.probe'".into()),
        (Predicate::eq(f, Scalar::Int(5)).unwrap(), Some(Scalar::Str("x".into())), oracle::OracleEvValue::Str("x".into()), RefusalCode::InvalidPredicateFactType, "hop 0: type mismatch on 'resource.probe': expected Int, got Str".into()),
        (Predicate::gte(f, Scalar::Int(5)).unwrap(), Some(Scalar::Str("x".into())), oracle::OracleEvValue::Str("x".into()), RefusalCode::InvalidPredicateFactType, "hop 0: invalid ordered comparison on 'resource.probe': expected Int, got Str".into()),
        (Predicate::gte(f, Scalar::Bool(true)).unwrap(), Some(Scalar::Bool(true)), oracle::OracleEvValue::Bool(true), RefusalCode::InvalidPredicateFactType, "hop 0: invalid ordered comparison on 'resource.probe': expected Bool, got Bool".into()),
        (Predicate::prefix(f, "ok").unwrap(), Some(Scalar::Int(7)), oracle::OracleEvValue::Int(7), RefusalCode::InvalidPredicateFactType, "hop 0: type mismatch on 'resource.probe': PREFIX requires Str, got Int".into()),
        (Predicate::in_set(f, BTreeSet::from([Scalar::Int(1), Scalar::Int(2)])).unwrap(), Some(Scalar::Str("x".into())), oracle::OracleEvValue::Str("x".into()), RefusalCode::InvalidPredicateFactType, "hop 0: type mismatch on 'resource.probe': IN set has no Str elements".into()),
        (Predicate::gte(f, Scalar::Timestamp(FIXTURE_NOW)).unwrap(), Some(Scalar::Timestamp(MAX_RFC3339_TIMESTAMP + 1)), oracle::OracleEvValue::Timestamp(MAX_RFC3339_TIMESTAMP + 1), RefusalCode::InvalidPredicateTimestamp, format!("hop 0: timestamp fact 'resource.probe' value {} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z", MAX_RFC3339_TIMESTAMP + 1)),
        (Predicate::eq(f, Scalar::Int(5)).unwrap(), Some(Scalar::Int(4)), oracle::OracleEvValue::Int(4), RefusalCode::PredicateFailed, "hop 0: predicate on 'resource.probe' failed for value 4".into()),
    ];
    for (pred, fact_opt, ev_val, code, reason) in pred_cases {
        let (ch, _id, req) = single_mandate_with(vec![pred], vec![]);
        let mut facts = VerifiedFacts::new();
        if let Some(sv) = fact_opt {
            facts = facts.with(f, sv);
        }
        let mut obs = Vec::new();
        push_full_preamble(&mut obs, &ch, &req, FIXTURE_NOW, true, true);
        obs.push(oracle::obs_predicate_fact(0, 0, f, ev_val));
        verify_denial_case(&DenialCase {
            chain: &ch,
            req: &req,
            facts: &facts,
            usage: &empty_u,
            now: FIXTURE_NOW,
            v1_reason: &reason,
            code,
            obs: &obs,
        });
    }
}

#[test]
fn t014_call_and_sum_quota_first_refusals_codes_20_21_and_23_through_28() {
    let (ch_c, id_c, req_c) = single_mandate_with(vec![], vec![Quota::Calls(1)]);
    for (prior, code, reason) in [
        (
            u64::MAX,
            RefusalCode::CallCounterOverflow,
            format!("hop 0 ({id_c}): call counter overflow"),
        ),
        (
            1,
            RefusalCode::CallQuotaExhausted,
            format!("hop 0 ({id_c}): call quota exhausted (1/1)"),
        ),
    ] {
        let mut u = QuotaSnapshot::new();
        u.set_calls(id_c, prior);
        let mut obs = Vec::new();
        push_full_preamble(&mut obs, &ch_c, &req_c, FIXTURE_NOW, true, true);
        obs.push(oracle::obs_call_prior(0, 0, Some(prior)));
        verify_denial_case(&DenialCase {
            chain: &ch_c,
            req: &req_c,
            facts: &VerifiedFacts::new(),
            usage: &u,
            now: FIXTURE_NOW,
            v1_reason: &reason,
            code,
            obs: &obs,
        });
    }

    let (ch_s, id_s, req_s) = single_mandate_with(
        vec![],
        vec![Quota::sum(dec("10.0"), "USD", "resource.amount").unwrap()],
    );
    let max_d = dec("170141183460469231731687303715884105727.0");
    type SumCase<'a> = (
        Option<Scalar>,
        Option<Decimal>,
        RefusalCode,
        String,
        Option<&'a str>,
    );
    let sum_cases: Vec<SumCase<'_>> = vec![
        (None, None, RefusalCode::MissingSumFact, format!("hop 0 ({id_s}): missing required fact 'resource.amount' for sum quota"), None),
        (Some(Scalar::Int(2)), None, RefusalCode::InvalidSumFactType, format!("hop 0 ({id_s}): type mismatch for sum quota fact 'resource.amount': expected Decimal, got Int"), None),
        (Some(Scalar::Decimal(dec("-1.0"))), None, RefusalCode::NegativeSumFact, format!("hop 0 ({id_s}): negative value for sum quota fact 'resource.amount'"), None),
        (Some(Scalar::Decimal(dec("1.0"))), Some(dec("-0.5")), RefusalCode::NegativePriorSum, format!("hop 0 ({id_s}): negative prior sum quota usage for 'resource.amount'"), Some("-0.5")),
        (Some(Scalar::Decimal(max_d)), Some(dec("1.0")), RefusalCode::SumOverflow, format!("hop 0 ({id_s}): sum quota arithmetic overflow"), Some("1.0")),
        (Some(Scalar::Decimal(dec("6.0"))), Some(dec("5.0")), RefusalCode::SumQuotaExceeded, format!("hop 0 ({id_s}): sum quota exceeded for 'resource.amount' (11.0 USD > 10.0 USD)"), Some("5.0")),
    ];
    for (fact_opt, prior_opt, code, reason, prior_str) in sum_cases {
        let mut facts = VerifiedFacts::new();
        let ev_fact = match &fact_opt {
            None => oracle::OracleEvValue::Absent,
            Some(Scalar::Int(n)) => oracle::OracleEvValue::Int(*n),
            Some(Scalar::Decimal(d)) => oracle::OracleEvValue::Decimal(d.to_string()),
            _ => unreachable!(),
        };
        if let Some(sv) = fact_opt {
            facts = facts.with("resource.amount", sv);
        }
        let mut u = QuotaSnapshot::new();
        if let Some(pr) = prior_opt {
            u.set_sum(id_s, "USD", "resource.amount", pr);
        }
        let mut obs = Vec::new();
        push_full_preamble(&mut obs, &ch_s, &req_s, FIXTURE_NOW, true, true);
        obs.push(oracle::obs_sum_fact(
            0,
            0,
            "USD",
            "resource.amount",
            ev_fact,
        ));
        if let Some(ps) = prior_str {
            obs.push(oracle::obs_sum_prior(
                0,
                0,
                "USD",
                "resource.amount",
                Some(ps),
            ));
        }
        verify_denial_case(&DenialCase {
            chain: &ch_s,
            req: &req_s,
            facts: &facts,
            usage: &u,
            now: FIXTURE_NOW,
            v1_reason: &reason,
            code,
            obs: &obs,
        });
    }
}

const ROOT_KEY_REASONS: [&str; 5] = ["row-0-20", "row-1-0", "row-2-20", "row-3-23", "row-4-6"];
const ROOT_KEY_IDS: [&str; 5] = [
    "1df48be643adf2ee9b6cddf7d2453c209493eb4caf2f92d57bab1fde5433c7d8",
    "46be4f53fdd265962585c71c4374fb295ad93184a819bc8ceb8f59223174a5a8",
    "760f279a6794c790c34c8bec40ff937348d8f73b5e1a977e6555677eaa1d1868",
    "a2c1de889a64beb9f4e13d41b86edf5db29f7943faeb1a071d384de2623d8422",
    "dbb13ec2f4a7792e4d6d305f7a3ce2a1e808b30cd55e3a9b13336730b0d418ab",
];
const LEAF_KEY_REASONS: [&str; 5] = ["row-0-0", "row-1-13", "row-2-13", "row-3-8", "row-4-16"];
const LEAF_KEY_IDS: [&str; 5] = [
    "1c634565dccc2a6522c04d6502ff1ee662a23ca41135d782576d66f519425674",
    "42079bfa593af7c39009b83128bc508d182c7aa1ce18c3e3ba09dfdcc2f4db10",
    "73fa86768a8c140ca41f3483aeaa2a1dbc1c9c5f8543003d94895da041fdebb6",
    "aab95c1ae5dfc69d32c55a093af4a52c33ab148c0ee0eb6b7b5d7045dbf88f53",
    "d4eaa98fb780143b7bbef764567d718a07a204bbe838ce83bc1ad238b0605876",
];

const PERMIT_V1_TWO_HOP: &str = "b04c3f8af62b37dcfdf806dddf2b9ce3d248ac78d6d63b67e818fba24c34f747";
const ROLE0_IDS: [&str; 5] = [
    "1edead71df4634f2021d3e9bb73051e61008c9893a2542e5532d8e54dd0466c8",
    "4ecbb307554eafdc9b0360d547d63514fcfb85052d6f6f67229ee918274eae8b",
    "78daa594b8c877225f541d514138abada5a73743bccd7569e0154b9431902243",
    "a0b0011be194f05864f691376fa332301df2f7d5f9acdc819d5497b79d22653a",
    "dbb36b6f78fd92c0b13a6c16f1c48fa3a3a67086688e9d819ac0f3be61e29f27",
];
const ROLE0_REASONS: [&str; 5] = ["row-0-20", "row-1-2", "row-2-0", "row-3-24", "row-4-13"];

fn run_key_rev_target(is_root: bool, reasons: [&str; 5], exp_ids: [&str; 5]) {
    let (chain, root_id, child_id, req, facts, now) = prepared_two_hop();
    let ctx = RevCtx::new(&chain, &req, &facts, now);
    let rf = chain[0].ast.from().clone();
    let target_actor = if is_root {
        rf.clone()
    } else {
        chain[1].ast.to().clone()
    };
    let (hop, role) = if is_root {
        (0u64, oracle::ROLE_ISSUER_KEY)
    } else {
        (1u64, oracle::ROLE_GRANTEE_KEY)
    };
    let (sub, target) = (
        key_sub(target_actor.key()),
        RevocationTarget::Key(target_actor.key().clone()),
    );
    let exp_rows = build_five_series(
        target.clone(),
        &target_actor,
        &rf,
        reasons,
        exp_ids,
        (now - 1, now - 1),
    );
    let ext_rows = build_five_series(
        target.clone(),
        &target_actor,
        &rf,
        reasons,
        exp_ids,
        (now + 60, now + 60),
    );
    let mix_rows = build_five_series(
        target,
        &target_actor,
        &rf,
        reasons,
        exp_ids,
        (now - 1, now + 60),
    );

    let mut p_obs = Vec::new();
    push_full_preamble(&mut p_obs, &chain, &req, now, true, true);
    push_skipped_0_1_2(&mut p_obs, (hop, role, &sub), &exp_rows);
    push_two_hop_preds_and_calls(&mut p_obs, 42, false);
    let (pf, pt) = ctx.permit_frame(&[root_id, child_id], &p_obs, None);
    ctx.check_permit(
        &[
            exp_rows[0].1.clone(),
            exp_rows[1].1.clone(),
            exp_rows[2].1.clone(),
        ],
        None,
        (&pf, pt),
    );

    for (idxs, w) in [
        (&[0usize, 1, 2, 3][..], 3usize),
        (&[0, 1, 2, 3, 4][..], 3),
        (&[0, 1, 2, 4][..], 4),
    ] {
        let mut d_obs = Vec::new();
        push_full_preamble(&mut d_obs, &chain, &req, now, false, false);
        push_absent_revs_before(&mut d_obs, &chain, hop, role);
        push_skipped_0_1_2(&mut d_obs, (hop, role, &sub), &exp_rows);
        push_rev_cand(
            &mut d_obs,
            (hop, role, &sub),
            exp_rows[w].0,
            now - 10,
            Some(now - 30),
            Some(exp_rows[w].1.ast.by().key()),
        );
        let (f, t) = ctx.deny_frame(RefusalCode::RevokedKey, &d_obs, None);
        let rsn = format!(
            "hop {hop}: key {} revoked by {}",
            target_actor.key(),
            exp_rows[w].0
        );
        for var in [&exp_rows, &ext_rows, &mix_rows] {
            let list: Vec<_> = idxs.iter().map(|&i| var[i].1.clone()).collect();
            ctx.check_deny(&list, RefusalCode::RevokedKey, &rsn, None, (&f, t));
        }
    }
}

#[test]
fn t016_competing_key_revocations_root_and_leaf() {
    run_key_rev_target(true, ROOT_KEY_REASONS, ROOT_KEY_IDS);
    run_key_rev_target(false, LEAF_KEY_REASONS, LEAF_KEY_IDS);
}

#[test]
fn t016_skipped_candidates_before_later_denial() {
    let (chain, _, _, req, facts_42, now) = prepared_two_hop();
    let empty_u = QuotaSnapshot::new();
    let facts_41 = VerifiedFacts::new()
        .with("resource.author", Scalar::Str("valentin".into()))
        .with("resource.ci_status", Scalar::Str("passing".into()))
        .with("resource.pr_number", Scalar::Int(41));
    let ctx41 = RevCtx::new(&chain, &req, &facts_41, now);
    let (rf, lt) = (chain[0].ast.from().clone(), chain[1].ast.to().clone());
    let root_rows = build_five_series(
        RevocationTarget::Key(rf.key().clone()),
        &rf,
        &rf,
        ROOT_KEY_REASONS,
        ROOT_KEY_IDS,
        (now - 1, now - 1),
    );
    let leaf_rows = build_five_series(
        RevocationTarget::Key(lt.key().clone()),
        &lt,
        &rf,
        LEAF_KEY_REASONS,
        LEAF_KEY_IDS,
        (now - 1, now - 1),
    );

    let mut obs_e = Vec::new();
    push_full_preamble(&mut obs_e, &chain, &req, now, true, true);
    push_two_hop_preds_and_calls(&mut obs_e, 41, true);
    let rsn = "hop 1: predicate on 'resource.pr_number' failed for value 41";
    let v1h = "0d3a900d093a003a492feea0c41fccccad4c05e6c2cf9a05c4b8bd827f88ee93";
    let (r1h, c, p, e, f, t) = deny(
        &chain,
        &req,
        &facts_41,
        &empty_u,
        now,
        (RefusalCode::PredicateFailed, rsn, &obs_e),
    );
    assert_eq!(encode_lower_hex(r1h.as_bytes()), v1h);
    check_pins(
        (c, p, e, &f, t),
        (
            34,
            1476,
            272,
            "cf84f4cd8d0c6741ea4d704085d55aa17d089efc93a440f95379bf8ed4c2b90d",
            "6a77e41baf1eda5d9cb10aa64ea6f75a94e554063a58be99a2d3fa3ef0cd81c1",
        ),
    );
    assert_eq!(
        authorize_v2(&chain, &req, &facts_42, &empty_u, now, None).verdict(),
        VerdictV2::Permit
    );

    let (rs, ls) = (key_sub(rf.key()), key_sub(lt.key()));
    for (q, rows, evh, trh) in [
        (
            (0u64, oracle::ROLE_ISSUER_KEY, &rs),
            &root_rows,
            "d211141a179f7230af9884c876804605e5ae39a77c255fe6357f8e90e7aed3fb",
            "0733a6eeb0020eb23e67f87cab09fc580be264e478b40f15fcc252dffc2227d5",
        ),
        (
            (1u64, oracle::ROLE_GRANTEE_KEY, &ls),
            &leaf_rows,
            "6544e6fbb03e7d708779121ab9c3df9b2aae216fe1042d3bc29e9e017166674e",
            "4dbc8a68bb67a89398fb857764a75cd7ea69edc9b7cb27ec43f7a5bc91ee9fb6",
        ),
    ] {
        let mut obs = Vec::new();
        push_full_preamble(&mut obs, &chain, &req, now, true, true);
        push_skipped_0_1_2(&mut obs, q, rows);
        push_two_hop_preds_and_calls(&mut obs, 41, true);
        let (f, t) = ctx41.deny_frame(
            RefusalCode::PredicateFailed,
            &obs,
            Some((40, 2040, 272, evh, trh)),
        );
        let list = [rows[0].1.clone(), rows[1].1.clone(), rows[2].1.clone()];
        ctx41.check_deny(&list, RefusalCode::PredicateFailed, rsn, Some(v1h), (&f, t));
        assert_eq!(
            authorize_v2_with_revocations(
                &chain,
                &req,
                &facts_42,
                &empty_u,
                &snap_from(&list, false),
                now,
                None
            )
            .verdict(),
            VerdictV2::Permit
        );
    }
}

#[test]
fn t016_skipped_mandate_revocations_role_0_series() {
    let (chain, root_id, child_id, req, facts, now) = prepared_two_hop();
    let ctx = RevCtx::new(&chain, &req, &facts, now);
    let (rf, rt) = (chain[0].ast.from().clone(), chain[0].ast.to().clone());
    let sub = oracle::OracleRevSubject::Mandate(*root_id.as_bytes());
    let exp_rows = build_five_series(
        RevocationTarget::Mandate(root_id),
        &rt,
        &rf,
        ROLE0_REASONS,
        ROLE0_IDS,
        (now - 1, now - 1),
    );
    let ext_rows = build_five_series(
        RevocationTarget::Mandate(root_id),
        &rt,
        &rf,
        ROLE0_REASONS,
        ROLE0_IDS,
        (now + 60, now + 60),
    );

    let mut p_obs = Vec::new();
    push_full_preamble(&mut p_obs, &chain, &req, now, true, true);
    push_skipped_0_1_2(&mut p_obs, (0, oracle::ROLE_MANDATE, &sub), &exp_rows);
    push_two_hop_preds_and_calls(&mut p_obs, 42, false);
    let p_pin = (
        41,
        2072,
        367,
        "ed08fc7d8da18498fb984f5f49faab40179616bb5a866a9968780f5482bff546",
        "5094a46da73ddc79c79219e09705ac1e533cd046916445354ee888d7c2425c2b",
    );
    let (pf, pt) = ctx.permit_frame(&[root_id, child_id], &p_obs, Some(p_pin));
    ctx.check_permit(
        &[
            exp_rows[0].1.clone(),
            exp_rows[1].1.clone(),
            exp_rows[2].1.clone(),
        ],
        Some(PERMIT_V1_TWO_HOP),
        (&pf, pt),
    );

    let cases: [(&[usize], usize, &str, &str, &str); 3] = [
        (
            &[0, 1, 2, 3],
            3,
            "b75a58b985966c50d5f986a4ef96cfbd1c13fbc83c8e135eb0527f3a4214b453",
            "0d2c629d7fb5325fe96d4098a53d97c91a0c138f8f6063a34b2642f4d7dc8cba",
            "8c7bba5b2fa7b254c00ec09f20d798991cbad3b2ab24d49f810353b780e91ba4",
        ),
        (
            &[0, 1, 2, 3, 4],
            3,
            "b75a58b985966c50d5f986a4ef96cfbd1c13fbc83c8e135eb0527f3a4214b453",
            "0d2c629d7fb5325fe96d4098a53d97c91a0c138f8f6063a34b2642f4d7dc8cba",
            "8c7bba5b2fa7b254c00ec09f20d798991cbad3b2ab24d49f810353b780e91ba4",
        ),
        (
            &[0, 1, 2, 4],
            4,
            "da41216fbdf39257fb42a034ffced3dad3b9114ff07c08d04428ddde72c2ae0f",
            "3e6da4c2dfc8640eae4f9b58cb5c8e3cc6b4f68c4d5ac1741b0ca1a8143421d5",
            "b1d8cc5fc739cef88b76d8c01770676e6735a134ee5de63d21554596ba8f2d54",
        ),
    ];
    for (idxs, w, v1h, evh, trh) in cases {
        let mut d_obs = Vec::new();
        push_full_preamble(&mut d_obs, &chain, &req, now, false, false);
        push_skipped_0_1_2(&mut d_obs, (0, oracle::ROLE_MANDATE, &sub), &exp_rows);
        push_rev_cand(
            &mut d_obs,
            (0, oracle::ROLE_MANDATE, &sub),
            exp_rows[w].0,
            now - 10,
            Some(now - 30),
            Some(exp_rows[w].1.ast.by().key()),
        );
        let (f, t) = ctx.deny_frame(
            RefusalCode::RevokedMandate,
            &d_obs,
            Some((25, 1430, 272, evh, trh)),
        );
        let rsn = format!("hop 0: mandate {root_id} revoked by {}", exp_rows[w].0);
        for var in [&exp_rows, &ext_rows] {
            let list: Vec<_> = idxs.iter().map(|&i| var[i].1.clone()).collect();
            ctx.check_deny(&list, RefusalCode::RevokedMandate, &rsn, Some(v1h), (&f, t));
        }
    }
}

#[test]
fn t016_shared_key_visits_permit_sets() {
    let (chain, root_id, child_id, req, facts, now) = prepared_two_hop();
    let ctx = RevCtx::new(&chain, &req, &facts, now);
    let shared = chain[0].ast.to().clone();
    let other = ActorDecl::new(
        ActorKind::Human,
        "Other",
        k("ed25519:deadbeef"),
        BTreeMap::new(),
    )
    .unwrap();
    let (s_id, s_rev) = make_local_rev(
        shared.clone(),
        RevocationTarget::Key(shared.key().clone()),
        now + 1,
        Some("shared-first"),
        (now - 30, now + 60),
        "test-anchor",
    );
    let (u_id, u_rev) = make_local_rev(
        other,
        RevocationTarget::Key(shared.key().clone()),
        now - 10,
        Some("shared-other"),
        (now - 30, now + 60),
        "test-anchor",
    );
    assert_eq!(
        encode_lower_hex(s_id.as_bytes()),
        "da64a86133d9e65a18eb4cfe14b9a49a1c13f9b7b157847370928e4762350f3f"
    );
    assert_eq!(
        encode_lower_hex(u_id.as_bytes()),
        "f829a05475df22b3c3005e5c40d7961ae2424283f3c075fe03396357d892486f"
    );
    let (sh_sub, other_k) = (key_sub(shared.key()), k("ed25519:deadbeef"));
    let rows: [(bool, bool, usize, usize, &str, &str); 4] = [
        (
            false,
            false,
            35,
            1502,
            "ee33df7312c25fbfc1531038d2bd33ec50e5d26aa7e4d810c9ab99aa8a99caee",
            "aaa11f4af4697b81c862008fd0b1486eb3e1cbb21e4446ce806fca37c2e1ef75",
        ),
        (
            true,
            false,
            37,
            1684,
            "5b71d649b79da1ff4de728af93e6e8139d1808b688020e7a52d3796dc9a65482",
            "5327bb04a9dfea46c722e41a76c031969bf178dc523ad8d0ce5e09cf85e7b934",
        ),
        (
            false,
            true,
            41,
            2090,
            "32abd15b874a6bc113f0229f724bb2e6e00b91c45f3fe9fa37e176be172d5a25",
            "76b719be029cf05a25e252dd0d23b2bb063854bb0c8343ae0e84b2569fddb6f8",
        ),
        (
            true,
            true,
            43,
            2270,
            "02b770c45948286f453e1bf9400166cd58bb61494e77dde55c67991936ec96d5",
            "cf94d73e878bc523ee42dd343c44af8a1ca19f29995fac4ab9b8bdddf28299ac",
        ),
    ];
    for (has_s, has_u, oc, pb, evh, trh) in rows {
        let mut items = Vec::new();
        if has_s {
            items.push(s_rev.clone());
        }
        if has_u {
            items.push(u_rev.clone());
        }
        let mut obs = Vec::new();
        push_full_preamble(&mut obs, &chain, &req, now, true, true);
        if has_s || has_u {
            for q in [
                (0u64, oracle::ROLE_GRANTEE_KEY, &sh_sub),
                (1u64, oracle::ROLE_ISSUER_KEY, &sh_sub),
            ] {
                set_obs(&mut obs, oracle::obs_revocation_match(q.0, q.1, q.2, true));
                if has_s {
                    push_rev_cand(&mut obs, q, s_id, now + 1, None, None);
                }
                if has_u {
                    push_rev_cand(&mut obs, q, u_id, now - 10, Some(now - 30), Some(&other_k));
                }
            }
        }
        push_two_hop_preds_and_calls(&mut obs, 42, false);
        let (f, t) = ctx.permit_frame(&[root_id, child_id], &obs, Some((oc, pb, 367, evh, trh)));
        ctx.check_permit(&items, Some(PERMIT_V1_TWO_HOP), (&f, t));
    }
}

const COMPETING_M_PIN: FramePin<'static> = (
    19,
    861,
    272,
    "2a647ed67c38b8e8a3c90594c09c4b63549d086aaaa564e88c41ba4efb743402",
    "a96d5ae4d1f75f68dba153261bdf18c3f4993cb056804c1ed4780ad1178fdc2c",
);
const COMPETING_K_PIN: FramePin<'static> = (
    20,
    908,
    272,
    "5add2d597bab0a40ed4c91f29715bf8bd040f7b433820af0634538e2742a8240",
    "e6b1a93c10def631275cb61b6d57083f2d18da779e5fb95fb3f21dbe7c9819e1",
);

#[test]
fn t016_competing_mandate_and_key_subjects_priority() {
    let (chain, root_id, _, req, facts, now) = prepared_two_hop();
    let ctx = RevCtx::new(&chain, &req, &facts, now);
    let root = chain[0].ast.from().clone();
    let (m_id, m_rev) = make_local_rev(
        root.clone(),
        RevocationTarget::Mandate(root_id),
        now - 10,
        Some("row-4-13"),
        (now - 30, now - 1),
        "test-anchor",
    );
    let (k_id, k_rev) = make_local_rev(
        root.clone(),
        RevocationTarget::Key(root.key().clone()),
        now - 10,
        Some("row-3-23"),
        (now - 30, now - 1),
        "test-anchor",
    );
    assert_eq!(encode_lower_hex(m_id.as_bytes()), ROLE0_IDS[4]);
    assert_eq!(encode_lower_hex(k_id.as_bytes()), ROOT_KEY_IDS[3]);
    let ms = oracle::OracleRevSubject::Mandate(*root_id.as_bytes());
    let ks = key_sub(root.key());

    let mut obs_m = Vec::new();
    push_full_preamble(&mut obs_m, &chain, &req, now, false, false);
    obs_m.push(oracle::obs_revocation_match(
        0,
        oracle::ROLE_MANDATE,
        &ms,
        true,
    ));
    push_rev_cand(
        &mut obs_m,
        (0, oracle::ROLE_MANDATE, &ms),
        m_id,
        now - 10,
        Some(now - 30),
        Some(root.key()),
    );
    let (fm, tm) = ctx.deny_frame(RefusalCode::RevokedMandate, &obs_m, Some(COMPETING_M_PIN));
    let mr = format!("hop 0: mandate {root_id} revoked by {m_id}");
    let mh = Some("da41216fbdf39257fb42a034ffced3dad3b9114ff07c08d04428ddde72c2ae0f");
    ctx.check_deny(
        &[m_rev.clone(), k_rev.clone()],
        RefusalCode::RevokedMandate,
        &mr,
        mh,
        (&fm, tm),
    );
    ctx.check_deny(
        core::slice::from_ref(&m_rev),
        RefusalCode::RevokedMandate,
        &mr,
        mh,
        (&fm, tm),
    );

    let mut obs_k = Vec::new();
    push_full_preamble(&mut obs_k, &chain, &req, now, false, false);
    obs_k.push(oracle::obs_revocation_match(
        0,
        oracle::ROLE_MANDATE,
        &ms,
        false,
    ));
    obs_k.push(oracle::obs_revocation_match(
        0,
        oracle::ROLE_ISSUER_KEY,
        &ks,
        true,
    ));
    push_rev_cand(
        &mut obs_k,
        (0, oracle::ROLE_ISSUER_KEY, &ks),
        k_id,
        now - 10,
        Some(now - 30),
        Some(root.key()),
    );
    let (fk, tk) = ctx.deny_frame(RefusalCode::RevokedKey, &obs_k, Some(COMPETING_K_PIN));
    let kr = format!("hop 0: key ed25519:9b1e44a0 revoked by {k_id}");
    let kh = Some("07dba7ccb544498cf81e762dbbd86aa50f1c68b84a2da4e468ee1d0ec94574d7");
    ctx.check_deny(
        core::slice::from_ref(&k_rev),
        RefusalCode::RevokedKey,
        &kr,
        kh,
        (&fk, tk),
    );
}

const CYCLIC_ROWS: [(i64, bool, &str, FramePin<'static>); 3] = [
    (
        1_795_701_599,
        true,
        "5af3fb827d777f49723f38337c81b4150fdfaa1123043a6af1b5ab5d4c18016f",
        (
            26,
            1600,
            423,
            "0a2ec52325caf37ec90b2daab93b2df044e33e7efe42694967e5aec9cf228510",
            "be31d2fe8167fc7992a49b6e4921bf1870e80ad02f6854ead53985ce15e16358",
        ),
    ),
    (
        1_795_701_600,
        false,
        "91d5b30dbb4746dd105d1ef948cf1ad6f086fe75698426932f3e5b576f1df1da",
        (
            27,
            2247,
            328,
            "50bf22a83790f52e448ec301bdcc7b9e166906bf655a0aa3dc7267c297273790",
            "9a02473d085f7637bfbea59785fa6182c2e169c6c064e9733a5cf739d1df399e",
        ),
    ),
    (
        1_795_701_660,
        false,
        "5427f55820dee26600e57858d251a40c81a1dfd01b1e4b7d20b1b0f8ecee62f1",
        (
            27,
            2247,
            328,
            "b6ed9e3b649933fe73dce18a240327d02734041b0ef6531a23874e8fe999d0c0",
            "ab116da85ef1896c96f52b5d0c3b3f67508d2aaac92bd8e249c47cc5693ee88c",
        ),
    ),
];

#[test]
fn t016_cyclic_key_authority_change() {
    let (vf, vu, eff) = (1_795_687_200i64, 1_795_723_200i64, 1_795_701_600i64);
    let alice = ActorDecl::new(ActorKind::Human, "Alice", rep_key('a'), BTreeMap::new()).unwrap();
    let bob = ActorDecl::new(ActorKind::Org, "Bob", rep_key('b'), BTreeMap::new()).unwrap();
    let c0 = local_mandate(None, alice.clone(), bob.clone(), 1, (vf, vu));
    let c1 = local_mandate(
        Some(c0.ast.mandate_id()),
        bob.clone(),
        alice.clone(),
        0,
        (vf, vu),
    );
    assert_eq!(
        encode_lower_hex(c0.ast.mandate_id().as_bytes()),
        "02bb8b493201f75dbaeac431b1480fd140c39e2fdb2d879d907f2d04a036ec0d"
    );
    assert_eq!(
        encode_lower_hex(c1.ast.mandate_id().as_bytes()),
        "31c99e1ca1aed91b580b7b4f185d80f205dbc93aa35ac9db13047fe23034faa6"
    );
    let chain = vec![c0, c1];
    let (rev_id, rev) = make_local_rev(
        bob.clone(),
        RevocationTarget::Key(alice.key().clone()),
        eff,
        None,
        (eff, eff + 60),
        "local-ed25519",
    );
    assert_eq!(
        encode_lower_hex(rev_id.as_bytes()),
        "3a68c344cdfead3ba5bf183292f2b2a438742d8cc5536fcd988dc95653fc50d4"
    );
    let req = ActionRequest {
        actor_key: alice.key().clone(),
        action: "git.pr.merge".into(),
        resource_kind: "repo".into(),
        resource_id: "feedback-loop-ai/handfest".into(),
    };
    let (facts, a_s, b_s) = (
        VerifiedFacts::new(),
        key_sub(alice.key()),
        key_sub(bob.key()),
    );
    let m0 = oracle::OracleRevSubject::Mandate(*chain[0].ast.mandate_id().as_bytes());
    let m1 = oracle::OracleRevSubject::Mandate(*chain[1].ast.mandate_id().as_bytes());
    let rsn = format!("hop 1: key {} revoked by {rev_id}", alice.key());
    for (t_now, is_permit, ev1, pin) in CYCLIC_ROWS {
        let ctx = RevCtx::new(&chain, &req, &facts, t_now);
        let mut obs = Vec::new();
        push_full_preamble(&mut obs, &chain, &req, t_now, false, is_permit);
        for (h, r, sub, hit) in [
            (0u64, oracle::ROLE_MANDATE, &m0, false),
            (0, oracle::ROLE_ISSUER_KEY, &a_s, true),
            (0, oracle::ROLE_GRANTEE_KEY, &b_s, false),
            (1, oracle::ROLE_MANDATE, &m1, false),
            (1, oracle::ROLE_ISSUER_KEY, &b_s, false),
            (1, oracle::ROLE_GRANTEE_KEY, &a_s, true),
        ] {
            obs.push(oracle::obs_revocation_match(h, r, sub, hit));
            if hit {
                push_rev_cand(
                    &mut obs,
                    (h, r, sub),
                    rev_id,
                    eff,
                    (!is_permit).then_some(eff),
                    (!is_permit).then_some(bob.key()),
                );
            }
        }
        if is_permit {
            let (f, t) = ctx.permit_frame(
                &[chain[0].ast.mandate_id(), chain[1].ast.mandate_id()],
                &obs,
                Some(pin),
            );
            ctx.check_permit(core::slice::from_ref(&rev), Some(ev1), (&f, t));
        } else {
            let (f, t) = ctx.deny_frame(RefusalCode::RevokedKey, &obs, Some(pin));
            ctx.check_deny(
                core::slice::from_ref(&rev),
                RefusalCode::RevokedKey,
                &rsn,
                Some(ev1),
                (&f, t),
            );
        }
    }
}

#[test]
fn t016_three_hop_middle_issuer_revoking_leaf_key() {
    let (_, bob, chain, req, now) = three_hop_fixture();
    let (facts, empty) = (VerifiedFacts::new(), RevocationSnapshot::new());
    let ctx = RevCtx::new(&chain, &req, &facts, now);
    let mut obs_e = Vec::new();
    push_full_preamble(&mut obs_e, &chain, &req, now, true, true);
    let ids = [
        chain[0].ast.mandate_id(),
        chain[1].ast.mandate_id(),
        chain[2].ast.mandate_id(),
    ];
    let (fe, te) = ctx.permit_frame(
        &ids,
        &obs_e,
        Some((
            33,
            1834,
            503,
            "f9fc9b49141182bef497a40f65246366bdab0985c7f812ced624556f60dce40a",
            "a41b0f758cfce451a993da7e3abf67ba2241fe9fbe078f1b73b38ff85a2d632a",
        )),
    );
    assert_eq!(check_chain_revocations(&chain, &empty, now), Ok(()));
    ctx.check_permit(
        &[],
        Some("b6f7535989f27e063c08770301c883d1132063acbaa1792c80ff9c8b20f235a5"),
        (&fe, te),
    );

    let agent_k = chain[2].ast.to().key().clone();
    let (rid, rev) = make_local_rev(
        bob.clone(),
        RevocationTarget::Key(agent_k.clone()),
        now,
        None,
        (now, now + 60),
        "local-ed25519",
    );
    assert_eq!(
        encode_lower_hex(rid.as_bytes()),
        "127741e951b094880aa0836dc3b76bf0355058e1806391fa31dacf4883f8f704"
    );
    assert_eq!(
        check_chain_revocations(&chain, &snap_from(core::slice::from_ref(&rev), false), now),
        Err(DenyReason::KeyRevoked {
            hop: 2,
            key_id: agent_k.clone(),
            revocation_id: rid
        })
    );
    let mut obs_b = Vec::new();
    push_full_preamble(&mut obs_b, &chain, &req, now, true, false);
    let ag = key_sub(&agent_k);
    set_obs(
        &mut obs_b,
        oracle::obs_revocation_match(2, oracle::ROLE_GRANTEE_KEY, &ag, true),
    );
    push_rev_cand(
        &mut obs_b,
        (2, oracle::ROLE_GRANTEE_KEY, &ag),
        rid,
        now,
        Some(now),
        Some(bob.key()),
    );
    let (fb, tb) = ctx.deny_frame(
        RefusalCode::RevokedKey,
        &obs_b,
        Some((
            33,
            2257,
            360,
            "c425672dc17d5f1b572b3b2a42eef8e586b481e98f24f1960b6ff1d6d3aebce8",
            "0eb6072f59ab282ad8130ae95de7e6da2b73e9dc00814ca578b28ae76baee31e",
        )),
    );
    let rsn = format!("hop 2: key {agent_k} revoked by {rid}");
    ctx.check_deny(
        core::slice::from_ref(&rev),
        RefusalCode::RevokedKey,
        &rsn,
        Some("f6be090f20fa56ce5a54c229448b303e69ed3b62bdf5200760511b867c3b0099"),
        (&fb, tb),
    );
}

#[test]
fn t016_three_hop_matched_child_mandate() {
    let (alice, _, chain, req, now) = three_hop_fixture();
    let facts = VerifiedFacts::new();
    let ctx = RevCtx::new(&chain, &req, &facts, now);
    let child_id = chain[1].ast.mandate_id();
    let (rid, rev) = make_local_rev(
        alice.clone(),
        RevocationTarget::Mandate(child_id),
        now,
        None,
        (now, now + 3600),
        "local-ed25519",
    );
    assert_eq!(
        encode_lower_hex(rid.as_bytes()),
        "7d308f221a38a7269db43cbc08e25cfaa461e496c15d9746991e93ced6ccbc90"
    );
    assert_eq!(
        check_chain_revocations(&chain, &snap_from(core::slice::from_ref(&rev), false), now),
        Err(DenyReason::MandateRevoked {
            hop: 1,
            mandate_id: child_id,
            revocation_id: rid
        })
    );
    let mut obs = Vec::new();
    push_full_preamble(&mut obs, &chain, &req, now, false, false);
    push_absent_revs_before(&mut obs, &chain, 1, oracle::ROLE_MANDATE);
    let ch_sub = oracle::OracleRevSubject::Mandate(*child_id.as_bytes());
    obs.push(oracle::obs_revocation_match(
        1,
        oracle::ROLE_MANDATE,
        &ch_sub,
        true,
    ));
    push_rev_cand(
        &mut obs,
        (1, oracle::ROLE_MANDATE, &ch_sub),
        rid,
        now,
        Some(now),
        Some(alice.key()),
    );
    let (f, t) = ctx.deny_frame(
        RefusalCode::RevokedMandate,
        &obs,
        Some((
            28,
            1617,
            360,
            "0342b63fd6481e9b3515cb8b51bd16d4603afb34d9a71a312089eecd144c70bb",
            "7afcbf5dfd0b1baf1707448361f1d13ad847f87e659277db8c67fbeb0d70ef3d",
        )),
    );
    let rsn = format!("hop 1: mandate {child_id} revoked by {rid}");
    ctx.check_deny(
        core::slice::from_ref(&rev),
        RefusalCode::RevokedMandate,
        &rsn,
        Some("82f1c50e8beab96745889d90c9a992a5a75b15cba7851844f9faf2a25dec5d3c"),
        (&f, t),
    );
}

#[test]
fn t016_call_counter_reaches_u64_max_then_refuses_overflow() {
    let (ch, id, req) = single_mandate_with(vec![], vec![Quota::Calls(u64::MAX)]);
    let facts = VerifiedFacts::new();
    let observed = |prior: u64| {
        let mut obs = Vec::new();
        push_full_preamble(&mut obs, &ch, &req, FIXTURE_NOW, true, true);
        obs.push(oracle::obs_call_prior(0, 0, Some(prior)));
        obs
    };
    let mut usage = QuotaSnapshot::new();
    usage.set_calls(id, u64::MAX - 1);
    permit(
        &ch,
        &req,
        &facts,
        &usage,
        FIXTURE_NOW,
        (&[(id, 1, vec![])], &observed(u64::MAX - 1)),
    );
    usage.set_calls(id, u64::MAX);
    verify_denial_case(&DenialCase {
        chain: &ch,
        req: &req,
        facts: &facts,
        usage: &usage,
        now: FIXTURE_NOW,
        v1_reason: &format!("hop 0 ({id}): call counter overflow"),
        code: RefusalCode::CallCounterOverflow,
        obs: &observed(u64::MAX),
    });
}
