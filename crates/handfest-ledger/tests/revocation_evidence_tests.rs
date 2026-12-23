//! Pairs of revocation envelopes with one ID: which of two proofs decides, and what the recorded
//! evidence of the decision holds.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use handfest_core as fixture_types;

#[expect(
    dead_code,
    reason = "this suite uses the frame and evidence builders of the shared oracle"
)]
#[path = "../../handfest-core/tests/common/receipt_v2_oracle.rs"]
mod oracle;

use std::path::Path;

use handfest_core::ast::KeyId;
use handfest_core::gate::{
    authorize_with_revocations, QuotaSnapshot, RevocationSnapshot, VerifiedFacts, VerifiedMandate,
    VerifiedRevocation,
};
use handfest_core::receipt::{EvidenceState, RefusalCode, VerdictV2};
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::Verdict;
use handfest_ledger::SqliteLedger;

use common::{
    assert_denied, audited, chain, frame, raw, request, revocation_of, rows, CALL_LIMITS, NOW,
};
use oracle::fixtures::frame_v2;
use oracle::refusals::push_full_preamble;
use oracle::wire::{self, OracleRevSubject};

/// The effective time of the pair: 10:00 of the story.
const TEN: i64 = NOW;
const BEFORE: i64 = TEN - 1;
const AT_10_04_59: i64 = TEN + 299;
const AT_10_05: i64 = TEN + 300;
const AT_10_10: i64 = TEN + 600;
const AT_10_12: i64 = TEN + 720;
const AT_10_15: i64 = TEN + 900;
const AT_10_20: i64 = TEN + 1_200;
const INSTANTS: [i64; 5] = [BEFORE, AT_10_04_59, AT_10_10, AT_10_15, AT_10_20];

fn envelope(target: &RevocationTarget, window: (i64, i64)) -> VerifiedRevocation {
    let mut envelope = revocation_of(target.clone(), TEN);
    (envelope.proof.valid_from, envelope.proof.valid_until) = window;
    envelope
}

/// The two envelopes of one revocation. The first always has the earliest proof start.
fn pairs(target: &RevocationTarget) -> [[VerifiedRevocation; 2]; 2] {
    let early = envelope(target, (AT_10_05, AT_10_12));
    [
        [early.clone(), envelope(target, (AT_10_15, TEN + 7_200))],
        [early, envelope(target, (AT_10_05, TEN + 7_200))],
    ]
}

fn targets(chain: &[VerifiedMandate]) -> [RevocationTarget; 2] {
    let root = &chain[0].ast;
    [
        RevocationTarget::Mandate(root.mandate_id()),
        RevocationTarget::Key(root.from().key().clone()),
    ]
}

fn subject(key: &KeyId) -> OracleRevSubject {
    OracleRevSubject::Key(key.scheme().into(), key.value().into())
}

/// What the evaluator reads of the winning envelope at `now`, written from the contract: the
/// effective time, the proof start once that has come, and the issuer once both have.
fn observations(
    chain: &[VerifiedMandate],
    target: &RevocationTarget,
    now: i64,
) -> Vec<wire::OracleObservation> {
    let denied = now >= AT_10_05;
    let mut evidence = Vec::new();
    // A revocation refuses before the action and the resource are read.
    push_full_preamble(&mut evidence, chain, &request(), now, false, !denied);
    let revocation = *envelope(target, (AT_10_05, AT_10_12))
        .ast
        .revocation_id()
        .as_bytes();
    let hit = match target {
        RevocationTarget::Mandate(_) => wire::ROLE_MANDATE,
        RevocationTarget::Key(_) => wire::ROLE_ISSUER_KEY,
    };
    'hops: for (hop, mandate) in (0_u64..).zip(chain) {
        let ast = &mandate.ast;
        for (role, subject) in [
            (
                wire::ROLE_MANDATE,
                OracleRevSubject::Mandate(*ast.mandate_id().as_bytes()),
            ),
            (wire::ROLE_ISSUER_KEY, subject(ast.from().key())),
            (wire::ROLE_GRANTEE_KEY, subject(ast.to().key())),
        ] {
            let matched = hop == 0 && role == hit;
            evidence.push(wire::obs_revocation_match(hop, role, &subject, matched));
            if !matched {
                continue;
            }
            evidence.push(wire::obs_revocation_effective_at(
                hop, role, &subject, revocation, TEN,
            ));
            if now >= TEN {
                evidence.push(wire::obs_revocation_proof_valid_from(
                    hop, role, &subject, revocation, AT_10_05,
                ));
            }
            if denied {
                let issuer = ast.from().key();
                evidence.push(wire::obs_revocation_issuer(
                    hop,
                    role,
                    &subject,
                    revocation,
                    issuer.scheme(),
                    issuer.value(),
                ));
                break 'hops;
            }
        }
    }
    if !denied {
        evidence.push(wire::obs_call_prior(0, 0, None));
        evidence.push(wire::obs_call_prior(1, 0, None));
    }
    evidence
}

/// The complete frame of the first decision of a ledger.
fn expected_frame(chain: &[VerifiedMandate], target: &RevocationTarget, now: i64) -> Vec<u8> {
    let (_, _, digest) = wire::encode_evidence_preimage(&observations(chain, target, now));
    let ids: Vec<_> = chain.iter().map(|hop| hop.ast.mandate_id()).collect();
    let code = match target {
        RevocationTarget::Mandate(_) => RefusalCode::RevokedMandate,
        RevocationTarget::Key(_) => RefusalCode::RevokedKey,
    };
    let mut charges: Vec<_> = ids.iter().map(|id| (*id, 1, vec![])).collect();
    charges.sort_by_key(|charge| charge.0);
    let (verdict, charges) = if now >= AT_10_05 {
        (VerdictV2::Deny(code), Vec::new())
    } else {
        (VerdictV2::Permit, charges)
    };
    let evidence = EvidenceState::Evaluated(handfest_core::receipt::EvidenceDigest(digest));
    frame_v2(None, &ids, &request(), now, verdict, &charges, evidence).0
}

fn snapshot(envelopes: &[&VerifiedRevocation]) -> RevocationSnapshot {
    let mut snapshot = RevocationSnapshot::new();
    for envelope in envelopes {
        snapshot.insert((*envelope).clone()).unwrap();
    }
    snapshot
}

fn count(path: &Path, table: &str) -> i64 {
    raw(path)
        .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .unwrap()
}

/// Decides one request on a new ledger and checks the returned and the stored decision in full.
#[track_caller]
fn assert_decision(
    target: &RevocationTarget,
    recorded: Option<&VerifiedRevocation>,
    supplied: &[&VerifiedRevocation],
    now: i64,
) {
    let chain = chain(CALL_LIMITS);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.sqlite");
    let mut ledger = common::open_unverified(&path);
    if let Some(envelope) = recorded {
        ledger
            .record_revocation(envelope, &"ab".repeat(64))
            .unwrap();
    }
    let stored = |path: &Path| -> Vec<String> {
        let revocations = |row: &String| row.starts_with("revocation_log");
        rows(path).into_iter().filter(revocations).collect()
    };
    let before = stored(&path);
    let facts = VerifiedFacts::new();
    let (verdict, receipt) = ledger
        .evaluate_and_record_with_revocations(&chain, &request(), &facts, &snapshot(supplied), now)
        .unwrap();

    // The v1 evaluator gives the same full verdict.
    let all: Vec<_> = recorded
        .into_iter()
        .chain(supplied.iter().copied())
        .collect();
    let usage = QuotaSnapshot::new();
    let revocations = snapshot(&all);
    let (v1, _) =
        authorize_with_revocations(&chain, &request(), &facts, &usage, &revocations, now, None);
    assert_eq!(verdict, v1);

    let expected = expected_frame(&chain, target, now);
    assert_eq!(receipt.encode(), expected, "at {}", now - TEN);
    assert_eq!(frame(&raw(&path), 1), expected);
    let listed = ledger.list_receipts().unwrap();
    let charged = if now >= AT_10_05 {
        let Verdict::Deny { reason } = &verdict else {
            panic!("permitted at {}", now - TEN);
        };
        let id = envelope(target, (AT_10_05, AT_10_12)).ast.revocation_id();
        assert!(reason.contains(&id.to_string()), "{reason}");
        assert_denied(&listed[0], reason);
        0
    } else {
        assert_eq!(verdict, Verdict::Permit);
        2
    };
    assert_eq!(count(&path, "quota_calls"), charged);
    assert_eq!(count(&path, "quota_sums"), 0);
    assert_eq!(stored(&path), before);
    assert_eq!(audited(&path).unwrap().verified_receipts, 1);
}

#[test]
fn pairs_of_one_revocation_decide_by_the_winning_envelope() {
    for target in targets(&chain(CALL_LIMITS)) {
        for [first, second] in pairs(&target) {
            assert_eq!(first.ast.revocation_id(), second.ast.revocation_id());
            for now in INSTANTS {
                for (recorded, supplied) in [
                    (Some(&first), vec![&second]),
                    (Some(&second), vec![&first]),
                    (None, vec![&first, &second]),
                    (None, vec![&second, &first]),
                ] {
                    assert_decision(&target, recorded, &supplied, now);
                }
            }
        }
    }
}

#[test]
fn a_second_statement_is_independent_of_the_pair() {
    let chain = chain(CALL_LIMITS);
    for target in targets(&chain) {
        let [[first, second], _] = pairs(&target);
        let ast = RevocationAst::new(
            first.ast.by().clone(),
            target.clone(),
            TEN,
            Some("a statement of its own".to_string()),
        )
        .unwrap();
        let other = VerifiedRevocation::legacy(ast, {
            let mut proof = first.proof.clone();
            (proof.valid_from, proof.valid_until) = (AT_10_04_59, AT_10_12);
            proof
        });
        assert_ne!(other.ast.revocation_id(), first.ast.revocation_id());
        let mut ledger = SqliteLedger::open_in_memory()
            .unwrap()
            .with_revocation_authenticator(common::UnverifiedStandIn);
        ledger.record_revocation(&second, &"ab".repeat(64)).unwrap();
        ledger.record_revocation(&other, &"cd".repeat(64)).unwrap();
        let supplied = snapshot(&[&first]);
        let mut decide = |now| {
            let facts = VerifiedFacts::new();
            let decided = ledger.evaluate_and_record_with_revocations(
                &chain,
                &request(),
                &facts,
                &supplied,
                now,
            );
            decided.unwrap().0
        };
        assert_eq!(decide(AT_10_04_59 - 1), Verdict::Permit);
        // Only the other statement is active yet.
        let Verdict::Deny { reason } = decide(AT_10_04_59) else {
            panic!("the second statement was not enforced");
        };
        assert!(
            reason.contains(&other.ast.revocation_id().to_string()),
            "{reason}"
        );
        assert_eq!(ledger.list_stored_revocations().unwrap().len(), 2);
    }
}
