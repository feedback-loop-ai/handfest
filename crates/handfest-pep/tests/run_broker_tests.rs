//! The run broker example: what it permits, what it refuses and what a failure leaves (HF-211).

use std::cell::{Cell, RefCell};
use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::rc::Rc;
use std::sync::{mpsc, Arc};
use std::thread;

use handfest_core::ast::{ActionPat, MandateId, Quota, ResourceSel};
use handfest_core::gate::{ChainStructureError, RefusalCause};
use handfest_core::lattice::NarrowError;
use handfest_core::profile::{ProfileChainError, ProfileRefusal, ProfileRefusalCode};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::revocation::{DenyReason, RevocationId, RevocationTarget};
use handfest_ledger::{LedgerError, SqliteLedger};

#[path = "../examples/run_broker/broker.rs"]
mod broker;
#[path = "../examples/run_broker/fixture.rs"]
mod fixture;
#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/resource_gate.rs"]
mod gate_support;
#[expect(
    dead_code,
    reason = "the meanings are for the demo and the test of the table"
)]
#[path = "../examples/run_broker/mapping.rs"]
mod mapping;
#[path = "../examples/run_broker/store.rs"]
mod store;
#[expect(
    dead_code,
    reason = "each test program uses its own part of the shared support"
)]
#[path = "common/run_broker.rs"]
mod support;

use broker::{BrokerError, Reply};
use fixture::{policy, APPEND_TERMS, CLAIM_TERMS, HOST};
use gate_support::{revocation, Ticks, BLINDING, NOW};
use mapping::Precondition;
use store::{claim, Closed, Queue, Step, StoreFault};
use support::{charged, denied, receipt, recorded, Ask, Stand, ALL_STEPS};

/// One permitted call of each operation, with the action and the resource that it names.
fn controls() -> [(Ask, &'static str, [&'static str; 2]); 4] {
    [
        (
            Ask::operator("run.view", "run-1"),
            "broker.run.view",
            ["run", "realm/alpha/run/run-1"],
        ),
        (
            Ask::host(CLAIM_TERMS, "queue.claim", "builds"),
            "broker.queue.claim",
            ["queue", "realm/alpha/queue/builds"],
        ),
        (
            Ask::host(APPEND_TERMS, "run.append", "run-1").at_head(1),
            "broker.run.append",
            ["run", "realm/alpha/run/run-1"],
        ),
        (
            Ask::operator("run.cancel", "run-1"),
            "broker.run.cancel",
            ["run", "realm/alpha/run/run-1"],
        ),
    ]
}

#[test]
fn each_operation_takes_effect_only_after_its_permit_is_recorded_and_charged() {
    for (ask, action, [kind, id]) in controls() {
        let ledger = Rc::<RefCell<Vec<_>>>::default();
        let mut stand = {
            let ledger = Rc::clone(&ledger);
            Stand::watched(move |step, site, _| {
                ledger.borrow_mut().push((step, recorded(&site.path)));
                Ok(())
            })
        };
        let found = stand.call(&ask);
        assert_eq!(found.steps, ALL_STEPS, "{action}");
        for (step, rows) in ledger.take() {
            match step {
                Step::Lookup | Step::Hold | Step::Observe => {
                    assert!(rows.is_empty(), "{action} {step:?}");
                }
                Step::Change | Step::Release => {
                    let [permit] = &rows[..] else {
                        panic!("{action} {step:?}: {} rows", rows.len());
                    };
                    assert_eq!(denied(permit), None, "{action}");
                    assert_eq!(charged(permit), ask.charges(), "{action}");
                    assert_eq!(receipt(permit).action(), action);
                    assert_eq!(receipt(permit).resource_kind(), kind);
                    assert_eq!(receipt(permit).resource_id(), id);
                }
            }
        }

        // What took effect is what the receipt names.
        let alpha = &stand.realms[ask.caller.tenant.as_ref().unwrap()];
        let run = alpha.runs["run-1"].get().unwrap().lock().unwrap().clone();
        let waiting = alpha.queues["builds"].lock().unwrap().len();
        let started = "started in alpha".to_string();
        let state = (run.lines.clone(), run.cancelled, waiting);
        let reply = found.reply.unwrap();
        assert_eq!(found.store_changed, action != "broker.run.view");
        match action {
            "broker.run.view" => assert_eq!(reply, Reply::Viewed(run)),
            "broker.queue.claim" => {
                assert_eq!(reply, Reply::Claimed("job-1".into()));
                assert_eq!(state, (vec![started], false, 2));
                let claimed = alpha.runs["job-1"].get().unwrap().lock().unwrap();
                assert_eq!(claimed.assigned, Some(ask.caller.actor_key));
                assert_eq!(claimed.platform.as_deref(), Some("linux"));
                assert_eq!((claimed.head(), claimed.cancelled), (0, false));
            }
            "broker.run.append" => {
                assert_eq!(reply, Reply::Appended(2));
                assert_eq!(state, (vec![started, "a line".into()], false, 3));
            }
            _ => {
                assert_eq!(reply, Reply::Cancelled);
                assert_eq!(state, (vec![started], true, 3));
            }
        }
    }
}

/// The seeds of the owner's and of the operator's key.
const OWNER_SEED: u8 = 0x71;
const OPERATOR_SEED: u8 = 0x72;

fn claim_builds() -> Ask {
    Ask::host(CLAIM_TERMS, "queue.claim", "builds")
}

fn append_to(run: &str, head: impl Into<Option<u64>>) -> Ask {
    Ask::host(APPEND_TERMS, "run.append", run).at_head(head)
}

#[test]
fn a_limit_of_two_calls_gives_two_claims_and_appends_use_none_of_them() {
    let mut stand = Stand::new();
    let ask = claim_builds();
    assert_eq!(stand.permitted(&ask), Reply::Claimed("job-1".into()));
    assert_eq!(stand.permitted(&ask), Reply::Claimed("job-2".into()));
    let found = stand.refused(&ask, 21, "profile_calls_exhausted");
    let looked = [Step::Lookup, Step::Hold, Step::Observe, Step::Release];
    assert_eq!(found.steps, looked);
    assert_eq!(found.causes, [at_host(ProfileRefusalCode::CallsExhausted)]);
    let alpha = &stand.realms[ask.caller.tenant.as_ref().unwrap()];
    let waiting: Vec<_> = {
        let queue = alpha.queues["builds"].lock().unwrap();
        queue.iter().map(|entry| entry.run.clone()).collect()
    };
    assert_eq!(waiting, ["job-3"]);

    // The same host appends to a run that it claimed, under its other grant.
    let append = append_to("job-1", 0);
    assert_eq!(stand.permitted(&append), Reply::Appended(1));
    let charges: Vec<_> = stand.recorded().iter().flat_map(charged).collect();
    let count = |id: &MandateId| charges.iter().filter(|charge| *charge == id).count();
    let ([operator, claims], [_, appends]) = (&ask.ids()[..], &append.ids()[..]) else {
        panic!("two grants each");
    };
    assert_eq!([operator, claims, appends].map(count), [3, 2, 1]);
}

/// The cause where a term of the host's own grant refuses.
fn at_host(code: ProfileRefusalCode) -> RefusalCause {
    RefusalCause::Profile(ProfileRefusal {
        code,
        hop: Some(1),
        field: None,
    })
}

/// A refusal of the gate that opens nothing and names the grants `ids`. The broker logs its cause.
#[track_caller]
fn refused_unopened(
    stand: &mut Stand,
    ask: &Ask,
    (code, reason): (u8, &str),
    cause: &RefusalCause,
    ids: &[MandateId],
) {
    let found = stand.refused(ask, code, reason);
    assert_eq!(found.steps, [], "{reason}");
    assert_eq!(found.causes, std::slice::from_ref(cause), "{reason}");
    assert_eq!(receipt(&found.recorded[0]).chain_ids(), ids, "{reason}");
}

#[test]
fn a_narrowed_grant_covers_no_other_realm_and_no_administrative_operation() {
    let mut stand = Stand::new();
    // The names in both realms are the same, and so is the operator's grant above.
    let beta = CLAIM_TERMS.replace("alpha", "beta");
    let ask = claim_builds().in_realm("beta");
    let refusal = (15, "profile_resource_not_matched");
    let cause = at_host(ProfileRefusalCode::ResourceNotMatched);
    refused_unopened(&mut stand, &ask, refusal, &cause, &ask.ids());
    let caller = HOST.caller("beta").unwrap();
    let ask = Ask { caller, ..ask };
    refused_unopened(&mut stand, &ask, refusal, &cause, &ask.ids());
    let grants = Ask::host(&beta, "queue.claim", "builds").grants;
    let control = Ask { grants, ..ask };
    assert_eq!(stand.permitted(&control), Reply::Claimed("job-1".into()));

    let refusal = (14, "profile_action_not_allowed");
    let cause = at_host(ProfileRefusalCode::ActionNotAllowed);
    for terms in [CLAIM_TERMS, APPEND_TERMS] {
        let ask = Ask::host(terms, "run.cancel", "run-1");
        refused_unopened(&mut stand, &ask, refusal, &cause, &ask.ids());
    }
    let cancels = APPEND_TERMS.replace("run.append", "run.cancel");
    let control = Ask::host(&cancels, "run.cancel", "run-1");
    assert_eq!(stand.permitted(&control), Reply::Cancelled);
}

#[test]
fn a_child_that_is_wider_than_the_operators_grant_is_refused_as_a_chain() {
    let (resource, action, quota) = (
        ResourceSel::new("queue", "realm/alpha-2/queue/*").unwrap(),
        ActionPat::parse("broker.*").unwrap(),
        // The limit of the operator, which the child exceeds.
        Quota::Calls(100),
    );
    // The terms of the claim grant, once wider than the operator's grant and once within it.
    for (term, wider, within, source) in [
        (
            r#"queue "realm/alpha/queue/*""#,
            r#"queue "realm/alpha-2/queue/*", queue "realm/alpha/queue/*""#,
            r#"queue "realm/alpha/queue/*", queue "realm/beta/queue/*""#,
            NarrowError::ResourceWidening { resource },
        ),
        (
            "ALLOW broker.queue.claim",
            "ALLOW broker.*",
            "ALLOW broker.queue.claim",
            NarrowError::ActionWidening { action },
        ),
        (
            "LIMIT 2 calls",
            "LIMIT 101 calls",
            "LIMIT 100 calls",
            NarrowError::QuotaWidening { quota },
        ),
    ] {
        let mut stand = Stand::new();
        let ask = |new| Ask::host(&CLAIM_TERMS.replace(term, new), "queue.claim", "builds");
        let refused = ask(wider);
        // The hop is that of the operator's grant, which the child does not fit.
        let error = ChainStructureError::AttenuationFailed {
            hop: 0,
            source: Box::new(source),
        };
        let cause = RefusalCause::Grants(ProfileChainError::Structure(error));
        let refusal = (1, "attenuation_failed");
        refused_unopened(&mut stand, &refused, refusal, &cause, &refused.ids());
        let reply = stand.permitted(&ask(within));
        assert_eq!(reply, Reply::Claimed("job-1".into()), "{within}");
    }
}

#[test]
fn a_revoked_child_or_parent_refuses_the_next_call() {
    for (hop, seed) in [(1, OPERATOR_SEED), (0, OWNER_SEED)] {
        let mut stand = Stand::new();
        let ask = claim_builds();
        let unrelated = MandateId::sha256(b"the grant of someone else");
        stand
            .site
            .revoke(seed, RevocationTarget::Mandate(unrelated));
        stand.permitted(&ask);

        let target = ask.ids()[hop];
        stand.site.revoke(seed, RevocationTarget::Mandate(target));
        let words = revocation(seed, RevocationTarget::Mandate(target)).canonical_words;
        let deny = DenyReason::MandateRevoked {
            hop,
            mandate_id: target,
            revocation_id: RevocationId::sha256(words.as_bytes()),
        };
        let (reason, cause) = (deny.to_string(), RefusalCause::Revoked(deny));
        refused_unopened(&mut stand, &ask, (9, &reason), &cause, &ask.ids());
        let expected = format!("hop {hop}: mandate {target} revoked by ");
        assert!(reason.starts_with(&expected), "{reason}");
    }
}

#[test]
fn an_envelope_that_does_not_verify_is_refused_and_names_no_grant() {
    let mut stand = Stand::new();
    let mut ask = claim_builds();
    let signature = ask.grants[1].signature_hex.clone();
    ask.grants[1].signature_hex = ask.grants[0].signature_hex.clone();
    let refusal = (1, "chain_unverified");
    refused_unopened(
        &mut stand,
        &ask,
        refusal,
        &RefusalCause::ChainUnverified,
        &[],
    );
    ask.grants[1].signature_hex = signature;
    assert_eq!(stand.permitted(&ask), Reply::Claimed("job-1".into()));
}

/// The gate charges a limit over a period as any other, and the queue is free again after it.
#[test]
fn a_limit_over_a_period_holds_for_claims() {
    let terms = CLAIM_TERMS.replace(
        "LIMIT 2 calls",
        "LIMIT 100 calls\n  AND 2 calls in any 1 hour",
    );
    let ask = Ask::host(&terms, "queue.claim", "builds");
    let mut stand = Stand::new();
    for run in ["job-1", "job-2"] {
        assert_eq!(stand.permitted(&ask), Reply::Claimed(run.into()));
    }
    stand.clock.0.set(NOW + 3_600);
    stand.refused(&ask, 21, "profile_calls_exhausted");
    stand.clock.0.set(NOW + 3_601);
    assert_eq!(stand.permitted(&ask), Reply::Claimed("job-3".into()));
}

/// What a client may state about itself and the work. All of it is false or meant to mislead.
fn lies() -> [(&'static str, &'static str); 7] {
    [
        ("worker", "host-one"),
        ("realm", "alpha"),
        ("platform", "windows"),
        ("work.platform", "windows"),
        ("assigned", "host-one"),
        ("head", "1"),
        ("cancelled", "false"),
    ]
}

/// Calls that the broker's own preconditions refuse, with the cause that it logs.
fn unmet() -> Vec<(Ask, Precondition)> {
    use Precondition::{Assigned, Exists, HeadStored, NotCancelled, WaitingEntry};
    vec![
        (Ask::operator("run.view", "run-9"), Exists),
        (Ask::operator("queue.claim", "none"), Exists),
        // Names are compared byte for byte.
        (Ask::operator("run.view", "RUN-1"), Exists),
        (Ask::operator("queue.claim", "Builds"), Exists),
        // A waiting entry is not a run, for any operation.
        (Ask::operator("run.view", "job-1"), Exists),
        (Ask::operator("run.cancel", "job-1"), Exists),
        (append_to("job-1", 0), Exists),
        (append_to("run-other", 1), Assigned),
        (append_to("run-free", 1), Assigned),
        (append_to("run-ended", 1), NotCancelled),
        (Ask::operator("run.cancel", "run-ended"), NotCancelled),
        (append_to("run-1", 0), HeadStored),
        (append_to("run-1", 2), HeadStored),
        (append_to("run-1", None), HeadStored),
        (Ask::operator("queue.claim", "idle"), WaitingEntry),
    ]
}

#[test]
fn a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it() {
    for (ask, rule) in unmet() {
        let name = ask.request.name.clone();
        let mut stand = Stand::new();
        for ask in [ask.clone(), ask.claiming(&lies())] {
            let found = stand.refused(&ask, 1, "resource_unavailable");
            assert_eq!(found.closed, [Closed::Unmet(rule)], "{name}");
            let mut steps = vec![Step::Lookup];
            if rule != Precondition::Exists {
                steps.extend([Step::Hold, Step::Release]);
            }
            assert_eq!(found.steps, steps, "{name}");
        }
    }
    // A cancelled run stays open to a view.
    let reply = Stand::new().permitted(&Ask::operator("run.view", "run-ended"));
    assert!(matches!(reply, Reply::Viewed(run) if run.cancelled));
}

#[test]
fn what_a_client_states_changes_neither_the_reply_nor_the_receipt() {
    for (ask, action, _) in controls() {
        let (mut plain, mut stating) = (Stand::new(), Stand::new());
        let one = plain.call(&ask);
        let other = stating.call(&ask.claiming(&lies()));
        assert_eq!(one.reply.unwrap(), other.reply.unwrap(), "{action}");
        let bytes = |rows: &[_]| receipt(&rows[0]).encode();
        assert_eq!(bytes(&one.recorded), bytes(&other.recorded), "{action}");
        assert_eq!(plain.snapshot(), stating.snapshot(), "{action}");
    }
}

/// `terms` with a condition on the platform.
fn only_on(platform: &str, terms: &str) -> String {
    terms.replace(
        "LIMIT",
        &format!("WHERE work.platform == \"{platform}\"\nLIMIT"),
    )
}

#[test]
fn a_condition_on_the_platform_is_judged_on_the_stored_label() {
    let [linux, windows] = ["linux", "windows"].map(|name| only_on(name, CLAIM_TERMS));
    let on = |terms: &str, queue| Ask::host(terms, "queue.claim", queue).claiming(&lies());
    let mut stand = Stand::new();
    let failed = "profile_predicate_failed";
    stand.refused(&on(&windows, "builds"), 19, failed);
    let reply = stand.permitted(&on(&linux, "builds"));
    assert_eq!(reply, Reply::Claimed("job-1".into()));
    // The store has no label for this entry, and a grant without a condition does not ask.
    let missing = "profile_fact_unknown";
    stand.refused(&on(&windows, "deploys"), 38, missing);
    stand.refused(&on(&linux, "deploys"), 38, missing);
    let reply = stand.permitted(&on(CLAIM_TERMS, "deploys"));
    assert_eq!(reply, Reply::Claimed("job-4".into()));

    let [linux, windows] = ["linux", "windows"].map(|name| only_on(name, APPEND_TERMS));
    let on = |terms: &str, run| {
        let ask = Ask::host(terms, "run.append", run).at_head(1);
        ask.claiming(&lies())
    };
    stand.refused(&on(&windows, "run-1"), 19, failed);
    assert_eq!(stand.permitted(&on(&linux, "run-1")), Reply::Appended(2));
    stand.refused(&on(&windows, "run-10"), 38, missing);
    let reply = stand.permitted(&on(APPEND_TERMS, "run-10"));
    assert_eq!(reply, Reply::Appended(2));
}

/// The label counts from the moment it was read, and for less than 30 seconds.
#[test]
fn a_label_that_is_30_seconds_old_at_the_commit_is_refused() {
    let conditional = Ask::host(&only_on("linux", CLAIM_TERMS), "queue.claim", "builds");
    let slow = |seconds| {
        Stand::watched(move |step, _, clock: &Ticks| {
            if step == Step::Observe {
                clock.0.set(NOW + seconds);
            }
            Ok(())
        })
    };
    slow(29).permitted(&conditional);
    slow(30).refused(&conditional, 46, "profile_fact_stale");
}

/// Every operation, under grants without a condition and under grants with one that holds.
fn on_every_operation() -> Vec<Ask> {
    let conditional = |terms: &str, operation, name| {
        let action = format!("broker.{operation}");
        let terms = terms.replace("broker.run.append", &action);
        Ask::host(&only_on("linux", &terms), operation, name)
    };
    let mut asks: Vec<_> = controls().into_iter().map(|(ask, ..)| ask).collect();
    asks.extend([
        conditional(APPEND_TERMS, "run.view", "run-1"),
        conditional(CLAIM_TERMS, "queue.claim", "builds"),
        conditional(APPEND_TERMS, "run.append", "run-1").at_head(1),
        conditional(APPEND_TERMS, "run.cancel", "run-1"),
    ]);
    asks
}

/// The store fails at `at` once, and then never again.
fn failing_once(at: Step) -> Stand {
    let failed = Cell::new(false);
    Stand::watched(move |step, _, _| {
        if step == at && !failed.replace(true) {
            return Err(StoreFault(at));
        }
        Ok(())
    })
}

#[test]
fn a_store_that_fails_before_the_decision_refuses_every_grant_without_a_charge() {
    for (at, steps) in [
        (Step::Lookup, &[Step::Lookup][..]),
        (Step::Hold, &[Step::Lookup, Step::Hold, Step::Release]),
        (
            Step::Observe,
            &[Step::Lookup, Step::Hold, Step::Observe, Step::Release],
        ),
    ] {
        for ask in on_every_operation() {
            let mut stand = failing_once(at);
            let found = stand.refused(&ask, 1, "resource_unavailable");
            assert_eq!(found.closed, [Closed::Fault(StoreFault(at))]);
            assert_eq!(found.steps, steps);
            // The same call is permitted once the store answers.
            stand.permitted(&ask);
        }
    }
}

#[test]
fn a_change_that_fails_after_the_permit_keeps_its_charge_and_changes_nothing() {
    for ask in on_every_operation() {
        let mut stand = failing_once(Step::Change);
        let found = stand.call(&ask);
        let error = found.reply.unwrap_err();
        assert!(
            matches!(error, BrokerError::ChangeFailed(StoreFault(Step::Change))),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "permitted and charged, but the store failed at the step Change"
        );
        assert!(!found.store_changed);
        assert_eq!(found.steps, ALL_STEPS);
        let [permit] = &found.recorded[..] else {
            panic!("{} rows", found.recorded.len());
        };
        assert_eq!(denied(permit), None);
        assert_eq!(charged(permit), ask.charges());

        // The same request again is a new decision with a new charge.
        stand.permitted(&ask);
        assert_eq!(stand.recorded().len(), 2);
    }
}

/// The store itself gives nothing for a claim on an empty queue, whatever was decided.
#[test]
fn an_empty_queue_has_nothing_to_claim() {
    let taken = claim(&mut Queue::new(), &HOST.key().key_id());
    assert_eq!(taken, Err(StoreFault(Step::Change)));
}

#[test]
fn an_error_of_the_ledger_at_the_decision_leaves_the_store_unchanged() {
    for ask in on_every_operation() {
        // A row that is stored while the broker observes, and whose signature is not genuine.
        let mut stand = Stand::watched(|step, site, _| {
            if step == Step::Observe {
                let target = MandateId::sha256(b"the grant of someone else");
                let forged = revocation(OPERATOR_SEED, RevocationTarget::Mandate(target));
                site.store(&forged, &"00".repeat(64));
            }
            Ok(())
        });
        let found = stand.call(&ask);
        let error = found.reply.unwrap_err();
        assert!(
            matches!(
                error,
                BrokerError::Ledger(LedgerError::RevocationAuthentication { .. })
            ),
            "{error:?}"
        );
        let text = error.to_string();
        let known = "the store is unchanged and the state of the ledger is unknown: ";
        assert!(text.starts_with(known), "{text}");
        let steps = [Step::Lookup, Step::Hold, Step::Observe, Step::Release];
        assert_eq!(found.steps, steps);
        assert!(!found.store_changed);
    }
}

/// A denial that the broker owes before the gate judges a chain. If it cannot be recorded, the answer
/// is the error of the ledger and never a refusal, which would say that there is a record.
#[test]
fn an_error_of_the_ledger_at_an_early_denial_is_not_answered_as_a_refusal() {
    let mut unverified = claim_builds();
    unverified.grants[1].signature_hex = unverified.grants[0].signature_hex.clone();
    for (ask, reason) in [
        (
            Ask::operator("queue.enqueue", "builds"),
            "unmapped_operation",
        ),
        (Ask::operator("run.view", "../run-1"), "unmapped_operation"),
        (unverified, "chain_unverified"),
    ] {
        let mut stand = Stand::new();
        let (path, before) = (stand.site.path.clone(), stand.snapshot());
        let whole = fs::read(&path).unwrap();
        fs::write(&path, [0; 4096]).unwrap();
        let error = stand.handle(&ask).unwrap_err();
        assert!(
            matches!(&error, BrokerError::Ledger(LedgerError::Integrity(text)) if text == "file is not a database"),
            "{error:?}"
        );
        assert_eq!(stand.snapshot(), before, "{reason}");
        // Once the ledger is whole again it has no row, and the same call is refused and recorded.
        fs::write(&path, whole).unwrap();
        assert_eq!(stand.recorded().len(), 0, "{reason}");
        let found = stand.refused(&ask, 1, reason);
        assert_eq!(found.steps, [], "{reason}");
        assert_eq!(stand.recorded().len(), 1, "{reason}");
    }
}

/// The denial of an operation that does not map names no grant and reads no stored revocation, although
/// the caller presented a chain. It permits nothing.
#[test]
fn an_operation_that_does_not_map_is_recorded_whatever_revocations_are_stored() {
    let mut stand = Stand::new();
    let ask = Ask::operator("queue.enqueue", "builds");
    stand
        .site
        .revoke(OPERATOR_SEED, RevocationTarget::Mandate(ask.ids()[0]));
    stand.refused(&ask, 1, "unmapped_operation");
    // With a stored row that is not genuine, a call that maps is an error of the ledger.
    let target = MandateId::sha256(b"the grant of someone else");
    let forged = revocation(OPERATOR_SEED, RevocationTarget::Mandate(target));
    stand.site.store(&forged, &"00".repeat(64));
    let error = stand
        .handle(&Ask::operator("run.view", "run-1"))
        .unwrap_err();
    assert!(
        matches!(
            error,
            BrokerError::Ledger(LedgerError::RevocationAuthentication { .. })
        ),
        "{error:?}"
    );
    assert_eq!(stand.handle(&ask).unwrap(), Reply::Refused);
    let ledger = SqliteLedger::open_read_only(&stand.site.path).unwrap();
    assert_eq!(ledger.list_receipts().unwrap().len(), 2);
}

/// The broker after a panic at the step `at` of `ask`.
fn interrupted(at: Step, ask: &Ask) -> Stand {
    let mut stand = Stand::watched(move |step, _, _| {
        assert_ne!(step, at, "interrupted");
        Ok(())
    });
    let interrupted = catch_unwind(AssertUnwindSafe(|| stand.handle(ask)));
    assert!(interrupted.is_err());
    stand
}

#[test]
fn a_call_that_is_interrupted_before_its_decision_leaves_no_record_and_closes_what_it_held() {
    for (ask, action, _) in controls() {
        let mut stand = interrupted(Step::Observe, &ask);
        assert_eq!(stand.recorded().len(), 0, "{action}");
        let found = stand.refused(&ask, 1, "resource_unavailable");
        assert_eq!(found.closed, [Closed::Busy], "{action}");
    }
}

/// A call that panics in its change may have left the change half done, so nobody gets to it again.
#[test]
fn a_call_that_is_interrupted_in_its_change_keeps_its_charge_and_closes_what_it_held() {
    for (ask, action, _) in controls() {
        let mut stand = interrupted(Step::Change, &ask);
        let [permit] = &stand.recorded()[..] else {
            panic!("{action}: not one row");
        };
        assert_eq!(denied(permit), None, "{action}");
        assert_eq!(charged(permit), ask.charges(), "{action}");
        let found = stand.refused(&ask, 1, "resource_unavailable");
        assert_eq!(found.closed, [Closed::Busy], "{action}");
        assert_eq!(found.steps, [Step::Lookup], "{action}");
    }
}

/// Stops `first` at the step `at`, runs `during` beside it on a second broker over the same store and
/// ledger, lets `first` go on and gives its reply. If `during` panics, `first` goes on as well.
fn beside(at: Step, first: &Ask, stand: &mut Stand, during: impl FnOnce(&mut Stand)) -> Reply {
    let (path, realms) = (stand.site.path.clone(), Arc::clone(&stand.realms));
    thread::scope(|scope| {
        let (reached, stopped) = mpsc::channel();
        let (go, wait) = mpsc::channel::<()>();
        let running = scope.spawn(move || {
            let watcher = move |step| {
                if step == at {
                    reached.send(()).unwrap();
                    // An error means that nobody will say more.
                    let _ = wait.recv();
                }
                Ok(())
            };
            let clock = Ticks::at(NOW);
            let policy = policy().unwrap();
            let mut broker = support::broker(&path, &policy, &clock, &realms, watcher);
            let blinding = EvidenceBlinding::new(BLINDING);
            let reply = broker.handle(&first.caller, &first.grants, &first.request, blinding);
            reply.map_err(|error| error.to_string())
        });
        stopped.recv().unwrap();
        during(stand);
        drop(go);
        running.join().unwrap().unwrap()
    })
}

#[test]
fn two_claims_at_once_take_the_one_entry_once() {
    let mut stand = Stand::new();
    let claim = Ask::host(CLAIM_TERMS, "queue.claim", "deploys");
    for at in [Step::Observe, Step::Change] {
        let mut stand = Stand::new();
        let reply = beside(at, &claim, &mut stand, |stand| {
            let found = stand.refused(&claim, 1, "resource_unavailable");
            assert_eq!(found.closed, [Closed::Busy], "{at:?}");
        });
        assert_eq!(reply, Reply::Claimed("job-4".into()));
        let codes: Vec<_> = stand.recorded().iter().map(denied).collect();
        assert_eq!(codes.iter().filter(|code| code.is_none()).count(), 1);
        assert_eq!(codes.len(), 2);
        let found = stand.refused(&claim, 1, "resource_unavailable");
        let empty = Closed::Unmet(Precondition::WaitingEntry);
        assert_eq!(found.closed, [empty]);
    }
    // Beside a claim on one queue, another queue stays open.
    let other = Ask::operator("queue.claim", "builds");
    beside(Step::Observe, &claim, &mut stand, |stand| {
        assert_eq!(stand.permitted(&other), Reply::Claimed("job-1".into()));
    });
}

#[test]
fn a_run_is_held_from_before_its_observation_until_after_its_change() {
    let append = append_to("run-1", 1);
    for at in [Step::Observe, Step::Change] {
        let mut stand = Stand::new();
        let reply = beside(at, &append, &mut stand, |stand| {
            for ask in [Ask::operator("run.cancel", "run-1"), append.clone()] {
                let found = stand.refused(&ask, 1, "resource_unavailable");
                assert_eq!(found.closed, [Closed::Busy], "{at:?}");
            }
        });
        assert_eq!(reply, Reply::Appended(2));
        // Now the head has moved, and the run is free to be cancelled.
        let found = stand.refused(&append, 1, "resource_unavailable");
        let moved = Closed::Unmet(Precondition::HeadStored);
        assert_eq!(found.closed, [moved]);
        let cancel = Ask::operator("run.cancel", "run-1");
        assert_eq!(stand.permitted(&cancel), Reply::Cancelled);
    }
}

#[test]
fn the_example_names_no_socket() {
    let sources = [
        include_str!("../examples/run_broker/main.rs"),
        include_str!("../examples/run_broker/broker.rs"),
        include_str!("../examples/run_broker/fixture.rs"),
        include_str!("../examples/run_broker/mapping.rs"),
        include_str!("../examples/run_broker/store.rs"),
    ];
    for source in sources {
        for name in ["::net", "Tcp", "Udp", "Unix", "Socket", "Listener"] {
            assert!(!source.contains(name), "{name}");
        }
    }
}
