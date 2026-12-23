//! The run broker example: what it permits, what it refuses and what a failure leaves (HF-211).

use std::cell::RefCell;
use std::rc::Rc;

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

use broker::Reply;
use fixture::{APPEND_TERMS, CLAIM_TERMS};
use store::Step;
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
                    assert_eq!(charged(permit), ask.ids(), "{action}");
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
