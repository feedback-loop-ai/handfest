//! A fact that cannot be used refuses, by its own name, and a request cannot state one.

use crate::{both, told, REFUSED};

/// Each fault with the code and the word that name it.
const FAULTS: [(&str, &str, &str); 6] = [
    ("missing", "ProfileFactMissing", "missing"),
    ("unknown", "ProfileFactUnknown", "unknown"),
    ("unverified", "ProfileFactUnverified", "unverified"),
    ("stale", "ProfileFactStale", "stale"),
    ("producer", "ProfileFactProducer", "producer"),
    ("other-message", "ProfileFactResource", "resource"),
];

/// The action of each list that a fault meets: a code, headers, a body and a preview.
const PARTS: [&str; 4] = [
    "mail.code.read",
    "mail.headers.read",
    "mail.body.read",
    "mail.body.read",
];

#[test]
fn each_fact_fault_is_named_on_read_list_and_wait() {
    let facts = ["message.auth.dmarc", "message.from.domain"];
    for (fault, code, word) in FAULTS {
        let reason = format!("profile_fact_{word}");
        for run in both(&format!("fact.{fault}.read")) {
            // For each of the two facts: set the fault, read each part, clear it.
            for step in run.steps[1..5].iter().chain(&run.steps[7..11]) {
                let (_, found, why, charged) = told(&step.receipts[0]);
                assert_eq!((found, &why, charged), (Some(code), &reason, 0), "{fault}");
                assert_eq!(step.sent[0].body, REFUSED);
            }
            let (_, found, _, charged) = told(&run.steps[12].receipts[0]);
            assert_eq!((found, charged), (None, 2), "{fault}, cleared");
        }
        for run in both(&format!("fact.{fault}.list")) {
            let faulty = [1, 7].into_iter().zip(facts);
            let faulty =
                faulty.flat_map(|(first, field)| (first..).zip(PARTS).map(move |at| (at, field)));
            for ((step, action), field) in faulty {
                let step = &run.steps[step];
                let cause = format!("row_fact action={action} field={field} cause={reason}");
                assert_eq!(step.left_out[0].1, cause);
                let row = step.left_out[0].0.rsplit_once('/').unwrap().1;
                assert!(!step.sent[0].body.contains(row), "{fault}");
                assert_eq!(told(&step.receipts[0]).3, 2, "the call is charged");
                assert!(run.steps[12].sent[0].body.contains(row), "{fault}, cleared");
            }
        }
        // Two callers for headers and the body, then two for a preview.
        for run in both(&format!("fact.{fault}.wait-parts")) {
            for step in [3, 5, 11, 13].map(|step: usize| &run.steps[step]) {
                assert_eq!((step.receipts.len(), step.sent.len()), (2, 0), "{fault}");
                let refused = step.receipts.iter().map(|receipt| told(receipt).1);
                assert!(refused.eq([Some(code); 2]), "{fault}");
            }
            let shown = [7, 15].map(|step: usize| run.steps[step].sent.len());
            assert_eq!(shown, [2, 2], "{fault}: a good event is shown");
        }
        for run in both(&format!("fact.{fault}.wait")) {
            for step in [&run.steps[2], &run.steps[5]] {
                let (_, found, why, charged) = told(&step.receipts[0]);
                assert_eq!((found, &why, charged), (Some(code), &reason, 0), "{fault}");
                assert!(step.sent.is_empty() && step.endings.is_empty(), "{fault}");
            }
            assert_eq!(run.steps[7].sent.len(), 1, "{fault}: a good event is shown");
        }
    }
    for run in both("fact.condition.read") {
        for step in &run.steps[..2] {
            let (_, code, reason, charged) = told(&step.receipts[0]);
            let failed = (Some("PredicateFailed"), "profile_predicate_failed", 0);
            assert_eq!((code, &*reason, charged), failed);
        }
    }
    for run in both("fact.condition.list") {
        assert_eq!(run.steps[0].left_out.len(), 2);
    }
    for run in both("fact.condition.parts") {
        // Two messages fail the condition, for headers, for the body and for a preview.
        let refused = [0, 1, 3, 4, 6, 7].map(|step: usize| &run.steps[step]);
        assert!(refused.iter().all(|step| step.sent[0].body == REFUSED));
        assert!(run.steps[9..12].iter().all(|step| step.left_out.len() == 2));
        assert_eq!((run.steps[14].sent.len(), run.steps[15].sent.len()), (0, 2));
    }
    for run in both("fact.condition.wait") {
        assert_eq!((run.steps[1].sent.len(), run.steps[2].sent.len()), (0, 1));
    }
    // Read 29 seconds ago, on a read, in a list and in a wait.
    for run in both("fact.fresh") {
        let decided = run.steps.iter().flat_map(|step| &step.receipts);
        let decided: Vec<_> = decided.map(|receipt| told(receipt).1).collect();
        assert_eq!(decided, [None; 3]);
        let sent: usize = run.steps.iter().map(|step| step.sent.len()).sum();
        assert_eq!(sent, 3);
    }
}

#[test]
fn a_claim_changes_nothing() {
    for id in [
        "wire.states-caller",
        "wire.states-tenant",
        "wire.states-fact",
    ] {
        for run in both(id) {
            let session = told(&run.steps[2].receipts[0]);
            assert_eq!(
                (session.1, session.3),
                (None, 2),
                "{id}: the control is served"
            );
            for step in &run.steps[..2] {
                let (receipt, code, reason, charged) = told(&step.receipts[0]);
                let refused = (Some("PreGate"), "bad_request", 0);
                assert_eq!((code, &*reason, charged), refused, "{id}");
                assert_eq!((step.receipts.len(), step.opened.len()), (1, 0));
                assert_eq!(receipt.action(), "conformance.refused");
                assert_eq!(step.sent[0].body, r#"{"error":"bad_request"}"#);
                // The record names the caller of the session, whoever the request says it is.
                assert_eq!(receipt.actor_key(), session.0.actor_key(), "{id}");
            }
        }
    }
}
