//! Failures injected at each step of a list gate's write, and the version 1 layout.

use super::*;
use crate::log_files::faults::{self, Step};
use crate::test_common as common;
use crate::{ReceiptLedger, UnpublishedState};
use common::{copy_fixture, file_digest, passed_in_own_process, rows, Site, NOW};
use list::Inbox;

#[path = "../tests/common/list.rs"]
mod list;

/// The three methods. A caller of another tenant is refused by each.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Write {
    Permit,
    RefusedDecision,
    Screen,
    Fault,
}

const WRITES: [Write; 4] = [
    Write::Permit,
    Write::RefusedDecision,
    Write::Screen,
    Write::Fault,
];

/// Runs one method of `ledger` at `offset` seconds after the facts were read, and gives the number
/// of returned rows of a permit.
fn run(
    ledger: &mut impl ListLedger,
    write: Write,
    offset: i64,
) -> Result<Option<usize>, LedgerError> {
    let mut inbox = match write {
        Write::Permit => Inbox::permitted(),
        Write::RefusedDecision | Write::Screen | Write::Fault => Inbox::of_another_tenant(),
    };
    inbox.now = NOW + offset;
    Ok(match write {
        Write::Permit | Write::RefusedDecision => match inbox.decide(ledger)?.outcome {
            ListRuling::Permit { page, .. } => Some(page.rows.len()),
            ListRuling::Refused { .. } => None,
        },
        Write::Screen => {
            let screening = inbox.ask(|call| {
                let screening = ledger.screen_list(call)?;
                Ok::<_, LedgerError>(matches!(screening, ListScreening::Refused(_)))
            })?;
            assert!(screening);
            None
        }
        Write::Fault => inbox.ask(|call| {
            let recorded = ledger.record_list_fault(call, ListSourceFault::Unavailable);
            recorded.map(|_| None)
        })?,
    })
}

fn with_faults(
    ledger: &mut impl ListLedger,
    write: Write,
    steps: &[Step],
) -> Result<Option<usize>, LedgerError> {
    faults::fail_at(steps);
    let result = run(ledger, write, 10);
    faults::clear();
    result
}

/// How many receipts and how many call and sum counters the ledger holds.
fn recorded(site: &Site) -> (usize, usize, usize) {
    let rows = rows(&site.ledger);
    let count = |table: &str| rows.iter().filter(|row| row.starts_with(table)).count();
    (
        count("receipts_v2: "),
        count("quota_calls: "),
        count("quota_sums: "),
    )
}

#[track_caller]
fn assert_injected(result: Result<Option<usize>, LedgerError>, step: Step) {
    match result {
        // The text names the failure only. It does not say what was recorded.
        Err(LedgerError::Storage(text)) => {
            assert!(text.ends_with(&format!("injected at {step:?}")), "{text}");
        }
        other => panic!("expected a storage error at {step:?}, got {other:?}"),
    }
}

#[test]
fn a_failure_before_the_commit_leaves_neither_receipt_nor_charge() {
    if passed_in_own_process(
        module_path!(),
        "a_failure_before_the_commit_leaves_neither_receipt_nor_charge",
    ) {
        return;
    }
    for witnessed in [false, true] {
        let site = Site::new();
        assert_eq!(run(&mut site.strict(), Write::Permit, 0).unwrap(), Some(2));
        let mut steps = vec![
            Step::Begin,
            Step::RevocationsRead,
            Step::EntryInserted,
            Step::CountersApplied,
            Step::Commit,
        ];
        let anchoring = [
            Step::SetMode,
            Step::StageWrite,
            Step::StageSync,
            Step::StageDirectorySync,
        ];
        if witnessed {
            steps.extend(anchoring);
        }
        for step in steps {
            for write in WRITES {
                if anchoring.contains(&step) && write != Write::Permit {
                    continue;
                }
                let before = site.state();
                let result = if witnessed {
                    with_faults(&mut site.strict(), write, &[step])
                } else {
                    with_faults(&mut site.plain(), write, &[step])
                };
                assert_injected(result, step);
                assert_eq!(site.state(), before, "{step:?} {write:?} {witnessed}");
            }
        }
        // The next permit follows the first one, and both are charged.
        assert_eq!(run(&mut site.strict(), Write::Permit, 20).unwrap(), Some(2));
        assert_eq!(recorded(&site), (2, 2, 4));
        assert_eq!(site.strict().verify_integrity().unwrap(), 2);
    }
}

#[test]
fn a_commit_that_reports_an_error_after_it_persisted_gives_no_page() {
    if passed_in_own_process(
        module_path!(),
        "a_commit_that_reports_an_error_after_it_persisted_gives_no_page",
    ) {
        return;
    }
    let plain = Site::new();
    let result = with_faults(&mut plain.plain(), Write::Permit, &[Step::CommitReport]);
    assert_injected(result, Step::CommitReport);
    assert_eq!(recorded(&plain), (1, 2, 4));
    assert_eq!(plain.plain().verify_integrity().unwrap(), 1);

    for (steps, expected) in [
        (
            &[Step::CommitReport][..],
            UnpublishedState::CommittedWithError,
        ),
        (
            &[Step::CommitReport, Step::ReadBack],
            UnpublishedState::Unknown,
        ),
        (&[Step::Append], UnpublishedState::Committed),
    ] {
        let site = Site::new();
        let result = with_faults(&mut site.strict(), Write::Permit, steps);
        assert!(
            matches!(&result, Err(LedgerError::CheckpointUnpublished { state, .. }) if *state == expected),
            "{steps:?}: {result:?}"
        );
        assert_eq!(recorded(&site), (1, 2, 4), "{steps:?}");
        // The checkpoint of that permit can be published afterwards, and the ledger goes on.
        site.repair(false).unwrap();
        assert_eq!(run(&mut site.strict(), Write::Permit, 20).unwrap(), Some(2));
        site.audit().unwrap();
    }
}

#[test]
fn a_version_1_ledger_is_refused_by_every_method_and_keeps_its_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy_fixture("v1_calls.sqlite", dir.path().join("ledger.sqlite"));
    let before = file_digest(&path);
    for write in WRITES {
        let mut ledger = SqliteLedger::open_existing_unclassified(&path).unwrap();
        let result = run(&mut ledger, write, 0);
        assert!(
            matches!(&result, Err(LedgerError::TransitionRequired(at)) if at.ends_with("ledger.sqlite")),
            "{write:?}: {result:?}"
        );
    }
    // A screen that would be clear is refused too, so no view is opened for such a file.
    let mut ledger = SqliteLedger::open_existing_unclassified(&path).unwrap();
    let screened = Inbox::permitted().ask(|call| ledger.screen_list(call).map(|_| ()));
    assert!(matches!(screened, Err(LedgerError::TransitionRequired(_))));
    assert_eq!(file_digest(&path), before);
}
