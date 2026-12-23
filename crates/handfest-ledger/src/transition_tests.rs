//! Failures and process deaths at each step of the transition.

use std::path::Path;

use crate::log_files::checkpoint_staged_paths;
use crate::log_files::faults::{self, Step};
use crate::test_common::{
    copy_fixture, fault_child_environment, passed_in_own_process, published_copies, raw,
    run_fault_child, Site, UnverifiedStandIn,
};
use crate::{LedgerError, LedgerFormat, SqliteLedger, TransitionRequest, WitnessPolicy};

const STEPS: [Step; 8] = [
    Step::JournalModeSet,
    Step::LayoutRebuilt,
    Step::SetMode,
    Step::CopyWrite,
    Step::CopySync,
    Step::CopyRename,
    Step::CopyDirectorySync,
    Step::Commit,
];
/// The steps that the transition passes once for each copy.
const STEPS_OF_EACH_COPY: [Step; 4] = [
    Step::SetMode,
    Step::CopyWrite,
    Step::CopySync,
    Step::CopyRename,
];

/// The v1 ledger whose log holds two records that first cover a revocation.
fn v1_site(write_ahead_log: bool) -> Site {
    let site = Site::new();
    copy_fixture("v1_revoked.sqlite", site.ledger.clone());
    copy_fixture("v1_revoked.sqlite.checkpoints.jsonl", site.log.clone());
    if write_ahead_log {
        let conn = raw(&site.ledger);
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }
    site
}

fn transition(site: &Site) -> Result<(), LedgerError> {
    let request = TransitionRequest {
        ledger: &site.ledger,
        log: &site.log,
        registry: &site.registry(),
        policy: WitnessPolicy::SyncStrict,
    };
    SqliteLedger::transition(&request, &UnverifiedStandIn).map(|_| ())
}

fn format(site: &Site) -> LedgerFormat {
    let ledger = SqliteLedger::open_read_only(&site.ledger).unwrap();
    ledger
        .audit_full_snapshot(None, false)
        .unwrap()
        .coverage
        .format
}

fn journal_mode(path: &Path) -> String {
    raw(path)
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap()
}

/// The transition runs again to the files of an uninterrupted one.
#[track_caller]
fn assert_completes(site: &Site) {
    transition(site).unwrap();
    assert_eq!(format(site), LedgerFormat::V2);
    assert_eq!(journal_mode(&site.ledger), "delete");
    let mut copies: Vec<_> = published_copies(site.dir.path())
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    let mut lines = site.log_lines();
    assert_eq!(lines.len(), 2);
    copies.sort();
    lines.sort();
    assert_eq!(copies, lines);
    assert!(!checkpoint_staged_paths(&site.log).copying.exists());
    site.assert_goes_on();
}

#[test]
fn refused_transition_leaves_no_copy() {
    if passed_in_own_process(module_path!(), "refused_transition_leaves_no_copy") {
        return;
    }
    let failing = STEPS.map(|step| (step, false));
    let failing_later = STEPS_OF_EACH_COPY.map(|step| (step, true));
    for write_ahead_log in [false, true] {
        for (step, second) in failing.into_iter().chain(failing_later) {
            let site = v1_site(write_ahead_log);
            let before = (site.state().1, site.log_lines());
            if second {
                faults::fail_after_first(step);
            } else {
                faults::fail_at(&[step]);
            }
            let result = transition(&site);
            faults::clear();
            assert!(
                matches!(result, Err(LedgerError::Storage(_))),
                "{step:?}: {result:?}"
            );
            assert_eq!((site.state().1, site.log_lines()), before, "{step:?}");
            let names = site.state().0;
            let left: Vec<_> = names
                .keys()
                .filter(|name| name.contains(".published-") || name.contains(".copying"))
                .collect();
            assert!(left.is_empty(), "{step:?}: {left:?}");
            assert_eq!(format(&site), LedgerFormat::V1);
            assert_completes(&site);
        }
    }
}

/// Runs in a child process, which dies at the step that its environment names.
#[test]
fn fault_child() {
    let Some((directory, step, _)) = fault_child_environment() else {
        return;
    };
    let site = Site {
        ledger: directory.join("ledger.sqlite"),
        log: directory.join("ledger.sqlite.checkpoints.jsonl"),
        ..Site::new()
    };
    let step = STEPS
        .into_iter()
        .find(|known| format!("{known:?}") == step)
        .expect("a transition step");
    faults::abort_at(step);
    let result = transition(&site);
    panic!("the child passed {step:?}: {result:?}");
}

#[test]
fn killed_transition_is_wholly_absent_and_completes() {
    if passed_in_own_process(
        module_path!(),
        "killed_transition_is_wholly_absent_and_completes",
    ) {
        return;
    }
    for write_ahead_log in [false, true] {
        for step in STEPS {
            let site = v1_site(write_ahead_log);
            let before = (site.state().1, site.log_lines());
            run_fault_child(
                "transition::tests::fault_child",
                site.dir.path(),
                &format!("{step:?}"),
                "abort",
            );
            // The rows include the table names, so the layout is the old one. The first reader that
            // may write rolls the interrupted transaction back.
            assert_eq!((site.state().1, site.log_lines()), before, "{step:?}");
            for (_, bytes) in published_copies(site.dir.path()) {
                assert!(site.log_lines().contains(&bytes), "{step:?}");
            }
            assert_completes(&site);
        }
    }
}
