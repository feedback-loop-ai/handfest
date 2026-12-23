//! Failures and process deaths at each step of the upgrade.

use crate::log_files::faults::{self, Step};
use crate::schema::{classify_layout, LedgerLayout};
use crate::test_common::{
    fault_child_environment, passed_in_own_process, raw, revoke, rows, run_fault_child, Site,
    UnverifiedStandIn,
};
use crate::{LedgerError, NoRevocationAuthenticator, SqliteLedger, UpgradeError};

const STEPS: [Step; 3] = [Step::JournalModeSet, Step::LayoutRebuilt, Step::Commit];

/// A witnessed v2 ledger with a permit and a revocation.
fn v2_site(write_ahead_log: bool) -> Site {
    let site = Site::with_permit();
    revoke(&mut site.strict(), "earlier").unwrap();
    if write_ahead_log {
        let mode: String = raw(&site.ledger)
            .query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }
    site
}

fn layout(site: &Site) -> LedgerLayout {
    classify_layout(&raw(&site.ledger)).unwrap()
}

/// The upgrade runs again to its end, and the witnessed ledger goes on.
#[track_caller]
fn assert_completes(site: &Site) {
    SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn).unwrap();
    assert_eq!(layout(site), LedgerLayout::V2Operations);
    site.assert_goes_on();
}

#[test]
fn hf207_failed_upgrade_leaves_the_old_layout() {
    if passed_in_own_process(module_path!(), "hf207_failed_upgrade_leaves_the_old_layout") {
        return;
    }
    for write_ahead_log in [false, true] {
        for step in STEPS {
            let site = v2_site(write_ahead_log);
            let before = (site.state().1, site.log_lines());
            faults::fail_at(&[step]);
            let result = SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn);
            faults::clear();
            assert!(
                matches!(result, Err(UpgradeError::Ledger(LedgerError::Storage(_)))),
                "{step:?}: {result:?}"
            );
            assert_eq!((site.state().1, site.log_lines()), before, "{step:?}");
            assert_eq!(layout(&site), LedgerLayout::V2, "{step:?}");
            assert_completes(&site);
        }
    }
}

/// Another upgrade ends after this one has classified the ledger and before it holds the lock. The
/// later one names that cause and changes nothing.
#[test]
fn hf207_upgrade_that_lost_a_race_is_already_upgraded() {
    let site = v2_site(false);
    let first = site.ledger.clone();
    let (sender, after_first) = std::sync::mpsc::channel();
    faults::visit_at(Step::JournalModeSet, move || {
        SqliteLedger::upgrade(&first, &UnverifiedStandIn).unwrap();
        sender.send(rows(&first)).unwrap();
    });
    let result = SqliteLedger::upgrade(&site.ledger, &UnverifiedStandIn);
    assert!(
        matches!(result, Err(UpgradeError::AlreadyUpgraded)),
        "{result:?}"
    );
    assert_eq!(rows(&site.ledger), after_first.try_recv().unwrap());
    assert_eq!(layout(&site), LedgerLayout::V2Operations);
    site.assert_goes_on();
}

/// A revocation comes in after the first checks and before the lock. The checks under the lock
/// refuse it.
#[test]
fn hf207_upgrade_authenticates_a_revocation_that_came_after_the_first_checks() {
    let site = Site::with_permit();
    let mut writer = site.strict();
    let (sender, after_revocation) = std::sync::mpsc::channel();
    let ledger = site.ledger.clone();
    faults::visit_at(Step::JournalModeSet, move || {
        let id = revoke(&mut writer, "meanwhile").unwrap();
        sender.send((id, rows(&ledger))).unwrap();
    });
    let result = SqliteLedger::upgrade(&site.ledger, &NoRevocationAuthenticator);
    let (id, before) = after_revocation.try_recv().unwrap();
    assert!(
        matches!(
            &result,
            Err(UpgradeError::Ledger(LedgerError::RevocationAuthentication {
                revocation_id,
                ..
            })) if *revocation_id == id
        ),
        "{result:?}"
    );
    assert_eq!(rows(&site.ledger), before);
    assert_eq!(layout(&site), LedgerLayout::V2);
}

/// Runs in a child process, which dies at the step that its environment names.
#[test]
fn fault_child() {
    let Some((directory, step, _)) = fault_child_environment() else {
        return;
    };
    let step = STEPS
        .into_iter()
        .find(|known| format!("{known:?}") == step)
        .expect("an upgrade step");
    faults::abort_at(step);
    let result = SqliteLedger::upgrade(&directory.join("ledger.sqlite"), &UnverifiedStandIn);
    panic!("the child passed {step:?}: {result:?}");
}

#[test]
fn hf207_killed_upgrade_leaves_the_old_layout() {
    if passed_in_own_process(module_path!(), "hf207_killed_upgrade_leaves_the_old_layout") {
        return;
    }
    for write_ahead_log in [false, true] {
        for step in STEPS {
            let site = v2_site(write_ahead_log);
            let before = (site.state().1, site.log_lines());
            run_fault_child(
                "upgrade::tests::fault_child",
                site.dir.path(),
                &format!("{step:?}"),
                "abort",
            );
            // The rows include the table names, so an equal state is the old layout.
            assert_eq!((site.state().1, site.log_lines()), before, "{step:?}");
            assert_eq!(layout(&site), LedgerLayout::V2, "{step:?}");
            assert_completes(&site);
        }
    }
}
