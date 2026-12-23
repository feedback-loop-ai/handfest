//! Failures and process deaths at each step of a repair.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Barrier;

use crate::log_files::faults::{self, Step};
use crate::log_files::{published_path, set_aside_path};
use crate::repair::{RepairRefusal, RepairStatus, StagedRecordFault};
use crate::test_common::{
    append, copy_fixture, fault_child_environment, file_digest, passed_in_own_process, permit,
    published_copies, revoke, run_fault_child, Site,
};
use crate::{LedgerChainHashes, LedgerCheckpoint, LedgerError, UnpublishedState};

const PUBLISHING_STEPS: [Step; 5] = [
    Step::Append,
    Step::LogSync,
    Step::LogDirectorySync,
    Step::RetainRename,
    Step::RetainDirectorySync,
];

fn at(directory: &std::path::Path) -> Site {
    Site {
        ledger: directory.join("ledger.sqlite"),
        log: directory.join("ledger.sqlite.checkpoints.jsonl"),
        ..Site::new()
    }
}

/// Runs in a child process, which dies at the step that its environment names.
#[test]
fn fault_child() {
    let Some((directory, step, set_aside)) = fault_child_environment() else {
        return;
    };
    let site = at(&directory);
    let step = PUBLISHING_STEPS
        .into_iter()
        .find(|known| format!("{known:?}") == step)
        .expect("a repair step");
    faults::abort_at(step);
    let outcome = site.repair(set_aside == "set_aside");
    panic!("the child passed {step:?}: {outcome:?}");
}

/// A site with one unpublished revocation of which `appended` bytes are in the log.
fn unpublished_revocation(appended: usize) -> (Site, Vec<u8>) {
    let site = Site::with_permit();
    revoke(&mut site.strict(), "repair-tests").unwrap();
    let line = site.unpublish_last(true);
    append(&site.log, &line[..appended]);
    (site, line)
}

#[test]
fn killed_repair_ends_like_an_uninterrupted_one() {
    if passed_in_own_process(
        module_path!(),
        "killed_repair_ends_like_an_uninterrupted_one",
    ) {
        return;
    }
    for appended in [0, 100, usize::MAX] {
        for step in PUBLISHING_STEPS {
            let length = unpublished_revocation(0).1.len();
            let (site, line) = unpublished_revocation(appended.min(length));
            let complete = [site.log_lines()[0].clone(), line.clone()].concat();
            let rows = site.state().1;
            run_fault_child(
                "repair::tests::fault_child",
                site.dir.path(),
                &format!("{step:?}"),
                "publish",
            );
            assert_eq!(site.state().1, rows);
            let expected = match step {
                Step::Append if appended < length => RepairStatus::Published,
                // The record had moved before the child died.
                Step::RetainDirectorySync => RepairStatus::NothingToRepair,
                _ => RepairStatus::AlreadyPublished,
            };
            assert_eq!(site.repair(false).unwrap().status, expected, "{step:?}");
            assert_eq!(fs::read(&site.log).unwrap(), complete);
            assert_eq!(
                published_copies(site.dir.path()),
                [(published_path(&site.log, &line), line)]
            );
            let repaired = site.state();
            let status = site.repair(false).unwrap().status;
            assert_eq!(status, RepairStatus::NothingToRepair);
            assert_eq!(site.state(), repaired);
            site.assert_goes_on();
        }
    }
}

/// A record that was staged and never committed, beside its unchanged ledger.
fn unconfirmed_permit() -> (Site, Vec<u8>) {
    let site = Site::with_permit();
    let older = site.save_ledger();
    permit(&mut site.strict(), 1).unwrap();
    let line = site.unpublish_last(false);
    site.restore_ledger(&older);
    (site, line)
}

#[test]
fn killed_set_aside_ends_like_an_uninterrupted_one() {
    if passed_in_own_process(
        module_path!(),
        "killed_set_aside_ends_like_an_uninterrupted_one",
    ) {
        return;
    }
    for (step, expected) in [
        (Step::RetainRename, RepairStatus::SetAside),
        (Step::RetainDirectorySync, RepairStatus::NothingToRepair),
    ] {
        let (site, line) = unconfirmed_permit();
        let log = fs::read(&site.log).unwrap();
        run_fault_child(
            "repair::tests::fault_child",
            site.dir.path(),
            &format!("{step:?}"),
            "set_aside",
        );
        if expected == RepairStatus::SetAside {
            assert!(matches!(
                site.refusal(false),
                RepairRefusal::UnconfirmedRecordNotInLedger(_)
            ));
        }
        assert_eq!(site.repair(true).unwrap().status, expected);
        assert_eq!(fs::read(set_aside_path(&site.log, &line)).unwrap(), line);
        assert_eq!(fs::read(&site.log).unwrap(), log);
        site.assert_goes_on();
    }
}

#[test]
fn sync_failure_keeps_the_staged_record() {
    if passed_in_own_process(module_path!(), "sync_failure_keeps_the_staged_record") {
        return;
    }
    for step in [Step::LogSync, Step::LogDirectorySync] {
        for found_published in [false, true] {
            let (site, line) = unpublished_revocation(0);
            if found_published {
                append(&site.log, &line);
            }
            let complete = [site.log_lines()[0].clone(), line.clone()].concat();
            faults::fail_at(&[step]);
            let result = site.repair(false);
            faults::clear();
            assert!(
                matches!(result, Err(LedgerError::Storage(_))),
                "{step:?}: {result:?}"
            );
            assert_eq!(fs::read(site.staged().committed).unwrap(), line);
            assert_eq!(fs::read(&site.log).unwrap(), complete);
            assert!(published_copies(site.dir.path()).is_empty());
            let status = site.repair(false).unwrap().status;
            assert_eq!(status, RepairStatus::AlreadyPublished);
            site.assert_goes_on();
        }
    }
}

#[test]
fn repairs_at_once_serialize() {
    if passed_in_own_process(module_path!(), "repairs_at_once_serialize") {
        return;
    }
    let (site, line) = unpublished_revocation(0);
    let barrier = Barrier::new(2);
    let (ledger, log) = (&site.ledger, &site.log);
    let run = || {
        barrier.wait();
        crate::repair_checkpoint(ledger, log, false).map(|outcome| outcome.status)
    };
    let statuses = std::thread::scope(|scope| {
        let runs = [scope.spawn(run), scope.spawn(run)];
        runs.map(|run| run.join().unwrap().unwrap())
    });
    assert!(statuses.contains(&RepairStatus::Published), "{statuses:?}");
    assert!(
        statuses.contains(&RepairStatus::NothingToRepair),
        "{statuses:?}"
    );
    assert_eq!(site.log_lines()[1..], [line]);
    let repaired = site.state();
    let status = site.repair(false).unwrap().status;
    assert_eq!(status, RepairStatus::NothingToRepair);
    assert_eq!(site.state(), repaired);
}

#[test]
fn repair_and_writer_at_once_serialize() {
    if passed_in_own_process(module_path!(), "repair_and_writer_at_once_serialize") {
        return;
    }
    for _ in 0..8 {
        let (site, _) = unpublished_revocation(0);
        let barrier = Barrier::new(2);
        let (ledger, log) = (&site.ledger, &site.log);
        let wrote = std::thread::scope(|scope| {
            let repair = scope.spawn(|| {
                barrier.wait();
                crate::repair_checkpoint(ledger, log, false).map(|outcome| outcome.status)
            });
            let writer = scope.spawn(|| {
                let mut writer = Site {
                    ledger: ledger.clone(),
                    log: log.clone(),
                    ..Site::new()
                }
                .strict();
                barrier.wait();
                match permit(&mut writer, 5) {
                    Ok(_) => true,
                    Err(LedgerError::RepairRequired { .. }) => false,
                    Err(other) => panic!("{other:?}"),
                }
            });
            assert_eq!(repair.join().unwrap().unwrap(), RepairStatus::Published);
            writer.join().unwrap()
        });
        assert_eq!(site.log_lines().len(), 2 + usize::from(wrote));
        site.assert_goes_on();
    }
}

#[test]
fn taken_target_names() {
    if passed_in_own_process(module_path!(), "taken_target_names") {
        return;
    }
    // A set-aside name with the same bytes: only the staged file goes.
    let (site, line) = unconfirmed_permit();
    let target = set_aside_path(&site.log, &line);
    fs::write(&target, &line).unwrap();
    let outcome = site.repair(true).unwrap();
    assert_eq!(outcome.retained_file.as_ref(), Some(&target));
    assert!(!site.staged().pending.exists());
    assert_eq!(fs::read(&target).unwrap(), line);

    // With other bytes it refuses.
    let (site, line) = unconfirmed_permit();
    let target = set_aside_path(&site.log, &line);
    fs::write(&target, b"other bytes").unwrap();
    let before = site.state();
    assert!(matches!(
        site.refusal(true),
        RepairRefusal::InvalidStagedRecord(StagedRecordFault::SetAsideNameTaken(path))
            if path == target
    ));
    assert_eq!(site.state(), before);

    // A published name with the same bytes, once the log holds the line.
    let (site, line) = unpublished_revocation(0);
    append(&site.log, &line);
    let copy = published_path(&site.log, &line);
    fs::write(&copy, &line).unwrap();
    let status = site.repair(false).unwrap().status;
    assert_eq!(status, RepairStatus::AlreadyPublished);
    assert_eq!(published_copies(site.dir.path()), [(copy, line)]);

    // With other bytes the check of retained copies refuses before anything is appended.
    let (site, line) = unpublished_revocation(0);
    fs::write(published_path(&site.log, &line), b"other bytes").unwrap();
    let before = site.state();
    let result = site.repair(false);
    assert!(matches!(
        result,
        Err(LedgerError::PublishedRecordLost { .. })
    ));
    assert_eq!(site.state(), before);
}

#[test]
fn repair_leaves_a_v1_ledger_as_it_is() {
    if passed_in_own_process(module_path!(), "repair_leaves_a_v1_ledger_as_it_is") {
        return;
    }
    let site = Site::new();
    copy_fixture("v1_empty.sqlite", site.ledger.clone());
    let digest = file_digest(&site.ledger);
    fs::write(site.staged().pending, b"").unwrap();
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::SetAside);
    assert_eq!(file_digest(&site.ledger), digest);
}

#[test]
fn failed_mode_change_moves_only_a_narrow_file() {
    if passed_in_own_process(
        module_path!(),
        "failed_mode_change_moves_only_a_narrow_file",
    ) {
        return;
    }
    for (mode, moves) in [(0o400, true), (0o640, false)] {
        let (site, line) = unpublished_revocation(0);
        let staged = site.staged().committed;
        fs::set_permissions(&site.log, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&staged, fs::Permissions::from_mode(mode)).unwrap();
        let before = site.state();
        faults::fail_at(&[Step::SetMode]);
        let result = site.repair(false);
        faults::clear();
        if moves {
            let kept = result.unwrap().retained_file.unwrap();
            assert_eq!(fs::read(&kept).unwrap(), line);
            let kept_mode = fs::metadata(&kept).unwrap().permissions().mode();
            assert_eq!(kept_mode & 0o777, mode);
        } else {
            assert!(matches!(result, Err(LedgerError::Storage(_))), "{result:?}");
            assert_eq!(site.state(), before);
            let kept_mode = fs::metadata(&staged).unwrap().permissions().mode();
            assert_eq!(kept_mode & 0o777, mode);
        }
    }
}

#[test]
fn unpublished_write_is_repaired_from_its_own_files() {
    if passed_in_own_process(
        module_path!(),
        "unpublished_write_is_repaired_from_its_own_files",
    ) {
        return;
    }
    let site = Site::with_permit();
    let mut writer = site.strict();
    faults::fail_at(&[Step::Append]);
    let result = permit(&mut writer, 1);
    faults::clear();
    assert!(matches!(
        result,
        Err(LedgerError::CheckpointUnpublished {
            state: UnpublishedState::Committed,
            ..
        })
    ));
    let line = fs::read(site.staged().committed).unwrap();
    let kept = site.repair(false).unwrap().retained_file.unwrap();
    assert_eq!(fs::read(kept).unwrap(), line);
}

/// Repair verifies the log against the ledger first, so this case has no other way to appear: a
/// position that the log covers is never the staged write's own.
#[test]
fn a_covered_position_is_never_the_writes_own() {
    let checkpoint = |receipt_seq, receipt_byte| LedgerCheckpoint {
        receipt_seq,
        receipt_hash: [receipt_byte; 32],
        revocation_seq: 0,
        revocation_tip_hash: None,
        timestamp: 1,
        ledger_tip_hash: None,
    };
    let hashes = LedgerChainHashes {
        receipt_hashes: vec![[1; 32]],
        revocation_hashes: Vec::new(),
        last_permit_seq: Some(1),
        v2: None,
    };
    let staged = checkpoint(2, 2);
    let choice =
        |covered: &LedgerCheckpoint| super::lacks_only_own_entry(&staged, Some(covered), &hashes);
    assert!(choice(&checkpoint(1, 1)));
    assert!(!choice(&checkpoint(2, 3)));
}

/// A record from before the transition names no ledger hash, so it speaks for v1 records alone.
#[test]
fn a_record_without_a_ledger_tip_is_held_only_up_to_the_boundary() {
    let hashes = LedgerChainHashes {
        receipt_hashes: vec![[1; 32], [2; 32]],
        revocation_hashes: Vec::new(),
        last_permit_seq: Some(2),
        v2: Some(crate::V2ChainHashes {
            v1_count: 1,
            boundary_hash: [8; 32],
            entry_hashes: vec![[9; 32]],
        }),
    };
    let side = |receipt_seq, receipt_byte| {
        let staged = LedgerCheckpoint {
            receipt_seq,
            receipt_hash: [receipt_byte; 32],
            revocation_seq: 0,
            revocation_tip_hash: None,
            timestamp: 1,
            ledger_tip_hash: None,
        };
        super::receipt_side(&staged, 0, &hashes)
    };
    assert_eq!(side(1, 1), super::Side::Held);
    assert_eq!(side(2, 2), super::Side::Other);
}
