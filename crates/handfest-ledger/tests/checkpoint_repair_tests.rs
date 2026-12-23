//! Repair of an unpublished checkpoint record: what it publishes, what it sets aside and what it
//! refuses, on the files that an interrupted witnessed write leaves.
#![cfg(unix)]

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::fs;
use std::path::Path;
use std::process::Command;

use handfest_core::ast::MandateId;
use handfest_core::Verdict;
use handfest_ledger::{
    audit_snapshot_with_checkpoint_path, repair_checkpoint, CheckpointWitness, LedgerError,
    ReceiptLedger, RepairRefusal, RepairStatus, SqliteLedger, StagedKind, StagedRecordFault,
    StoredCheckpoint, UnpublishedCheckpoint, WitnessCoverage, WitnessPolicy,
};

use common::{
    append, copy_fixture, each_write, every_second, file_digest, outside_request, permit,
    published_copies, raw, revoke, upgrade, MockWitness, Site, NOW,
};

fn with_revocation(seed: &str) -> Site {
    let site = Site::with_permit();
    revoke(&mut site.strict(), seed).unwrap();
    site
}

fn is_repair_required(result: &Result<(), LedgerError>, site: &Site) -> bool {
    matches!(result, Err(LedgerError::RepairRequired { log }) if *log == site.log)
}

/// Requires one refusal with and without the option, and no changed file or row.
#[track_caller]
fn assert_refused(site: &Site, expected: impl Fn(&RepairRefusal) -> bool) {
    let before = site.state();
    for set_aside in [false, true] {
        let refusal = site.refusal(set_aside);
        assert!(expected(&refusal), "{set_aside}: {refusal:?}");
        assert_eq!(site.state(), before);
    }
}

fn not_in_ledger(refusal: &RepairRefusal) -> bool {
    matches!(refusal, RepairRefusal::CommittedRecordNotInLedger(_))
}

fn restored(refusal: &RepairRefusal) -> bool {
    matches!(refusal, RepairRefusal::LedgerRestoredOrAltered(_))
}

/// Requires an integrity error with exactly this text.
#[track_caller]
fn assert_integrity(error: &LedgerError, expected: &str) {
    assert!(
        matches!(error, LedgerError::Integrity(text) if text == expected),
        "{error:?}, not {expected}"
    );
}

/// What the witnessed audit says of a log that ends before the permit or revocation at `local`.
fn uncovered(chain: &str, covered: u64, local: u64) -> String {
    let (held, chain) = match chain {
        "permit" => (format!("Permit at receipt_seq {local}"), "receipt_seq"),
        _ => (format!("revocation_seq {local}"), "revocation_seq"),
    };
    format!("checkpoint sidecar tail-truncation detected: latest checkpoint covers {chain} {covered}, but ledger has {held}")
}

/// Writes are refused, the witnessed audit fails and neither changes anything. The audit asks for
/// the repair unless the log has the fault `log_fault`, which comes first.
#[track_caller]
fn assert_blocked(site: &Site, policy: WitnessPolicy, log_fault: Option<&str>) {
    let before = site.state();
    for result in each_write(&mut site.writer(policy), "known") {
        assert!(is_repair_required(&result, site), "{result:?}");
    }
    let error = site.audit().unwrap_err().error;
    match log_fault {
        Some(text) => assert_integrity(&error, text),
        None => assert!(is_repair_required(&Err(error), site)),
    }
    assert_eq!(site.state(), before);
}

#[test]
fn witnessed_writes_refused_until_repair() {
    for (revocation, marked) in [(false, false), (false, true), (true, false), (true, true)] {
        let site = with_revocation("known");
        if !revocation {
            permit(&mut site.strict(), 1).unwrap();
        }
        let records = site.log_lines();
        site.unpublish_last(marked);
        let fault = if revocation {
            uncovered("revocation", 0, 1)
        } else {
            uncovered("permit", 1, 2)
        };
        assert_blocked(&site, WitnessPolicy::SyncStrict, Some(&fault));
        assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
        assert_eq!(site.log_lines(), records);
        for result in each_write(&mut site.strict(), "known") {
            result.unwrap();
        }
        site.audit().unwrap();
    }
}

#[test]
fn opening_audit_and_next_write_do_not_recover() {
    for marked in [false, true] {
        let site = with_revocation("known");
        site.unpublish_last(marked);
        let before = site.state();
        drop(site.strict());
        let ledger = SqliteLedger::open_read_only(&site.ledger).unwrap();
        ledger.audit_snapshot(None).unwrap();
        audit_snapshot_with_checkpoint_path(&ledger, None, &site.log).unwrap();
        let refused = permit(&mut site.strict(), 1).map(|_| ());
        assert!(is_repair_required(&refused, &site), "{refused:?}");
        let error = site.audit().unwrap_err().error;
        assert_integrity(&error, &uncovered("revocation", 0, 1));
        assert_eq!(site.state(), before);
    }
}

#[test]
fn repair_refuses_older_ledger_after_unpublished_revocation() {
    let site = Site::with_permit();
    let older = site.save_ledger();
    revoke(&mut site.strict(), "lost").unwrap();
    site.unpublish_last(true);
    site.restore_ledger(&older);
    assert_blocked(&site, WitnessPolicy::SyncStrict, None);
    assert_refused(&site, not_in_ledger);
}

#[test]
fn repair_refuses_older_ledger_after_unpublished_permit() {
    for later_writes in [false, true] {
        let site = Site::with_permit();
        let older = site.save_ledger();
        permit(&mut site.strict(), 1).unwrap();
        site.unpublish_last(true);
        site.restore_ledger(&older);
        if later_writes {
            let mut plain = site.plain();
            permit(&mut plain, 2).unwrap();
            permit(&mut plain, 3).unwrap();
        }
        let fault = later_writes.then(|| uncovered("permit", 1, 3));
        assert_blocked(&site, WitnessPolicy::SyncStrict, fault.as_deref());
        assert_refused(&site, not_in_ledger);
    }
}

#[test]
fn repair_offers_no_choice_for_a_restored_batched_revocation() {
    for retaken in [false, true] {
        let site = Site::new();
        let policy = every_second(false);
        let mut writer = site.writer(policy);
        permit(&mut writer, 0).unwrap();
        permit(&mut writer, 1).unwrap();
        let older = site.save_ledger();
        revoke(&mut writer, "reported as stored").unwrap();
        permit(&mut writer, 2).unwrap();
        permit(&mut writer, 3).unwrap();
        drop(writer);
        assert_eq!(site.log_lines().len(), 2);
        site.unpublish_last(false);
        site.restore_ledger(&older);
        if retaken {
            permit(&mut site.plain(), 4).unwrap();
            permit(&mut site.plain(), 5).unwrap();
        }
        let fault = retaken.then(|| uncovered("permit", 2, 4));
        assert_blocked(&site, policy, fault.as_deref());
        assert_refused(&site, restored);
    }
}

#[test]
fn repair_offers_no_choice_beside_a_v1_copy() {
    for revocation in [true, false] {
        let site = Site::new();
        copy_fixture("v1_empty.sqlite", site.ledger.clone());
        let v1 = site.save_ledger();
        upgrade(&site.ledger);
        if revocation {
            revoke(&mut site.strict(), "after the upgrade").unwrap();
        } else {
            permit(&mut site.strict(), 1).unwrap();
        }
        site.unpublish_last(false);
        site.restore_ledger(&v1);
        assert_refused(&site, restored);
    }
}

/// Replaces the staged record by one that `edit` changed, with a proof and hash of its own.
fn edit_staged(site: &Site, edit: impl FnOnce(&mut StoredCheckpoint)) {
    let path = site.staged().pending;
    let mut record: StoredCheckpoint = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut record);
    record.proof = MockWitness::default().anchor(&record.checkpoint).unwrap();
    record.record_hash = StoredCheckpoint::compute_record_hash(
        record.seq,
        record.prev_record_hash.as_deref(),
        &record.checkpoint,
        &record.proof,
    );
    let mut line = serde_json::to_vec(&record).unwrap();
    line.push(b'\n');
    fs::write(path, line).unwrap();
}

#[test]
fn repair_offers_no_choice_when_more_than_the_own_entry_is_lacking() {
    // The ledger is short of two entries on one side.
    let site = Site::with_permit();
    let older = site.save_ledger();
    permit(&mut site.plain(), 1).unwrap();
    // The host that did not witness left a permit that the next record must cover.
    let policy = every_second(true);
    permit(&mut site.writer(policy), 2).unwrap();
    site.unpublish_last(false);
    site.restore_ledger(&older);
    assert_refused(&site, restored);

    // The record names another revocation than the log and the ledger hold at a covered position.
    let site = with_revocation("covered");
    let older = site.save_ledger();
    permit(&mut site.strict(), 1).unwrap();
    site.unpublish_last(false);
    site.restore_ledger(&older);
    edit_staged(&site, |record| {
        record.checkpoint.revocation_tip_hash = Some([7; 32]);
    });
    assert_refused(&site, restored);

    // The ledger holds the record's receipt under another ledger tip.
    let site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    site.unpublish_last(false);
    edit_staged(&site, |record| {
        record.checkpoint.ledger_tip_hash = Some([7; 32]);
    });
    assert_refused(&site, restored);
}

#[test]
fn set_aside_is_offered_only_for_the_own_entry() {
    let policy = WitnessPolicy::BatchEvery {
        every_n_receipts: 1,
        sync_revocations: false,
    };
    // 0: a permit. 1: a permit that first covers a held revocation. 2: a revocation.
    for case in 0..3 {
        for retaken in [false, true] {
            let site = Site::with_permit();
            let held = if case == 1 { 1 } else { 0 };
            if case == 1 {
                revoke(&mut site.writer(policy), "held").unwrap();
            }
            let older = site.save_ledger();
            if case == 2 {
                revoke(&mut site.strict(), "own").unwrap();
            } else {
                permit(&mut site.writer(policy), 1).unwrap();
            }
            let staged = site.unpublish_last(false);
            site.restore_ledger(&older);
            if retaken {
                match case {
                    2 => drop(revoke(&mut site.plain(), "another").unwrap()),
                    _ => drop(permit(&mut site.plain(), 9).unwrap()),
                }
            }
            let before = site.state();
            assert!(matches!(
                site.refusal(false),
                RepairRefusal::UnconfirmedRecordNotInLedger(ref ledger) if *ledger == site.ledger
            ));
            assert_eq!(site.state(), before);
            let outcome = site.repair(true).unwrap();
            assert_eq!(outcome.status, RepairStatus::SetAside);
            let kept = outcome.retained_file.unwrap();
            assert_eq!(fs::read(kept).unwrap(), staged);
            let stored = site.plain().list_stored_revocations().unwrap();
            let own = usize::from(case == 2 && retaken);
            assert_eq!(stored.len(), held + own);
        }
    }
}

#[test]
fn repair_publishes_revocation_recorded_again() {
    let site = Site::with_permit();
    let older = site.save_ledger();
    revoke(&mut site.strict(), "again").unwrap();
    site.unpublish_last(true);
    site.restore_ledger(&older);
    assert_refused(&site, not_in_ledger);
    revoke(&mut site.plain(), "again").unwrap();
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
    assert_eq!(published_copies(site.dir.path()).len(), 1);
    site.audit().unwrap();
}

#[test]
fn repair_publishes_below_later_unwitnessed_records() {
    let site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    site.unpublish_last(true);
    let mut plain = site.plain();
    permit(&mut plain, 2).unwrap();
    revoke(&mut plain, "unwitnessed").unwrap();
    let outcome = site.repair(false).unwrap();
    assert_eq!(outcome.status, RepairStatus::Published);
    assert_eq!(outcome.through_seq, 2);
    assert!(outcome.uncovered_tail);
    assert_eq!(site.log_lines().len(), 2);
}

#[test]
fn repair_sets_aside_partly_staged_record_unasked() {
    let site = Site::with_permit();
    let record = site.log_lines().remove(0);
    for part in [&record[..0], &record[..record.len() / 2]] {
        let log = site.log_lines();
        fs::write(site.staged().pending, part).unwrap();
        let outcome = site.repair(false).unwrap();
        assert_eq!(outcome.status, RepairStatus::SetAside);
        assert_eq!(outcome.record_hash, None);
        let kept = outcome.retained_file.unwrap();
        assert_eq!(fs::read(&kept).unwrap(), part);
        let digest = file_digest(&kept);
        assert!(
            kept.to_str()
                .unwrap()
                .ends_with(&format!(".set-aside-{digest}")),
            "{} does not end in {digest}",
            kept.display()
        );
        assert_eq!(site.log_lines(), log);
        permit(&mut site.strict(), 1).unwrap();
        site.audit().unwrap();
    }
}

#[test]
fn repair_refuses_partly_appended_record_missing_from_ledger() {
    let site = Site::with_permit();
    let older = site.save_ledger();
    permit(&mut site.strict(), 1).unwrap();
    let staged = site.unpublish_last(false);
    append(&site.log, &staged[..staged.len() / 2]);
    site.restore_ledger(&older);
    assert_refused(&site, not_in_ledger);
}

#[test]
fn repair_refusals_change_no_file() {
    // A log that does not verify.
    let site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    site.unpublish_last(true);
    append(&site.log, b"{\"torn");
    assert_refused(&site, |refusal| {
        matches!(refusal, RepairRefusal::InvalidLog(_))
    });

    // A log that is ahead of the ledger, with nothing staged.
    let site = Site::with_permit();
    let older = site.save_ledger();
    permit(&mut site.strict(), 1).unwrap();
    site.restore_ledger(&older);
    assert_refused(&site, |refusal| {
        matches!(refusal, RepairRefusal::InvalidLog(_))
    });

    // Each fault of the staged file.
    let site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    let record = site.unpublish_last(true);
    let staged = site.staged();
    fs::write(&staged.pending, &record).unwrap();
    assert_refused(&site, |refusal| {
        matches!(
            refusal,
            RepairRefusal::InvalidStagedRecord(StagedRecordFault::BothPresent { pending, committed })
                if *pending == staged.pending && *committed == staged.committed
        )
    });
    fs::remove_file(&staged.pending).unwrap();
    fs::write(&staged.committed, &record[..record.len() - 1]).unwrap();
    assert_refused(&site, |refusal| {
        matches!(
            refusal,
            RepairRefusal::InvalidStagedRecord(StagedRecordFault::Unreadable(path))
                if *path == staged.committed
        )
    });

    // The name for a set-aside file is taken by other bytes.
    fs::remove_file(&staged.committed).unwrap();
    permit(&mut site.plain(), 2).unwrap();
    let site = Site::with_permit();
    let staged = site.staged();
    fs::write(&staged.pending, b"").unwrap();
    let kept = site.repair(false).unwrap().retained_file.unwrap();
    fs::write(&kept, b"other bytes").unwrap();
    fs::write(&staged.pending, b"").unwrap();
    assert_refused(&site, |refusal| {
        matches!(
            refusal,
            RepairRefusal::InvalidStagedRecord(StagedRecordFault::SetAsideNameTaken(path))
                if *path == kept
        )
    });
}

#[test]
fn repair_twice_changes_nothing() {
    let site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    site.unpublish_last(true);
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
    let repaired = site.state();
    for set_aside in [false, true] {
        let outcome = site.repair(set_aside).unwrap();
        assert_eq!(outcome.status, RepairStatus::NothingToRepair);
        assert_eq!((outcome.record_hash, outcome.retained_file), (None, None));
        assert_eq!((outcome.through_seq, outcome.uncovered_tail), (2, false));
        assert_eq!(site.state(), repaired);
    }
}

/// Requires each verifier's first fault beside a staged file: the log's own fault where the verifier
/// checks for one, and the repair otherwise.
#[track_caller]
fn assert_verifiers_name_first_fault(site: &Site, holds: bool, has_log: bool) {
    let results = site.verifiers(WitnessPolicy::SyncStrict);
    let [_, Err(host), lenient, audit] = &results[..] else {
        panic!("the host's own verifier passed: {results:?}");
    };
    if !has_log {
        assert_integrity(host, "checkpoint sidecar is missing or empty while ledger requires a checkpoint under active policy");
    } else if holds {
        assert_integrity(host, &uncovered("permit", 1, 2));
    } else {
        assert!(matches!(host, LedgerError::RepairRequired { log } if *log == site.log));
    }
    let asks_for_repair = |result: &Result<usize, LedgerError>| match result {
        Err(LedgerError::RepairRequired { log }) => *log == site.log,
        _ => false,
    };
    assert!(asks_for_repair(lenient), "{lenient:?}");
    if has_log {
        assert!(asks_for_repair(audit), "{audit:?}");
    } else {
        let missing = format!("checkpoint sidecar '{}' not found", site.log.display());
        assert!(
            matches!(audit, Err(LedgerError::NotFound(text)) if *text == missing),
            "{audit:?}"
        );
    }
}

/// What is at `.pending` and `.committed`, what audit calls it and whether it can look it up.
type StagedCase<'a> = (Option<&'a [u8]>, Option<&'a [u8]>, StagedKind, bool);

#[test]
fn audit_reports_every_unpublished_state() {
    let site = Site::with_permit();
    let without = site.save_ledger();
    permit(&mut site.strict(), 1).unwrap();
    let with = site.save_ledger();
    let record = site.unpublish_last(false);
    let half = &record[..record.len() / 2];
    let unended = &record[..record.len() - 1];
    let staged = site.staged();
    let log = fs::read(&site.log).unwrap();
    let cases: [StagedCase<'_>; 7] = [
        (Some(&record), None, StagedKind::Pending, true),
        (None, Some(&record), StagedKind::Committed, true),
        (Some(half), None, StagedKind::Partial, false),
        (Some(&record), Some(&record), StagedKind::Both, false),
        (Some(b"no record\n"), None, StagedKind::Unreadable, false),
        (None, Some(b""), StagedKind::Unreadable, false),
        (None, Some(unended), StagedKind::Unreadable, false),
    ];
    for (pending, committed, kind, known) in cases {
        for (path, bytes) in [(&staged.pending, pending), (&staged.committed, committed)] {
            fs::remove_file(path).ok();
            if let Some(bytes) = bytes {
                fs::write(path, bytes).unwrap();
            }
        }
        for (ledger, holds) in [(&with, true), (&without, false)] {
            site.restore_ledger(ledger);
            let before = site.state();
            let expected = UnpublishedCheckpoint {
                staged: kind,
                in_ledger: known.then_some(holds),
            };
            assert_eq!(site.report().unpublished, Some(expected));
            assert_eq!(site.audit().unwrap_err().unpublished, Some(expected));
            for has_log in [true, false] {
                if !has_log {
                    fs::remove_file(&site.log).unwrap();
                }
                assert_verifiers_name_first_fault(&site, holds, has_log);
            }
            fs::write(&site.log, &log).unwrap();
            assert_eq!(site.state(), before);
        }
    }

    // The empty file is the only fault: every verifier names the repair and gives no coverage.
    fs::remove_file(&staged.committed).unwrap();
    fs::write(&staged.pending, b"").unwrap();
    site.restore_ledger(&without);
    for result in &site.verifiers(WitnessPolicy::SyncStrict)[1..] {
        assert!(matches!(result, Err(LedgerError::RepairRequired { log }) if *log == site.log));
    }
    let failure = site.audit().unwrap_err();
    assert!(matches!(failure.error, LedgerError::RepairRequired { .. }));
    assert_eq!(failure.coverage, None);

    // The error of the log comes first, without coverage.
    append(&site.log, b"{\"torn");
    let failure = site.audit().unwrap_err();
    assert!(
        matches!(failure.error, LedgerError::Integrity(ref text) if text.contains("line")),
        "{failure:?}"
    );
    assert_eq!(failure.coverage, None);

    // An uncovered permit gives the truncation with the covered position.
    fs::write(&site.log, &log).unwrap();
    permit(&mut site.plain(), 2).unwrap();
    let failure = site.audit().unwrap_err();
    assert!(
        matches!(failure.error, LedgerError::Integrity(ref text) if text.contains("tail-truncation")),
        "{failure:?}"
    );
    assert_eq!(
        failure.coverage,
        Some(WitnessCoverage {
            checkpoints: 1,
            through_seq: 1,
            through_revocation_seq: 0,
            includes_boundary: true,
        })
    );
}

#[test]
fn batch_every_interrupted_write_refuses_all_writes_then_resumes() {
    let site = Site::new();
    let policy = every_second(true);
    permit(&mut site.writer(policy), 0).unwrap();
    permit(&mut site.writer(policy), 1).unwrap();
    assert_eq!(site.log_lines().len(), 1);
    site.unpublish_last(false);
    let emptied = format!(
        "checkpoint sidecar '{}' is empty (possible truncation)",
        site.log.display()
    );
    assert_blocked(&site, policy, Some(&emptied));
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
    let mut writer = site.writer(policy);
    permit(&mut writer, 2).unwrap();
    let (denied, _) = writer
        .evaluate_and_record(&[], &outside_request(), &Default::default(), NOW)
        .unwrap();
    assert!(matches!(denied, Verdict::Deny { .. }));
    assert_eq!(site.log_lines().len(), 1);
    permit(&mut writer, 3).unwrap();
    assert_eq!(site.log_lines().len(), 2);
}

#[test]
fn empty_log_path_is_refused() {
    let site = Site::with_permit();
    let before = site.state();
    let empty = std::path::Path::new("");
    let ledger = SqliteLedger::open_read_only(&site.ledger).unwrap();
    for error in [
        repair_checkpoint(&site.ledger, empty, false).unwrap_err(),
        audit_snapshot_with_checkpoint_path(&ledger, None, empty).unwrap_err(),
    ] {
        assert!(matches!(error, LedgerError::Storage(_)), "{error:?}");
    }
    assert_eq!(site.state(), before);
}

fn is_unreadable(refusal: &RepairRefusal, staged: &Path) -> bool {
    matches!(
        refusal,
        RepairRefusal::InvalidStagedRecord(StagedRecordFault::Unreadable(path)) if path == staged
    )
}

/// Audit names the staged path unreadable and repair refuses it, with every file as it was.
#[track_caller]
fn assert_unreadable(site: &Site, staged: &Path) {
    let expected = UnpublishedCheckpoint {
        staged: StagedKind::Unreadable,
        in_ledger: None,
    };
    assert_eq!(site.report().unpublished, Some(expected));
    assert_refused(site, |refusal| is_unreadable(refusal, staged));
}

#[test]
fn a_staged_path_that_holds_no_one_line_file_is_unreadable() {
    let site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    let record = site.unpublish_last(false);
    let staged = site.staged().pending;

    // JSON accepts the leading newline. A log with it would not verify.
    fs::write(&staged, [b"\n", record.as_slice()].concat()).unwrap();
    assert_unreadable(&site, &staged);

    // Something else than a regular file: a link to a record, and a pipe that reads as empty.
    let elsewhere = site.dir.path().join("elsewhere");
    fs::write(&elsewhere, &record).unwrap();
    fs::remove_file(&staged).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &staged).unwrap();
    assert_unreadable(&site, &staged);
    fs::remove_file(&staged).unwrap();
    let made = Command::new("mkfifo").arg(&staged).status().unwrap();
    assert!(made.success());
    assert_unreadable(&site, &staged);
    fs::remove_file(&staged).unwrap();

    // Part of a record beside a log that ends in part of a line.
    fs::write(&staged, &record[..record.len() / 2]).unwrap();
    append(&site.log, &record[..9]);
    assert_refused(&site, |refusal| is_unreadable(refusal, &staged));
}

#[test]
fn a_link_at_the_set_aside_name_is_not_taken_for_the_kept_file() {
    let site = Site::with_permit();
    let staged = site.staged().pending;
    fs::write(&staged, b"").unwrap();
    let kept = site.repair(false).unwrap().retained_file.unwrap();
    // The link leads to the same bytes.
    let elsewhere = site.dir.path().join("elsewhere");
    fs::rename(&kept, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &kept).unwrap();
    fs::write(&staged, b"").unwrap();
    assert_refused(&site, |refusal| {
        matches!(
            refusal,
            RepairRefusal::InvalidStagedRecord(StagedRecordFault::SetAsideNameTaken(path))
                if *path == kept
        )
    });
}

#[test]
fn a_staged_record_that_breaks_the_checkpoint_rules_is_unreadable() {
    let site = Site::new();
    permit(&mut site.strict(), 0).unwrap();
    site.unpublish_last(false);
    let boundary: String = raw(&site.ledger)
        .query_row("SELECT boundary_hash FROM coverage_boundary", [], |row| {
            row.get(0)
        })
        .unwrap();
    let boundary = MandateId::parse(&boundary).unwrap();
    // Position 0 has no receipt to compare, and the ledger tip fits it.
    edit_staged(&site, |record| {
        record.checkpoint.receipt_seq = 0;
        record.checkpoint.receipt_hash = [7; 32];
        record.checkpoint.ledger_tip_hash = Some(*boundary.as_bytes());
    });
    assert_unreadable(&site, &site.staged().pending);
}
