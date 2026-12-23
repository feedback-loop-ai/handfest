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

use handfest_core::Verdict;
use handfest_ledger::{
    audit_snapshot_with_checkpoint_path, repair_checkpoint, verify_ledger_witness_checkpoints,
    LedgerError, ReceiptLedger, RepairRefusal, RepairStatus, SqliteLedger, StagedKind,
    StagedRecordFault, StoredCheckpoint, UnpublishedCheckpoint, WitnessCoverage, WitnessPolicy,
};

use common::{
    copy_fixture, each_write, every_second, listing, outside_request, permit, published_copies,
    raw, request, revoke, rows, upgrade, MockWitness, Site, NOW,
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

/// Writes are refused, the witnessed audit fails and neither changes anything.
#[track_caller]
fn assert_blocked(site: &Site, policy: WitnessPolicy) {
    let before = site.state();
    for result in each_write(&mut site.writer(policy), "known") {
        assert!(is_repair_required(&result, site), "{result:?}");
    }
    assert!(site.audit().is_err());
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
        assert_blocked(&site, WitnessPolicy::SyncStrict);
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
        permit(&mut site.strict(), 1).unwrap_err();
        assert!(site.audit().is_err());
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
    assert_blocked(&site, WitnessPolicy::SyncStrict);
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
        assert_blocked(&site, WitnessPolicy::SyncStrict);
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
        assert_blocked(&site, policy);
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
    use handfest_ledger::CheckpointWitness;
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
