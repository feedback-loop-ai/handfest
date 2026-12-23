//! What a checkpoint covers: the positions that audit reports, the boundary and the ledger tip.

#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
mod common;

use std::fs;

use handfest_core::ast::MandateId;
use handfest_ledger::{
    verify_audit_snapshot_with_witness, verify_ledger_witness_checkpoints, CheckpointWitness,
    LedgerError, RepairStatus, SqliteLedger, StoredCheckpoint, WitnessCoverage, WitnessPolicy,
};
use rusqlite::Connection;

use common::{
    copy_fixture, edit_frame, forge_record, frame, permit, published_copies, raw, rehash_boundary,
    rehash_entries, request, revoke, upgrade, MockWitness, Site, UnverifiedStandIn, NOW,
};
use handfest_ledger::ReceiptLedger;

const fn covered(
    checkpoints: usize,
    through_seq: u64,
    through_revocation_seq: u64,
    includes_boundary: bool,
) -> WitnessCoverage {
    WitnessCoverage {
        checkpoints,
        through_seq,
        through_revocation_seq,
        includes_boundary,
    }
}

/// Requires a failed witnessed audit with this error text and this coverage.
#[track_caller]
fn assert_fails(site: &Site, text: &str, coverage: Option<WitnessCoverage>) {
    let failure = site.audit().unwrap_err();
    let message = failure.error.to_string();
    assert!(message.contains(text), "{text:?} is not in {message:?}");
    assert_eq!(failure.coverage, coverage, "{message}");
}

fn deny(site: &Site) {
    site.strict()
        .record_denial(vec![], &request(), NOW + 9, "denied".to_string())
        .unwrap();
}

/// Deletes the retained copies, as someone who removes the protection would.
fn delete_copies(site: &Site) {
    for (path, _) in published_copies(site.dir.path()) {
        fs::remove_file(path).unwrap();
    }
}

fn drop_last_line(site: &Site) {
    let mut lines = site.log_lines();
    lines.pop().unwrap();
    fs::write(&site.log, lines.concat()).unwrap();
}

#[test]
fn audit_without_log() {
    // Nothing was witnessed yet, and nothing needs to be.
    let site = Site::new();
    drop(site.plain());
    assert_eq!(site.audit().unwrap().1, covered(0, 0, 0, false));
    permit(&mut site.plain(), 0).unwrap();
    assert_fails(&site, "not found", Some(covered(0, 0, 0, false)));
}

#[test]
fn audit_reports_position_before_trailing_denials() {
    let site = Site::with_permit();
    revoke(&mut site.strict(), "covered").unwrap();
    deny(&site);
    deny(&site);
    let (snapshot, coverage) = site.audit().unwrap();
    assert_eq!(snapshot.verified_receipts, 3);
    assert_eq!(coverage, covered(2, 1, 1, true));
}

#[test]
fn audit_refuses_uncovered_permit_with_position() {
    let site = Site::with_permit();
    permit(&mut site.plain(), 1).unwrap();
    assert_fails(
        &site,
        "Permit at receipt_seq 2",
        Some(covered(1, 1, 0, true)),
    );
}

#[test]
fn audit_refuses_uncovered_revocation_with_position() {
    let site = Site::with_permit();
    revoke(&mut site.plain(), "uncovered").unwrap();
    assert_fails(
        &site,
        "ledger has revocation_seq 1",
        Some(covered(1, 1, 0, true)),
    );

    // A record that first covered it was removed together with its copy.
    let site = Site::with_permit();
    revoke(&mut site.strict(), "covered").unwrap();
    drop_last_line(&site);
    let failure = site.audit().unwrap_err();
    assert!(matches!(
        failure.error,
        LedgerError::PublishedRecordLost { .. }
    ));
    assert_eq!(failure.coverage, None);
    delete_copies(&site);
    assert_fails(
        &site,
        "ledger has revocation_seq 1",
        Some(covered(1, 1, 0, true)),
    );
}

#[test]
fn audit_refuses_empty_log() {
    let site = Site::with_permit();
    fs::write(&site.log, b"").unwrap();
    assert_fails(&site, "empty", Some(covered(0, 0, 0, false)));
}

#[test]
fn audit_refuses_log_ahead_without_coverage() {
    let site = Site::with_permit();
    let older = site.save_ledger();
    permit(&mut site.strict(), 1).unwrap();
    site.restore_ledger(&older);
    assert_fails(&site, "rollback or truncation", None);
}

#[test]
fn audit_withholds_coverage_on_pin_mismatch() {
    let site = Site::with_permit();
    let ledger = SqliteLedger::open_read_only(&site.ledger).unwrap();
    let audit = |pin| {
        let registry = site.registry();
        verify_audit_snapshot_with_witness(&ledger, None, &site.log, &registry, true, Some(&pin))
    };
    let last: StoredCheckpoint = serde_json::from_slice(&site.log_lines()[0]).unwrap();
    let right = MandateId::parse(&last.record_hash).unwrap();
    assert_eq!(audit(right).unwrap().1, covered(1, 1, 0, true));
    let failure = audit(MandateId::sha256(b"another head")).unwrap_err();
    assert_eq!(failure.coverage, None);
}

/// A transitioned ledger with a witnessed permit, a denial and later permits.
fn witnessed_after_transition() -> Site {
    let site = Site::new();
    copy_fixture("v1_calls.sqlite", site.ledger.clone());
    upgrade(&site.ledger);
    permit(&mut site.batching(), 0).unwrap();
    site.batching()
        .record_denial(vec![], &request(), NOW + 1, "denied".to_string())
        .unwrap();
    permit(&mut site.batching(), 2).unwrap();
    permit(&mut site.batching(), 3).unwrap();
    site
}

impl Site {
    /// A writer whose policy lets it begin its log on a ledger with uncovered v1 permits.
    fn batching(&self) -> common::Writer {
        self.writer(WitnessPolicy::BatchEvery {
            every_n_receipts: 3,
            sync_revocations: true,
        })
    }
}

#[test]
fn retained_checkpoint_refuses_every_rehashed_alteration() {
    let site = witnessed_after_transition();
    let covered_to = site.audit().unwrap().1;
    assert!(
        covered_to.includes_boundary && covered_to.through_seq >= 3,
        "{covered_to:?}"
    );
    type Alteration = fn(&Connection);
    let alterations: [Alteration; 4] = [
        |conn| {
            conn.execute_batch(
                "UPDATE carried_calls SET calls = calls + 1;
                 UPDATE quota_calls SET calls = calls + 1;",
            )
            .unwrap();
            rehash_boundary(conn);
        },
        |conn| {
            conn.execute("UPDATE coverage_boundary SET v1_count = v1_count - 1", [])
                .unwrap();
            rehash_boundary(conn);
        },
        |conn| {
            conn.execute(
                "UPDATE receipts_v2 SET detail = 'another' WHERE detail IS NOT NULL",
                [],
            )
            .unwrap();
            rehash_entries(conn);
        },
        |conn| {
            let edited = edit_frame(&frame(conn, 1), b"pay.transfer", b"pay.transfes");
            forge_record(conn, 1, &edited);
        },
    ];
    let good = site.save_ledger();
    for (number, alter) in alterations.into_iter().enumerate() {
        site.restore_ledger(&good);
        alter(&raw(&site.ledger));
        let failure = site.audit().unwrap_err();
        assert_eq!(failure.coverage, None, "{number}: {}", failure.error);
    }
    // The stored reason passes every local check, so only the checkpoint refuses it.
    site.restore_ledger(&good);
    alterations_of_reason(&raw(&site.ledger));
    common::audited(&site.ledger).unwrap();
    assert_fails(&site, "ledger tip", None);
}

fn alterations_of_reason(conn: &Connection) {
    conn.execute(
        "UPDATE receipts_v2 SET detail = 'another' WHERE detail IS NOT NULL",
        [],
    )
    .unwrap();
    rehash_entries(conn);
}

#[test]
fn boundary_is_covered_only_by_a_checkpoint_after_the_transition() {
    let site = Site::new();
    copy_fixture("v1_revoked.sqlite", site.ledger.clone());
    copy_fixture("v1_revoked.sqlite.checkpoints.jsonl", site.log.clone());
    assert_eq!(site.audit().unwrap().1, covered(2, 0, 2, false));
    upgrade_with_log(&site);
    assert_eq!(site.audit().unwrap().1, covered(2, 0, 2, false));
    revoke(&mut site.strict(), "after").unwrap();
    assert_eq!(site.audit().unwrap().1, covered(3, 0, 3, true));

    // The record at position 0 carries the boundary hash.
    let last: StoredCheckpoint = serde_json::from_slice(&site.log_lines()[2]).unwrap();
    let boundary: String = raw(&site.ledger)
        .query_row("SELECT boundary_hash FROM coverage_boundary", [], |r| {
            r.get(0)
        })
        .unwrap();
    let tip = MandateId::parse(&boundary).unwrap();
    assert_eq!(last.checkpoint.receipt_seq, 0);
    assert_eq!(
        last.checkpoint.ledger_tip_hash.as_ref(),
        Some(tip.as_bytes())
    );
}

fn upgrade_with_log(site: &Site) {
    let request = handfest_ledger::TransitionRequest {
        ledger: &site.ledger,
        log: &site.log,
        registry: &site.registry(),
        policy: WitnessPolicy::SyncStrict,
    };
    SqliteLedger::transition(&request, &UnverifiedStandIn).unwrap();
}

/// Rewrites the log from `first` on with `edit` applied and every proof and hash renewed.
fn rewrite_log(site: &Site, first: usize, edit: impl Fn(&mut StoredCheckpoint)) {
    let witness = MockWitness::default();
    let mut previous: Option<String> = None;
    let mut log = Vec::new();
    for (at, line) in site.log_lines().iter().enumerate() {
        let mut record: StoredCheckpoint = serde_json::from_slice(line).unwrap();
        if at >= first {
            edit(&mut record);
        }
        record.prev_record_hash = previous;
        record.proof = witness.anchor(&record.checkpoint).unwrap();
        record.record_hash = StoredCheckpoint::compute_record_hash(
            record.seq,
            record.prev_record_hash.as_deref(),
            &record.checkpoint,
            &record.proof,
        );
        previous = Some(record.record_hash.clone());
        serde_json::to_writer(&mut log, &record).unwrap();
        log.push(b'\n');
    }
    fs::write(&site.log, log).unwrap();
    delete_copies(site);
}

#[test]
fn ledger_tip_is_required_after_the_boundary_and_refused_before_it() {
    // A v2 record without its tip.
    let site = Site::with_permit();
    permit(&mut site.strict(), 1).unwrap();
    rewrite_log(&site, 0, |_| {});
    site.audit().unwrap();
    rewrite_log(&site, 1, |record| record.checkpoint.ledger_tip_hash = None);
    assert_eq!(site.audit().unwrap_err().coverage, None);
    rewrite_log(&site, 0, |record| record.checkpoint.ledger_tip_hash = None);
    assert_eq!(site.audit().unwrap_err().coverage, None);

    // A v1 ledger beside a record with a tip.
    let site = Site::new();
    copy_fixture("v1_revoked.sqlite", site.ledger.clone());
    copy_fixture("v1_revoked.sqlite.checkpoints.jsonl", site.log.clone());
    rewrite_log(&site, 1, |record| {
        record.checkpoint.ledger_tip_hash = Some([3; 32])
    });
    assert_eq!(site.audit().unwrap_err().coverage, None);
}

#[test]
fn every_staged_record_carries_the_ledger_tip() {
    let tip_of = |bytes: &[u8]| {
        let record: StoredCheckpoint = serde_json::from_slice(bytes).unwrap();
        record.checkpoint.ledger_tip_hash.expect("a ledger tip")
    };
    let site = Site::new();
    copy_fixture("v1_revoked.sqlite", site.ledger.clone());
    copy_fixture("v1_revoked.sqlite.checkpoints.jsonl", site.log.clone());
    upgrade_with_log(&site);
    revoke(&mut site.strict(), "alone").unwrap();
    let staged = site.unpublish_last(true);
    let alone = tip_of(&staged);
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
    assert_eq!(tip_of(site.log_lines().last().unwrap()), alone);

    permit(&mut site.strict(), 1).unwrap();
    let staged = site.unpublish_last(false);
    assert_ne!(tip_of(&staged), alone);
    site.repair(false).unwrap();
    assert_eq!(tip_of(site.log_lines().last().unwrap()), tip_of(&staged));
}

#[test]
fn restored_older_copy_is_refused() {
    let site = Site::with_permit();
    let older = site.save_ledger();
    revoke(&mut site.strict(), "later").unwrap();
    site.restore_ledger(&older);
    assert_fails(&site, "rollback or truncation", None);
    permit(&mut site.strict(), 1).unwrap_err();
}

#[test]
fn ledger_tip_before_the_last_v1_record_is_refused() {
    let site = Site::new();
    copy_fixture("v1_sum.sqlite", site.ledger.clone());
    copy_fixture("v1_sum.sqlite.checkpoints.jsonl", site.log.clone());
    upgrade_with_log(&site);
    // The log covers the first two of three v1 records. No ledger hash exists for either.
    rewrite_log(&site, 0, |_| {});
    site.audit().unwrap();
    rewrite_log(&site, 0, |record| {
        if record.checkpoint.receipt_seq == 2 {
            record.checkpoint.ledger_tip_hash = Some([3; 32]);
        }
    });
    let text = "ledger_tip_hash at receipt_seq 2 before the last v1 record 3";
    assert_fails(&site, text, None);
}

#[test]
fn a_required_log_that_is_missing_is_not_found() {
    let site = Site::new();
    drop(site.plain());
    let ledger = SqliteLedger::open_read_only(&site.ledger).unwrap();
    let registry = site.registry();
    let verify = |non_empty, strict_tail, head| {
        verify_ledger_witness_checkpoints(
            &ledger,
            &site.log,
            &registry,
            non_empty,
            strict_tail,
            head,
        )
    };
    let assert_missing = |result: Result<usize, LedgerError>| {
        assert!(
            matches!(result, Err(LedgerError::NotFound(_))),
            "{result:?}"
        );
    };
    // A ledger without a permit needs no log, unless its head is known.
    assert_eq!(verify(true, true, None).unwrap(), 0);
    let head = MandateId::sha256(b"head");
    assert_missing(verify(false, false, Some(&head)));
    permit(&mut site.plain(), 0).unwrap();
    assert_eq!(verify(false, false, None).unwrap(), 0);
    assert_missing(verify(true, false, None));
    assert_missing(verify(false, true, None));
}
