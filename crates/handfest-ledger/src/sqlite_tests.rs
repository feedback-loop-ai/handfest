use std::cell::RefCell;
use std::sync::mpsc;
use std::time::Instant;

use handfest_core::ast::{parse_rfc3339_utc, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::{authorize_v2, VerifiedAnchorProof};
use handfest_core::receipt::VerdictV2;
use handfest_core::revocation::{RevocationAst, RevocationTarget};
use handfest_core::revocation_auth::RevocationAuthError;
use handfest_core::AssuranceLevel;
use tempfile::TempDir;

use crate::preflight::active_handle_count;
#[cfg(unix)]
use crate::preflight::{active_writer_count, defer_fd_for_test, deferred_fd_count};

use rusqlite::TransactionBehavior;

use crate::history::{load_tip, RecordedDecision};
use crate::quotas::{apply_quota_updates, compute_quota_updates, load_quota_snapshot};
use crate::revocations::record_revocation_tx;
use crate::write::append_decision;

use super::*;

use crate::test_common::UnverifiedStandIn;

fn sample_chain_and_req() -> (Vec<VerifiedMandate>, ActionRequest, VerifiedFacts, i64) {
    sample_chain_and_req_with_limit(10)
}

fn sample_chain_and_req_with_limit(
    max_calls: u64,
) -> (Vec<VerifiedMandate>, ActionRequest, VerifiedFacts, i64) {
    let mandate_text = format!(
        concat!(
            "HANDFEST v1\n",
            "FROM human \"valentin\" (key: ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)\n",
            "TO agent \"dispatcher\" (key: ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb)\n",
            "DELEGATION max 0 hops\n",
            "ALLOW git.pr.merge\n",
            "ON repo \"feedback-loop-ai/*\"\n",
            "WHERE resource.author == \"valentin\"\n",
            "LIMIT {max_calls} calls\n",
        ),
        max_calls = max_calls
    );
    let ast = parse_mandate(&mandate_text).unwrap();
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: parse_rfc3339_utc("2026-11-24T00:00:00Z").unwrap(),
        valid_until: parse_rfc3339_utc("2026-11-26T00:00:00Z").unwrap(),
    };
    let req = ActionRequest {
        actor_key: ast.to().key().clone(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    };
    let mut facts = VerifiedFacts::new();
    facts.insert(
        "resource.author".to_string(),
        Scalar::Str("valentin".to_string()),
    );
    let now = parse_rfc3339_utc("2026-11-24T12:00:00Z").unwrap();
    (vec![VerifiedMandate::legacy(ast, proof)], req, facts, now)
}

#[test]
fn audit_snapshot_isolates_concurrent_writer_between_verify_and_track_record() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("snapshot_isolation.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();

    let mut writer = SqliteLedger::open(&db_path).unwrap();
    writer
        .evaluate_and_record(&chain, &req, &facts, now)
        .unwrap();

    let ro = SqliteLedger::open_read_only(&db_path).unwrap();
    let (start_tx, start_rx) = mpsc::channel();
    let (started_tx, started_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();

    let writer_req = req.clone();
    let writer_handle = std::thread::spawn(move || {
        start_rx.recv().unwrap();
        started_tx.send(()).unwrap();
        let res = writer.evaluate_and_record(&chain, &writer_req, &facts, now + 60);
        done_tx.send(()).unwrap();
        res.unwrap()
    });

    let (verified, maybe_rec) = run_audit_tx(ro.source().unwrap(), Some(&req.actor_key), || {
        start_tx.send(()).unwrap();
        started_rx.recv().unwrap();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "concurrent writer must not commit while audit read transaction holds SHARED lock"
        );
    })
    .unwrap();

    let rec = maybe_rec.expect("expected TrackRecord");
    assert_eq!(verified, 1);
    assert_eq!(
        rec.total_decisions, 1,
        "track_record must read the same read transaction snapshot as verify_integrity"
    );

    writer_handle.join().unwrap();

    let (after_verified, after_rec) = ro.audit_snapshot(Some(&req.actor_key)).unwrap();
    assert_eq!(after_verified, 2);
    assert_eq!(after_rec.unwrap().total_decisions, 2);
}

#[test]
fn open_configures_delete_journal_full_sync_and_read_only_rejects_writes() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("pragmas.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();

    let mut writer = SqliteLedger::open(&db_path).unwrap();
    let mode: String = writer
        .connection()
        .unwrap()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    let sync: i64 = writer
        .connection()
        .unwrap()
        .query_row("PRAGMA synchronous", [], |r| r.get(0))
        .unwrap();
    let fk: i64 = writer
        .connection()
        .unwrap()
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode.to_ascii_lowercase(), "delete");
    assert_eq!(sync, 2, "expected PRAGMA synchronous = FULL (2)");
    assert_eq!(fk, 1, "expected PRAGMA foreign_keys = ON (1)");

    writer
        .evaluate_and_record(&chain, &req, &facts, now)
        .unwrap();

    let mut ro = SqliteLedger::open_read_only(&db_path).unwrap();
    let query_only: i64 = ro
        .connection()
        .unwrap()
        .query_row("PRAGMA query_only", [], |r| r.get(0))
        .unwrap();
    assert_eq!(query_only, 1, "expected PRAGMA query_only = ON (1)");

    let err = ro
        .evaluate_and_record(&chain, &req, &facts, now + 60)
        .unwrap_err();
    assert!(
        matches!(err, LedgerError::Storage(_)),
        "expected Storage read-only refusal, got: {err}"
    );
    assert!(err.to_string().contains("ledger storage error"));
    assert!(std::error::Error::source(&err).is_none());
}

#[test]
fn init_rejects_unexpected_journal_mode_and_corrupt_latest_hash() {
    let mem = Connection::open_in_memory().unwrap();
    let ledger = SqliteLedger {
        conn: Some(mem),
        path: PathBuf::from(IN_MEMORY_PATH),
        read_gate: None,
        handle_guard: None,
        authenticator: NoRevocationAuthenticator,
    };
    let err = ledger.init("delete", true).unwrap_err();
    assert!(matches!(err, LedgerError::Storage(_)));
    assert!(err.to_string().contains("ledger storage error"));
    assert!(std::error::Error::source(&err).is_none());

    let mut ledger = SqliteLedger::open_in_memory().unwrap();
    let (chain, req, facts, now) = sample_chain_and_req();
    ledger
        .evaluate_and_record(&chain, &req, &facts, now)
        .unwrap();
    ledger
        .connection()
        .unwrap()
        .execute("UPDATE receipts_v2 SET entry_hash = 'not-a-hash'", [])
        .unwrap();
    assert!(matches!(
        ledger.evaluate_and_record(&chain, &req, &facts, now + 1),
        Err(LedgerError::Integrity(_))
    ));
}

#[test]
fn active_handle_tracker_refcounts_both_open_and_open_read_only_and_cleans_up_on_drop() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("tracked.sqlite");
    let l1 = SqliteLedger::open(&db_path).unwrap();
    let canonical = fs::canonicalize(&db_path).unwrap();
    assert_eq!(active_handle_count(&canonical), 1);

    let ro1 = SqliteLedger::open_read_only(&db_path).unwrap();
    assert_eq!(active_handle_count(&canonical), 2);
    let ro2 = SqliteLedger::open_read_only(&db_path).unwrap();
    assert_eq!(active_handle_count(&canonical), 3);

    drop(l1);
    assert_eq!(
        active_handle_count(&canonical),
        2,
        "open read-only handles must keep inode registered after writer drops"
    );
    drop(ro1);
    assert_eq!(active_handle_count(&canonical), 1);
    drop(ro2);
    assert_eq!(
        active_handle_count(&canonical),
        0,
        "dropping all handles must clear inode from tracker"
    );
}

#[test]
fn open_read_only_rejects_wal_via_pragma_even_if_writer_guard_is_active() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("flipped_to_wal.sqlite");
    let _idle_writer = SqliteLedger::open(&db_path).unwrap();

    // Simulate an external connection switching an idle DB to WAL mode while an in-process
    // SqliteLedger writer is registered: post-open PRAGMA journal_mode must still fail closed.
    let raw = Connection::open(&db_path).unwrap();
    raw.pragma_update(None, "journal_mode", "WAL").unwrap();
    drop(raw);

    let err = SqliteLedger::open_read_only(&db_path).unwrap_err();
    assert!(
        matches!(&err, LedgerError::Integrity(msg) if msg.contains("uses WAL mode")),
        "expected post-open WAL mode rejection, got: {err}"
    );
}

#[cfg(unix)]
#[test]
fn hardlink_limit_one_child_helper() {
    let Ok(db_path) = std::env::var("HANDFEST_HARDLINK_RACE_DB") else {
        return;
    };
    let mode = std::env::var("HANDFEST_HARDLINK_RACE_MODE").unwrap();
    if mode == "probe" {
        let conn = Connection::open(&db_path).expect("probe open");
        conn.busy_timeout(Duration::ZERO).unwrap();
        let res = conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;");
        assert!(
            res.is_err(),
            "parent POSIX RESERVED lock was dropped after hard-link open_read_only!"
        );
        return;
    }
    let (chain, req, facts, now) = sample_chain_and_req_with_limit(1);
    let mut ledger = SqliteLedger::open(&db_path).expect("child open");
    let (verdict, _) = ledger
        .evaluate_and_record(&chain, &req, &facts, now + 1)
        .expect("child evaluate_and_record");
    assert!(
        matches!(verdict, Verdict::Deny { .. }),
        "expected LIMIT 1 calls Deny after parent committed Permit, got: {verdict:?}"
    );
}

#[cfg(unix)]
#[test]
fn hardlink_open_read_only_preserves_writer_lock_and_limit_one_across_processes() {
    use std::process::Command;

    let dir = TempDir::new().unwrap();
    let orig = dir.path().join("orig_limit_one.sqlite");
    let alias = dir.path().join("alias_limit_one.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req_with_limit(1);

    let mut writer = SqliteLedger::open(&orig).unwrap();
    fs::hard_link(&orig, &alias).unwrap();

    let tx = writer
        .connection_mut()
        .unwrap()
        .0
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    let tip = load_tip(&tx).unwrap();
    let chain_ids: Vec<MandateId> = chain.iter().map(|vm| vm.ast.mandate_id()).collect();
    let usage = load_quota_snapshot(&tx, &chain_ids).unwrap();
    let receipt = authorize_v2(&chain, &req, &facts, &usage, now, tip.receipt_hash);
    assert_eq!(receipt.verdict(), VerdictV2::Permit);
    let updates = compute_quota_updates(receipt.charges(), &usage).unwrap();

    // Open and close a read-only handle via the hard-link alias while `tx` holds RESERVED lock.
    {
        let ro = SqliteLedger::open_read_only(&alias).unwrap();
        assert_eq!(ro.verify_integrity().unwrap(), 0);
    }

    // Cross-process probe must fail immediately (kernel POSIX lock intact).
    let exe = std::env::current_exe().expect("current test exe");
    let probe = Command::new(&exe)
        .args([
            "--exact",
            "sqlite::tests::hardlink_limit_one_child_helper",
            "--quiet",
        ])
        .env("HANDFEST_HARDLINK_RACE_DB", &orig)
        .env("HANDFEST_HARDLINK_RACE_MODE", "probe")
        .status()
        .expect("spawn probe");
    assert!(
        probe.success(),
        "hard-link open_read_only dropped parent POSIX lock"
    );

    // Concurrent child writer attempting the same LIMIT 1 calls mandate must wait for commit
    // and then be denied rather than double-permitting.
    let mut child = Command::new(&exe)
        .args([
            "--exact",
            "sqlite::tests::hardlink_limit_one_child_helper",
            "--quiet",
        ])
        .env("HANDFEST_HARDLINK_RACE_DB", &orig)
        .env("HANDFEST_HARDLINK_RACE_MODE", "evaluate")
        .spawn()
        .expect("spawn child writer");

    append_decision(&tx, &receipt, None, tip.entry_hash).unwrap();
    apply_quota_updates(&tx, &updates).unwrap();
    tx.commit().unwrap();

    assert!(
        child.wait().expect("wait child").success(),
        "child process violated LIMIT 1 calls or failed"
    );
    assert_eq!(writer.verify_integrity().unwrap(), 2);
    let rec = writer.track_record(&req.actor_key).unwrap();
    assert_eq!(rec.permits, 1);
    assert_eq!(rec.denies, 1);
}

#[cfg(unix)]
fn assert_cross_process_exclusive_lock(db_path: &std::path::Path, expect_locked: bool) {
    crate::lock_probe_test_util::assert_cross_process_lock(
        db_path,
        crate::lock_probe_test_util::LockProbeMode::Exclusive,
        expect_locked,
    );
}

#[cfg(unix)]
#[test]
fn concurrent_open_read_only_handles_preserve_posix_shared_lock_and_snapshot_isolation() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("concurrent_ro_snapshot.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();

    {
        let mut writer = SqliteLedger::open(&db_path).unwrap();
        writer
            .evaluate_and_record(&chain, &req, &facts, now)
            .unwrap();
    }
    let canonical = fs::canonicalize(&db_path).unwrap();
    assert_eq!(active_handle_count(&canonical), 0);

    let ro1 = SqliteLedger::open_read_only(&db_path).unwrap();
    assert_eq!(active_handle_count(&canonical), 1);

    let (start_tx, start_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let writer_path = db_path.clone();
    let writer_req = req.clone();
    let writer_handle = std::thread::spawn(move || {
        start_rx.recv().unwrap();
        let mut w = SqliteLedger::open(&writer_path).unwrap();
        let res = w.evaluate_and_record(&chain, &writer_req, &facts, now + 60);
        done_tx.send(()).unwrap();
        res.unwrap()
    });

    let (verified, maybe_rec) = run_audit_tx(ro1.source().unwrap(), Some(&req.actor_key), || {
        // Opening and closing a second read-only handle on the same path (with no writer open)
        // must hit refcount > 0 and preserve ro1's POSIX SHARED lock.
        {
            let ro2 = SqliteLedger::open_read_only(&db_path).unwrap();
            assert_eq!(active_handle_count(&canonical), 2);
            let (c2, r2) = ro2.audit_snapshot(Some(&req.actor_key)).unwrap();
            assert_eq!(c2, 1);
            assert_eq!(r2.unwrap().total_decisions, 1);
        }
        assert_eq!(active_handle_count(&canonical), 1);

        assert_cross_process_exclusive_lock(&db_path, true);

        start_tx.send(()).unwrap();
        assert!(
            done_rx.recv_timeout(Duration::from_millis(50)).is_err(),
            "writer must not commit while ro1 holds its audit read snapshot"
        );
    })
    .unwrap();

    assert_eq!(verified, 1);
    assert_eq!(maybe_rec.unwrap().total_decisions, 1);
    writer_handle.join().unwrap();

    assert_cross_process_exclusive_lock(&db_path, false);

    let (after_count, after_rec) = ro1.audit_snapshot(Some(&req.actor_key)).unwrap();
    assert_eq!(after_count, 2);
    assert_eq!(after_rec.unwrap().total_decisions, 2);
}

#[test]
fn existing_ledger_open_flags_forbid_create_and_fail_on_missing_path() {
    assert!(
        !EXISTING_LEDGER_OPEN_FLAGS.contains(OpenFlags::SQLITE_OPEN_CREATE),
        "EXISTING_LEDGER_OPEN_FLAGS must never include SQLITE_OPEN_CREATE"
    );

    let dir = TempDir::new().unwrap();
    let missing_path = dir.path().join("must_not_create.sqlite");
    let err = Connection::open_with_flags(&missing_path, EXISTING_LEDGER_OPEN_FLAGS).unwrap_err();
    assert!(
        matches!(
            err,
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error {
                    code: rusqlite::ErrorCode::CannotOpen,
                    ..
                },
                _
            )
        ),
        "opening a missing path with EXISTING_LEDGER_OPEN_FLAGS must fail with CannotOpen, got: {err:?}"
    );
    assert!(
        !missing_path.exists(),
        "EXISTING_LEDGER_OPEN_FLAGS must never create a missing database file"
    );
}

#[cfg(unix)]
#[test]
fn audit_snapshot_shared_lock_survives_unrelated_writer_drop_with_deferred_fd() {
    let dir = TempDir::new().unwrap();
    let ledger_a = dir.path().join("audit_a.sqlite");
    let ledger_b = dir.path().join("writer_b.sqlite");
    let victim_c = dir.path().join("victim_c.sqlite");
    let victim_c_journal = dir.path().join("victim_c.sqlite-journal");
    let (chain, req, facts, now) = sample_chain_and_req();

    for path in [&ledger_a, &ledger_b, &victim_c] {
        let mut w = SqliteLedger::open(path).unwrap();
        w.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }

    let ro1 = SqliteLedger::open_read_only(&ledger_a).unwrap();

    let (verified, maybe_rec) = run_audit_tx(ro1.source().unwrap(), Some(&req.actor_key), || {
        {
            let _writer_b = SqliteLedger::open_existing(&ledger_b).unwrap();
            fs::hard_link(&ledger_a, &victim_c_journal).unwrap();
            let err = SqliteLedger::open_read_only(&victim_c).unwrap_err();
            assert!(matches!(err, LedgerError::Integrity(_)));
            fs::remove_file(&victim_c_journal).unwrap();
        }
        assert_cross_process_exclusive_lock(&ledger_a, true);
    })
    .unwrap();

    assert_eq!(verified, 1);
    assert_eq!(maybe_rec.unwrap().total_decisions, 1);
    drop(ro1);

    assert_cross_process_exclusive_lock(&ledger_a, false);
}

#[cfg(unix)]
#[test]
fn open_existing_and_open_reject_read_only_0444_file_at_open_time() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreMode(std::path::PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("readonly_0444.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();
    {
        let mut init = SqliteLedger::open(&db_path).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }

    let _restore = RestoreMode(db_path.clone());
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o444)).unwrap();
    if fs::OpenOptions::new().write(true).open(&db_path).is_ok() {
        return;
    }

    let err_existing = SqliteLedger::open_existing(&db_path).unwrap_err();
    assert!(
        matches!(&err_existing, LedgerError::Storage(msg) if msg.contains("read-only")),
        "expected Storage read-only error from open_existing on 0444 file, got: {err_existing:?}"
    );

    let err_open = SqliteLedger::open(&db_path).unwrap_err();
    assert!(
        matches!(&err_open, LedgerError::Storage(msg) if msg.contains("read-only")),
        "expected Storage read-only error from open on 0444 file, got: {err_open:?}"
    );
}

#[cfg(unix)]
#[test]
fn reader_only_deferred_fd_child_helper() {
    let Ok(dir_str) = std::env::var("HANDFEST_READER_ONLY_DEFERRED_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir_str);
    let db_a = dir.join("reader_only_a.sqlite");
    let db_b = dir.join("reader_only_b.sqlite");
    let victim_c = dir.join("victim_c.sqlite");
    let victim_c_journal = dir.join("victim_c.sqlite-journal");
    let (_, req, _, _) = sample_chain_and_req();
    let canonical_a = fs::canonicalize(&db_a).unwrap();

    // Isolated subprocess: zero writers exist for the entire process lifetime.
    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);

    let ro1 = SqliteLedger::open_read_only(&db_a).unwrap();
    assert_eq!(active_writer_count(), 0);
    assert_eq!(active_handle_count(&canonical_a), 1);
    assert_eq!(deferred_fd_count(), 0);

    let (verified, maybe_rec) = run_audit_tx(ro1.source().unwrap(), Some(&req.actor_key), || {
        // 1. Fresh raw header open on an unrelated DB while active_writers == 0 closes immediately
        //    before open_conn (never occupying deferred_fds for an uncounted inode).
        {
            let ro_b = SqliteLedger::open_read_only(&db_b).unwrap();
            assert_eq!(deferred_fd_count(), 0);
            assert_eq!(ro_b.verify_integrity().unwrap(), 1);
        }
        assert_eq!(active_writer_count(), 0);
        assert_eq!(deferred_fd_count(), 0);

        // 2. Hard-linked journal probe on db_a's own inode while active_writers == 0 must still
        //    retain its fd rather than closing it and dropping ro1's POSIX SHARED lock.
        fs::hard_link(&db_a, &victim_c_journal).unwrap();
        let err = SqliteLedger::open_read_only(&victim_c).unwrap_err();
        assert!(matches!(err, LedgerError::Integrity(_)));
        fs::remove_file(&victim_c_journal).unwrap();
        assert_eq!(active_writer_count(), 0);
        assert_eq!(deferred_fd_count(), 1);

        assert_cross_process_exclusive_lock(&db_a, true);
    })
    .unwrap();

    assert_eq!(verified, 1);
    assert_eq!(maybe_rec.unwrap().total_decisions, 1);
    assert_eq!(active_writer_count(), 0);
    assert_eq!(
        deferred_fd_count(),
        1,
        "db_a deferred fd must remain retained while ro1 is still open"
    );

    drop(ro1);
    assert_eq!(active_handle_count(&canonical_a), 0);
    assert_eq!(active_writer_count(), 0);
    assert_eq!(
        deferred_fd_count(),
        0,
        "deferred_fds must clear as soon as the last reader drops"
    );
    assert_cross_process_exclusive_lock(&db_a, false);
}

#[cfg(unix)]
fn run_isolated_child_test(test_name: &str, env_key: &str, dir: &Path) {
    use std::process::Command;

    let exe = std::env::current_exe().expect("current test exe");
    let output = Command::new(&exe)
        .args(["--exact", test_name, "--quiet"])
        .env(env_key, dir)
        .output()
        .expect("spawn isolated child test");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{test_name} child failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "{test_name} child did not execute helper test; stdout:\n{stdout}"
    );
}

#[cfg(unix)]
#[test]
fn reader_only_deferred_fd_retains_and_preserves_shared_lock_with_zero_writers() {
    let dir = TempDir::new().unwrap();
    let (chain, req, facts, now) = sample_chain_and_req();
    for name in [
        "reader_only_a.sqlite",
        "reader_only_b.sqlite",
        "victim_c.sqlite",
    ] {
        let mut w = SqliteLedger::open(dir.path().join(name)).unwrap();
        w.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }
    run_isolated_child_test(
        "sqlite::tests::reader_only_deferred_fd_child_helper",
        "HANDFEST_READER_ONLY_DEFERRED_DIR",
        dir.path(),
    );
}

#[cfg(unix)]
#[test]
fn tracked_open_existing_rename_child_helper() {
    let Ok(dir_str) = std::env::var("HANDFEST_TRACKED_RENAME_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir_str);
    let db_path = dir.join("tracked_rename.sqlite");
    let renamed = dir.join("tracked_rename_moved.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();

    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);
    {
        let writer = SqliteLedger::open_existing(&db_path).unwrap();
        assert_eq!(active_writer_count(), 1);
        writer
            .connection()
            .unwrap()
            .execute_batch("BEGIN IMMEDIATE;")
            .unwrap();

        fs::rename(&db_path, &renamed).unwrap();
        {
            let mut replacement = SqliteLedger::open(&db_path).unwrap();
            replacement
                .evaluate_and_record(&chain, &req, &facts, now)
                .unwrap();
        }

        let ro_moved = SqliteLedger::open_read_only(&renamed).unwrap();
        assert_eq!(ro_moved.verify_integrity().unwrap(), 1);
        drop(ro_moved);

        let ro_replaced = SqliteLedger::open_read_only(&db_path).unwrap();
        assert_eq!(ro_replaced.verify_integrity().unwrap(), 1);
        drop(ro_replaced);

        assert_cross_process_exclusive_lock(&renamed, true);
        writer
            .connection()
            .unwrap()
            .execute_batch("ROLLBACK;")
            .unwrap();
    }
    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);
    assert_cross_process_exclusive_lock(&renamed, false);
}

#[cfg(unix)]
#[test]
fn tracked_open_existing_conn_preserves_lock_across_rename() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("tracked_rename.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();
    {
        let mut init = SqliteLedger::open(&db_path).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }
    run_isolated_child_test(
        "sqlite::tests::tracked_open_existing_rename_child_helper",
        "HANDFEST_TRACKED_RENAME_DIR",
        dir.path(),
    );
}

#[cfg(unix)]
#[test]
fn tracked_open_existing_sidecar_child_helper() {
    use std::os::unix::fs::symlink;

    let Ok(dir_str) = std::env::var("HANDFEST_TRACKED_SIDECAR_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir_str);
    let active_db = dir.join("tracked_sidecar_active.sqlite");
    let victim_db = dir.join("tracked_sidecar_victim.sqlite");
    let victim_journal = dir.join("tracked_sidecar_victim.sqlite-journal");
    let victim_wal = dir.join("tracked_sidecar_victim.sqlite-wal");

    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);
    {
        let writer = SqliteLedger::open_existing(&active_db).unwrap();
        assert_eq!(active_writer_count(), 1);
        writer
            .connection()
            .unwrap()
            .execute_batch("BEGIN IMMEDIATE;")
            .unwrap();

        symlink(&active_db, &victim_journal).unwrap();
        let sym_j_err = SqliteLedger::open_read_only(&victim_db).unwrap_err();
        assert!(
            matches!(&sym_j_err, LedgerError::Integrity(msg) if msg.contains("symlink")),
            "expected symlink journal Integrity error, got: {sym_j_err:?}"
        );
        assert_cross_process_exclusive_lock(&active_db, true);
        fs::remove_file(&victim_journal).unwrap();

        symlink(&active_db, &victim_wal).unwrap();
        let sym_w_err = SqliteLedger::open_read_only(&victim_db).unwrap_err();
        assert!(
            matches!(&sym_w_err, LedgerError::Integrity(msg) if msg.contains("symlink")),
            "expected symlink WAL Integrity error, got: {sym_w_err:?}"
        );
        assert_cross_process_exclusive_lock(&active_db, true);
        fs::remove_file(&victim_wal).unwrap();

        fs::hard_link(&active_db, &victim_journal).unwrap();
        let hl_err = SqliteLedger::open_read_only(&victim_db).unwrap_err();
        assert!(
            matches!(hl_err, LedgerError::Integrity(_)),
            "expected hard-linked journal Integrity error, got: {hl_err:?}"
        );
        assert_cross_process_exclusive_lock(&active_db, true);
        fs::remove_file(&victim_journal).unwrap();

        writer
            .connection()
            .unwrap()
            .execute_batch("ROLLBACK;")
            .unwrap();
    }
    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);
    assert_cross_process_exclusive_lock(&active_db, false);
}

#[cfg(unix)]
#[test]
fn tracked_open_existing_conn_preserves_lock_across_journal_sidecars() {
    let dir = TempDir::new().unwrap();
    let active_db = dir.path().join("tracked_sidecar_active.sqlite");
    let victim_db = dir.path().join("tracked_sidecar_victim.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();
    for path in [&active_db, &victim_db] {
        let mut init = SqliteLedger::open(path).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }
    run_isolated_child_test(
        "sqlite::tests::tracked_open_existing_sidecar_child_helper",
        "HANDFEST_TRACKED_SIDECAR_DIR",
        dir.path(),
    );
}

#[cfg(unix)]
#[test]
fn repeated_audits_dedup_child_helper() {
    let Ok(dir_str) = std::env::var("HANDFEST_REPEATED_AUDIT_DEDUP_DIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir_str);
    let db_a = dir.join("dedup_a.sqlite");
    let db_b = dir.join("dedup_b.sqlite");

    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);
    {
        let _writer_a = SqliteLedger::open_existing(&db_a).unwrap();
        assert_eq!(active_writer_count(), 1);
        for i in 0..70 {
            let ro_b = SqliteLedger::open_read_only(&db_b)
                .unwrap_or_else(|err| panic!("audit #{i} on db_b failed: {err:?}"));
            assert_eq!(ro_b.verify_integrity().unwrap(), 1);
            assert_eq!(
                deferred_fd_count(),
                1,
                "repeated audits on db_b must deduplicate to 1 deferred fd (iteration {i})"
            );
        }
        assert_eq!(deferred_fd_count(), 1);
    }
    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);
}

#[cfg(unix)]
#[test]
fn repeated_audits_on_ledger_b_while_writer_a_open_deduplicate_deferred_fd() {
    let dir = TempDir::new().unwrap();
    let (chain, req, facts, now) = sample_chain_and_req();
    for name in ["dedup_a.sqlite", "dedup_b.sqlite"] {
        let mut init = SqliteLedger::open(dir.path().join(name)).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }
    run_isolated_child_test(
        "sqlite::tests::repeated_audits_dedup_child_helper",
        "HANDFEST_REPEATED_AUDIT_DEDUP_DIR",
        dir.path(),
    );
}

#[cfg(unix)]
#[test]
fn duplicate_deferred_fd_preserves_writer_lock_child_helper() {
    use std::os::unix::fs::MetadataExt;

    let Ok(dir_str) = std::env::var("HANDFEST_DUP_DEFERRED_FD_DIR") else {
        return;
    };
    let db_path = std::path::PathBuf::from(dir_str).join("dup_deferred.sqlite");

    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);
    {
        let writer = SqliteLedger::open_existing(&db_path).unwrap();
        assert_eq!(active_writer_count(), 1);
        writer
            .connection()
            .unwrap()
            .execute_batch("BEGIN IMMEDIATE;")
            .unwrap();

        let meta = fs::metadata(&db_path).unwrap();
        let key = (meta.dev(), meta.ino());

        let first = fs::File::open(&db_path).unwrap();
        defer_fd_for_test(key, first);
        assert_eq!(deferred_fd_count(), 1);

        // Deferring a second File on the same occupied (dev, ino) MUST push it onto Vec<File>
        // rather than dropping it (dropping would close() and release writer's POSIX lock).
        let second = fs::File::open(&db_path).unwrap();
        defer_fd_for_test(key, second);
        assert_cross_process_exclusive_lock(&db_path, true);
        assert_eq!(deferred_fd_count(), 2);
        writer
            .connection()
            .unwrap()
            .execute_batch("ROLLBACK;")
            .unwrap();
    }
    assert_eq!(active_writer_count(), 0);
    assert_eq!(deferred_fd_count(), 0);
    assert_cross_process_exclusive_lock(&db_path, false);
}

#[cfg(unix)]
#[test]
fn duplicate_deferred_fd_on_same_inode_preserves_writer_lock() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("dup_deferred.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();
    {
        let mut init = SqliteLedger::open(&db_path).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }
    run_isolated_child_test(
        "sqlite::tests::duplicate_deferred_fd_preserves_writer_lock_child_helper",
        "HANDFEST_DUP_DEFERRED_FD_DIR",
        dir.path(),
    );
}

#[test]
fn open_existing_classifies_directory_cannot_open_as_storage_and_missing_as_not_found() {
    let dir = TempDir::new().unwrap();
    let missing_path = dir.path().join("does_not_exist.sqlite");

    // End-to-end SqliteLedger::open_existing: directory -> Storage, missing -> NotFound.
    let dir_err = SqliteLedger::open_existing(dir.path()).unwrap_err();
    assert!(
        matches!(dir_err, LedgerError::Storage(_)),
        "existing directory must map to LedgerError::Storage, got: {dir_err:?}"
    );
    let missing_err = SqliteLedger::open_existing(&missing_path).unwrap_err();
    assert!(
        matches!(missing_err, LedgerError::NotFound(_)),
        "missing file must map to LedgerError::NotFound, got: {missing_err:?}"
    );

    // Direct branch-binding tests for map_open_existing_error:
    let cantopen_err = || {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::CannotOpen,
                extended_code: rusqlite::ffi::SQLITE_CANTOPEN,
            },
            None,
        )
    };

    // 1. extended_code == rusqlite::ffi::SQLITE_CANTOPEN_ISDIR -> Storage even if path is missing.
    let isdir_code_err = map_open_existing_error(
        &missing_path,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::CannotOpen,
                extended_code: rusqlite::ffi::SQLITE_CANTOPEN_ISDIR,
            },
            None,
        ),
    );
    assert!(
        matches!(isdir_code_err, LedgerError::Storage(_)),
        "rusqlite::ffi::SQLITE_CANTOPEN_ISDIR must map to Storage, got: {isdir_code_err:?}"
    );

    // 2. Generic CannotOpen on an existing directory -> Storage (metadata is Ok).
    let dir_fallback_err = map_open_existing_error(dir.path(), cantopen_err());
    assert!(
        matches!(dir_fallback_err, LedgerError::Storage(_)),
        "generic CannotOpen on existing directory must map to Storage, got: {dir_fallback_err:?}"
    );

    // 3. Generic CannotOpen on an existing regular file -> Storage (metadata is Ok).
    let existing_file = dir.path().join("existing.sqlite");
    fs::write(&existing_file, b"placeholder").unwrap();
    let existing_file_err = map_open_existing_error(&existing_file, cantopen_err());
    assert!(
        matches!(existing_file_err, LedgerError::Storage(_)),
        "generic CannotOpen on existing file must map to Storage, got: {existing_file_err:?}"
    );

    // 4. Generic CannotOpen when path traverses a regular file (NotADirectory) -> Storage.
    let not_a_dir_child = existing_file.join("nested.sqlite");
    let not_a_dir_err = map_open_existing_error(&not_a_dir_child, cantopen_err());
    assert!(
        matches!(not_a_dir_err, LedgerError::Storage(_)),
        "generic CannotOpen on NotADirectory path must map to Storage, got: {not_a_dir_err:?}"
    );

    // 5. Generic CannotOpen on genuinely missing path (ErrorKind::NotFound) -> NotFound.
    let generic_missing_err = map_open_existing_error(&missing_path, cantopen_err());
    assert!(
        matches!(generic_missing_err, LedgerError::NotFound(_)),
        "generic CannotOpen on missing path must map to NotFound, got: {generic_missing_err:?}"
    );

    // 6. Non-CannotOpen SQLite error passes through as Storage.
    let other_err = map_open_existing_error(
        &missing_path,
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error {
                code: rusqlite::ErrorCode::DatabaseBusy,
                extended_code: rusqlite::ffi::SQLITE_BUSY,
            },
            None,
        ),
    );
    assert!(
        matches!(other_err, LedgerError::Storage(_)),
        "non-CannotOpen error must map to Storage, got: {other_err:?}"
    );
}

#[cfg(unix)]
#[test]
fn open_existing_maps_symlink_cycle_and_0000_ledger_to_storage_not_not_found() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct RestoreMode(std::path::PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
        }
    }

    let dir = TempDir::new().unwrap();

    // 1. 2-symlink cycle (ELOOP): metadata fails with non-NotFound error -> LedgerError::Storage.
    let loop_a = dir.path().join("cycle_a.sqlite");
    let loop_b = dir.path().join("cycle_b.sqlite");
    symlink(&loop_b, &loop_a).unwrap();
    symlink(&loop_a, &loop_b).unwrap();
    let cycle_err = SqliteLedger::open_existing(&loop_a).unwrap_err();
    assert!(
        matches!(cycle_err, LedgerError::Storage(_)),
        "2-symlink cycle must map to LedgerError::Storage, got: {cycle_err:?}"
    );

    // 2. Existing 0o000 ledger file: metadata succeeds (Ok), open fails -> LedgerError::Storage.
    let db_path = dir.path().join("mode_0000.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();
    {
        let mut init = SqliteLedger::open(&db_path).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }
    let _restore = RestoreMode(db_path.clone());
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&db_path).is_ok() || fs::OpenOptions::new().write(true).open(&db_path).is_ok()
    {
        return;
    }

    let mode000_err = SqliteLedger::open_existing(&db_path).unwrap_err();
    assert!(
        matches!(mode000_err, LedgerError::Storage(_)),
        "existing 0o000 ledger must map to LedgerError::Storage, got: {mode000_err:?}"
    );
}

#[cfg(unix)]
#[test]
fn open_existing_maps_permission_denied_parent_dir_to_storage_not_not_found() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreDirMode(std::path::PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }

    let dir = TempDir::new().unwrap();
    let restricted_dir = dir.path().join("restricted_dir");
    fs::create_dir(&restricted_dir).unwrap();
    let db_path = restricted_dir.join("ledger.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();
    {
        let mut init = SqliteLedger::open(&db_path).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }

    let _restore = RestoreDirMode(restricted_dir.clone());
    fs::set_permissions(&restricted_dir, fs::Permissions::from_mode(0o000)).unwrap();
    match fs::metadata(&db_path) {
        // Root / CAP_DAC_OVERRIDE bypasses 0o000 directory permissions.
        Ok(_) => return,
        Err(err) => assert_eq!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied,
            "expected PermissionDenied probing ledger inside 0o000 parent dir, got: {err:?}"
        ),
    }

    let err = SqliteLedger::open_existing(&db_path).unwrap_err();
    assert!(
        matches!(err, LedgerError::Storage(_)),
        "ledger inside 0o000 parent dir must map to LedgerError::Storage, got: {err:?}"
    );
}

/// The v2 receipts of a listing.
fn recorded(listed: &[RecordedDecision]) -> Vec<&ReceiptV2> {
    listed
        .iter()
        .map(|decision| decision.receipt().as_v2().expect("a v2 record"))
        .collect()
}

#[test]
fn list_receipts_returns_ordered_verified_receipts_and_fails_closed_on_tamper() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("list_receipts.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();

    let (v1, r1, v2, r2) = {
        let mut ledger = SqliteLedger::open(&db_path).unwrap();
        let (v1, r1) = ledger
            .evaluate_and_record(&chain, &req, &facts, now)
            .unwrap();
        let (v2, r2) = ledger
            .evaluate_and_record(&chain, &req, &facts, now + 10)
            .unwrap();
        let listed = ledger.list_receipts().unwrap();
        assert_eq!(recorded(&listed), [&r1, &r2]);
        (v1, r1, v2, r2)
    };
    assert_eq!(v1, Verdict::Permit);
    assert_eq!(v2, Verdict::Permit);

    let reopened = SqliteLedger::open_existing(&db_path).unwrap();
    let listed = reopened.list_receipts().unwrap();
    assert_eq!(listed.len(), 2);
    assert_eq!(recorded(&listed), [&r1, &r2]);
    assert!(listed.iter().all(|decision| decision.reason().is_none()));
    drop(reopened);

    // Tampering with receipts fails closed inside list_receipts().
    let raw = Connection::open(&db_path).unwrap();
    raw.execute(
        "UPDATE receipts_v2 SET detail = 'tampered' WHERE seq = 1",
        [],
    )
    .unwrap();
    drop(raw);

    let tampered = SqliteLedger::open_existing(&db_path).unwrap();
    assert!(matches!(
        tampered.list_receipts(),
        Err(LedgerError::Integrity(_))
    ));
}

/// Bounds every wait below, so that a fault fails the test instead of hanging it.
const CONTENTION_LIMIT: Duration = Duration::from_secs(5);

/// How a busy worker tells the writer that it is blocked and learns that the writer committed.
struct Contention {
    channels: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    deadline: Instant,
}

thread_local! {
    /// SQLite's busy handler is a plain function, so the worker's channels live beside it.
    static CONTENTION: RefCell<Option<Contention>> = const { RefCell::new(None) };
}

/// Busy handler of the worker's connection alone. Its first call is the proof that the worker is
/// waiting for the writer's lock.
fn wait_for_the_writer(_calls: i32) -> bool {
    CONTENTION.with_borrow_mut(|slot| {
        let contention = slot.as_mut().expect("set before the worker's transaction");
        if let Some((blocked, committed)) = contention.channels.take() {
            contention.deadline = Instant::now() + CONTENTION_LIMIT;
            return blocked.send(()).is_ok() && committed.recv_timeout(CONTENTION_LIMIT).is_ok();
        }
        std::thread::sleep(Duration::from_millis(1));
        Instant::now() < contention.deadline
    })
}

/// Everything the authenticator is given for one row: six fields, the statement and the signature.
type GivenRow = (String, String, String, String, i64, i64, String, String);

fn given_row(fields: RawEnvelopeFields<'_>, signature_hex: &str) -> GivenRow {
    (
        fields.anchor_id.to_string(),
        fields.assurance.to_string(),
        fields.actor_kind.to_string(),
        fields.signer_key.to_string(),
        fields.valid_from,
        fields.valid_until,
        fields.canonical_words.to_string(),
        signature_hex.to_string(),
    )
}

/// The stand-in, recording what it is given.
struct RecordingStandIn(mpsc::Sender<GivenRow>);

impl RevocationAuthenticator for RecordingStandIn {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        self.0.send(given_row(fields, signature_hex)).unwrap();
        UnverifiedStandIn.authenticate_revocation(fields, signature_hex)
    }
}

struct Race<T> {
    result: T,
    committed: VerifiedRevocation,
    stored: Vec<StoredRevocation>,
    decisions: Vec<RecordedDecision>,
    given: Vec<GivenRow>,
}

impl<T> Race<T> {
    fn assert_worker_was_given_exactly_the_committed_row(&self) {
        let [stored] = &self.stored[..] else {
            panic!("expected one stored revocation, got {:?}", self.stored);
        };
        assert_eq!(stored.verified, self.committed);
        assert_eq!(stored.signature_hex, "aa".repeat(64));
        assert_eq!(self.given, [stored.with_envelope_fields(given_row)]);
    }
}

/// Runs `operation` on its own thread while this one holds a write transaction of the given kind
/// that revokes the sample mandate, and commits only once the worker is observed to be blocked.
fn race_a_revocation_commit<T: Send + 'static>(
    writer: TransactionBehavior,
    operation: impl FnOnce(&mut SqliteLedger<RecordingStandIn>) -> Result<T, LedgerError>
        + Send
        + 'static,
) -> Race<T> {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("atomic_denial_rev.sqlite");
    let (chain, _req, _facts, now) = sample_chain_and_req();
    let (given_tx, given_rx) = mpsc::channel();

    // Initialize the database and open the worker's ledger before acquiring the write lock.
    let mut worker_ledger = SqliteLedger::open(&db_path)
        .unwrap()
        .with_revocation_authenticator(RecordingStandIn(given_tx));
    let (conn, _) = worker_ledger.connection_mut().unwrap();
    conn.busy_handler(Some(wait_for_the_writer)).unwrap();

    let rev = VerifiedRevocation::legacy(
        RevocationAst::new(
            chain[0].ast.from().clone(),
            RevocationTarget::Mandate(chain[0].ast.mandate_id()),
            now,
            Some("concurrent kill".to_string()),
        )
        .unwrap(),
        VerifiedAnchorProof {
            anchor_id: "test-anchor".to_string(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: chain[0].ast.from().key().clone(),
            actor_kind: chain[0].ast.from().kind(),
            valid_from: now - 60,
            valid_until: now + 3600,
        },
    );

    let mut raw = Connection::open(&db_path).unwrap();
    let tx = raw.transaction_with_behavior(writer).unwrap();

    let (blocked_tx, blocked_rx) = mpsc::channel();
    let (committed_tx, committed_rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        CONTENTION.set(Some(Contention {
            channels: Some((blocked_tx, committed_rx)),
            deadline: Instant::now(),
        }));
        let result = operation(&mut worker_ledger);
        // The writer reports a missing result, so a closed channel needs no second report here.
        let _ = result_tx.send(result);
    });

    let blocked = blocked_rx.recv_timeout(CONTENTION_LIMIT);
    assert!(
        blocked.is_ok(),
        "the worker must wait for the writer's lock: {blocked:?}; its own error: {:?}",
        result_rx.recv_timeout(CONTENTION_LIMIT).map(Result::err)
    );
    record_revocation_tx(&tx, &rev, &"aa".repeat(64)).unwrap();
    tx.commit().unwrap();
    committed_tx.send(()).unwrap();

    let result = result_rx.recv_timeout(CONTENTION_LIMIT);
    let result = result.expect("the worker must finish once the lock is free");
    worker.join().unwrap();
    let stored = SqliteLedger::open_read_only(&db_path).unwrap();
    Race {
        result: result.unwrap(),
        committed: rev,
        stored: stored.list_stored_revocations().unwrap(),
        decisions: stored.list_receipts().unwrap(),
        given: given_rx.try_iter().collect(),
    }
}

#[test]
fn record_denial_with_revocations_is_atomic_against_concurrent_revocation_commit() {
    let race = race_a_revocation_commit(TransactionBehavior::Immediate, |ledger| {
        let (chain, req, _facts, now) = sample_chain_and_req();
        ledger.record_denial_with_revocations(
            &chain,
            &req.actor_key,
            &req,
            &RevocationSnapshot::new(),
            now,
            "fallback mapping error".to_string(),
        )
    });
    let (reason, receipt) = &race.result;
    let rev_id = race.committed.ast.revocation_id();
    assert!(
        reason.contains(&rev_id.to_string()),
        "atomic BEGIN IMMEDIATE denial must observe concurrent revocation commit, got '{reason}'"
    );
    assert_eq!(ReceiptV2::decode(&receipt.encode()).unwrap(), *receipt);
    race.assert_worker_was_given_exactly_the_committed_row();
}

#[test]
fn decision_uses_exactly_the_revocation_committed_while_it_waited() {
    let race = race_a_revocation_commit(TransactionBehavior::Immediate, |ledger| {
        let (chain, req, facts, now) = sample_chain_and_req();
        ledger.evaluate_and_record(&chain, &req, &facts, now)
    });
    let (verdict, receipt) = &race.result;
    let (chain, ..) = sample_chain_and_req();
    let reason = format!(
        "hop 0: mandate {} revoked by {}",
        chain[0].ast.mandate_id(),
        race.committed.ast.revocation_id()
    );
    crate::test_common::assert_recorded(receipt, verdict);
    let [decision] = &race.decisions[..] else {
        panic!("expected one decision, got {:?}", race.decisions);
    };
    assert_eq!(decision.receipt().as_v2(), Some(receipt));
    crate::test_common::assert_denied(decision, &reason);
    assert_eq!(*verdict, Verdict::Deny { reason });
    race.assert_worker_was_given_exactly_the_committed_row();
}

#[test]
fn load_revocations_returns_exactly_the_revocation_committed_while_it_waited() {
    // A reader waits only for a writer that excludes readers too.
    let race = race_a_revocation_commit(TransactionBehavior::Exclusive, |ledger| {
        ledger.load_revocations()
    });
    let loaded: Vec<_> = race.result.iter().collect();
    let id = race.committed.ast.revocation_id();
    assert_eq!(loaded, [(&id, &race.committed)]);
    race.assert_worker_was_given_exactly_the_committed_row();
}

#[test]
fn record_denial_with_revocations_rejects_dropped_view_before_inserting_row() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("schema_tamper_denial.sqlite");
    let (chain, req, _facts, now) = sample_chain_and_req();

    let mut ledger = SqliteLedger::open(&db_path).unwrap();

    // Tamper with schema by dropping the view that keeps earlier programs out.
    let raw = Connection::open(&db_path).unwrap();
    raw.execute("DROP VIEW receipts", []).unwrap();

    let changes_before = connection_total_changes(ledger.connection().unwrap());
    let err = ledger
        .record_denial_with_revocations(
            &chain,
            &req.actor_key,
            &req,
            &RevocationSnapshot::new(),
            now,
            "fallback mapping error".to_string(),
        )
        .expect_err("dropped view must fail closed with LedgerError::Integrity");
    assert!(
        matches!(err, LedgerError::Integrity(ref msg) if msg.contains("'receipts'")),
        "expected Integrity error citing the receipts view, got {err:?}"
    );
    assert_eq!(
        connection_total_changes(ledger.connection().unwrap()),
        changes_before,
        "record_denial_with_revocations must attempt zero DML before rejecting schema tamper"
    );

    let count: i64 = raw
        .query_row("SELECT COUNT(*) FROM receipts_v2", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        count, 0,
        "no denial receipt row may be inserted on schema tamper"
    );
}

const BEFORE_INSERT_ABORT_TRIGGERS_SQL: &str = concat!(
    "CREATE TRIGGER r_before_ins BEFORE INSERT ON receipts_v2 BEGIN SELECT RAISE(ABORT, 'dml_before_schema_check'); END; ",
    "CREATE TRIGGER q_before_ins BEFORE INSERT ON quota_calls BEGIN SELECT RAISE(ABORT, 'dml_before_schema_check'); END; ",
    "CREATE TRIGGER rev_before_ins BEFORE INSERT ON revocation_log BEGIN SELECT RAISE(ABORT, 'dml_before_schema_check'); END"
);

fn connection_total_changes(conn: &Connection) -> i64 {
    // SQLite's `total_changes()` counts DML row modifications on the connection and does NOT
    // reset on transaction rollback, so it catches writes executed before a pre-commit failure.
    conn.query_row("SELECT total_changes()", [], |row| row.get(0))
        .expect("SQLite total_changes() query must succeed")
}

fn assert_write_op_fails_closed_without_dml<T, F>(
    ledger: &mut SqliteLedger,
    expected_substr: &str,
    label: &str,
    write_op: F,
) where
    T: std::fmt::Debug,
    F: FnOnce(&mut SqliteLedger) -> Result<T, LedgerError>,
{
    let changes_before = connection_total_changes(ledger.connection().unwrap());
    let err = write_op(ledger).expect_err(&format!("{label} must fail closed on schema tamper"));
    assert!(
        matches!(err, LedgerError::Integrity(ref msg) if msg.contains(expected_substr)),
        "{label}: expected Integrity error citing '{expected_substr}', got {err:?}"
    );
    assert_eq!(
        connection_total_changes(ledger.connection().unwrap()),
        changes_before,
        "{label}: must attempt zero DML before reporting schema integrity error"
    );
}

fn assert_all_write_txs_fail_closed_before_dml(tamper_sql: &str, expected_substr: &str) {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("schema_tamper_writes.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();
    let chain_ids: Vec<MandateId> = chain.iter().map(|vm| vm.ast.mandate_id()).collect();
    let rev = sample_verified_revocation(&chain, now);

    let mut ledger = SqliteLedger::open(&db_path).unwrap();
    let raw = Connection::open(&db_path).unwrap();
    raw.execute_batch(tamper_sql).unwrap();

    assert_write_op_fails_closed_without_dml(
        &mut ledger,
        expected_substr,
        "evaluate_and_record_with_revocations",
        |l| {
            l.evaluate_and_record_with_revocations(
                &chain,
                &req,
                &facts,
                &RevocationSnapshot::new(),
                now,
            )
        },
    );
    assert_write_op_fails_closed_without_dml(
        &mut ledger,
        expected_substr,
        "record_revocation",
        |l| l.record_revocation(&rev, &"aa".repeat(64)),
    );
    assert_write_op_fails_closed_without_dml(&mut ledger, expected_substr, "record_denial", |l| {
        l.record_denial(chain_ids, &req, now, "pre-gate deny".to_string())
    });
    assert_write_op_fails_closed_without_dml(
        &mut ledger,
        expected_substr,
        "record_denial_with_revocations",
        |l| {
            l.record_denial_with_revocations(
                &chain,
                &req.actor_key,
                &req,
                &RevocationSnapshot::new(),
                now,
                "fallback mapping error".to_string(),
            )
        },
    );

    for table in ["receipts_v2", "quota_calls", "revocation_log"] {
        let count: i64 = raw
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            count, 0,
            "no rows may be written to {table} when schema is tampered"
        );
    }
}

#[test]
fn all_write_transactions_reject_rogue_trigger_and_dropped_view_before_dml() {
    assert_all_write_txs_fail_closed_before_dml(
        "CREATE TRIGGER q_ins AFTER INSERT ON quota_calls BEGIN UPDATE quota_calls SET calls = 0; END;",
        "q_ins",
    );
    assert_all_write_txs_fail_closed_before_dml("DROP VIEW receipts;", "'receipts'");
    assert_all_write_txs_fail_closed_before_dml(BEFORE_INSERT_ABORT_TRIGGERS_SQL, "r_before_ins");
}

struct BusyTamperState {
    raw: Connection,
    tamper_sql: String,
    fired: bool,
}

thread_local! {
    static BUSY_TAMPER: std::cell::RefCell<Option<BusyTamperState>> =
        const { std::cell::RefCell::new(None) };
}

struct BusyTamperGuard;

impl Drop for BusyTamperGuard {
    fn drop(&mut self) {
        BUSY_TAMPER.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

fn tamper_on_begin_immediate_busy(attempt: i32) -> bool {
    if attempt != 0 {
        return false;
    }
    BUSY_TAMPER.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let Some(state) = borrow.as_mut() else {
            return false;
        };
        if state.fired {
            return false;
        }
        state
            .raw
            .execute_batch(&format!("{}; COMMIT;", state.tamper_sql))
            .expect("busy handler must commit schema tamper");
        state.fired = true;
        true
    })
}

fn sample_verified_revocation(
    chain: &[VerifiedMandate],
    now: i64,
) -> handfest_core::gate::VerifiedRevocation {
    use handfest_core::gate::VerifiedRevocation;
    use handfest_core::revocation::{RevocationAst, RevocationTarget};

    let root_id = chain[0].ast.mandate_id();
    VerifiedRevocation::legacy(
        RevocationAst::new(
            chain[0].ast.from().clone(),
            RevocationTarget::Mandate(root_id),
            now,
            Some("tamper ordering test".to_string()),
        )
        .unwrap(),
        VerifiedAnchorProof {
            anchor_id: "test-anchor".to_string(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: chain[0].ast.from().key().clone(),
            actor_kind: chain[0].ast.from().kind(),
            valid_from: now - 60,
            valid_until: now + 3600,
        },
    )
}

fn assert_write_path_verifies_schema_inside_begin_immediate<T, F>(
    tamper_sql: &str,
    expected_substr: &str,
    label: &str,
    write_op: F,
) where
    T: std::fmt::Debug,
    F: FnOnce(&mut SqliteLedger) -> Result<T, LedgerError>,
{
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("schema_tamper_inside_tx.sqlite");

    let mut ledger = SqliteLedger::open(&db_path).unwrap();
    let raw = Connection::open(&db_path).unwrap();
    // Hold SQLite's RESERVED write lock while the schema is still clean. A pre-transaction
    // `verify_schema_integrity` only needs a SHARED lock and passes against the clean schema;
    // only `BEGIN IMMEDIATE` hits SQLITE_BUSY and invokes `tamper_on_begin_immediate_busy`,
    // which commits the schema tamper and releases the lock before `BEGIN IMMEDIATE` succeeds.
    raw.execute_batch("BEGIN IMMEDIATE;").unwrap();

    let _guard = BusyTamperGuard;
    BUSY_TAMPER.with(|slot| {
        *slot.borrow_mut() = Some(BusyTamperState {
            raw,
            tamper_sql: tamper_sql.to_string(),
            fired: false,
        });
    });
    ledger
        .connection_mut()
        .unwrap()
        .0
        .busy_handler(Some(tamper_on_begin_immediate_busy))
        .unwrap();

    let changes_before = connection_total_changes(ledger.connection().unwrap());
    let err = write_op(&mut ledger).expect_err(&format!(
        "{label} must reject schema tamper committed while waiting on BEGIN IMMEDIATE"
    ));
    let _ = ledger
        .connection_mut()
        .unwrap()
        .0
        .busy_handler(None::<fn(i32) -> bool>);
    assert!(
        matches!(err, LedgerError::Integrity(ref msg) if msg.contains(expected_substr)),
        "{label}: expected Integrity error citing '{expected_substr}', got {err:?}"
    );
    assert_eq!(
        connection_total_changes(ledger.connection().unwrap()),
        changes_before,
        "{label}: must attempt zero DML before reporting schema integrity error"
    );

    let state = BUSY_TAMPER
        .with(|slot| slot.borrow_mut().take())
        .expect("busy tamper state must still be present");
    assert!(
        state.fired,
        "{label}: busy handler must have fired during BEGIN IMMEDIATE"
    );

    for table in ["receipts_v2", "quota_calls", "revocation_log"] {
        let count: i64 = state
            .raw
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            count, 0,
            "{label}: no rows may be written to {table} when schema is tampered"
        );
    }
}

fn assert_all_write_paths_verify_schema_inside_begin_immediate(
    tamper_sql: &str,
    expected_substr: &str,
) {
    let (chain, req, facts, now) = sample_chain_and_req();
    let chain_ids: Vec<MandateId> = chain.iter().map(|vm| vm.ast.mandate_id()).collect();
    let rev = sample_verified_revocation(&chain, now);

    assert_write_path_verifies_schema_inside_begin_immediate(
        tamper_sql,
        expected_substr,
        "evaluate_and_record_with_revocations",
        |ledger| {
            ledger.evaluate_and_record_with_revocations(
                &chain,
                &req,
                &facts,
                &RevocationSnapshot::new(),
                now,
            )
        },
    );

    assert_write_path_verifies_schema_inside_begin_immediate(
        tamper_sql,
        expected_substr,
        "record_revocation",
        |ledger| ledger.record_revocation(&rev, &"aa".repeat(64)),
    );

    assert_write_path_verifies_schema_inside_begin_immediate(
        tamper_sql,
        expected_substr,
        "record_denial",
        |ledger| ledger.record_denial(chain_ids, &req, now, "pre-gate deny".to_string()),
    );

    assert_write_path_verifies_schema_inside_begin_immediate(
        tamper_sql,
        expected_substr,
        "record_denial_with_revocations",
        |ledger| {
            ledger.record_denial_with_revocations(
                &chain,
                &req.actor_key,
                &req,
                &RevocationSnapshot::new(),
                now,
                "fallback mapping error".to_string(),
            )
        },
    );
}

#[test]
fn all_write_transactions_verify_schema_integrity_inside_begin_immediate() {
    assert_all_write_paths_verify_schema_inside_begin_immediate(
        "CREATE TRIGGER q_ins AFTER INSERT ON quota_calls BEGIN UPDATE quota_calls SET calls = 0; END",
        "q_ins",
    );
    assert_all_write_paths_verify_schema_inside_begin_immediate("DROP VIEW receipts", "'receipts'");
    assert_all_write_paths_verify_schema_inside_begin_immediate(
        BEFORE_INSERT_ABORT_TRIGGERS_SQL,
        "r_before_ins",
    );
}

#[test]
fn schema_verification_precedes_receipt_read_on_non_empty_ledger() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("schema_before_receipt.sqlite");
    let (chain, req, facts, now) = sample_chain_and_req();

    let mut ledger = SqliteLedger::open(&db_path).unwrap();
    let (verdict, _) = ledger
        .evaluate_and_record_with_revocations(&chain, &req, &facts, &RevocationSnapshot::new(), now)
        .unwrap();
    assert_eq!(verdict, Verdict::Permit);

    let raw = Connection::open(&db_path).unwrap();
    raw.execute_batch(
        "UPDATE receipts_v2 SET entry_hash = 'not-a-valid-sha256';
         DROP VIEW receipts;",
    )
    .unwrap();

    let err = ledger
        .evaluate_and_record_with_revocations(
            &chain,
            &req,
            &facts,
            &RevocationSnapshot::new(),
            now + 1,
        )
        .unwrap_err();
    match err {
        LedgerError::Integrity(msg) => assert!(
            msg.contains("'receipts'"),
            "schema verification must report the missing view before reading malformed receipt hash, got: {msg}"
        ),
        other => panic!("expected LedgerError::Integrity, got: {other:?}"),
    }
}

/// A commit that fails gives up its lock, so the pending checkpoint is settled under a new
/// exclusive one, from which the row is known to be absent.
#[test]
fn failed_commit_settles_guard_while_exclusive_lock_is_held_and_rolls_back() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("commit_fail.sqlite");
    let (chain, request, facts, now) = sample_chain_and_req();
    let mut ledger = SqliteLedger::open(&db_path).unwrap();
    let probe = || {
        let probe = Connection::open(&db_path).unwrap();
        probe.busy_timeout(Duration::ZERO).unwrap();
        probe.query_row("SELECT COUNT(*) FROM receipts_v2", [], |row| {
            row.get::<_, i64>(0)
        })
    };
    let eval = AtomicEvalRequest {
        chain: &chain,
        request: &request,
        facts: &facts,
        extra_revocations: &RevocationSnapshot::new(),
        now,
    };
    let mut settled = None;
    faults::fail_at(&[Step::Commit]);
    let refused = ledger.evaluate_and_record_atomic(
        eval,
        |_| Ok(()),
        |(), _, _, _, _| Ok(Some("guard")),
        |guard, outcome| {
            settled = Some((guard, outcome, probe().is_err()));
            Ok(())
        },
    );
    faults::clear();
    assert!(
        matches!(refused, Err(LedgerError::Storage(ref text)) if text == "injected at Commit"),
        "{refused:?}"
    );
    assert_eq!(settled, Some(("guard", CommitOutcome::Absent, true)));
    assert_eq!(probe().unwrap(), 0, "failed COMMIT must roll back its row");
}

#[cfg(unix)]
#[test]
fn open_read_only_maps_permission_denied_parent_dir_and_file_to_storage() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreMode(std::path::PathBuf, u32);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
        }
    }

    let dir = TempDir::new().unwrap();
    let (chain, req, facts, now) = sample_chain_and_req();

    // 1. Ledger inside a 0o000 parent dir: fs::canonicalize returns PermissionDenied -> Storage.
    let restricted_dir = dir.path().join("ro_restricted_dir");
    fs::create_dir(&restricted_dir).unwrap();
    let dir_db = restricted_dir.join("ledger.sqlite");
    {
        let mut init = SqliteLedger::open(&dir_db).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }
    let _restore_dir = RestoreMode(restricted_dir.clone(), 0o700);
    fs::set_permissions(&restricted_dir, fs::Permissions::from_mode(0o000)).unwrap();
    match fs::canonicalize(&dir_db) {
        Ok(_) => return, // Root / CAP_DAC_OVERRIDE bypasses 0o000 permissions.
        Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied),
    }
    let dir_err = SqliteLedger::open_read_only(&dir_db).unwrap_err();
    assert!(
        matches!(dir_err, LedgerError::Storage(_)),
        "open_read_only inside 0o000 parent dir must map to Storage, got: {dir_err:?}"
    );
    drop(_restore_dir);

    // 2. Unreadable 0o000 ledger file: canonicalize succeeds, header open returns PermissionDenied -> Storage.
    let mode000_db = dir.path().join("ro_mode_0000.sqlite");
    {
        let mut init = SqliteLedger::open(&mode000_db).unwrap();
        init.evaluate_and_record(&chain, &req, &facts, now).unwrap();
    }
    let _restore_file = RestoreMode(mode000_db.clone(), 0o600);
    fs::set_permissions(&mode000_db, fs::Permissions::from_mode(0o000)).unwrap();
    if fs::File::open(&mode000_db).is_ok() {
        return;
    }
    let file_err = SqliteLedger::open_read_only(&mode000_db).unwrap_err();
    assert!(
        matches!(file_err, LedgerError::Storage(_)),
        "open_read_only on 0o000 file must map to Storage, got: {file_err:?}"
    );
}

/// A storage fault while counting existing revocations is reported as that fault and writes
/// nothing. The damaged index page lies off the path of the preceding duplicate lookup.
#[test]
fn hf107_revocation_count_fault_refuses_insert() {
    use handfest_core::revocation::RevocationAst;

    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("count_fault.sqlite");
    let (chain, _, _, now) = sample_chain_and_req();
    let signature = "aa".repeat(64);
    let sample = sample_verified_revocation(&chain, now);
    let at = |effective| {
        let (by, target) = (sample.ast.by().clone(), sample.ast.target().clone());
        let ast = RevocationAst::new(by, target, effective, None).unwrap();
        handfest_core::gate::VerifiedRevocation::legacy(ast, sample.proof.clone())
    };
    drop(SqliteLedger::open(&db_path).unwrap());
    let mut raw = Connection::open(&db_path).unwrap();
    let tx = raw.transaction().unwrap();
    for offset in 0..200 {
        record_revocation_tx(&tx, &at(now + offset), &signature).unwrap();
    }
    tx.commit().unwrap();
    let query = |sql: &str| raw.query_row(sql, [], |row| row.get::<_, i64>(0)).unwrap();
    let page_size = usize::try_from(query("PRAGMA page_size")).unwrap();
    let root = usize::try_from(query(
        "SELECT rootpage FROM sqlite_master WHERE name = 'sqlite_autoindex_revocation_log_2'",
    ))
    .unwrap();
    drop(raw);

    // The interior root page (type 2) names its highest-keyed child at byte 8; blank that child.
    let mut bytes = fs::read(&db_path).unwrap();
    let start = (root - 1) * page_size;
    assert_eq!(bytes[start], 2, "index must span several pages");
    let child = u32::from_be_bytes(bytes[start + 8..start + 12].try_into().unwrap());
    let child_start = (usize::try_from(child).unwrap() - 1) * page_size;
    bytes[child_start..child_start + page_size].fill(0);
    fs::write(&db_path, &bytes).unwrap();

    let lowest = (200..400)
        .map(|offset| at(now + offset))
        .min_by_key(|rev| rev.ast.revocation_id().to_string())
        .unwrap();
    let mut raw = Connection::open(&db_path).unwrap();
    let tx = raw.transaction().unwrap();
    let refused = record_revocation_tx(&tx, &lowest, &signature);
    assert!(
        matches!(refused, Err(LedgerError::Integrity(ref text)) if text == "database disk image is malformed"),
        "{refused:?}"
    );
    let last: i64 = tx
        .query_row("SELECT MAX(seq) FROM revocation_log", [], |row| row.get(0))
        .unwrap();
    assert_eq!(last, 200);
}

#[test]
fn a_new_wait_for_the_lock_has_its_whole_time() {
    let first = Instant::now();
    // The span between two attempts is judged here, because load can hide a longer one from a test
    // in real time.
    let is_short = |span| assert_eq!(span, Duration::from_millis(1));
    let keeps_on = |attempts, after| keeps_waiting(attempts, first + after, is_short);
    let nearly = LOCK_WAIT - Duration::from_nanos(1);
    assert!(keeps_on(0, Duration::ZERO));
    assert!(keeps_on(1, nearly));
    assert!(!keeps_on(2, LOCK_WAIT));
    // SQLite counts from zero again for its next wait, which owes nothing to the one before.
    assert!(keeps_on(0, LOCK_WAIT));
    assert!(keeps_on(1, LOCK_WAIT + nearly));
    assert!(!keeps_on(2, LOCK_WAIT * 2));
}
