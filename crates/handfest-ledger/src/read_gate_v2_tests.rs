//! The read gate and the lock wait on v2 ledgers: beside a witnessed write, an upgrade, a repair and
//! a commit that failed, and with a journal left by each.

use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::rc::Rc;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::{Connection, TransactionBehavior};

use super::tests::linux::proven;
use super::WRITER_WAIT;
use crate::lock_probe_test_util::{assert_cross_process_lock, LockProbeMode};
use crate::log_files::faults::{self, Step};
use crate::preflight::{active_handle_count, active_writer_count, open_read_only_guarded};
use crate::repair::RepairStatus;
use crate::test_common::{
    copy_fixture, fault_child_environment, passed_in_own_process, permit, raw, revoke,
    run_fault_child, Site, UnverifiedStandIn,
};
use crate::{
    audit_snapshot_with_checkpoint_path, LedgerError, LedgerFormat, RecordedDecision, SqliteLedger,
    TransitionRequest, UnpublishedState, WitnessPolicy,
};

/// Long enough to tell a reader that waits from one that does not.
const HOLD: Duration = Duration::from_millis(400);
/// The revocations of the v1 fixture, which holds no receipt.
const V1_RECORDS: usize = 2;

/// The format and the number of receipts and revocations.
type Reading = Result<(LedgerFormat, usize), LedgerError>;

fn read(reader: &SqliteLedger<UnverifiedStandIn>) -> Reading {
    let snapshot = reader.audit_full_snapshot(None, false)?;
    let records = snapshot.verified_receipts + snapshot.stored_revocations.len();
    Ok((snapshot.coverage.format, records))
}

fn open_reader(ledger: &Path) -> Result<SqliteLedger<UnverifiedStandIn>, LedgerError> {
    SqliteLedger::open_read_only(ledger)
        .map(|reader| reader.with_revocation_authenticator(UnverifiedStandIn))
}

/// A new open and an open reader, each on a thread of its own.
struct Readers(Vec<JoinHandle<(Reading, Duration)>>);

impl Readers {
    fn start(ledger: &Path, open: Option<SqliteLedger<UnverifiedStandIn>>) -> Self {
        let ledger = ledger.to_path_buf();
        let timed = |read: Box<dyn FnOnce() -> Reading + Send>| {
            let (starting, has_started) = mpsc::channel();
            let reader = std::thread::spawn(move || {
                let started = Instant::now();
                starting.send(()).unwrap();
                (read(), started.elapsed())
            });
            // A hold that begins after this lies within the reader's own time.
            has_started.recv().unwrap();
            reader
        };
        let mut readers = vec![timed(Box::new(move || read(&open_reader(&ledger)?)))];
        if let Some(open) = open {
            readers.push(timed(Box::new(move || read(&open))));
        }
        Self(readers)
    }

    fn assert_waiting(&self) {
        std::thread::sleep(HOLD);
        for reader in &self.0 {
            assert!(!reader.is_finished(), "the reader must wait");
        }
    }

    fn results(self) -> Vec<(Reading, Duration)> {
        let results = self.0.into_iter().map(|reader| reader.join().unwrap());
        results.collect()
    }

    #[track_caller]
    fn assert_all_read(self, expected: (LedgerFormat, usize)) {
        for (reading, waited) in self.results() {
            assert_eq!(reading.unwrap(), expected);
            assert!(waited >= HOLD && waited < WRITER_WAIT, "{waited:?}");
        }
    }

    #[track_caller]
    fn assert_all_busy(self) {
        for (reading, waited) in self.results() {
            assert!(
                matches!(&reading, Err(LedgerError::Storage(text)) if text.starts_with("ledger busy:")),
                "{reading:?}"
            );
            assert_bound(waited);
        }
    }
}

#[track_caller]
fn assert_bound(waited: Duration) {
    assert!(
        waited >= WRITER_WAIT && waited < WRITER_WAIT + Duration::from_secs(1),
        "expected the 5 s bound, waited {waited:?}"
    );
}

#[track_caller]
fn assert_requires_recovery<T: std::fmt::Debug>(result: Result<T, LedgerError>) {
    assert!(
        matches!(&result, Err(LedgerError::Integrity(text))
            if text.contains("requires recovery before read-only audit")),
        "{result:?}"
    );
}

#[track_caller]
fn assert_locked<T: std::fmt::Debug>(result: Result<T, LedgerError>) {
    assert!(
        matches!(&result, Err(LedgerError::Storage(text)) if text.contains("database is locked")),
        "{result:?}"
    );
}

/// Starts `readers` when this thread passes `step`, requires that they wait there and hands them
/// back once the operation has gone on.
fn readers_at(
    step: Step,
    ledger: &Path,
    open: Option<SqliteLedger<UnverifiedStandIn>>,
) -> Rc<Cell<Option<Readers>>> {
    let slot = Rc::new(Cell::new(None));
    let (ledger, filled) = (ledger.to_path_buf(), Rc::clone(&slot));
    faults::visit_at(step, move || {
        let readers = Readers::start(&ledger, open);
        readers.assert_waiting();
        filled.set(Some(readers));
    });
    slot
}

/// Holds the operation at `step` until every reader has given up.
fn busy_readers_at(
    step: Step,
    ledger: &Path,
    open: Option<SqliteLedger<UnverifiedStandIn>>,
) -> Rc<Cell<bool>> {
    let done = Rc::new(Cell::new(false));
    let (ledger, reached) = (ledger.to_path_buf(), Rc::clone(&done));
    faults::visit_at(step, move || {
        Readers::start(&ledger, open).assert_all_busy();
        reached.set(true);
    });
    done
}

fn v1_site(write_ahead_log: bool) -> Site {
    let site = Site::new();
    copy_fixture("v1_revoked.sqlite", site.ledger.clone());
    copy_fixture("v1_revoked.sqlite.checkpoints.jsonl", site.log.clone());
    if write_ahead_log {
        raw(&site.ledger)
            .query_row("PRAGMA journal_mode = WAL", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap();
    }
    site
}

fn upgrade(site: &Site) -> Result<(), LedgerError> {
    let request = TransitionRequest {
        ledger: &site.ledger,
        log: &site.log,
        registry: &site.registry(),
        policy: WitnessPolicy::SyncStrict,
    };
    SqliteLedger::transition(&request, &UnverifiedStandIn).map(|_| ())
}

#[test]
fn readers_wait_for_the_publication_of_a_witnessed_commit() {
    if passed_in_own_process(
        module_path!(),
        "readers_wait_for_the_publication_of_a_witnessed_commit",
    ) {
        return;
    }
    let site = Site::with_permit();
    let open = open_reader(&site.ledger).unwrap();
    assert_eq!(read(&open).unwrap(), (LedgerFormat::V2, 1));
    // The commit is done. Its journal is zeroed and the lock outlasts it.
    let readers = readers_at(Step::Append, &site.ledger, Some(open));
    permit(&mut site.strict(), 1).unwrap();
    let readers = readers.take().expect("the step was passed");
    readers.assert_all_read((LedgerFormat::V2, 2));

    let open = open_reader(&site.ledger).unwrap();
    let held = busy_readers_at(Step::Append, &site.ledger, Some(open));
    permit(&mut site.strict(), 2).unwrap();
    assert!(held.get());
    assert_eq!(site.audit().unwrap().0.verified_receipts, 3);
}

#[test]
fn readers_beside_an_upgrade_wait_and_see_one_whole_format() {
    if passed_in_own_process(
        module_path!(),
        "readers_beside_an_upgrade_wait_and_see_one_whole_format",
    ) {
        return;
    }
    for write_ahead_log in [false, true] {
        for fails in [false, true] {
            let site = v1_site(write_ahead_log);
            // A ledger in write-ahead-log mode has no reader before the upgrade.
            let open = open_reader(&site.ledger);
            assert_eq!(open.is_err(), write_ahead_log);
            if let Ok(open) = &open {
                assert_eq!(read(open).unwrap(), (LedgerFormat::V1, V1_RECORDS));
            }
            if fails {
                faults::fail_at(&[Step::Commit]);
            }
            let readers = readers_at(Step::LayoutRebuilt, &site.ledger, open.ok());
            let upgraded = upgrade(&site);
            faults::clear();
            assert_eq!(upgraded.is_err(), fails, "{upgraded:?}");
            let format = if fails {
                LedgerFormat::V1
            } else {
                LedgerFormat::V2
            };
            let readers = readers.take().expect("the step was passed");
            readers.assert_all_read((format, V1_RECORDS));
        }
    }

    let site = v1_site(false);
    let open = open_reader(&site.ledger).unwrap();
    let held = busy_readers_at(Step::LayoutRebuilt, &site.ledger, Some(open));
    upgrade(&site).unwrap();
    assert!(held.get());
}

#[test]
fn readers_beside_a_repair_wait_and_then_read() {
    if passed_in_own_process(module_path!(), "readers_beside_a_repair_wait_and_then_read") {
        return;
    }
    for busy in [false, true] {
        let site = Site::with_permit();
        permit(&mut site.strict(), 1).unwrap();
        site.unpublish_last(true);
        let open = open_reader(&site.ledger).unwrap();
        if busy {
            let held = busy_readers_at(Step::Append, &site.ledger, Some(open));
            assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
            assert!(held.get());
        } else {
            let readers = readers_at(Step::Append, &site.ledger, Some(open));
            assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
            let readers = readers.take().expect("the step was passed");
            readers.assert_all_read((LedgerFormat::V2, 2));
        }
        assert_eq!(site.audit().unwrap().1.checkpoints, 2);
    }
}

#[test]
fn a_failed_commit_is_read_back_under_the_registry_and_the_lock() {
    if passed_in_own_process(
        module_path!(),
        "a_failed_commit_is_read_back_under_the_registry_and_the_lock",
    ) {
        return;
    }
    let site = Site::with_permit();
    let open = open_reader(&site.ledger).unwrap();
    let mut writer = site.strict();
    assert_eq!(active_writer_count(), 1);
    // The commit persists and reports an error.
    faults::fail_at(&[Step::CommitReport]);
    let slot = Rc::new(Cell::new(None));
    let (ledger, filled) = (site.ledger.clone(), Rc::clone(&slot));
    faults::visit_at(Step::ReadBack, move || {
        assert_eq!(active_writer_count(), 2, "both handles are registered");
        let readers = Readers::start(&ledger, Some(open));
        readers.assert_waiting();
        filled.set(Some(readers));
    });
    let failed = permit(&mut writer, 1).map(|_| ());
    faults::clear();
    assert!(
        matches!(
            failed,
            Err(LedgerError::CheckpointUnpublished {
                state: UnpublishedState::CommittedWithError,
                ..
            })
        ),
        "{failed:?}"
    );
    let readers: Readers = slot.take().expect("the commit was read back");
    readers.assert_all_read((LedgerFormat::V2, 2));

    // The closed handle stays registered and refuses, and it holds no lock.
    assert_eq!(active_writer_count(), 1);
    let closed = permit(&mut writer, 2);
    assert!(
        matches!(&closed, Err(LedgerError::Storage(text)) if text.contains("handle is closed")),
        "{closed:?}"
    );
    site.repair(false).unwrap();
    permit(&mut site.strict(), 3).unwrap();
    assert_eq!(active_writer_count(), 1);
    drop(writer);
    assert_eq!(active_writer_count(), 0);
    assert_eq!(site.audit().unwrap().0.verified_receipts, 3);
}

/// At `step`, opens the ledger read-only as a host thread may, and requires `counted` writers and a
/// lock that other processes still find held.
fn open_beside_the_writer_at(step: Step, ledger: &Path, counted: usize) -> Rc<Cell<bool>> {
    let done = Rc::new(Cell::new(false));
    let (ledger, reached) = (fs::canonicalize(ledger).unwrap(), Rc::clone(&done));
    faults::visit_at(step, move || {
        // Without a counted handle this open reads the header through a descriptor of its own, and
        // closing that descriptor drops every lock of the process on the file.
        open_read_only_guarded(&ledger, |_| Ok(()))
            .map(drop)
            .unwrap();
        assert_cross_process_lock(&ledger, LockProbeMode::Exclusive, true);
        assert_eq!(active_handle_count(&ledger), counted, "{step:?}");
        reached.set(true);
    });
    done
}

#[test]
fn every_writer_of_a_v2_ledger_stays_counted_and_keeps_its_lock() {
    if passed_in_own_process(
        module_path!(),
        "every_writer_of_a_v2_ledger_stays_counted_and_keeps_its_lock",
    ) {
        return;
    }
    // A handle with an authenticator attached, before its commit and after it.
    let site = Site::with_permit();
    let db = fs::canonicalize(&site.ledger).unwrap();
    let mut writer = site.strict();
    for (at, step) in (1..).zip([Step::Commit, Step::Append]) {
        let reached = open_beside_the_writer_at(step, &db, 1);
        permit(&mut writer, at).unwrap();
        assert!(reached.get());
    }
    // The closed handle and the one that reads the failed commit back.
    faults::fail_at(&[Step::CommitReport]);
    let reached = open_beside_the_writer_at(Step::ReadBack, &db, 2);
    permit(&mut writer, 3).unwrap_err();
    faults::clear();
    assert!(reached.get());
    assert_eq!(active_handle_count(&db), 1);
    drop(writer);
    assert_eq!(active_handle_count(&db), 0);

    let reached = open_beside_the_writer_at(Step::Append, &db, 1);
    assert_eq!(site.repair(false).unwrap().status, RepairStatus::Published);
    assert!(reached.get());
    assert_eq!(active_handle_count(&db), 0);

    let site = v1_site(false);
    let db = fs::canonicalize(&site.ledger).unwrap();
    for step in [Step::LayoutRebuilt, Step::Commit] {
        let reached = open_beside_the_writer_at(step, &db, 1);
        if step == Step::LayoutRebuilt {
            faults::fail_at(&[Step::Commit]);
        }
        assert_eq!(upgrade(&site).is_err(), step == Step::LayoutRebuilt);
        faults::clear();
        assert!(reached.get());
        assert_eq!(active_handle_count(&db), 0);
    }
}

/// Holds SQLite's shared lock on `ledger` for `hold`, which blocks every exclusive transaction.
fn hold_shared_lock(ledger: &Path, hold: Duration) -> JoinHandle<()> {
    let conn = Connection::open(ledger).unwrap();
    conn.execute_batch("BEGIN; SELECT count(*) FROM sqlite_master;")
        .unwrap();
    std::thread::spawn(move || {
        std::thread::sleep(hold);
        conn.execute_batch("ROLLBACK").unwrap();
    })
}

type Operation<'a> = Box<dyn FnOnce() -> Result<(), LedgerError> + 'a>;

/// Everything of a reopen that comes before its wait for the lock.
fn prepare_reopen(site: &Site) -> Operation<'_> {
    let mut writer = site.plain();
    Box::new(move || {
        writer.close();
        let mut reopened = writer.reopen_after_failed_commit()?;
        let (conn, _) = reopened.connection_mut()?;
        conn.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        Ok(())
    })
}

/// The name of an operation and all of it that comes before its first wait.
type Prepared = (&'static str, fn(&Site) -> Operation<'_>);

const OPERATIONS: [Prepared; 3] = [
    ("upgrade", |site| Box::new(|| upgrade(site))),
    ("repair", |site| Box::new(|| site.repair(false).map(|_| ()))),
    ("reopen", prepare_reopen),
];

/// Runs one operation beside a reader's lock that either ends in time or outlasts the bound.
fn run_beside_a_shared_lock((label, prepare): Prepared, outlasts: bool) {
    let site = if label == "upgrade" {
        v1_site(false)
    } else {
        Site::with_permit()
    };
    let hold = if outlasts {
        WRITER_WAIT + Duration::from_secs(2)
    } else {
        HOLD
    };
    let operation = prepare(&site);
    let started = Instant::now();
    let holder = hold_shared_lock(&site.ledger, hold);
    let result = operation();
    let waited = started.elapsed();
    holder.join().unwrap();
    if outlasts {
        assert_locked(result);
        assert_bound(waited);
    } else {
        assert!(result.is_ok(), "{label}: {result:?}");
        assert!(waited >= HOLD, "{label}: {waited:?}");
    }
}

#[test]
fn upgrade_repair_and_reopen_wait_for_a_lock_up_to_the_bound() {
    if passed_in_own_process(
        module_path!(),
        "upgrade_repair_and_reopen_wait_for_a_lock_up_to_the_bound",
    ) {
        return;
    }
    std::thread::scope(|scope| {
        for prepared in OPERATIONS {
            for outlasts in [false, true] {
                scope.spawn(move || run_beside_a_shared_lock(prepared, outlasts));
            }
        }
    });
}

/// Dies in the operation that its environment names, at the step that it names.
#[test]
fn fault_child() {
    let Some((directory, step, action)) = fault_child_environment() else {
        return;
    };
    let site = Site {
        ledger: directory.join("ledger.sqlite"),
        log: directory.join("ledger.sqlite.checkpoints.jsonl"),
        ..Site::new()
    };
    let steps = [Step::Commit, Step::MarkRename];
    let step = steps.into_iter().find(|at| format!("{at:?}") == step);
    faults::abort_at(step.expect("a known step"));
    let result = match action.as_str() {
        "upgrade" => upgrade(&site),
        _ => permit(&mut site.strict(), 10).map(|_| ()),
    };
    panic!("the child outlived its step: {result:?}");
}

fn kill_at(site: &Site, step: Step, action: &str) -> usize {
    run_fault_child(
        "read_gate::v2_tests::fault_child",
        site.dir.path(),
        &format!("{step:?}"),
        action,
    );
    let journal = fs::read(super::append_suffix(&site.ledger, "-journal")).unwrap();
    journal.iter().take(28).filter(|byte| **byte != 0).count()
}

#[test]
fn journal_of_a_writer_killed_before_its_commit_requires_recovery() {
    if passed_in_own_process(
        module_path!(),
        "journal_of_a_writer_killed_before_its_commit_requires_recovery",
    ) {
        return;
    }
    for (site, action, before) in [
        (v1_site(false), "upgrade", (LedgerFormat::V1, V1_RECORDS)),
        (Site::with_permit(), "permit", (LedgerFormat::V2, 1)),
    ] {
        let ledger = fs::canonicalize(&site.ledger).unwrap();
        let table = proven(&site.dir, &ledger);
        let open = || {
            SqliteLedger::open_read_only_with(&ledger, table.clone())
                .map(|reader| reader.with_revocation_authenticator(UnverifiedStandIn))
        };
        let reader = open().unwrap();
        assert_eq!(read(&reader).unwrap(), before);
        assert_ne!(kill_at(&site, Step::Commit, action), 0, "{action}");
        assert_requires_recovery(open());
        assert_requires_recovery(read(&reader));
        assert_requires_recovery(reader.load_revocations());
        let files = audit_snapshot_with_checkpoint_path(&reader, None, &site.log);
        assert_requires_recovery(files);

        // The next write replaces it.
        if action == "upgrade" {
            upgrade(&site).unwrap();
        } else {
            // Repair writes nothing to the ledger, so a journal that SQLite reads past stays.
            site.repair(true).unwrap();
            assert_requires_recovery(open());
            drop(site.plain());
            assert_requires_recovery(open());
            permit(&mut site.strict(), 11).unwrap();
        }
        let after = (LedgerFormat::V2, 2);
        assert_eq!(read(&reader).unwrap(), after);
        assert_eq!(read(&open().unwrap()).unwrap(), after);
    }
}

#[test]
fn journal_of_a_writer_killed_after_its_commit_hides_nothing() {
    if passed_in_own_process(
        module_path!(),
        "journal_of_a_writer_killed_after_its_commit_hides_nothing",
    ) {
        return;
    }
    let site = Site::with_permit();
    let reader = open_reader(&site.ledger).unwrap();
    // The lock mode that outlasts a commit zeroes the journal and does not delete it.
    assert_eq!(kill_at(&site, Step::MarkRename, "permit"), 0);
    for reader in [reader, open_reader(&site.ledger).unwrap()] {
        let started = Instant::now();
        let (snapshot, files) =
            audit_snapshot_with_checkpoint_path(&reader, None, &site.log).unwrap();
        assert!(started.elapsed() < super::RECOVERY_GRACE);
        assert_eq!(snapshot.verified_receipts, 2);
        assert_eq!(files.unpublished.unwrap().in_ledger, Some(true));
    }
}

#[test]
fn a_closed_handle_reads_nothing_past_its_gate() {
    let site = Site::with_permit();
    revoke(&mut site.strict(), "closed").unwrap();
    let mut reader = open_reader(&site.ledger).unwrap();
    assert_eq!(reader.load_revocations().unwrap().iter().count(), 1);
    reader.close();
    let closed = [
        read(&reader).map(|_| ()),
        reader.load_revocations().map(|_| ()),
        reader.classify().map(|_| ()),
        reader.list_receipts().map(|_: Vec<RecordedDecision>| ()),
    ];
    for result in closed {
        assert!(
            matches!(&result, Err(LedgerError::Storage(text)) if text.contains("handle is closed")),
            "{result:?}"
        );
    }
}

#[test]
fn upgrade_of_a_write_ahead_log_that_another_connection_uses_is_refused_unchanged() {
    if passed_in_own_process(
        module_path!(),
        "upgrade_of_a_write_ahead_log_that_another_connection_uses_is_refused_unchanged",
    ) {
        return;
    }
    let site = v1_site(true);
    let other = raw(&site.ledger);
    let count = || {
        other.query_row("SELECT count(*) FROM revocations", [], |row| {
            row.get::<_, i64>(0)
        })
    };
    assert_eq!(count().unwrap(), 2);
    let started = Instant::now();
    let refused = upgrade(&site);
    assert_locked(refused);
    assert!(started.elapsed() < WRITER_WAIT + Duration::from_secs(1));
    assert_eq!(count().unwrap(), 2);
    drop(other);
    upgrade(&site).unwrap();
}
