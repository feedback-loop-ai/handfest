//! Reads beside short write transactions, in rounds that force every reader to meet a writer.
//!
//! One round: a held read keeps the first write waiting at its exclusive begin, where the write
//! refuses every new read. The hold ends once the reader has paused at the gate. The second write runs
//! when the reader enters the gate for its second audit, or reads the ledger a second time without
//! that. So it lies between two audits, or inside one that reads its count and its summary in two
//! transactions, whether the second of these passes the gate or not. In a round back to back it
//! follows the first write at once, and the reader audits until both are done.

use std::cell::{Cell, RefCell};
use std::fs;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::{self, ScopedJoinHandle};
use std::time::{Duration, Instant};

use handfest_core::ast::{KeyId, Scalar};
use handfest_core::gate::{VerifiedFacts, VerifiedMandate};
use handfest_core::Verdict;
use rusqlite::Connection;

use super::watched::{install, Watch};
use super::ReadCaller;
use crate::{SqliteLedger, TrackRecord};

#[path = "../tests/support/contention.rs"]
mod contention;

use contention::{
    child_calls_mandate, dec, merge_request, off_the_disk, root_calls_mandate,
    sum_and_calls_mandate, ts, valentin_facts, Meeting, HANG,
};

/// The audits of one round.
const AUDITS: usize = 2;

/// What the reader's gate does in one round.
struct InRound {
    first_pause: Cell<Option<mpsc::Sender<()>>>,
    audits_entered: Cell<usize>,
    audits_reading: Cell<usize>,
    second_write: Cell<Option<mpsc::Sender<()>>>,
    second_written: mpsc::Receiver<()>,
}

impl InRound {
    /// Counts one step, and has the second write made at the first step that comes twice.
    fn count(&self, steps: &Cell<usize>) {
        steps.set(steps.get() + 1);
        if steps.get() < 2 {
            return;
        }
        if let Some(second_write) = self.second_write.take() {
            second_write.send(()).expect("the writer waits");
            let written = self.second_written.recv_timeout(HANG);
            written.expect("the second write is done");
        }
    }
}

impl Watch for InRound {
    fn entered(&self, caller: ReadCaller) {
        if caller == ReadCaller::Reader {
            self.count(&self.audits_entered);
        }
    }

    fn reading(&self) {
        self.count(&self.audits_reading);
    }

    fn pause(&self, span: Duration) {
        if let Some(observer) = self.first_pause.take() {
            let _ = observer.send(());
        }
        thread::sleep(span);
    }
}

/// Returns once the waiting write refuses a read that does not wait.
#[track_caller]
fn await_refusal(ledger: &Path, write: &ScopedJoinHandle<'_, ()>) {
    let probe = Connection::open(ledger).unwrap();
    probe.busy_timeout(Duration::ZERO).unwrap();
    let started = Instant::now();
    let read = || probe.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()));
    while read().is_ok() {
        assert!(!write.is_finished(), "the write did not wait");
        assert!(started.elapsed() < HANG, "no write came");
        thread::sleep(Duration::from_millis(1));
    }
}

/// Runs both sides of a round. `write` starts first and waits behind the held read. `read` gets the
/// sender for its first pause, which ends the hold.
///
/// Each side holds the sending end of what the other waits for, so either one's failure ends both.
#[track_caller]
fn contend(ledger: &Path, write: impl FnOnce() + Send, read: impl FnOnce(mpsc::Sender<()>) + Send) {
    let hold = Connection::open(ledger).unwrap();
    hold.execute_batch("BEGIN; SELECT count(*) FROM sqlite_master;")
        .unwrap();
    let (paused, wrote, audited) = thread::scope(|scope| {
        let hold = hold;
        let (first_pause, has_paused) = mpsc::channel();
        let writer = scope.spawn(write);
        await_refusal(ledger, &writer);
        let reader = scope.spawn(move || read(first_pause));
        let paused = has_paused.recv_timeout(HANG);
        drop(hold);
        (paused, writer.join(), reader.join())
    });
    if let Err(panic) = audited.and(wrote) {
        std::panic::resume_unwind(panic);
    }
    assert_eq!(paused, Ok(()), "the reader met no writer");
}

/// Runs one round. `write` makes one write, and `read` makes [`AUDITS`] audits.
#[track_caller]
fn run_round(ledger: &Path, write: &mut (impl FnMut() + Send), read: &mut (impl FnMut() + Send)) {
    let (second_write, second_turn) = mpsc::channel();
    let (written, second_written) = mpsc::channel();
    let write = move || {
        write();
        second_turn.recv_timeout(HANG).expect("a second audit");
        write();
        written.send(()).expect("the reader waits");
    };
    contend(ledger, write, move |first_pause| {
        let _installed = install(Rc::new(InRound {
            first_pause: Cell::new(Some(first_pause)),
            audits_entered: Cell::new(0),
            audits_reading: Cell::new(0),
            second_write: Cell::new(Some(second_write)),
            second_written,
        }));
        read();
    });
}

/// Reports the first pause, and leaves the reader alone otherwise.
struct FirstPause(Cell<Option<mpsc::Sender<()>>>);

impl Watch for FirstPause {
    fn pause(&self, span: Duration) {
        if let Some(observer) = self.0.take() {
            let _ = observer.send(());
        }
        thread::sleep(span);
    }
}

/// Runs one round of two writes without a pause between them. `read` runs until both are done, and
/// once more.
#[track_caller]
fn run_round_back_to_back(
    ledger: &Path,
    write: &mut (impl FnMut() + Send),
    read: &mut (impl FnMut() + Send),
) {
    /// Ends the reading also when a write fails.
    struct Done<'a>(&'a AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let done = AtomicBool::new(false);
    let write = || {
        let _done = Done(&done);
        write();
        write();
    };
    contend(ledger, write, |first_pause| {
        let _installed = install(Rc::new(FirstPause(Cell::new(Some(first_pause)))));
        while !done.load(Ordering::SeqCst) {
            read();
        }
        read();
    });
}

/// The snapshots of one case: each agrees with itself, and none goes back.
#[derive(Default)]
struct Snapshots {
    audits: usize,
    last_count: usize,
}

impl Snapshots {
    #[track_caller]
    fn audit(&mut self, ledger: &SqliteLedger, actor: &KeyId) -> TrackRecord {
        let (count, record) = ledger
            .audit_snapshot(Some(actor))
            .expect("an audit beside short transactions must succeed");
        let record = record.expect("expected TrackRecord");
        assert_eq!(
            record.total_decisions,
            u64::try_from(count).unwrap(),
            "receipt count and summary diverged"
        );
        assert_eq!(record.permits + record.denies, record.total_decisions);
        assert!(count >= self.last_count, "the count must be monotonic");
        self.last_count = count;
        self.audits += 1;
        record
    }
}

/// Removes the journal at the first pause of a call, as the end of the writer's commit does.
struct ClearsJournal {
    journal: RefCell<Option<PathBuf>>,
    pauses: Cell<u32>,
}

impl Watch for ClearsJournal {
    fn pause(&self, span: Duration) {
        self.pauses.set(self.pauses.get() + 1);
        if let Some(journal) = self.journal.take() {
            fs::remove_file(journal).unwrap();
        }
        thread::sleep(span);
    }
}

fn assert_open_read_only_retries_transient_journal(ledger: &Path, expected_receipts: usize) {
    let journal = super::append_suffix(ledger, "-journal");
    // Genuine SQLite rollback-journal magic + non-zero 28-byte header simulates a hot commit.
    fs::write(
        &journal,
        b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7transient-in-flight-commit-hdr",
    )
    .unwrap();
    let watch = Rc::new(ClearsJournal {
        journal: RefCell::new(Some(journal)),
        pauses: Cell::new(0),
    });
    let installed = install(Rc::clone(&watch) as Rc<dyn Watch>);
    let opened = SqliteLedger::open_read_only(ledger);
    drop(installed);
    let opened = opened.expect("open_read_only must retry a transient -journal until it clears");
    assert!(watch.pauses.get() >= 1, "the journal must be waited for");
    assert_eq!(opened.verify_integrity().unwrap(), expected_receipts);
}

#[test]
fn concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors(
) {
    const ROUNDS: usize = 20;
    let dir = off_the_disk();
    let ledger = dir.path().join("concurrent_journal.sqlite");
    let (vm, req, facts) = sum_and_calls_mandate();
    let mid = vm.ast.mandate_id();
    let chain: &[VerifiedMandate] = std::slice::from_ref(&vm);

    let mut writer = SqliteLedger::open(&ledger).unwrap();
    writer
        .evaluate_and_record(chain, &req, &facts, ts("2026-11-24T18:00:00Z"))
        .unwrap();
    assert_open_read_only_retries_transient_journal(&ledger, 1);

    let base_ts = ts("2026-11-24T18:01:00Z");
    let zero_facts = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("0.0")));
    let mut i = 0i64;
    let mut write = || {
        if i % 2 == 0 {
            let (v, _) = writer
                .evaluate_and_record(chain, &req, &zero_facts, base_ts + i)
                .unwrap();
            assert_eq!(v, Verdict::Permit);
        } else {
            let reason = format!("concurrent pre-gate denial {i}");
            writer
                .record_denial(vec![mid], &req, base_ts + i, reason)
                .unwrap();
        }
        i += 1;
    };
    let mut snapshots = Snapshots::default();
    let mut read = || {
        for _ in 0..AUDITS {
            let ro = SqliteLedger::open_read_only(&ledger)
                .expect("concurrent open_read_only must not return false Integrity error");
            snapshots.audit(&ro, &req.actor_key);
        }
    };
    for _ in 0..ROUNDS {
        run_round(&ledger, &mut write, &mut read);
    }
    assert!(snapshots.audits >= 25);

    let final_ro = SqliteLedger::open_read_only(&ledger).unwrap();
    let rec = snapshots.audit(&final_ro, &req.actor_key);
    assert_eq!(snapshots.last_count, 41);
    assert_eq!(rec.total_decisions, 41);
    assert_eq!(rec.permits, 21);
    assert_eq!(rec.denies, 20);
}

#[test]
fn audit_snapshot_stays_consistent_under_concurrent_writes() {
    const ROUNDS: usize = 15;
    let dir = off_the_disk();
    let ledger = dir.path().join("concurrent.sqlite");
    let root = root_calls_mandate(100);
    let child = child_calls_mandate(root.ast.mandate_id(), "seat-1", 100);
    let chain = [root, child];
    let (req, facts) = (merge_request(), valentin_facts());

    let base_ts = ts("2026-11-24T18:00:00Z");
    let mut writer = SqliteLedger::open(&ledger).unwrap();
    let mut i = 0i64;
    let mut write = || {
        writer
            .evaluate_and_record(&chain, &req, &facts, base_ts + i * 60)
            .unwrap();
        i += 1;
    };
    write();

    // One handle reads through every round, so it must not stay on an earlier snapshot.
    let mut ro = SqliteLedger::open_read_only(&ledger).unwrap();
    let mut snapshots = Snapshots::default();
    let mut read = || {
        let ro = &mut ro;
        for _ in 0..AUDITS {
            snapshots.audit(ro, &req.actor_key);
        }
    };
    for _ in 0..ROUNDS {
        run_round(&ledger, &mut write, &mut read);
    }

    let final_rec = snapshots.audit(&ro, &req.actor_key);
    assert_eq!(snapshots.last_count, 31);
    assert_eq!(final_rec.total_decisions, 31);
    assert_eq!(final_rec.permits + final_rec.denies, 31);
}

/// SQLite queues no reader, so an endless writer could keep any bounded read waiting. A read here
/// waits behind two transactions at most.
#[test]
fn opens_and_audits_during_back_to_back_transactions_stay_consistent() {
    const ROUNDS: usize = 20;
    let dir = off_the_disk();
    let ledger = dir.path().join("back_to_back.sqlite");
    let (vm, req, _) = sum_and_calls_mandate();
    let facts = VerifiedFacts::new().with("resource.amount", Scalar::Decimal(dec("0.0")));
    let mut writer = SqliteLedger::open(&ledger).unwrap();
    let mut now = ts("2026-11-24T18:00:00Z");
    let mut write = || {
        let (verdict, _) = writer
            .evaluate_and_record(std::slice::from_ref(&vm), &req, &facts, now)
            .unwrap();
        assert_eq!(verdict, Verdict::Permit);
        now += 1;
    };
    write();

    let mut reader = SqliteLedger::open_read_only(&ledger).unwrap();
    let mut snapshots = Snapshots::default();
    for round in 0..ROUNDS {
        // The new open meets the waiting write in one round, and the open reader in the next.
        let mut opens = round % 2 == 0;
        let mut read = || {
            let reader = &mut reader;
            for _ in 0..2 {
                if opens {
                    let opened = SqliteLedger::open_read_only(&ledger).unwrap();
                    snapshots.audit(&opened, &req.actor_key);
                } else {
                    snapshots.audit(reader, &req.actor_key);
                }
                opens = !opens;
            }
        };
        run_round_back_to_back(&ledger, &mut write, &mut read);
        assert_eq!(snapshots.last_count, 2 * round + 3);
    }
    let record = snapshots.audit(&reader, &req.actor_key);
    assert_eq!(snapshots.last_count, 41);
    assert_eq!(record.permits, 41);
}

/// The meeting point of the other suites holds each thread until all have come.
#[test]
fn a_meeting_ends_only_when_every_thread_has_come() {
    let meeting = Meeting::of(2);
    let (coming, has_come) = std::sync::mpsc::channel();
    thread::scope(|scope| {
        let early = scope.spawn(|| {
            coming.send(()).unwrap();
            meeting.wait();
        });
        has_come.recv().unwrap();
        // Only this thread can let the other one go on, however late either of them runs.
        thread::sleep(std::time::Duration::from_millis(100));
        assert!(!early.is_finished(), "it went on alone");
        meeting.wait();
        early.join().unwrap();
    });
}
