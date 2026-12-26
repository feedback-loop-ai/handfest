use std::cell::{Cell, RefCell};
use std::fs;
use std::rc::Rc;

use tempfile::TempDir;

use super::watched::{install, Watch};
use super::*;

/// A journal that SQLite itself wants rolled back. The database is unchanged by it.
const SYNCED_JOURNAL: &[u8] = b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7crashed-hot-journal-header";

/// A real database with one row, opened read-only the way a ledger handle is.
struct Fixture {
    dir: TempDir,
    db: PathBuf,
    conn: Connection,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let db = dir.path().join("gate.sqlite");
        Connection::open(&db)
            .unwrap()
            .execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1);")
            .unwrap();
        let db = fs::canonicalize(&db).unwrap();
        let conn =
            Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        conn.busy_timeout(Duration::ZERO).unwrap();
        Self { dir, db, conn }
    }

    fn journal(&self) -> PathBuf {
        append_suffix(&self.db, "-journal")
    }

    fn write_journal(&self, bytes: &[u8]) {
        fs::write(self.journal(), bytes).unwrap();
    }

    fn gate(&self) -> ReadGate {
        let missing = self.dir.path().join("missing");
        let source = LockSource {
            pid_namespace: missing.clone(),
            lock_table: missing,
            own_descriptors: None,
        };
        ReadGate::new(&self.db, None, source)
    }

    /// Runs the gate with scripted lock evidence and reads the committed rows.
    fn rows(
        &self,
        caller: ReadCaller,
        lookup: impl FnMut(bool) -> Result<WriterLock, LedgerError>,
    ) -> Result<i64, LedgerError> {
        self.rows_on(&SYSTEM_TIMING, caller, lookup)
    }

    fn rows_on(
        &self,
        timing: &Timing<'_>,
        caller: ReadCaller,
        lookup: impl FnMut(bool) -> Result<WriterLock, LedgerError>,
    ) -> Result<i64, LedgerError> {
        let gate = self.gate();
        let tx = gate.begin_with(&self.conn, caller, timing, lookup)?;
        Ok(tx.query_row("SELECT count(*) FROM t", [], |row| row.get(0))?)
    }
}

/// The lock table alone, as where no direct question can be answered.
struct TableOnly<F>(F);

impl<F: FnMut(bool) -> Result<WriterLock, LedgerError>> Evidence for TableOnly<F> {
    fn other_process_writes(&mut self) -> Option<bool> {
        None
    }

    fn own_process_writes(&mut self, _shared_held: bool) -> Option<bool> {
        None
    }

    fn table(&mut self, shared_held: bool) -> Result<WriterLock, LedgerError> {
        (self.0)(shared_held)
    }
}

impl ReadGate {
    fn begin_with<'c>(
        &self,
        conn: &'c Connection,
        caller: ReadCaller,
        timing: &Timing<'_>,
        lookup: impl FnMut(bool) -> Result<WriterLock, LedgerError>,
    ) -> Result<Transaction<'c>, LedgerError> {
        self.begin_asking(conn, caller, timing, &mut TableOnly(lookup))
    }
}

/// A clock that only the pauses of a waiting call move, so that no load changes what it shows.
pub(in crate::read_gate) struct Stepped {
    step: Duration,
    start: Instant,
    now: Cell<Instant>,
}

impl Stepped {
    /// Divides the wait, so that a call which ends at its bound ends at exactly that time.
    const STEP: Duration = Duration::from_millis(10);
    /// Leaves 25 passes of a whole wait, for a call whose real time counts. Each pass costs some.
    const COARSE_STEP: Duration = Duration::from_millis(200);

    pub(in crate::read_gate) fn new() -> Self {
        Self::by(Self::STEP)
    }

    pub(in crate::read_gate) fn coarse() -> Self {
        Self::by(Self::COARSE_STEP)
    }

    fn by(step: Duration) -> Self {
        let start = Instant::now();
        let now = Cell::new(start);
        Self { step, start, now }
    }

    pub(in crate::read_gate) fn elapsed(&self) -> Duration {
        self.now.get() - self.start
    }
}

impl Watch for Stepped {
    fn now(&self) -> Instant {
        self.now.get()
    }

    fn pause(&self, _span: Duration) {
        self.now.set(self.now.get() + self.step);
    }
}

/// Requires one of up to 20 calls on a stepped clock to end within the second that the tests once
/// allowed beyond the wait. A wait of few steps takes hardly any real time, so a pause that the clock does
/// not see makes every call late. Load can only do that to some.
#[track_caller]
pub(in crate::read_gate) fn assert_quick(mut call: impl FnMut() -> Duration) {
    let is_quick = (0..20).any(|_| call() < Duration::from_secs(1));
    assert!(is_quick, "every call waited beside its clock");
}

/// Header with zeroed magic, as a writer leaves it before its first sync.
fn unsynced_journal(nonce: u8) -> Vec<u8> {
    let mut journal = vec![0; 600];
    journal[12..28].fill(nonce);
    journal
}

fn assert_requires_recovery<T: std::fmt::Debug>(res: Result<T, LedgerError>, journal: &Path) {
    let expected = format!(
        "hot rollback journal '{}' requires recovery before read-only audit",
        journal.display()
    );
    assert!(
        matches!(&res, Err(LedgerError::Integrity(m)) if *m == expected),
        "expected Integrity '{expected}', got: {res:?}"
    );
}

#[test]
fn journal_that_clears_within_the_grace_is_accepted_and_a_stuck_one_is_refused() {
    let fx = Fixture::new();
    for caller in [ReadCaller::Open, ReadCaller::Reader] {
        fx.write_journal(SYNCED_JOURNAL);
        let mut lookups = 0;
        let rows = fx.rows(caller, |shared_held| {
            assert!(!shared_held, "SQLite refused SHARED for this journal");
            lookups += 1;
            // The first pass has seen the journal abandoned. It clears before the second can decide,
            // so a slow machine cannot use up the grace.
            if lookups == 2 {
                fs::remove_file(fx.journal()).unwrap();
            }
            Ok(WriterLock::Unprovable)
        });
        assert_eq!(rows.unwrap(), 1);
        assert_eq!(
            lookups, 2,
            "the journal must have been seen before it cleared"
        );

        fx.write_journal(SYNCED_JOURNAL);
        let started = Instant::now();
        assert_requires_recovery(
            fx.rows(caller, |_| Ok(WriterLock::Unprovable)),
            &fx.journal(),
        );
        assert!(started.elapsed() >= RECOVERY_GRACE);
        assert_eq!(fs::read(fx.journal()).unwrap(), SYNCED_JOURNAL);
        fs::remove_file(fx.journal()).unwrap();
    }
}

#[test]
fn listed_writer_excuses_its_journal_even_after_a_recovery_observation() {
    let fx = Fixture::new();
    fx.write_journal(&unsynced_journal(7));
    for caller in [ReadCaller::Open, ReadCaller::Reader] {
        let mut answers = [WriterLock::Absent, WriterLock::Held].into_iter();
        let rows = fx.rows(caller, |shared_held| {
            assert!(shared_held);
            Ok(answers.next().unwrap())
        });
        assert_eq!(rows.unwrap(), 1);
        assert_eq!(
            answers.next(),
            None,
            "both observations must have been made"
        );
    }
}

#[test]
fn listed_writer_is_waited_for_when_sqlite_asks_for_a_rollback() {
    let fx = Fixture::new();
    fx.write_journal(SYNCED_JOURNAL);
    let mut lookups = 0;
    let rows = fx.rows(ReadCaller::Reader, |_| {
        lookups += 1;
        match lookups {
            1 => {}
            // The same journal has now been there for the whole grace.
            2 => std::thread::sleep(RECOVERY_GRACE),
            _ => fs::remove_file(fx.journal()).unwrap(),
        }
        Ok(WriterLock::Held)
    });
    assert_eq!(rows.unwrap(), 1);
    assert_eq!(lookups, 3);
}

#[test]
fn journal_replaced_or_removed_during_the_lookup_is_not_refused() {
    let fx = Fixture::new();
    for replacement in [Some(unsynced_journal(8)), None] {
        fx.write_journal(&unsynced_journal(7));
        let mut lookups = 0;
        let rows = fx.rows(ReadCaller::Open, |_| {
            lookups += 1;
            match lookups {
                1 => {}
                // The first journal has now looked abandoned for the whole grace, and changes
                // before the pass that would report it can probe it again.
                2 => {
                    std::thread::sleep(RECOVERY_GRACE);
                    match &replacement {
                        Some(journal) => fx.write_journal(journal),
                        None => fs::remove_file(fx.journal()).unwrap(),
                    }
                }
                _ => fs::remove_file(fx.journal()).unwrap(),
            }
            Ok(WriterLock::Absent)
        });
        assert_eq!(rows.unwrap(), 1);
        assert_eq!(lookups, if replacement.is_some() { 3 } else { 2 });
    }
}

#[test]
fn lookup_and_unexpected_sqlite_errors_leave_the_gate_on_first_occurrence() {
    let fx = Fixture::new();
    fx.write_journal(&unsynced_journal(7));
    let mut lookups = 0;
    let err = fx.rows(ReadCaller::Reader, |_| {
        lookups += 1;
        Err(LedgerError::Storage("evidence failed".to_string()))
    });
    assert!(matches!(err, Err(LedgerError::Storage(ref m)) if m == "evidence failed"));
    assert_eq!(lookups, 1);
    fs::remove_file(fx.journal()).unwrap();

    let outer = fx.conn.unchecked_transaction().unwrap();
    let started = Instant::now();
    let err = fx.rows(ReadCaller::Reader, |_| unreachable!("no hot journal"));
    assert!(
        matches!(&err, Err(LedgerError::Storage(m)) if m.contains("within a transaction")),
        "expected SQLite's nested transaction error, got: {err:?}"
    );
    assert!(started.elapsed() < WRITER_WAIT);
    drop(outer);

    let not_a_database = fx.dir.path().join("noise.sqlite");
    fs::write(&not_a_database, [7; 4096]).unwrap();
    let conn = Connection::open(&not_a_database).unwrap();
    let err = ReadGate::new(&not_a_database, None, LockSource::system())
        .begin(&conn, ReadCaller::Open)
        .unwrap_err();
    assert!(
        matches!(err, LedgerError::Integrity(_)),
        "expected Integrity for a file that is no database, got: {err:?}"
    );
}

thread_local! {
    static BLOCKER: Cell<Option<Connection>> = const { Cell::new(None) };
    static ATTEMPTS: Cell<u32> = const { Cell::new(0) };
}

/// Busy handler of a reader: counts the attempt. Never lets SQLite wait itself.
fn count(_: i32) -> bool {
    ATTEMPTS.set(ATTEMPTS.get() + 1);
    false
}

/// As [`count`], and the writer releases on the first busy answer.
fn count_and_release(calls: i32) -> bool {
    BLOCKER.set(None);
    count(calls)
}

fn read_past_blocker(
    fx: &mut Fixture,
    caller: ReadCaller,
    timing: &Timing<'_>,
    handler: fn(i32) -> bool,
) -> u32 {
    let writer = Connection::open(&fx.db).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    BLOCKER.set(Some(writer));
    ATTEMPTS.set(0);
    fx.conn.busy_handler(Some(handler)).unwrap();
    let rows = fx.rows_on(timing, caller, |_| {
        unreachable!("the writer holds no journal")
    });
    assert_eq!(rows.unwrap(), 1);
    ATTEMPTS.get()
}

#[test]
fn reader_retries_a_busy_ledger_until_the_writer_releases_it() {
    let mut fx = Fixture::new();
    for caller in [ReadCaller::Open, ReadCaller::Reader] {
        let attempts = read_past_blocker(&mut fx, caller, &SYSTEM_TIMING, count_and_release);
        assert_eq!(attempts, 1, "the writer released on the first busy answer");
    }
}

#[test]
fn wal_ledger_is_refused_once_the_writer_that_hid_its_mode_releases_it() {
    let mut fx = Fixture::new();
    let writer = Connection::open(&fx.db).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE;",
        )
        .unwrap();
    BLOCKER.set(Some(writer));
    ATTEMPTS.set(0);
    fx.conn.busy_handler(Some(count_and_release)).unwrap();
    let res = fx.rows(ReadCaller::Open, |_| unreachable!("no rollback journal"));
    assert_eq!(
        ATTEMPTS.get(),
        1,
        "the writer released on the first busy answer"
    );
    let expected = format!(
        "read-only ledger '{}' uses WAL mode; rollback-journal mode required",
        fx.db.display()
    );
    assert!(
        matches!(&res, Err(LedgerError::Integrity(m)) if *m == expected),
        "expected Integrity '{expected}', got: {res:?}"
    );
}

/// The clock moves by the pauses that the gate asks for, so a slow machine takes no attempt away.
#[test]
fn reader_polls_often_enough_to_meet_short_gaps_between_writers() {
    let mut fx = Fixture::new();
    let (start, spent) = (Instant::now(), Cell::new(Duration::ZERO));
    let timing = Timing {
        now: &|| start + spent.get(),
        pause: &|span| {
            spent.set(spent.get() + span);
            if spent.get() >= Duration::from_millis(200) {
                BLOCKER.set(None);
            }
        },
    };
    let attempts = read_past_blocker(&mut fx, ReadCaller::Reader, &timing, count);
    assert!(attempts >= 10, "only {attempts} attempts in 200 ms");
}

fn stamp(nonce: u8) -> JournalStamp {
    let fx_dir = TempDir::new().unwrap();
    let journal = fx_dir.path().join("stamp.sqlite-journal");
    fs::write(&journal, unsynced_journal(nonce)).unwrap();
    match probe_rollback_journal(&journal, ReadCaller::Open).unwrap() {
        JournalProbe::Hot(stamp) => stamp,
        JournalProbe::Clean => panic!("a non-zero header is a hot journal"),
    }
}

/// A pass on which SQLite required a rollback and nothing proved that no writer exists.
fn unheld(before: JournalStamp, after: JournalStamp) -> Pass<()> {
    Pass::Unheld {
        before,
        after: JournalProbe::Hot(after),
        granted: false,
        answer: WriterLock::NoReadLock,
    }
}

/// A pass on which SQLite granted the read and the lookup proved that no writer exists.
fn absent(before: JournalStamp, after: JournalStamp) -> Pass<()> {
    Pass::Unheld {
        before,
        after: JournalProbe::Hot(after),
        granted: true,
        answer: WriterLock::Absent,
    }
}

fn unasked(stamp: JournalStamp, granted: bool) -> Pass<()> {
    Pass::Unasked { stamp, granted }
}

fn unproven<T>(tx: T, stamp: JournalStamp, answer: WriterLock) -> Pass<T> {
    Pass::UnprovenShared { tx, stamp, answer }
}

/// A call that no lookup has told anything, with this record.
fn recorded(record: Option<RecoveryRecord>) -> Progress {
    Progress {
        record,
        ..Progress::START
    }
}

fn shown(shown: Shown, record: Option<RecoveryRecord>) -> Progress {
    Progress { shown, record }
}

#[test]
fn recovery_needs_one_journal_abandoned_on_every_pass_for_the_whole_grace() {
    let (journal, other) = (stamp(1), stamp(2));
    let start = Instant::now();
    let deadline = start + WRITER_WAIT;
    let at = |ms| start + Duration::from_millis(ms);
    let next = |pass, record, now| decide(pass, ReadCaller::Open, recorded(record), now, deadline);
    let seen = |stamp, ms| {
        Some(RecoveryRecord {
            stamp,
            since: at(ms),
        })
    };

    assert_eq!(
        next(unheld(journal, journal), None, start),
        Decision::Retry(recorded(seen(journal, 0)))
    );
    assert_eq!(
        next(unheld(journal, journal), seen(journal, 0), at(499)),
        Decision::Retry(recorded(seen(journal, 0)))
    );
    assert_eq!(
        next(unheld(journal, journal), seen(journal, 0), at(500)),
        Decision::Refuse(Refusal::RecoveryRequired)
    );
    // Another journal starts a new record, and one that changed during the pass clears it.
    assert_eq!(
        next(unheld(other, other), seen(journal, 0), at(900)),
        Decision::Retry(recorded(seen(other, 900)))
    );
    assert_eq!(
        next(unheld(journal, other), seen(journal, 0), at(900)),
        Decision::Retry(recorded(None))
    );
    let gone = Pass::<()>::Unheld {
        before: journal,
        after: JournalProbe::Clean,
        granted: false,
        answer: WriterLock::NoReadLock,
    };
    assert_eq!(
        next(gone, seen(journal, 0), at(900)),
        Decision::Retry(recorded(None))
    );
    // Any pass that does not see the journal abandoned clears the record, so a later one that
    // does starts the grace again.
    for (pass, seen_by_lookup) in [
        (Pass::CleanBusy, Shown::Nothing),
        (Pass::CleanRollback, Shown::Nothing),
        (Pass::HotBusy, Shown::Nothing),
        (Pass::ListedRollback, Shown::Writer),
        (
            unproven((), journal, WriterLock::Unprovable),
            Shown::Nothing,
        ),
    ] {
        assert_eq!(
            next(pass, seen(journal, 0), at(700)),
            Decision::Retry(shown(seen_by_lookup, None))
        );
    }
    assert_eq!(
        next(unheld(journal, journal), None, at(701)),
        Decision::Retry(recorded(seen(journal, 701)))
    );
}

#[test]
fn deadline_reports_what_the_last_pass_saw_and_never_shortens_recovery() {
    let (journal, other) = (stamp(1), stamp(2));
    let start = Instant::now();
    let deadline = start + WRITER_WAIT;
    let young = Some(RecoveryRecord {
        stamp: journal,
        since: deadline - Duration::from_millis(499),
    });
    let old = Some(RecoveryRecord {
        stamp: journal,
        since: start,
    });
    let just_before = deadline - Duration::from_nanos(1);

    for caller in [ReadCaller::Open, ReadCaller::Reader] {
        for (label, pass, record) in [
            ("young record", unheld(journal, journal), young),
            ("no record", unheld(journal, journal), None),
            ("changed stamp", unheld(journal, other), old),
            ("clean, rollback required", Pass::CleanRollback, old),
            ("clean, busy", Pass::CleanBusy, old),
            (
                "listed writer, rollback required",
                Pass::ListedRollback,
                old,
            ),
            ("busy after an older record", Pass::HotBusy, old),
        ] {
            assert_eq!(
                decide(pass, caller, recorded(record), deadline, deadline),
                Decision::Refuse(Refusal::Busy),
                "{label}"
            );
        }
        for (label, pass, record) in [
            ("young record", absent(journal, journal), young),
            ("no record", absent(journal, journal), None),
            ("changed stamp", absent(journal, other), old),
            ("no lookup due", unasked(journal, true), old),
        ] {
            assert_eq!(
                decide(pass, caller, recorded(record), deadline, deadline),
                Decision::Refuse(Refusal::WriterNotEstablished),
                "granted: {label}"
            );
        }
        assert_eq!(
            decide(
                unasked(journal, false),
                caller,
                recorded(old),
                deadline,
                deadline
            ),
            Decision::Refuse(Refusal::Busy)
        );
        for pass in [unheld(journal, journal), absent(journal, journal)] {
            assert_eq!(
                decide(pass, caller, recorded(old), deadline, deadline),
                Decision::Refuse(Refusal::RecoveryRequired)
            );
        }
        for pass in [Pass::CleanShared(1), Pass::ListedShared(1)] {
            assert_eq!(
                decide(pass, caller, recorded(old), deadline, deadline),
                Decision::Accept(1)
            );
        }
    }
    let unproven = |caller, now| {
        let pass = unproven(1, journal, WriterLock::Unprovable);
        decide(pass, caller, recorded(old), now, deadline)
    };
    assert_eq!(
        unproven(ReadCaller::Open, just_before),
        Decision::Retry(recorded(None))
    );
    assert_eq!(
        unproven(ReadCaller::Open, deadline),
        Decision::Refuse(Refusal::WriterNotEstablished)
    );
    assert_eq!(unproven(ReadCaller::Reader, deadline), Decision::Accept(1));

    let fx = Fixture::new();
    let busy = fx.gate().refusal_error(Refusal::Busy);
    let expected = format!(
        "ledger busy: '{}' could not be read within the 5 s wait for writers",
        fx.db.display()
    );
    assert!(matches!(busy, LedgerError::Storage(m) if m == expected));
}

#[test]
fn a_waiting_call_looks_up_the_writer_at_most_once_per_millisecond() {
    let fx = Fixture::new();
    for wait in [RECOVERY_GRACE, WRITER_WAIT] {
        fx.write_journal(&unsynced_journal(7));
        let (mut lookups, mut longest) = (0_u32, Duration::ZERO);
        let started = Instant::now();
        let mut last = None;
        let rows = fx.rows(ReadCaller::Open, |_| {
            lookups += 1;
            let previous = last.replace(started.elapsed());
            longest = longest.max(started.elapsed() - previous.unwrap_or_default());
            if wait < WRITER_WAIT && started.elapsed() >= wait {
                fs::remove_file(fx.journal()).unwrap();
            }
            Ok(WriterLock::Unprovable)
        });
        let elapsed = started.elapsed();
        println!("{lookups} lookups in {elapsed:?}, longest time between two {longest:?}");
        assert_eq!(rows.is_ok(), wait < WRITER_WAIT, "{rows:?}");
        assert!(elapsed >= wait);
        assert!(lookups > 1, "the call must ask again");
        assert!(
            u128::from(lookups) <= elapsed.as_millis() + 1,
            "{lookups} lookups in {elapsed:?}"
        );
    }
}

/// The pauses are recorded and not slept, so the machine's scheduling cannot change what is seen.
#[test]
fn a_pass_follows_a_lookup_after_the_poll_interval_and_not_when_the_next_lookup_is_due() {
    assert_eq!(POLL_INTERVAL, Duration::from_micros(50));
    let fx = Fixture::new();
    let gate = fx.gate();
    let started = Instant::now();
    let pauses = RefCell::new(Vec::new());
    let timing = Timing {
        now: &|| started + pauses.borrow().iter().sum::<Duration>(),
        pause: &|pause| pauses.borrow_mut().push(pause),
    };

    // The first lookup removes the journal, and the call returns after a single pause.
    fx.write_journal(&unsynced_journal(7));
    let tx = gate.begin_with(&fx.conn, ReadCaller::Open, &timing, |_| {
        assert_eq!(
            *pauses.borrow(),
            [],
            "one lookup is made, on the first pass"
        );
        fs::remove_file(fx.journal()).unwrap();
        Ok(WriterLock::Unprovable)
    });
    drop(tx.unwrap());
    assert_eq!(*pauses.borrow(), [POLL_INTERVAL]);

    // Between two lookups the passes go on at the same interval.
    pauses.borrow_mut().clear();
    fx.write_journal(&unsynced_journal(7));
    let mut passes_before = Vec::new();
    let tx = gate.begin_with(&fx.conn, ReadCaller::Open, &timing, |_| {
        passes_before.push(pauses.borrow().len());
        if passes_before.len() == 3 {
            fs::remove_file(fx.journal()).unwrap();
        }
        Ok(WriterLock::Unprovable)
    });
    drop(tx.unwrap());
    assert_eq!(passes_before, [0, 20, 40]);
    assert_eq!(*pauses.borrow(), [POLL_INTERVAL; 41]);

    // Production really sleeps for the pause it is given.
    let before = Instant::now();
    (SYSTEM_TIMING.pause)(LOOKUP_SPACING);
    assert!((SYSTEM_TIMING.now)() >= before + LOOKUP_SPACING);
}

/// Evidence that a test gives for each millisecond of one call, on a clock that moves by a quarter of
/// one at each pause. It records when each question was asked.
struct Scripted<'a> {
    clock: &'a Stepped,
    others: Direct<'a>,
    own: Direct<'a>,
    table: &'a dyn Fn(u128) -> WriterLock,
    others_asked: Vec<u128>,
    own_asked: Vec<u128>,
    table_read: Vec<u128>,
}

impl Evidence for Scripted<'_> {
    fn other_process_writes(&mut self) -> Option<bool> {
        let now = self.clock.elapsed().as_millis();
        self.others_asked.push(now);
        (self.others)(now)
    }

    fn own_process_writes(&mut self, _shared_held: bool) -> Option<bool> {
        let now = self.clock.elapsed().as_millis();
        self.own_asked.push(now);
        (self.own)(now)
    }

    fn table(&mut self, _shared_held: bool) -> Result<WriterLock, LedgerError> {
        let now = self.clock.elapsed().as_millis();
        self.table_read.push(now);
        Ok((self.table)(now))
    }
}

/// The answer of a direct question at each millisecond of a call.
type Direct<'a> = &'a dyn Fn(u128) -> Option<bool>;

/// What one call on scripted evidence gave, when it ended and when it asked.
struct Asked {
    rows: Result<i64, LedgerError>,
    ended: u128,
    others: Vec<u128>,
    own: Vec<u128>,
    table: Vec<u128>,
}

fn ask_scripted(
    fx: &Fixture,
    caller: ReadCaller,
    others: Direct<'_>,
    own: Direct<'_>,
    table: &dyn Fn(u128) -> WriterLock,
) -> Asked {
    let clock = Stepped::by(Duration::from_micros(250));
    let timing = Timing {
        now: &|| clock.now(),
        pause: &|span| clock.pause(span),
    };
    let mut evidence = Scripted {
        clock: &clock,
        others,
        own,
        table,
        others_asked: Vec::new(),
        own_asked: Vec::new(),
        table_read: Vec::new(),
    };
    let gate = fx.gate();
    let rows = gate
        .begin_asking(&fx.conn, caller, &timing, &mut evidence)
        .and_then(|tx| Ok(tx.query_row("SELECT count(*) FROM t", [], |row| row.get(0))?));
    Asked {
        rows,
        ended: clock.elapsed().as_millis(),
        others: evidence.others_asked,
        own: evidence.own_asked,
        table: evidence.table_read,
    }
}

const CALLERS: [ReadCaller; 2] = [ReadCaller::Open, ReadCaller::Reader];

fn no_writer(_: u128) -> Option<bool> {
    Some(false)
}

/// Each read of the lock table holds up every file lock of the host.
#[test]
fn the_table_is_read_ever_more_rarely_while_the_direct_questions_are_answered() {
    let fx = Fixture::new();
    let mut spread = vec![0, 1, 3, 7, 15, 31];
    spread.extend((63..=479).step_by(32));
    // The read that can confirm the grace is not put off.
    spread.push(500);
    for journal in [&unsynced_journal(7), SYNCED_JOURNAL] {
        fx.write_journal(journal);
        for caller in CALLERS {
            let asked = ask_scripted(&fx, caller, &no_writer, &no_writer, &|_| WriterLock::Absent);
            assert_requires_recovery(asked.rows, &fx.journal());
            assert_eq!(asked.table, spread);
            assert_eq!(asked.own, spread);
            assert_eq!(asked.others, (0..=500).collect::<Vec<_>>());
            assert_eq!(asked.ended, 500);
        }
    }
}

/// One read of the table can omit any entry. So few reads are enough only where a writer would be
/// found without them, and never where their misses admit a reader.
#[test]
fn the_table_is_read_at_every_lookup_where_its_misses_could_decide() {
    let fx = Fixture::new();
    fx.write_journal(&unsynced_journal(7));
    let every_lookup: Vec<_> = (0..=500).collect();
    let unknown = |_| None;
    let unanswered: [(Direct<'_>, Direct<'_>); 2] =
        [(&unknown, &no_writer), (&no_writer, &unknown)];
    for (others, own) in unanswered {
        for caller in CALLERS {
            let asked = ask_scripted(&fx, caller, others, own, &|_| WriterLock::Absent);
            assert_requires_recovery(asked.rows, &fx.journal());
            assert_eq!(asked.table, every_lookup);
        }
    }

    // The kernel stops answering, as when the path of the ledger names another file.
    let until_100 = |now| (now < 100).then_some(false);
    let asked = ask_scripted(&fx, ReadCaller::Reader, &until_100, &no_writer, &|_| {
        WriterLock::Absent
    });
    assert_requires_recovery(asked.rows, &fx.journal());
    let mut read = vec![0, 1, 3, 7, 15, 31, 63, 95];
    read.extend(100..=500);
    assert_eq!(asked.table, read);

    // This process describes each of its descriptors for an answer, so it is asked only where the
    // answer lets the table wait.
    let missed = |_| WriterLock::OwnLockMissed;
    let asked = ask_scripted(&fx, ReadCaller::Reader, &no_writer, &no_writer, &missed);
    assert_eq!(asked.rows.unwrap(), 1);
    assert_eq!(asked.table, every_lookup);
    assert_eq!(asked.own, []);
    let asked = ask_scripted(&fx, ReadCaller::Open, &unknown, &no_writer, &|_| {
        WriterLock::Absent
    });
    assert_eq!((asked.table, asked.own), (every_lookup, vec![]));
    let asked = ask_scripted(&fx, ReadCaller::Open, &no_writer, &no_writer, &|_| {
        WriterLock::Held
    });
    assert_eq!(
        (asked.rows.unwrap(), asked.table, asked.own),
        (1, vec![0], vec![])
    );
}

/// A writer that dies in the last moments of the wait still leaves room for the whole grace.
#[test]
fn a_writer_that_dies_a_grace_before_the_bound_still_requires_recovery() {
    let fx = Fixture::new();
    fx.write_journal(SYNCED_JOURNAL);
    for caller in CALLERS {
        let dies = |now| Some(now < 4_490);
        let asked = ask_scripted(&fx, caller, &dies, &no_writer, &|_| WriterLock::NoReadLock);
        assert_requires_recovery(asked.rows, &fx.journal());
        assert_eq!(asked.ended, 4_990);
        // The table was last read at 4,479 ms and would wait 32 ms, but another writer came and went.
        let returns = |now| Some(now < 4_000 || (4_480..4_490).contains(&now));
        let asked = ask_scripted(&fx, caller, &returns, &no_writer, &|_| {
            WriterLock::NoReadLock
        });
        assert_requires_recovery(asked.rows, &fx.journal());
        assert_eq!(asked.ended, 4_990);
    }
}

#[test]
fn a_writer_that_a_direct_question_finds_excuses_its_journal_whatever_the_table_omits() {
    let fx = Fixture::new();
    let omitted = |_| WriterLock::Absent;
    let from = |start: u128| move |now: u128| Some(now >= start);
    for caller in CALLERS {
        fx.write_journal(&unsynced_journal(7));
        let asked = ask_scripted(&fx, caller, &from(0), &no_writer, &omitted);
        assert_eq!((asked.rows.unwrap(), asked.ended), (1, 0));
        assert_eq!(asked.table, [], "a found writer needs no read of the table");
        // Another process is asked about at every lookup, this process with every read of the table.
        let asked = ask_scripted(&fx, caller, &from(490), &no_writer, &omitted);
        assert_eq!((asked.rows.unwrap(), asked.ended), (1, 490));
        let asked = ask_scripted(&fx, caller, &no_writer, &from(490), &omitted);
        assert_eq!((asked.rows.unwrap(), asked.ended), (1, 500));

        // SQLite asks for a rollback, so the writer is waited for. Its journal is never refused.
        let clears = |now: u128| {
            if now >= 2_000 && fx.journal().exists() {
                fs::remove_file(fx.journal()).unwrap();
            }
            Some(true)
        };
        // The question to this process comes with a read of the table: 63 ms and 61 times 32 ms.
        for (others, own, ended) in [
            (&clears as Direct<'_>, &no_writer as Direct<'_>, 2_000),
            (&no_writer, &clears, 2_015),
        ] {
            fx.write_journal(SYNCED_JOURNAL);
            let asked = ask_scripted(&fx, caller, others, own, &omitted);
            assert_eq!((asked.rows.unwrap(), asked.ended), (1, ended));
        }
    }
}

/// Another journal can belong to a writer that no lookup has seen yet.
#[test]
fn another_journal_ends_the_spacing_that_the_first_one_had_reached() {
    let fx = Fixture::new();
    let longer = [unsynced_journal(7), vec![0; 512]].concat();
    for other in [unsynced_journal(8), longer] {
        fx.write_journal(&unsynced_journal(7));
        let table = |now| {
            match now {
                31 => fx.write_journal(&other),
                35 => fs::remove_file(fx.journal()).unwrap(),
                _ => {}
            }
            WriterLock::Unprovable
        };
        let asked = ask_scripted(&fx, ReadCaller::Open, &no_writer, &no_writer, &table);
        assert_eq!(asked.rows.unwrap(), 1);
        assert_eq!(asked.table, [0, 1, 3, 7, 15, 31, 32, 33, 35]);
    }
}

/// One wait ends when the journal goes, and another connection's exclusive lock starts the next one
/// before the reader can get in between.
#[test]
fn two_waits_that_follow_one_another_share_one_bound() {
    two_waits(Stepped::new());
    assert_quick(|| two_waits(Stepped::coarse()));
}

/// Real time of a call that waits twice on the clock `entered`.
fn two_waits(entered: Stepped) -> Duration {
    let fx = Fixture::new();
    fx.write_journal(&unsynced_journal(7));
    let connect = |wait| {
        let conn = Connection::open(&fx.db).unwrap();
        conn.busy_timeout(wait).unwrap();
        conn
    };
    std::thread::scope(|scope| {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let mut held_back = Some((connect(WRITER_WAIT * 6), released));
        let third = connect(Duration::ZERO);
        let timing = Timing {
            now: &|| entered.now(),
            pause: &|span| entered.pause(span),
        };
        let started = Instant::now();
        let res = fx.rows_on(&timing, ReadCaller::Open, |_| {
            if entered.elapsed() < Duration::from_secs(2) {
                return Ok(WriterLock::Unprovable);
            }
            let (writer, released) = held_back.take().expect("the journal is gone");
            fs::remove_file(fx.journal()).unwrap();
            scope.spawn(move || {
                writer.execute_batch("BEGIN EXCLUSIVE;").unwrap();
                let _ = released.recv();
            });
            // The gate still holds SHARED, so the writer waits with the lock that keeps others out.
            let asked = Instant::now();
            while third
                .query_row("SELECT count(*) FROM t", [], |_| Ok(()))
                .is_ok()
            {
                assert!(asked.elapsed() < WRITER_WAIT, "the writer must be waiting");
                std::thread::sleep(POLL_INTERVAL);
            }
            Ok(WriterLock::Unprovable)
        });
        let (elapsed, real) = (entered.elapsed(), started.elapsed());
        drop(release);
        assert!(held_back.is_none(), "the first wait must have ended");
        assert!(
            matches!(&res, Err(LedgerError::Storage(m)) if m.starts_with("ledger busy: ")),
            "expected ledger busy, got: {res:?}"
        );
        assert_eq!(elapsed, WRITER_WAIT, "one bound for both waits");
        real
    })
}

/// Without a free descriptor SQLite requires a rollback of journals that it reads through otherwise.
/// The process still holds a descriptor of the journal, so only the gate's own check can notice.
#[cfg(unix)]
mod shortage {
    use std::process::Command;

    use super::*;
    use crate::SqliteLedger;

    const CHILD_ENV: &str = "HANDFEST_GATE_SHORTAGE";

    /// Runs the named test of this module again in a process with 64 descriptors. False in that
    /// process.
    fn ran_in_a_child_with_few_descriptors(test: &str) -> bool {
        if std::env::var_os(CHILD_ENV).is_some() {
            return false;
        }
        let output = Command::new("sh")
            .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", &format!("read_gate::tests::shortage::{test}")])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    fn assert_shortage_is_reported(caller: ReadCaller, journal: &[u8]) {
        let fx = Fixture::new();
        // An idle writable handle holds no lock, and makes the probe retain its descriptor.
        let _idle = SqliteLedger::open(fx.dir.path().join("idle.sqlite")).unwrap();
        fx.write_journal(journal);
        let read = || fx.rows(ReadCaller::Reader, |_| Ok(WriterLock::Unprovable));
        assert_eq!(read().unwrap(), 1);

        let taken: Vec<_> = std::iter::from_fn(|| fs::File::open("/dev/null").ok()).collect();
        assert!(!taken.is_empty());
        let pauses = Cell::new(0_u32);
        let timing = Timing {
            now: &Instant::now,
            pause: &|span| {
                pauses.set(pauses.get() + 1);
                std::thread::sleep(span);
            },
        };
        // Load can only lengthen a call, so one short one shows that it does not wait.
        let call = || {
            let started = Instant::now();
            let refused = fx.rows_on(&timing, caller, |_| Ok(WriterLock::Unprovable));
            (refused, started.elapsed() < RECOVERY_GRACE)
        };
        let (mut refused, mut is_quick) = call();
        for _ in 1..20 {
            if is_quick {
                break;
            }
            (refused, is_quick) = call();
        }
        drop(taken);
        let expected = format!(
            "no file descriptor is free to open rollback journal '{}': ",
            fx.journal().display()
        );
        assert!(
            matches!(&refused, Err(LedgerError::Storage(m)) if m.starts_with(&expected)),
            "expected Storage starting '{expected}', got: {refused:?}"
        );
        assert_eq!(pauses.get(), 0, "must not wait");
        assert!(is_quick, "every refusal was late");
        assert_eq!(fs::read(fx.journal()).unwrap(), journal);
        assert_eq!(read().unwrap(), 1);
    }

    #[test]
    fn zeroed_magic_journal_is_not_reported_as_recovery_when_no_descriptor_is_free() {
        let name = "zeroed_magic_journal_is_not_reported_as_recovery_when_no_descriptor_is_free";
        if !ran_in_a_child_with_few_descriptors(name) {
            assert_shortage_is_reported(ReadCaller::Reader, &unsynced_journal(7));
        }
    }

    #[test]
    fn zero_bytes_journal_is_not_reported_as_busy_when_no_descriptor_is_free() {
        let name = "zero_bytes_journal_is_not_reported_as_busy_when_no_descriptor_is_free";
        if !ran_in_a_child_with_few_descriptors(name) {
            assert_shortage_is_reported(ReadCaller::Reader, &[0; 28]);
        }
    }

    #[test]
    fn new_open_reports_the_shortage_beside_a_zeroed_magic_journal() {
        let name = "new_open_reports_the_shortage_beside_a_zeroed_magic_journal";
        if !ran_in_a_child_with_few_descriptors(name) {
            assert_shortage_is_reported(ReadCaller::Open, &unsynced_journal(7));
        }
    }

    #[test]
    fn new_open_reports_the_shortage_beside_a_zero_bytes_journal() {
        let name = "new_open_reports_the_shortage_beside_a_zero_bytes_journal";
        if !ran_in_a_child_with_few_descriptors(name) {
            assert_shortage_is_reported(ReadCaller::Open, &[0; 28]);
        }
    }
}

#[test]
fn open_reader_reads_past_a_hot_journal_only_where_the_evidence_is_permanently_unavailable() {
    use WriterLock::{NoReadLock, OwnLockMissed, Unprovable};

    let journal = stamp(1);
    let start = Instant::now();
    let deadline = start + WRITER_WAIT;
    let at = |ms| start + Duration::from_millis(ms);
    let missed = Shown::MissedSince(start);
    let next = |caller, answer, before, ms| {
        let pass = unproven("rows", journal, answer);
        decide(pass, caller, shown(before, None), at(ms), deadline)
    };
    let reader = |answer, before, ms| next(ReadCaller::Reader, answer, before, ms);
    let retry = |shown_now| Decision::Retry(shown(shown_now, None));

    // The environment rules out a proof: at once, unless this very call has made one.
    for before in [Shown::Nothing, missed, Shown::Writer] {
        assert_eq!(reader(Unprovable, before, 0), Decision::Accept("rows"));
    }
    assert_eq!(
        reader(Unprovable, Shown::Absence, 4999),
        retry(Shown::Absence)
    );
    // A missed own lock counts only once misses alone have filled the grace.
    assert_eq!(reader(OwnLockMissed, Shown::Nothing, 0), retry(missed));
    assert_eq!(reader(OwnLockMissed, missed, 499), retry(missed));
    assert_eq!(reader(OwnLockMissed, missed, 500), Decision::Accept("rows"));
    for before in [Shown::Writer, Shown::Absence] {
        assert_eq!(reader(OwnLockMissed, before, 4999), retry(before));
    }
    // A lookup without the read lock never counts, and a new open never reads past the journal.
    for before in [Shown::Nothing, missed] {
        assert_eq!(reader(NoReadLock, before, 4999), retry(before));
        for answer in [Unprovable, NoReadLock] {
            let opened = next(ReadCaller::Open, answer, before, 4999);
            assert_eq!(opened, retry(before));
        }
        let opened = next(ReadCaller::Open, OwnLockMissed, before, 5000);
        assert_eq!(opened, Decision::Refuse(Refusal::WriterNotEstablished));
    }
}

#[test]
fn what_a_call_has_shown_never_moves_back() {
    let now = Instant::now();
    let later = now + Duration::from_secs(1);
    let missed = Shown::MissedSince(now);
    for (before, answer, after) in [
        (Shown::Nothing, None, Shown::Nothing),
        (Shown::Nothing, Some(WriterLock::Unprovable), Shown::Nothing),
        (Shown::Nothing, Some(WriterLock::NoReadLock), Shown::Nothing),
        (Shown::Nothing, Some(WriterLock::Held), Shown::Writer),
        (Shown::Nothing, Some(WriterLock::Absent), Shown::Absence),
        (missed, Some(WriterLock::OwnLockMissed), missed),
        (missed, Some(WriterLock::Held), Shown::Writer),
        (missed, Some(WriterLock::Absent), Shown::Absence),
        (
            Shown::Writer,
            Some(WriterLock::OwnLockMissed),
            Shown::Writer,
        ),
        (Shown::Writer, Some(WriterLock::Absent), Shown::Absence),
        (
            Shown::Absence,
            Some(WriterLock::OwnLockMissed),
            Shown::Absence,
        ),
        (Shown::Absence, Some(WriterLock::Held), Shown::Absence),
        (Shown::Absence, None, Shown::Absence),
    ] {
        assert_eq!(before.after(answer, later), after, "{before:?}, {answer:?}");
    }
}

#[test]
fn inconclusive_pass_keeps_a_record_only_after_a_proof_and_never_reports_it() {
    let (journal, other) = (stamp(1), stamp(2));
    let start = Instant::now();
    let deadline = start + WRITER_WAIT;
    let now = start + Duration::from_millis(900);
    let old = Some(RecoveryRecord {
        stamp: journal,
        since: start,
    });
    type MakePass<'a> = &'a dyn Fn() -> Pass<()>;
    let miss = |stamp| unproven((), stamp, WriterLock::OwnLockMissed);
    let missed = Shown::MissedSince(now);
    let granted = || unasked(journal, true);
    let refused = || unasked(journal, false);
    let cases: [(&str, MakePass, Shown, _); 7] = [
        ("miss after a proof", &|| miss(journal), Shown::Absence, old),
        ("miss, other journal", &|| miss(other), Shown::Absence, None),
        ("granted after a proof", &granted, Shown::Absence, old),
        ("granted without a proof", &granted, Shown::Nothing, None),
        ("granted, once listed", &granted, Shown::Writer, None),
        ("refused", &refused, Shown::Nothing, old),
        (
            "refused, other journal",
            &|| unasked(other, false),
            Shown::Absence,
            None,
        ),
    ];
    for (label, pass, before, kept) in cases {
        for caller in [ReadCaller::Open, ReadCaller::Reader] {
            let progress = shown(before, old);
            let decided = decide(pass(), caller, progress, now, deadline);
            assert_eq!(decided, Decision::Retry(shown(before, kept)), "{label}");
        }
    }
    // SQLite granted the read, which contradicts a record of its rollback answers alone.
    let decided = decide(
        miss(journal),
        ReadCaller::Open,
        recorded(old),
        now,
        deadline,
    );
    assert_eq!(decided, Decision::Retry(shown(missed, None)));
}

/// Writers in separate processes, with lock evidence supplied or withheld through [`LockSource`].
/// Supplying the initial namespace is sound here: every writer is a child of the test or dead.
#[cfg(target_os = "linux")]
pub(super) mod linux {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::{symlink, MetadataExt};
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

    use super::*;
    use crate::preflight::{defer_fd_for_test, deferred_fd_count};
    use crate::SqliteLedger;

    const WRITER_DB_ENV: &str = "HANDFEST_GATE_WRITER_DB";
    const ALONE_ENV: &str = "HANDFEST_GATE_ALONE";
    const READY: &str = "HANDFEST_GATE_WRITER_READY";
    const UNSYNCED_WRITE: &str =
        "BEGIN IMMEDIATE; INSERT INTO quota_calls VALUES ('uncommitted', 1);";
    /// Overflows the page cache, so the journal header is synced and readers are blocked.
    const SPILLED_WRITE: &str = "PRAGMA cache_size = 5; BEGIN IMMEDIATE; \
        WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000) \
        INSERT INTO quota_calls SELECT printf('uncommitted-%0100d', i), 1 FROM n;";

    /// Runs `test` in a child process, where no other test uses the descriptor registry. False in that
    /// child.
    fn ran_alone(test: &str) -> bool {
        if std::env::var_os(ALONE_ENV).is_some() {
            return false;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(format!("read_gate::tests::linux::{test}"))
            .env(ALONE_ENV, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "child failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    /// Another process with its own connection. Every batch has completed when a call returns.
    struct Peer {
        child: Child,
        stdin: ChildStdin,
        stdout: BufReader<ChildStdout>,
    }

    impl Peer {
        fn start(db: &Path, sql: &str) -> Self {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "read_gate::tests::linux::peer_helper"])
                .arg("--nocapture")
                .env(WRITER_DB_ENV, db)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let stdin = child.stdin.take().unwrap();
            let stdout = BufReader::new(child.stdout.take().unwrap());
            let mut peer = Self {
                child,
                stdin,
                stdout,
            };
            peer.execute(sql);
            peer
        }

        fn execute(&mut self, sql: &str) {
            writeln!(self.stdin, "{sql}").unwrap();
            let mut line = String::new();
            while !line.contains(READY) {
                line.clear();
                assert_ne!(self.stdout.read_line(&mut line).unwrap(), 0, "peer ended");
            }
        }

        fn kill(mut self) {
            self.child.kill().unwrap();
            self.child.wait().unwrap();
        }
    }

    impl Drop for Peer {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// Runs only as the child of [`Peer::start`].
    #[test]
    fn peer_helper() {
        let Some(db) = std::env::var_os(WRITER_DB_ENV) else {
            return;
        };
        let conn = Connection::open(db).unwrap();
        for sql in std::io::stdin().lines() {
            conn.execute_batch(&sql.unwrap()).unwrap();
            println!("{READY}");
        }
    }

    /// An empty ledger, so every committed snapshot has zero receipts and no quota rows.
    fn ledger(dir: &TempDir) -> PathBuf {
        let db = dir.path().join("ledger.sqlite");
        drop(SqliteLedger::open(&db).unwrap());
        fs::canonicalize(&db).unwrap()
    }

    /// Database and journal bytes, read by another process so that no descriptor of the database
    /// is closed here, which would drop this process's locks on it.
    fn stored_bytes(db: &Path) -> (Vec<u8>, Vec<u8>) {
        let read = |path: &Path| {
            let output = Command::new("cat").arg(path).output().unwrap();
            assert!(output.status.success(), "{} must exist", path.display());
            output.stdout
        };
        (read(db), read(&append_suffix(db, "-journal")))
    }

    fn source(dir: &TempDir, name: &str, namespace: &str, lock_table: &Path) -> LockSource {
        let pid_namespace = dir.path().join(name);
        symlink(namespace, &pid_namespace).unwrap();
        LockSource {
            pid_namespace,
            lock_table: lock_table.to_path_buf(),
            own_descriptors: None,
        }
    }

    /// The system's table as it was while this process held SQLite's SHARED lock on `db` and no
    /// writer existed. A copy is used because the kernel can omit any entry from one read of a table
    /// that is longer than a page and changes meanwhile, which other tests' locks cause.
    pub(in crate::read_gate) fn proven(dir: &TempDir, db: &Path) -> LockSource {
        let reader = SqliteLedger::open_read_only(db).unwrap();
        let own_lock = format!(":{} 1073741826 1073742335", fs::metadata(db).unwrap().ino());
        let table = reader
            .with_read_snapshot(|_| {
                Ok((0..100)
                    .map(|_| fs::read_to_string("/proc/locks").unwrap())
                    .find(|table| table.contains(&own_lock)))
            })
            .unwrap()
            .expect("the table must list a lock that is held throughout");
        let copy = dir.path().join("locks");
        fs::write(&copy, table).unwrap();
        source(dir, "proven", "pid:[4026531836]", &copy)
    }

    /// The same evidence, with the direct questions of a real handle before it.
    fn asking(source: &LockSource) -> LockSource {
        LockSource {
            own_descriptors: LockSource::system().own_descriptors,
            ..source.clone()
        }
    }

    fn no_table(dir: &TempDir) -> LockSource {
        let missing = dir.path().join("missing");
        source(dir, "no-table", "pid:[4026531836]", &missing)
    }

    /// The calls of `read` see a stepped clock, also through the timing that it is given.
    fn assert_storage_at_bound<T: std::fmt::Debug>(
        read: impl FnOnce(&Timing<'_>) -> Result<T, LedgerError>,
        prefix: &str,
    ) {
        storage_at_bound(Stepped::new(), read, prefix);
    }

    /// The same for a call that can be repeated, whose real time counts as well.
    fn assert_quick_storage_at_bound<T: std::fmt::Debug>(
        read: impl Fn() -> Result<T, LedgerError>,
        prefix: &str,
    ) {
        assert_storage_at_bound(|_| read(), prefix);
        assert_quick(|| storage_at_bound(Stepped::coarse(), |_| read(), prefix));
    }

    /// Real time of `read` on `clock`.
    fn storage_at_bound<T: std::fmt::Debug>(
        clock: Stepped,
        read: impl FnOnce(&Timing<'_>) -> Result<T, LedgerError>,
        prefix: &str,
    ) -> Duration {
        let clock = Rc::new(clock);
        let installed = install(Rc::clone(&clock) as Rc<dyn Watch>);
        let started = Instant::now();
        let res = read(&Timing {
            now: &|| clock.now(),
            pause: &|span| clock.pause(span),
        });
        let elapsed = started.elapsed();
        drop(installed);
        assert!(
            matches!(&res, Err(LedgerError::Storage(m)) if m.starts_with(prefix)),
            "expected Storage starting '{prefix}', got: {res:?}"
        );
        assert_eq!(clock.elapsed(), WRITER_WAIT);
        elapsed
    }

    fn open(db: &Path, source: &LockSource) -> Result<SqliteLedger, LedgerError> {
        SqliteLedger::open_read_only_with(db, source.clone())
    }

    #[test]
    fn killed_writer_requires_recovery_where_its_absence_is_proven_or_sqlite_says_so() {
        for (label, sql, magic) in [
            ("zeroed magic", UNSYNCED_WRITE, 0),
            ("synced magic", SPILLED_WRITE, 0xd9),
        ] {
            let dir = TempDir::new().unwrap();
            let db = ledger(&dir);
            let journal = append_suffix(&db, "-journal");
            let mut sources = vec![proven(&dir, &db)];
            if magic != 0 {
                sources.push(no_table(&dir));
            }
            sources.extend(sources.clone().iter().map(asking));
            let readers: Vec<_> = sources.iter().map(|s| open(&db, s).unwrap()).collect();
            Peer::start(&db, sql).kill();
            let before = stored_bytes(&db);
            assert_eq!(before.1[0], magic, "{label}");

            let mut second_reader = None;
            for _ in 0..2 {
                for (source, reader) in sources.iter().zip(&readers) {
                    assert_requires_recovery(open(&db, source), &journal);
                    assert_requires_recovery(reader.verify_integrity(), &journal);
                }
                // The second round runs beside another process's read lock. That connection could
                // recover the journal, so it starts reading while the journal is out of its way.
                second_reader.get_or_insert_with(|| {
                    let aside = dir.path().join("aside");
                    fs::rename(&journal, &aside).unwrap();
                    let peer = Peer::start(&db, "BEGIN; SELECT count(*) FROM sqlite_master;");
                    fs::rename(&aside, &journal).unwrap();
                    peer
                });
            }
            assert_eq!(stored_bytes(&db), before, "{label}");
        }
    }

    #[test]
    fn killed_writer_is_not_established_without_proof_that_no_writer_exists() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let meta = fs::metadata(&db).unwrap();
        let other_device = dir.path().join("other-device");
        let own_lock = format!(
            "1: POSIX  ADVISORY  READ {} fff:fff:{} 1073741826 1073742335\n",
            std::process::id(),
            meta.ino()
        );
        fs::write(&other_device, own_lock).unwrap();
        let empty = dir.path().join("empty");
        fs::write(&empty, "").unwrap();
        let initial = "pid:[4026531836]";
        // It lists the reader, so the namespace alone rules out a proof. A copy, because a read of the
        // system's table takes long while other processes change their locks.
        let listed = proven(&dir, &db).lock_table;
        let sources = [
            no_table(&dir),
            source(&dir, "other-namespace", "pid:[4026531837]", &listed),
            source(&dir, "other-device-link", initial, &other_device),
            source(&dir, "empty-link", initial, &empty),
        ];
        let sources = [sources.each_ref().map(asking), sources].concat();
        let readers: Vec<_> = sources.iter().map(|s| open(&db, s).unwrap()).collect();
        Peer::start(&db, UNSYNCED_WRITE).kill();
        let before = stored_bytes(&db);

        for reader in &readers {
            assert_eq!(reader.verify_integrity().unwrap(), 0);
        }
        std::thread::scope(|scope| {
            for source in &sources {
                let db = &db;
                scope.spawn(move || {
                    let expected = format!(
                        "writer not established: rollback journal '{}-journal' may need recovery",
                        db.display()
                    );
                    assert_quick_storage_at_bound(|| open(db, source), &expected);
                });
            }
        });
        assert_eq!(stored_bytes(&db), before);
    }

    /// A read-only connection to a ledger, and the gate over lock tables that a test chooses from
    /// before each lookup. The real lookup reads them, for the real file identity.
    ///
    /// The tables are written beforehand. Written during a call, they made it wait for the test's own
    /// disk writes: one such lookup took 2.2 s beside synced writers.
    struct SuppliedTable {
        gate: ReadGate,
        conn: Connection,
        tables: Vec<(String, LockSource)>,
        file: Option<(u64, u64)>,
    }

    /// The chosen tables, after the direct questions of the gate if its source asks them.
    struct Supplied<'g, F> {
        gate: &'g ReadGate,
        table: F,
    }

    impl<F: FnMut(bool) -> Result<WriterLock, LedgerError>> Evidence for Supplied<'_, F> {
        fn other_process_writes(&mut self) -> Option<bool> {
            self.gate.other_process_writes()
        }

        fn own_process_writes(&mut self, shared_held: bool) -> Option<bool> {
            self.gate.own_process_writes(shared_held)
        }

        fn table(&mut self, shared_held: bool) -> Result<WriterLock, LedgerError> {
            (self.table)(shared_held)
        }
    }

    impl SuppliedTable {
        fn asking(mut self) -> Self {
            self.gate.source = asking(&self.gate.source);
            self
        }

        fn new(dir: &TempDir, db: &Path, name: &str, tables: &[&str]) -> Self {
            let written = tables.iter().enumerate().map(|(i, content)| {
                let table = dir.path().join(format!("{name}-table-{i}"));
                fs::write(&table, content).unwrap();
                let link = format!("{name}-link-{i}");
                let source = source(dir, &link, "pid:[4026531836]", &table);
                (content.to_string(), source)
            });
            let tables: Vec<_> = written.collect();
            let meta = fs::metadata(db).unwrap();
            let file = Some((meta.dev(), meta.ino()));
            let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
            let conn = Connection::open_with_flags(db, flags).unwrap();
            conn.busy_timeout(Duration::ZERO).unwrap();
            Self {
                gate: ReadGate::new(db, file, tables[0].1.clone()),
                conn,
                tables,
                file,
            }
        }

        /// One call. `next_table` gives the table that each of its lookups reads.
        fn read<'t>(
            &self,
            caller: ReadCaller,
            next_table: impl FnMut() -> &'t str,
        ) -> Result<i64, LedgerError> {
            self.read_timed(caller, &SYSTEM_TIMING, next_table)
        }

        fn read_timed<'t>(
            &self,
            caller: ReadCaller,
            timing: &Timing<'_>,
            mut next_table: impl FnMut() -> &'t str,
        ) -> Result<i64, LedgerError> {
            let table = |shared_held| {
                let next = next_table();
                let (_, source) = self.tables.iter().find(|(table, _)| table == next).unwrap();
                source.writer_of(self.file, shared_held)
            };
            let gate = &self.gate;
            let mut evidence = Supplied { gate, table };
            let tx = gate.begin_asking(&self.conn, caller, timing, &mut evidence)?;
            Ok(tx.query_row("SELECT count(*) FROM quota_calls", [], |row| row.get(0))?)
        }
    }

    const NAMED_CALLERS: [(ReadCaller, &str); 2] = [
        (ReadCaller::Open, "new-open"),
        (ReadCaller::Reader, "open-reader"),
    ];

    #[test]
    fn abandoned_journal_requires_recovery_however_misses_and_proofs_of_absence_fall() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let own_lock = fs::read_to_string(proven(&dir, &db).lock_table).unwrap();
        // The registry counts the file, as it does for every handle that asks the kernel about it.
        let _counted = SqliteLedger::open_read_only(&db).unwrap();
        Peer::start(&db, UNSYNCED_WRITE).kill();
        let before = stored_bytes(&db);
        assert_eq!(before.1[..8], [0; 8]);
        for (caller, name) in NAMED_CALLERS {
            for (miss_first, asks) in [(true, false), (false, false), (true, true), (false, true)] {
                let tables = [&own_lock, ""];
                let name = format!("{name}-{miss_first}-{asks}");
                let mut supplied = SuppliedTable::new(&dir, &db, &name, &tables);
                if asks {
                    supplied = supplied.asking();
                }
                let mut tables = tables.iter().cycle().skip(usize::from(miss_first));
                let mut lookups = 0;
                let started = Instant::now();
                let res = supplied.read(caller, || {
                    lookups += 1;
                    tables.next().unwrap()
                });
                let elapsed = started.elapsed();
                assert_requires_recovery(res, &append_suffix(&db, "-journal"));
                assert!(elapsed >= RECOVERY_GRACE && elapsed < WRITER_WAIT);
                assert!(lookups > 2, "misses and proofs must have been mixed");
            }
        }
        assert_eq!(stored_bytes(&db), before);
    }

    #[test]
    fn live_writer_that_a_table_omits_is_not_reported_as_recovery_and_is_read_once_listed() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let own_lock = fs::read_to_string(proven(&dir, &db).lock_table).unwrap();
        let _writer = Peer::start(&db, UNSYNCED_WRITE);
        let reserved = format!(
            ":{} 1073741825 1073741825",
            fs::metadata(&db).unwrap().ino()
        );
        let listed = (0..100)
            .map(|_| fs::read_to_string("/proc/locks").unwrap())
            .find(|table| table.contains(&reserved))
            .expect("the table must list a lock that is held throughout");
        let before = stored_bytes(&db);
        for (caller, name) in NAMED_CALLERS {
            let supplied = SuppliedTable::new(&dir, &db, name, &[&own_lock, "", &listed]);
            // The first two tables omit the writer: one lists the reader and one lists nothing.
            let mut tables = [&own_lock[..], "", "", &listed].into_iter();
            let rows = supplied.read(caller, || tables.next().expect("the writer is listed"));
            assert_eq!(rows.unwrap(), 0, "only the committed snapshot is read");
            assert_eq!(tables.next(), None);
        }
        assert_eq!(stored_bytes(&db), before);
    }

    /// The table lists the reader and never the writer, as when every read of a grace omits it. The
    /// kernel itself is asked about the ledger, and about this process.
    #[test]
    fn live_writer_that_no_table_lists_is_read_and_a_killed_one_still_requires_recovery() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let source = LockSource {
            own_descriptors: LockSource::system().own_descriptors,
            ..proven(&dir, &db)
        };
        let reader = open(&db, &source).unwrap();
        let assert_read = |writer: &str| {
            let hot = probe_rollback_journal(&append_suffix(&db, "-journal"), ReadCaller::Reader);
            assert!(matches!(hot, Ok(JournalProbe::Hot(_))), "{writer}");
            let opened = open(&db, &source).and_then(|ledger| ledger.verify_integrity());
            assert_eq!(opened.unwrap(), 0, "{writer}, new open");
            assert_eq!(reader.verify_integrity().unwrap(), 0, "{writer}, reader");
        };

        let own = Connection::open(&db).unwrap();
        own.execute_batch(UNSYNCED_WRITE).unwrap();
        assert_read("a writer in this process");
        own.execute_batch("ROLLBACK;").unwrap();

        let writer = Peer::start(&db, UNSYNCED_WRITE);
        assert_read("a writer in another process");
        writer.kill();
        let journal = append_suffix(&db, "-journal");
        assert_requires_recovery(open(&db, &source), &journal);
        assert_requires_recovery(reader.verify_integrity(), &journal);
    }

    #[test]
    fn own_lock_that_is_never_listed_admits_an_open_reader_only_after_the_grace() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let empty = dir.path().join("empty");
        fs::write(&empty, "").unwrap();
        let never_listed = source(&dir, "empty-link", "pid:[4026531836]", &empty);
        let reader = open(&db, &never_listed).unwrap();
        let _writer = Peer::start(&db, UNSYNCED_WRITE);
        let started = Instant::now();
        assert_eq!(reader.verify_integrity().unwrap(), 0);
        let elapsed = started.elapsed();
        assert!(
            elapsed >= RECOVERY_GRACE && elapsed < WRITER_WAIT,
            "waited {elapsed:?}"
        );
    }

    #[test]
    fn proof_of_absence_without_a_confirmed_grace_is_writer_not_established_at_the_bound() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let own_lock = fs::read_to_string(proven(&dir, &db).lock_table).unwrap();
        // As above.
        let _counted = SqliteLedger::open_read_only(&db).unwrap();
        Peer::start(&db, UNSYNCED_WRITE).kill();
        let before = stored_bytes(&db);
        let supplied = |name: &str| SuppliedTable::new(&dir, &db, name, &[&own_lock, ""]);
        let late = [supplied("late"), supplied("late-asking").asking()];
        let once = NAMED_CALLERS.map(|(caller, name)| (caller, supplied(name)));
        let once_asking = NAMED_CALLERS
            .map(|(caller, name)| (caller, supplied(&format!("{name}-asking")).asking()));
        // One proof, and then only misses.
        let read_with_one_proof = |(caller, supplied): (ReadCaller, SuppliedTable)| {
            let mut proof = Some(&own_lock[..]);
            let read = |timing: &Timing<'_>| {
                supplied.read_timed(caller, timing, || proof.take().unwrap_or(""))
            };
            assert_storage_at_bound(read, "writer not established: ");
        };
        // Misses until much less than the grace remains, and then only proofs.
        let late_proof = WRITER_WAIT - RECOVERY_GRACE / 5;
        std::thread::scope(|scope| {
            for call in once.into_iter().chain(once_asking) {
                scope.spawn(move || read_with_one_proof(call));
            }
            for late in &late {
                let read = |timing: &Timing<'_>| {
                    let started = (timing.now)();
                    let table_now =
                        || [&own_lock, ""][usize::from((timing.now)() - started < late_proof)];
                    late.read_timed(ReadCaller::Open, timing, table_now)
                };
                assert_storage_at_bound(read, "writer not established: ");
            }
        });
        assert_eq!(stored_bytes(&db), before);
    }

    #[test]
    fn short_journal_of_zero_bytes_requires_recovery_where_absence_is_proven() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let proven = proven(&dir, &db);
        let sources = [asking(&proven), proven];
        let readers = sources.each_ref().map(|s| open(&db, s).unwrap());
        let journal = append_suffix(&db, "-journal");
        fs::write(&journal, [0; 10]).unwrap();
        let before = stored_bytes(&db);
        for (source, reader) in sources.iter().zip(&readers) {
            assert_requires_recovery(open(&db, source), &journal);
            assert_requires_recovery(reader.verify_integrity(), &journal);
        }
        assert_eq!(stored_bytes(&db), before);
    }

    #[test]
    fn unreadable_lock_evidence_is_storage_at_once_for_a_new_open_and_an_open_reader() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let evidence = source(&dir, "directory", "pid:[4026531836]", dir.path());
        let reader = open(&db, &evidence).unwrap();
        let asking_reader = open(&db, &asking(&evidence)).unwrap();
        assert_eq!(
            reader.verify_integrity().unwrap(),
            0,
            "no journal, no lookup"
        );
        fs::write(append_suffix(&db, "-journal"), unsynced_journal(7)).unwrap();
        let before = stored_bytes(&db);
        let started = Instant::now();
        let results = [
            reader.verify_integrity().map(drop),
            open(&db, &evidence).map(drop),
            asking_reader.verify_integrity().map(drop),
            open(&db, &asking(&evidence)).map(drop),
        ];
        assert!(started.elapsed() < WRITER_WAIT);
        let expected = format!("cannot read lock evidence '{}': ", dir.path().display());
        for res in results {
            assert!(
                matches!(&res, Err(LedgerError::Storage(m)) if m.starts_with(&expected)),
                "expected Storage starting '{expected}', got: {res:?}"
            );
        }
        assert_eq!(stored_bytes(&db), before);
    }

    /// The reader goes on reading the file it opened. The journal at the path is judged by the lock
    /// evidence about that file, so it is refused only where absence can be proven.
    #[test]
    fn open_reader_whose_file_was_replaced_judges_the_journal_for_the_file_it_holds() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let journal = append_suffix(&db, "-journal");
        let sources = [proven(&dir, &db), no_table(&dir)];
        let [provable, unprovable] = sources.each_ref().map(|s| open(&db, s).unwrap());
        let [asking_provable, asking_unprovable] =
            sources.each_ref().map(|s| open(&db, &asking(s)).unwrap());

        let other = dir.path().join("other.sqlite");
        let key = handfest_core::ast::KeyId::parse(&format!("ed25519:{}", "b".repeat(64)));
        let request = handfest_core::gate::ActionRequest {
            actor_key: key.unwrap(),
            action: "pay.transfer".to_string(),
            resource_kind: "account".to_string(),
            resource_id: "ops-main".to_string(),
        };
        let mut writer = SqliteLedger::open(&other).unwrap();
        let denied = writer.record_denial(Vec::new(), &request, 1, "x".to_string());
        denied.unwrap();
        drop(writer);
        fs::rename(&other, &db).unwrap();
        fs::write(&journal, unsynced_journal(7)).unwrap();
        let before = stored_bytes(&db);

        let started = Instant::now();
        assert_requires_recovery(provable.verify_integrity(), &journal);
        assert!(started.elapsed() >= RECOVERY_GRACE);
        assert_eq!(unprovable.verify_integrity().unwrap(), 0);
        assert_requires_recovery(asking_provable.verify_integrity(), &journal);
        assert_eq!(asking_unprovable.verify_integrity().unwrap(), 0);
        assert_eq!(stored_bytes(&db), before);

        fs::remove_file(&journal).unwrap();
        for reader in [&provable, &unprovable, &asking_provable, &asking_unprovable] {
            assert_eq!(reader.verify_integrity().unwrap(), 0, "the held file");
        }
        assert_eq!(
            SqliteLedger::open_read_only(&db)
                .unwrap()
                .verify_integrity()
                .unwrap(),
            1
        );
    }

    /// Each question of a reader whose path names another file could leave a descriptor of that file.
    #[test]
    fn reader_whose_file_was_replaced_opens_the_new_file_for_no_question() {
        if ran_alone("reader_whose_file_was_replaced_opens_the_new_file_for_no_question") {
            return;
        }
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let source = asking(&no_table(&dir));
        let reader = open(&db, &source).unwrap();
        let meta = fs::metadata(&db).unwrap();
        let file = Some((meta.dev(), meta.ino()));
        let gate = ReadGate::new(&db, file, source.clone());
        let other = dir.path().join("other.sqlite");
        drop(SqliteLedger::open(&other).unwrap());
        let held = dir.path().join("held.sqlite");
        fs::rename(&db, &held).unwrap();
        fs::rename(&other, &db).unwrap();
        // A handle of the new file keeps the registry from closing any descriptor of it.
        let _other_reader = SqliteLedger::open_read_only(&db).unwrap();
        fs::write(append_suffix(&db, "-journal"), unsynced_journal(7)).unwrap();

        let new_file = fs::metadata(&db).unwrap().ino();
        let descriptors = || {
            let open = fs::read_dir("/proc/self/fd").unwrap();
            let named = open.filter_map(|fd| fs::metadata(fd.unwrap().path()).ok());
            named.filter(|meta| meta.ino() == new_file).count()
        };
        let before = descriptors();
        assert!(before > 0);
        for _ in 0..5 {
            assert_eq!(reader.verify_integrity().unwrap(), 0);
            assert_eq!(descriptors(), before);
        }

        // One replacement ends the questions for good, so that a lost race cannot be repeated.
        assert_eq!((&gate).other_process_writes(), None);
        fs::rename(&db, &other).unwrap();
        fs::rename(&held, &db).unwrap();
        assert_eq!((&gate).other_process_writes(), None);
        let fresh = ReadGate::new(&db, file, source);
        assert_eq!((&fresh).other_process_writes(), Some(false));
    }

    #[test]
    fn live_writer_without_a_lock_table_is_never_reported_as_recovery() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let source = no_table(&dir);
        let reader = open(&db, &source).unwrap();
        let mut writer = Peer::start(&db, UNSYNCED_WRITE);
        let before = stored_bytes(&db);
        assert_eq!(reader.verify_integrity().unwrap(), 0);
        let expected = "writer not established: ";
        assert_quick_storage_at_bound(|| open(&db, &source), expected);
        assert_eq!(stored_bytes(&db), before);

        // The writer ends while a new open waits for its journal.
        let conn =
            Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        conn.busy_timeout(Duration::ZERO).unwrap();
        let mut lookups = 0;
        let gate = ReadGate::new(&db, None, source.clone());
        let tx = gate.begin_with(&conn, ReadCaller::Open, &SYSTEM_TIMING, |shared_held| {
            lookups += 1;
            if lookups == 3 {
                writer.execute("ROLLBACK;");
            }
            source.writer_of(None, shared_held)
        });
        drop(tx.unwrap());
        assert_eq!(lookups, 3);
        assert_eq!(reader.verify_integrity().unwrap(), 0);
    }

    #[test]
    fn blocking_writer_with_a_journal_is_busy_without_a_lock_table() {
        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let source = no_table(&dir);
        let reader = open(&db, &source).unwrap();
        let mut writer = Peer::start(&db, SPILLED_WRITE);
        let before = stored_bytes(&db);
        std::thread::scope(|scope| {
            let busy = "ledger busy: ";
            scope.spawn(|| assert_quick_storage_at_bound(|| open(&db, &source), busy));
            assert_quick_storage_at_bound(|| reader.verify_integrity(), busy);
        });
        assert_eq!(stored_bytes(&db), before);
        writer.execute("ROLLBACK;");
        assert_eq!(reader.verify_integrity().unwrap(), 0);
        assert_eq!(open(&db, &source).unwrap().verify_integrity().unwrap(), 0);
    }

    /// The test fills the process-wide descriptor registry, so its body runs in a child process.
    #[test]
    fn full_descriptor_cap_refuses_a_new_open_but_not_an_open_reader() {
        if ran_alone("full_descriptor_cap_refuses_a_new_open_but_not_an_open_reader") {
            return;
        }

        let dir = TempDir::new().unwrap();
        let db = ledger(&dir);
        let uncached = dir.path().join("uncached.sqlite");
        drop(SqliteLedger::open(&uncached).unwrap());
        let _writable = SqliteLedger::open(dir.path().join("writable.sqlite")).unwrap();
        let reader = SqliteLedger::open_read_only(&db).unwrap();
        for i in deferred_fd_count()..64 {
            let path = dir.path().join(format!("fill-{i}"));
            fs::write(&path, "x").unwrap();
            let meta = fs::metadata(&path).unwrap();
            defer_fd_for_test((meta.dev(), meta.ino()), fs::File::open(&path).unwrap());
        }

        // The lock table can omit the writer. A stalled reader looks only twice within the grace, and
        // two misses would then report recovery. On this clock it looks as often as a normal one.
        let installed = install(Rc::new(Stepped::new()) as Rc<dyn Watch>);
        let mut writer = Peer::start(&db, "SELECT 1;");
        for _ in 0..3 {
            writer.execute(UNSYNCED_WRITE);
            assert_ne!(stored_bytes(&db).1, b"");
            assert_eq!(reader.verify_integrity().unwrap(), 0);
            writer.execute("ROLLBACK;");
        }
        drop(installed);
        assert_eq!(deferred_fd_count(), 64);
        let err = SqliteLedger::open_read_only(&uncached).unwrap_err();
        assert!(
            matches!(&err, LedgerError::Storage(m) if m.contains("deferred raw-open fd cap (64)")),
            "expected the cap error, got: {err:?}"
        );
    }
}
