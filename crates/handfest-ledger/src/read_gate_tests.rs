use std::cell::Cell;
use std::fs;

use tempfile::TempDir;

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
        };
        ReadGate::new(&self.db, None, source)
    }

    /// Runs the gate with scripted lock evidence and reads the committed rows.
    fn rows(
        &self,
        caller: ReadCaller,
        lookup: impl FnMut(bool) -> Result<WriterLock, LedgerError>,
    ) -> Result<i64, LedgerError> {
        let gate = self.gate();
        let tx = gate.begin_with(&self.conn, caller, lookup)?;
        Ok(tx.query_row("SELECT count(*) FROM t", [], |row| row.get(0))?)
    }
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
            Ok(WriterLock::Unknown)
        });
        assert_eq!(rows.unwrap(), 1);
        assert_eq!(
            lookups, 2,
            "the journal must have been seen before it cleared"
        );

        fx.write_journal(SYNCED_JOURNAL);
        let started = Instant::now();
        assert_requires_recovery(fx.rows(caller, |_| Ok(WriterLock::Unknown)), &fx.journal());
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
    static BLOCKED_SINCE: Cell<Option<Instant>> = const { Cell::new(None) };
    static ATTEMPTS: Cell<u32> = const { Cell::new(0) };
}

/// Busy handler of a reader: counts the attempt and releases the writer once `after` has passed
/// since the first one. Never lets SQLite wait itself.
fn count_and_release(after: Duration) -> bool {
    ATTEMPTS.set(ATTEMPTS.get() + 1);
    let since = BLOCKED_SINCE.get().unwrap_or_else(Instant::now);
    BLOCKED_SINCE.set(Some(since));
    if since.elapsed() >= after {
        BLOCKER.set(None);
    }
    false
}

fn read_past_blocker(fx: &mut Fixture, caller: ReadCaller, handler: fn(i32) -> bool) -> u32 {
    let writer = Connection::open(&fx.db).unwrap();
    writer.execute_batch("BEGIN EXCLUSIVE;").unwrap();
    BLOCKER.set(Some(writer));
    BLOCKED_SINCE.set(None);
    ATTEMPTS.set(0);
    fx.conn.busy_handler(Some(handler)).unwrap();
    let rows = fx.rows(caller, |_| unreachable!("the writer holds no journal"));
    assert_eq!(rows.unwrap(), 1);
    ATTEMPTS.get()
}

#[test]
fn reader_retries_a_busy_ledger_until_the_writer_releases_it() {
    let mut fx = Fixture::new();
    for caller in [ReadCaller::Open, ReadCaller::Reader] {
        let attempts = read_past_blocker(&mut fx, caller, |_| count_and_release(Duration::ZERO));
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
    BLOCKED_SINCE.set(None);
    ATTEMPTS.set(0);
    let release: fn(i32) -> bool = |_| count_and_release(Duration::ZERO);
    fx.conn.busy_handler(Some(release)).unwrap();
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

#[test]
fn reader_polls_often_enough_to_meet_short_gaps_between_writers() {
    let mut fx = Fixture::new();
    let attempts = read_past_blocker(&mut fx, ReadCaller::Reader, |_| {
        count_and_release(Duration::from_millis(200))
    });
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

fn unheld(before: JournalStamp, after: JournalStamp) -> Pass<()> {
    Pass::Unheld {
        before,
        after: JournalProbe::Hot(after),
    }
}

#[test]
fn recovery_needs_one_journal_abandoned_on_every_pass_for_the_whole_grace() {
    let (journal, other) = (stamp(1), stamp(2));
    let start = Instant::now();
    let deadline = start + WRITER_WAIT;
    let at = |ms| start + Duration::from_millis(ms);
    let next = |pass, record, now| decide(pass, ReadCaller::Open, record, now, deadline);
    let seen = |stamp, ms| {
        Some(RecoveryRecord {
            stamp,
            since: at(ms),
        })
    };

    assert_eq!(
        next(unheld(journal, journal), None, start),
        Decision::Retry(seen(journal, 0))
    );
    assert_eq!(
        next(unheld(journal, journal), seen(journal, 0), at(499)),
        Decision::Retry(seen(journal, 0))
    );
    assert_eq!(
        next(unheld(journal, journal), seen(journal, 0), at(500)),
        Decision::Refuse(Refusal::RecoveryRequired)
    );
    // Another journal starts a new record, and one that changed during the pass clears it.
    assert_eq!(
        next(unheld(other, other), seen(journal, 0), at(900)),
        Decision::Retry(seen(other, 900))
    );
    assert_eq!(
        next(unheld(journal, other), seen(journal, 0), at(900)),
        Decision::Retry(None)
    );
    let gone = Pass::<()>::Unheld {
        before: journal,
        after: JournalProbe::Clean,
    };
    assert_eq!(next(gone, seen(journal, 0), at(900)), Decision::Retry(None));
    // Any pass that does not see the journal abandoned clears the record, so a later one that
    // does starts the grace again.
    for pass in [
        Pass::CleanBusy,
        Pass::CleanRollback,
        Pass::HotBusy,
        Pass::ListedRollback,
        Pass::UnprovenShared(()),
    ] {
        assert_eq!(next(pass, seen(journal, 0), at(700)), Decision::Retry(None));
    }
    assert_eq!(
        next(unheld(journal, journal), None, at(701)),
        Decision::Retry(seen(journal, 701))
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
                decide(pass, caller, record, deadline, deadline),
                Decision::Refuse(Refusal::Busy),
                "{label}"
            );
        }
        assert_eq!(
            decide(unheld(journal, journal), caller, old, deadline, deadline),
            Decision::Refuse(Refusal::RecoveryRequired)
        );
        for pass in [Pass::CleanShared(1), Pass::ListedShared(1)] {
            assert_eq!(
                decide(pass, caller, old, deadline, deadline),
                Decision::Accept(1)
            );
        }
    }
    let unproven = |caller, now| decide(Pass::UnprovenShared(1), caller, old, now, deadline);
    assert_eq!(
        unproven(ReadCaller::Open, just_before),
        Decision::Retry(None)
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

/// Writers in separate processes, with lock evidence supplied or withheld through [`LockSource`].
/// Supplying the initial namespace is sound here: every writer is a child of the test or dead.
#[cfg(target_os = "linux")]
mod linux {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::{symlink, MetadataExt};
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

    use super::*;
    use crate::preflight::{defer_fd_for_test, deferred_fd_count};
    use crate::SqliteLedger;

    const WRITER_DB_ENV: &str = "HANDFEST_GATE_WRITER_DB";
    const FULL_CAP_ENV: &str = "HANDFEST_GATE_FULL_CAP";
    const READY: &str = "HANDFEST_GATE_WRITER_READY";
    const UNSYNCED_WRITE: &str =
        "BEGIN IMMEDIATE; INSERT INTO quota_calls VALUES ('uncommitted', 1);";
    /// Overflows the page cache, so the journal header is synced and readers are blocked.
    const SPILLED_WRITE: &str = "PRAGMA cache_size = 5; BEGIN IMMEDIATE; \
        WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000) \
        INSERT INTO quota_calls SELECT printf('uncommitted-%0100d', i), 1 FROM n;";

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
        }
    }

    /// The system's table as it was while this process held SQLite's SHARED lock on `db` and no
    /// writer existed. A copy is used because the kernel can omit any entry from one read of a table
    /// that is longer than a page and changes meanwhile, which other tests' locks cause.
    fn proven(dir: &TempDir, db: &Path) -> LockSource {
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

    fn no_table(dir: &TempDir) -> LockSource {
        let missing = dir.path().join("missing");
        source(dir, "no-table", "pid:[4026531836]", &missing)
    }

    fn assert_storage_at_bound<T: std::fmt::Debug>(
        read: impl FnOnce() -> Result<T, LedgerError>,
        prefix: &str,
    ) {
        let started = Instant::now();
        let res = read();
        let elapsed = started.elapsed();
        assert!(
            matches!(&res, Err(LedgerError::Storage(m)) if m.starts_with(prefix)),
            "expected Storage starting '{prefix}', got: {res:?}"
        );
        assert!(
            elapsed >= WRITER_WAIT && elapsed < WRITER_WAIT + Duration::from_secs(1),
            "expected the 5 s bound, waited {elapsed:?}"
        );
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
        let system_table = Path::new("/proc/locks");
        let sources = [
            no_table(&dir),
            source(&dir, "other-namespace", "pid:[4026531837]", system_table),
            source(&dir, "other-device-link", initial, &other_device),
            source(&dir, "empty-link", initial, &empty),
        ];
        let readers = sources.each_ref().map(|s| open(&db, s).unwrap());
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
                    assert_storage_at_bound(|| open(db, source), &expected);
                });
            }
        });
        assert_eq!(stored_bytes(&db), before);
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
        assert_storage_at_bound(|| open(&db, &source), "writer not established: ");
        assert_eq!(stored_bytes(&db), before);

        // The writer ends while a new open waits for its journal.
        let conn =
            Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        conn.busy_timeout(Duration::ZERO).unwrap();
        let mut lookups = 0;
        let gate = ReadGate::new(&db, None, source.clone());
        let tx = gate.begin_with(&conn, ReadCaller::Open, |shared_held| {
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
            scope.spawn(|| assert_storage_at_bound(|| open(&db, &source), "ledger busy: "));
            assert_storage_at_bound(|| reader.verify_integrity(), "ledger busy: ");
        });
        assert_eq!(stored_bytes(&db), before);
        writer.execute("ROLLBACK;");
        assert_eq!(reader.verify_integrity().unwrap(), 0);
        assert_eq!(open(&db, &source).unwrap().verify_integrity().unwrap(), 0);
    }

    /// The test fills the process-wide descriptor registry, so its body runs in a child process.
    #[test]
    fn full_descriptor_cap_refuses_a_new_open_but_not_an_open_reader() {
        if std::env::var_os(FULL_CAP_ENV).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("read_gate::tests::linux::full_descriptor_cap_refuses_a_new_open_but_not_an_open_reader")
                .env(FULL_CAP_ENV, "1")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "child failed:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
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

        let mut writer = Peer::start(&db, "SELECT 1;");
        for _ in 0..3 {
            writer.execute(UNSYNCED_WRITE);
            assert_ne!(stored_bytes(&db).1, b"");
            assert_eq!(reader.verify_integrity().unwrap(), 0);
            writer.execute("ROLLBACK;");
        }
        assert_eq!(deferred_fd_count(), 64);
        let err = SqliteLedger::open_read_only(&uncached).unwrap_err();
        assert!(
            matches!(&err, LedgerError::Storage(m) if m.contains("deferred raw-open fd cap (64)")),
            "expected the cap error, got: {err:?}"
        );
    }
}
