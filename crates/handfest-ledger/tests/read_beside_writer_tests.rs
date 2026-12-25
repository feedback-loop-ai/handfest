//! Public-API controls for read-only audits of a v2 ledger beside a writer. Only the public API is
//! used. The file needs the revocation authenticators of HF-903 and the v2 tables of HF-110, so it
//! does not compile on earlier revisions.
#![cfg(target_os = "linux")]

use std::cell::Cell;
use std::fmt::Debug;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};

use handfest_core::ast::{parse_rfc3339_utc, Decimal, KeyId, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::gate::{
    ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::revocation::{RevocationAst, RevocationId, RevocationTarget};
use handfest_core::{AssuranceLevel, Verdict};
use handfest_ledger::{
    audit_snapshot_with_checkpoint_path, verify_audit_snapshot_with_witness,
    verify_ledger_witness_checkpoints, LedgerError, RevocationAuthError, RevocationAuthenticator,
    SqliteLedger, WitnessRegistry,
};
use rusqlite::Connection;
use tempfile::TempDir;

#[path = "support/unverified_stand_in.rs"]
mod unverified_stand_in;
use unverified_stand_in::UnverifiedStandIn;

const ACTOR: &str = "ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const WRITER_DB_ENV: &str = "HANDFEST_BESIDE_WRITER_DB";
const WRITER_SQL_ENV: &str = "HANDFEST_BESIDE_WRITER_SQL";
const WRITER_READY: &str = "HANDFEST_BESIDE_WRITER_READY";
const WRITER_DONE: &str = "HANDFEST_BESIDE_WRITER_DONE";
const SHORTAGE_DB_ENV: &str = "HANDFEST_BESIDE_WRITER_SHORTAGE_DB";
const SHORTAGE_DONE: &str = "HANDFEST_BESIDE_WRITER_SHORTAGE_DONE";

/// Uncommitted change whose journal header is written but not yet synced.
const UNSYNCED_WRITE: &str = "BEGIN IMMEDIATE; INSERT INTO quota_calls VALUES ('uncommitted', 1);";
/// Uncommitted change that overflows the page cache, so SQLite syncs the journal header and takes
/// the lock that blocks readers.
const SPILLED_WRITE: &str = "PRAGMA cache_size = 5; BEGIN IMMEDIATE; \
    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000) \
    INSERT INTO quota_calls SELECT printf('uncommitted-%0100d', i), 1 FROM n;";

const BOUND: Duration = Duration::from_secs(5);
/// Tells one wait from two on a loaded machine. `read_gate_v2_tests` shows for the same public open
/// and audit that they wait for exactly 5 s.
const BOUND_CEILING: Duration = Duration::from_secs(10);

fn ts(s: &str) -> i64 {
    parse_rfc3339_utc(s).unwrap()
}

fn actor() -> KeyId {
    KeyId::parse(ACTOR).unwrap()
}

fn fixture() -> (VerifiedMandate, ActionRequest, VerifiedFacts) {
    let ast = parse_mandate(&format!(
        concat!(
            "HANDFEST v1\n",
            "FROM org \"acme\" (key: ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa)\n",
            "TO agent \"bot\" (key: {})\n",
            "DELEGATION max 0 hops\n",
            "ALLOW pay.transfer\n",
            "ON account \"ops-*\"\n",
            "LIMIT 100.0 USD sum(resource.amount)\n",
        ),
        ACTOR
    ))
    .unwrap();
    let proof = VerifiedAnchorProof {
        anchor_id: "test-anchor".to_string(),
        assurance: AssuranceLevel::LocalKey,
        signer_key: ast.from().key().clone(),
        actor_kind: ast.from().kind(),
        valid_from: ts("2026-11-24T00:00:00Z"),
        valid_until: ts("2026-11-26T00:00:00Z"),
    };
    let req = ActionRequest {
        actor_key: actor(),
        action: "pay.transfer".to_string(),
        resource_kind: "account".to_string(),
        resource_id: "ops-main".to_string(),
    };
    let facts = VerifiedFacts::new().with(
        "resource.amount",
        Scalar::Decimal(Decimal::parse("0.0").unwrap()),
    );
    (VerifiedMandate::legacy(ast, proof), req, facts)
}

fn record_permit(ledger: &mut SqliteLedger, offset: i64) {
    let (vm, req, facts) = fixture();
    let now = ts("2026-11-24T18:00:00Z") + offset;
    let (verdict, _) = ledger
        .evaluate_and_record(std::slice::from_ref(&vm), &req, &facts, now)
        .unwrap();
    assert_eq!(verdict, Verdict::Permit);
}

/// A closed ledger holding exactly one committed permit.
fn seeded_ledger(dir: &TempDir) -> PathBuf {
    let db = dir.path().join("ledger.sqlite");
    record_permit(&mut SqliteLedger::open(&db).unwrap(), 0);
    fs::canonicalize(&db).unwrap()
}

fn journal_of(db: &Path) -> PathBuf {
    let mut os = db.as_os_str().to_os_string();
    os.push("-journal");
    PathBuf::from(os)
}

/// Database and journal bytes. The database is read by another process, because closing any
/// descriptor of it here would drop this process's POSIX locks on it.
fn stored_bytes(db: &Path) -> (Vec<u8>, Option<Vec<u8>>) {
    let output = Command::new("cat").arg(db).output().unwrap();
    assert!(output.status.success());
    (output.stdout, fs::read(journal_of(db)).ok())
}

struct Observed<T> {
    result: Result<T, LedgerError>,
    elapsed: Duration,
}

/// Runs one read and prints its result, elapsed time and journal state before any assertion.
fn observe<T: Debug>(
    label: &str,
    db: &Path,
    read: impl FnOnce() -> Result<T, LedgerError>,
) -> Observed<T> {
    let started = Instant::now();
    let result = read();
    let elapsed = started.elapsed();
    let journal = fs::read(journal_of(db)).map(|b| (b.len(), b[..b.len().min(8)].to_vec()));
    println!("{label}: result={result:?} elapsed={elapsed:?} journal(len, magic)={journal:?}");
    Observed { result, elapsed }
}

/// Observes a read beside a live writer that lets readers in.
///
/// HF-910 states a limit for it: under load the lock table can omit the writer in the only two looks
/// that a stalled reader takes within its grace, and the read is then refused. One refusal is
/// therefore allowed, if it used up the whole grace. The second read is final.
fn observe_beside_writer<T: Debug>(
    label: &str,
    db: &Path,
    mut read: impl FnMut() -> Result<T, LedgerError>,
) -> Observed<T> {
    const GRACE: Duration = Duration::from_millis(500);
    let first = observe(label, db, &mut read);
    let refused = matches!(&first.result, Err(LedgerError::Integrity(m))
        if m.ends_with("requires recovery before read-only audit"));
    if refused && first.elapsed >= GRACE {
        println!("{label}: refused once beside a live writer");
        return observe(label, db, read);
    }
    first
}

fn open_and_audit(db: &Path) -> Result<usize, LedgerError> {
    audit(&SqliteLedger::open_read_only(db)?)
}

fn audit(ledger: &SqliteLedger) -> Result<usize, LedgerError> {
    let (count, record) = ledger.audit_snapshot(Some(&actor()))?;
    assert_eq!(record.unwrap().total_decisions, count as u64);
    Ok(count)
}

fn assert_snapshot(observed: &Observed<usize>, expected: usize) {
    assert!(
        matches!(observed.result, Ok(count) if count == expected),
        "expected {expected} committed receipts, got: {:?}",
        observed.result
    );
}

fn assert_waited_out_bound<T: Debug>(observed: &Observed<T>, prefix: &str) {
    assert!(
        matches!(&observed.result, Err(LedgerError::Storage(m)) if m.starts_with(prefix)),
        "expected Storage starting '{prefix}', got: {:?}",
        observed.result
    );
    assert!(
        (BOUND..BOUND_CEILING).contains(&observed.elapsed),
        "expected the 5 s bound, waited {:?}",
        observed.elapsed
    );
}

fn assert_busy<T: Debug>(observed: &Observed<T>) {
    assert_waited_out_bound(observed, "ledger busy: ");
}

fn assert_requires_recovery<T: Debug>(observed: &Observed<T>, db: &Path) {
    let expected = format!(
        "hot rollback journal '{}' requires recovery before read-only audit",
        journal_of(db).display()
    );
    assert!(
        matches!(&observed.result, Err(LedgerError::Integrity(m)) if *m == expected),
        "expected Integrity '{expected}', got: {:?}",
        observed.result
    );
}

/// A writer in a separate process that has executed its SQL and waits for the next instruction.
struct WriterProcess {
    child: Child,
    stdin: ChildStdin,
    lines: BufReader<std::process::ChildStdout>,
}

impl WriterProcess {
    fn start(db: &Path, sql: &str) -> Self {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "writer_process_helper", "--nocapture"])
            .env(WRITER_DB_ENV, db)
            .env(WRITER_SQL_ENV, sql)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let lines = BufReader::new(child.stdout.take().unwrap());
        let mut writer = Self {
            child,
            stdin,
            lines,
        };
        writer.wait_for(WRITER_READY);
        writer
    }

    fn wait_for(&mut self, marker: &str) {
        let mut line = String::new();
        while !line.contains(marker) {
            line.clear();
            let read = self.lines.read_line(&mut line).unwrap();
            assert_ne!(read, 0, "writer process ended before '{marker}'");
        }
    }

    fn send(&mut self, sql: &str) {
        writeln!(self.stdin, "{sql}").unwrap();
    }

    fn execute(&mut self, sql: &str) {
        self.send(sql);
        self.wait_for(WRITER_DONE);
    }

    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
}

impl Drop for WriterProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs only as the child of [`WriterProcess::start`].
#[test]
fn writer_process_helper() {
    let (Some(db), Ok(sql)) = (
        std::env::var_os(WRITER_DB_ENV),
        std::env::var(WRITER_SQL_ENV),
    ) else {
        return;
    };
    let conn = Connection::open(db).unwrap();
    conn.busy_timeout(Duration::from_secs(30)).unwrap();
    conn.execute_batch(&sql).unwrap();
    println!("{WRITER_READY}");
    for line in std::io::stdin().lines() {
        conn.execute_batch(&line.unwrap()).unwrap();
        println!("{WRITER_DONE}");
    }
}

/// Starts a read transaction in another process beside an abandoned journal. That connection could
/// recover the journal, so the journal is moved out of its way while it starts.
fn start_second_reader(db: &Path) -> WriterProcess {
    let (journal, aside) = (journal_of(db), db.with_extension("aside"));
    fs::rename(&journal, &aside).unwrap();
    let reader = WriterProcess::start(db, "BEGIN; SELECT count(*) FROM receipts_v2;");
    fs::rename(&aside, &journal).unwrap();
    reader
}

/// SQL of one valid further receipt, taken from a copy of the ledger.
fn next_receipt_sql(dir: &TempDir, db: &Path) -> String {
    let copy = dir.path().join("copy.sqlite");
    fs::copy(db, &copy).unwrap();
    let (_, req, _) = fixture();
    let now = ts("2026-11-24T19:00:00Z");
    SqliteLedger::open(&copy)
        .unwrap()
        .record_denial(Vec::new(), &req, now, "next".to_string())
        .unwrap();
    let columns = ["frame", "detail", "entry_hash"];
    let quoted = columns.map(|c| format!("quote({c})")).join(" || ',' || ");
    let values: String = Connection::open(&copy)
        .unwrap()
        .query_row(
            &format!("SELECT {quoted} FROM receipts_v2 WHERE seq = 2"),
            [],
            |row| row.get(0),
        )
        .unwrap();
    format!(
        "INSERT INTO receipts_v2 ({}) VALUES ({values});",
        columns.join(", ")
    )
}

/// What the running environment lets a correct reader prove about an absent writer. Computed
/// without the ledger's own lookup, so the two can disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AbsenceOracle {
    Provable,
    NotProvable,
    Undecided,
}

fn absence_oracle(db: &Path) -> AbsenceOracle {
    let own_lock = own_read_lock_is_listed(db);
    let name = fs::read_to_string("/proc/2/comm");
    let hidepid = fs::read_to_string("/proc/mounts").is_ok_and(|mounts| {
        mounts.lines().any(|line| {
            let mut fields = line.split(' ').skip(1);
            fields.next() == Some("/proc")
                && fields.nth(1).is_some_and(|opts| opts.contains("hidepid"))
        })
    });
    let oracle = match &name {
        Ok(name) if own_lock && name.trim_end() == "kthreadd" => AbsenceOracle::Provable,
        Err(_) if own_lock && hidepid => AbsenceOracle::Undecided,
        Ok(_) | Err(_) => AbsenceOracle::NotProvable,
    };
    println!(
        "oracle: {oracle:?} (process 2: {name:?}, own lock listed: {own_lock}, hidepid: {hidepid})"
    );
    oracle
}

/// Whether `/proc/locks` lists this process's lock on `db`, under the device and inode `stat`
/// gives, while a separate connection holds a read transaction.
fn own_read_lock_is_listed(db: &Path) -> bool {
    let conn = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    conn.execute_batch("BEGIN; SELECT count(*) FROM receipts_v2;")
        .unwrap();
    let meta = fs::metadata(db).unwrap();
    let dev = meta.dev();
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    let file = format!("{major:02x}:{minor:02x}:{}", meta.ino());
    let pid = std::process::id().to_string();
    (0..100).any(|_| {
        fs::read_to_string("/proc/locks").is_ok_and(|table| {
            table.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.contains(&pid.as_str()) && fields.contains(&file.as_str())
            })
        })
    })
}

#[test]
fn exclusive_lock_without_a_journal_is_busy_at_open_and_on_an_open_reader() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    let mut writer = WriterProcess::start(&db, "BEGIN EXCLUSIVE;");
    let before = stored_bytes(&db);
    assert_eq!(before.1, None, "the control must hold no journal");

    let opened = observe("exclusive, no journal, new open", &db, || {
        open_and_audit(&db)
    });
    let read = observe("exclusive, no journal, open reader", &db, || audit(&reader));
    assert_eq!(stored_bytes(&db), before);
    writer.execute("ROLLBACK;");

    assert_busy(&opened);
    assert_busy(&read);
    assert_eq!(audit(&reader).unwrap(), 1);
    assert_eq!(open_and_audit(&db).unwrap(), 1);
}

#[test]
fn live_writer_journal_is_read_at_open_and_on_an_open_reader() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    let mut writer = WriterProcess::start(&db, UNSYNCED_WRITE);
    let before = stored_bytes(&db);
    let journal = before.1.as_ref().expect("the writer must hold a journal");
    assert_eq!(journal[..8], [0; 8]);
    assert!(journal[8..28].iter().any(|&b| b != 0));

    let opened =
        observe_beside_writer("live writer journal, new open", &db, || open_and_audit(&db));
    let read = observe_beside_writer("live writer journal, open reader", &db, || audit(&reader));
    assert_eq!(stored_bytes(&db), before);
    writer.execute("ROLLBACK;");

    assert_snapshot(&opened, 1);
    assert_snapshot(&read, 1);
    assert_eq!(open_and_audit(&db).unwrap(), 1);
}

#[test]
fn killed_writer_journal_with_zeroed_magic_follows_what_the_reader_can_prove() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let oracle = absence_oracle(&db);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    WriterProcess::start(&db, UNSYNCED_WRITE).kill();
    let before = stored_bytes(&db);
    let journal = before
        .1
        .as_ref()
        .expect("the killed writer must leave its journal");
    assert_eq!(journal[..8], [0; 8]);

    let opened = observe("killed writer, zeroed magic, new open", &db, || {
        open_and_audit(&db)
    });
    let read = observe("killed writer, zeroed magic, open reader", &db, || {
        audit(&reader)
    });
    let second_reader = start_second_reader(&db);
    let opened_beside = observe("same, beside a second reader, new open", &db, || {
        open_and_audit(&db)
    });
    let read_beside = observe("same, beside a second reader, open reader", &db, || {
        audit(&reader)
    });
    drop(second_reader);
    assert_eq!(stored_bytes(&db), before);
    let provable = match oracle {
        AbsenceOracle::Provable => true,
        AbsenceOracle::NotProvable => false,
        AbsenceOracle::Undecided => {
            let provable = matches!(opened.result, Err(LedgerError::Integrity(_)));
            println!("undecided oracle, outcome seen: absence provable = {provable}");
            provable
        }
    };
    for (opened, read) in [(&opened, &read), (&opened_beside, &read_beside)] {
        if provable {
            assert_requires_recovery(opened, &db);
            assert_requires_recovery(read, &db);
        } else {
            assert_waited_out_bound(opened, "writer not established: ");
            assert_snapshot(read, 1);
        }
    }
}

#[test]
fn killed_writer_journal_with_synced_magic_requires_recovery_at_open_and_on_an_open_reader() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    WriterProcess::start(&db, SPILLED_WRITE).kill();
    let before = stored_bytes(&db);
    let journal = before
        .1
        .as_ref()
        .expect("the killed writer must leave its journal");
    assert_eq!(journal[..8], *b"\xd9\xd5\x05\xf9\x20\xa1\x63\xd7");

    let opened = observe("killed writer, synced magic, new open", &db, || {
        open_and_audit(&db)
    });
    let read = observe("killed writer, synced magic, open reader", &db, || {
        audit(&reader)
    });
    assert_eq!(stored_bytes(&db), before);

    assert_requires_recovery(&opened, &db);
    assert_requires_recovery(&read, &db);

    // A writable open recovers the journal. The ledger then audits with its committed receipt.
    drop(SqliteLedger::open_existing(&db).unwrap());
    assert!(!journal_of(&db).exists());
    assert_eq!(audit(&reader).unwrap(), 1);
}

#[test]
fn uncommitted_writer_held_past_the_grace_never_hides_the_committed_snapshot() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    let audit_both = |label: &str| {
        std::thread::sleep(Duration::from_millis(600));
        assert_snapshot(
            &observe_beside_writer(label, &db, || open_and_audit(&db)),
            1,
        );
        assert_snapshot(&observe_beside_writer(label, &db, || audit(&reader)), 1);
        assert!(
            journal_of(&db).exists(),
            "the writer must still hold its journal"
        );
    };

    let mut other_process = WriterProcess::start(&db, UNSYNCED_WRITE);
    audit_both("separate process, held past 500 ms");
    other_process.execute("ROLLBACK;");

    let same_process = Connection::open(&db).unwrap();
    same_process.execute_batch(UNSYNCED_WRITE).unwrap();
    audit_both("same process, held past 500 ms");
    same_process.execute_batch("ROLLBACK;").unwrap();
    assert_eq!(open_and_audit(&db).unwrap(), 1);
}

#[test]
fn blocking_writer_that_releases_before_the_bound_is_waited_for() {
    const HOLD: Duration = Duration::from_millis(700);
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    for sql in ["BEGIN EXCLUSIVE;", SPILLED_WRITE] {
        for read in [&(|| open_and_audit(&db)) as &dyn Fn() -> _, &|| {
            audit(&reader)
        }] {
            // Without syncs the release does not wait for the disk. The writer still takes the locks
            // of one that syncs, and its journal is as nonempty.
            let sql = format!("PRAGMA synchronous = OFF; {sql}");
            let mut writer = WriterProcess::start(&db, &sql);
            std::thread::scope(|scope| {
                let (started, has_started) = std::sync::mpsc::channel();
                let release = scope.spawn(move || {
                    has_started.recv().unwrap();
                    std::thread::sleep(HOLD);
                    writer.execute("ROLLBACK;");
                });
                let observed = observe("blocking writer, released after 700 ms", &db, || {
                    started.send(()).unwrap();
                    read()
                });
                release.join().unwrap();
                assert_snapshot(&observed, 1);
                assert!(observed.elapsed >= HOLD, "the writer must have blocked");
            });
        }
    }
}

#[test]
fn writer_that_commits_or_rolls_back_during_a_read_leaves_its_snapshot_whole() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let next_receipt = next_receipt_sql(&dir, &db);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    let mut writer = WriterProcess::start(&db, UNSYNCED_WRITE);
    // A refused read never runs its visitor, so the writer goes on once.
    let receipts = observe_beside_writer("read with a writer that goes on", &db, || {
        reader.with_read_snapshot(|hashes| {
            writer.execute("ROLLBACK;");
            writer.execute(&format!("BEGIN IMMEDIATE; {next_receipt}"));
            // The commit waits for this read's lock, and completes once the snapshot is returned.
            writer.send("COMMIT;");
            std::thread::sleep(Duration::from_millis(50));
            assert!(
                journal_of(&db).exists(),
                "the writer must not commit while the snapshot holds its lock"
            );
            Ok(hashes.receipt_hashes.len())
        })
    });
    assert_snapshot(&receipts, 1);
    writer.wait_for(WRITER_DONE);
    assert_eq!(audit(&reader).unwrap(), 2);
    assert_eq!(open_and_audit(&db).unwrap(), 2);
}

#[test]
fn blocking_writer_with_a_journal_is_busy_at_open_and_on_an_open_reader() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    let mut writer = WriterProcess::start(&db, SPILLED_WRITE);
    let before = stored_bytes(&db);
    assert!(before.1.is_some(), "the writer must hold a journal");

    let opened = observe("blocking writer with journal, new open", &db, || {
        open_and_audit(&db)
    });
    let read = observe("blocking writer with journal, open reader", &db, || {
        audit(&reader)
    });
    assert_eq!(stored_bytes(&db), before);
    writer.execute("ROLLBACK;");

    assert_busy(&opened);
    assert_busy(&read);
    assert_eq!(audit(&reader).unwrap(), 1);
    assert_eq!(open_and_audit(&db).unwrap(), 1);
}

/// Child of the test below, in a process that may have 64 descriptors.
#[test]
fn descriptor_shortage_helper() {
    let Some(db) = std::env::var_os(SHORTAGE_DB_ENV).map(PathBuf::from) else {
        return;
    };
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    let taken: Vec<_> = std::iter::from_fn(|| fs::File::open("/dev/null").ok()).collect();
    assert!(!taken.is_empty());
    let started = Instant::now();
    let read = audit(&reader);
    let opened = open_and_audit(&db);
    let elapsed = started.elapsed();
    drop(taken);
    let expected = format!(
        "cannot read non-empty rollback journal '{}': ",
        journal_of(&db).display()
    );
    for (caller, res) in [("open reader", read), ("new open", opened)] {
        assert!(
            matches!(&res, Err(LedgerError::Storage(m)) if m.starts_with(&expected)),
            "{caller}: expected Storage starting '{expected}', got: {res:?}"
        );
    }
    assert!(elapsed < BOUND, "neither may wait, took {elapsed:?}");
    assert_eq!(audit(&reader).unwrap(), 1);
    println!("{SHORTAGE_DONE}");
}

#[test]
fn descriptor_shortage_beside_a_live_writer_is_storage_at_open_and_on_an_open_reader() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let mut writer = WriterProcess::start(&db, UNSYNCED_WRITE);
    let before = stored_bytes(&db);
    assert!(before.1.is_some(), "the writer must hold a journal");
    let output = Command::new("sh")
        .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "descriptor_shortage_helper", "--nocapture"])
        .env(SHORTAGE_DB_ENV, &db)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains(SHORTAGE_DONE),
        "child failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(stored_bytes(&db), before);
    writer.execute("ROLLBACK;");
}

#[test]
fn journal_that_an_open_reader_cannot_inspect_is_refused() {
    let dir = TempDir::new().unwrap();
    let ledgers = dir.path().join("ledgers");
    fs::create_dir(&ledgers).unwrap();
    let original = ledgers.join("ledger.sqlite");
    fs::rename(seeded_ledger(&dir), &original).unwrap();
    let db = fs::canonicalize(&original).unwrap();
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    assert_eq!(audit(&reader).unwrap(), 1);

    // A file in place of the directory fails the inspection for every user.
    let moved = dir.path().join("moved");
    fs::rename(&ledgers, &moved).unwrap();
    fs::write(&ledgers, "not a directory").unwrap();
    let before = stored_bytes(&moved.join("ledger.sqlite"));
    let refused = observe("ledger directory replaced by a file", &db, || {
        audit(&reader)
    });
    let expected = format!(
        "cannot inspect rollback journal '{}': ",
        journal_of(&db).display()
    );
    assert!(
        matches!(&refused.result, Err(LedgerError::Integrity(m)) if m.starts_with(&expected)),
        "expected Integrity starting '{expected}', got: {:?}",
        refused.result
    );
    assert!(refused.elapsed < BOUND, "the refusal must not wait");
    assert_eq!(stored_bytes(&moved.join("ledger.sqlite")), before);

    fs::remove_file(&ledgers).unwrap();
    fs::rename(&moved, &ledgers).unwrap();
    assert_eq!(audit(&reader).unwrap(), 1);
}

/// Puts one kind of invalid journal at `path`. Returns false when this user could read it anyway.
fn plant_invalid_journal(kind: &str, db: &Path, path: &Path) -> bool {
    use std::os::unix::fs::{symlink, PermissionsExt};
    match kind {
        "symlink" => symlink(db.with_extension("missing"), path).unwrap(),
        "non-file" => fs::create_dir(path).unwrap(),
        "database header" => {
            fs::write(path, [&b"SQLite format 3\0"[..], &[1; 84]].concat()).unwrap()
        }
        _ => {
            fs::write(path, [1; 64]).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
            return fs::File::open(path).is_err();
        }
    }
    true
}

#[test]
fn invalid_journals_are_refused_at_open_and_on_an_open_reader_with_and_without_a_writer() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let (journal, aside) = (journal_of(&db), dir.path().join("aside"));
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    for with_writer in [false, true] {
        let mut writer = with_writer.then(|| WriterProcess::start(&db, UNSYNCED_WRITE));
        if with_writer {
            fs::rename(&journal, &aside).unwrap();
        }
        let before = stored_bytes(&db).0;
        for (kind, message) in [
            ("symlink", "symlink rollback journal"),
            ("non-file", "invalid non-file rollback journal"),
            ("database header", "contains a SQLite database header"),
            ("unreadable", "cannot read non-empty rollback journal"),
        ] {
            if plant_invalid_journal(kind, &db, &journal) {
                let planted = fs::symlink_metadata(&journal).unwrap();
                let label = format!("{kind} journal, live writer: {with_writer}");
                for observed in [
                    observe(&label, &db, || open_and_audit(&db)),
                    observe(&label, &db, || audit(&reader)),
                ] {
                    assert!(
                        matches!(&observed.result, Err(LedgerError::Integrity(m)) if m.contains(message)),
                        "{label}: expected Integrity '{message}', got: {:?}",
                        observed.result
                    );
                    assert!(observed.elapsed < BOUND, "{label}: must not wait");
                }
                let after = fs::symlink_metadata(&journal).unwrap();
                assert_eq!((after.ino(), after.len()), (planted.ino(), planted.len()));
            } else {
                println!("skipped {kind}: this user can read a mode 000 file");
            }
            if kind == "non-file" {
                fs::remove_dir(&journal).unwrap();
            } else {
                fs::remove_file(&journal).unwrap();
            }
        }
        assert_eq!(stored_bytes(&db).0, before);
        if let Some(writer) = &mut writer {
            fs::rename(&aside, &journal).unwrap();
            writer.execute("ROLLBACK;");
        }
        assert_eq!(audit(&reader).unwrap(), 1);
    }
}

#[test]
fn every_read_operation_of_a_read_only_handle_checks_the_journal() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    let sidecar = dir.path().join("checkpoints");
    let registry = WitnessRegistry::new();
    assert!(plant_invalid_journal("non-file", &db, &journal_of(&db)));
    let results = [
        ("verify_integrity", reader.verify_integrity().err()),
        ("audit_snapshot", reader.audit_snapshot(None).err()),
        ("track_record", reader.track_record(&actor()).err()),
        ("list_receipts", reader.list_receipts().err()),
        ("load_revocations", reader.load_revocations().err()),
        (
            "list_stored_revocations",
            reader.list_stored_revocations().err(),
        ),
        (
            "verified_chain_hashes",
            reader.verified_chain_hashes().err(),
        ),
        (
            "with_read_snapshot",
            reader.with_read_snapshot(|_| Ok(())).err(),
        ),
        (
            "audit_full_snapshot",
            reader.audit_full_snapshot(None, true).err(),
        ),
        (
            "verify_ledger_witness_checkpoints",
            verify_ledger_witness_checkpoints(&reader, &sidecar, &registry, false, false, None)
                .err(),
        ),
        (
            "verify_audit_snapshot_with_witness",
            verify_audit_snapshot_with_witness(&reader, None, &sidecar, &registry, false, None)
                .err()
                .map(|failure| failure.error),
        ),
        (
            "audit_snapshot_with_checkpoint_path",
            audit_snapshot_with_checkpoint_path(&reader, None, &sidecar).err(),
        ),
    ];
    for (operation, err) in results {
        assert!(
            matches!(&err, Some(LedgerError::Integrity(m)) if m.starts_with("invalid non-file rollback journal")),
            "{operation} must refuse the journal, got: {err:?}"
        );
    }
}

/// Accepts only the given signature texts, without verifying them, and counts every request.
struct OnlySignatures {
    accepted: Vec<String>,
    asked: Rc<Cell<usize>>,
}

impl RevocationAuthenticator for OnlySignatures {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        self.asked.set(self.asked.get() + 1);
        if !self.accepted.iter().any(|known| known == signature_hex) {
            return Err(RevocationAuthError::Refused("signature not listed".into()));
        }
        UnverifiedStandIn.authenticate_revocation(fields, signature_hex)
    }
}

/// A read-only handle whose authenticator accepts `accepted`, and the count of its requests.
fn authenticating_reader(
    db: &Path,
    accepted: &[&str],
) -> (SqliteLedger<OnlySignatures>, Rc<Cell<usize>>) {
    let asked = Rc::new(Cell::new(0));
    let reader = SqliteLedger::open_read_only(db)
        .unwrap()
        .with_revocation_authenticator(OnlySignatures {
            accepted: accepted.iter().map(ToString::to_string).collect(),
            asked: Rc::clone(&asked),
        });
    (reader, asked)
}

/// Stores a revocation of the fixture's grant under `signature`.
fn store_revocation(db: &Path, offset: i64, signature: &str) -> RevocationId {
    let (vm, _, _) = fixture();
    let target = RevocationTarget::Mandate(vm.ast.mandate_id());
    let now = ts("2026-11-24T18:00:00Z") + offset;
    let ast = RevocationAst::new(vm.ast.from().clone(), target, now, None).unwrap();
    SqliteLedger::open(db)
        .unwrap()
        .record_revocation(&VerifiedRevocation::legacy(ast, vm.proof), signature)
        .unwrap()
}

/// SQL that inserts the revocation with `seq` of the ledger at `copy` into another ledger.
fn revocation_sql(copy: &Path, seq: i64) -> String {
    let conn = Connection::open(copy).unwrap();
    let list = |column: &str| -> String {
        let sql = format!(
            "SELECT group_concat({column}, ' || '','' || ') FROM pragma_table_info('revocation_log')"
        );
        conn.query_row(&sql, [], |row| row.get(0)).unwrap()
    };
    let quoted = list("'quote(' || name || ')'");
    let sql = format!("SELECT {quoted} FROM revocation_log WHERE seq = ?1");
    let values: String = conn.query_row(&sql, [seq], |row| row.get(0)).unwrap();
    format!("INSERT INTO revocation_log VALUES ({values});")
}

fn assert_unauthenticated<T: Debug>(observed: &Observed<T>, id: RevocationId, position: u64) {
    assert!(
        matches!(
            &observed.result,
            Err(LedgerError::RevocationAuthentication {
                revocation_id,
                seq,
                source: RevocationAuthError::Refused(_),
            }) if *revocation_id == id && *seq == position
        ),
        "expected an authentication error for {id} at {position}, got: {:?}",
        observed.result
    );
}

#[test]
fn read_only_authenticated_load_waits_for_writers_and_authenticates_what_it_reads() {
    const HOLD: Duration = Duration::from_millis(700);
    let (known, added) = ("aa".repeat(64), "bb".repeat(64));
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let first = store_revocation(&db, 0, &known);
    let copy = dir.path().join("copy.sqlite");
    fs::copy(&db, &copy).unwrap();
    let second = store_revocation(&copy, 1, &added);
    let insert_second = revocation_sql(&copy, 2);
    let (reader, asked) = authenticating_reader(&db, &[&known, &added]);
    let load = |ledger: &SqliteLedger<OnlySignatures>| -> Result<Vec<RevocationId>, LedgerError> {
        Ok(ledger
            .load_revocations()?
            .iter()
            .map(|(id, _)| *id)
            .collect())
    };

    // An uncommitted second row beside the reader: neither returned nor authenticated.
    let sql = format!("BEGIN IMMEDIATE; {insert_second}");
    let mut writer = WriterProcess::start(&db, &sql);
    assert!(journal_of(&db).exists());
    let beside = observe_beside_writer("authenticated load, live writer", &db, || load(&reader));
    writer.execute("ROLLBACK;");
    assert_eq!(beside.result.unwrap(), [first]);
    assert_eq!(asked.replace(0), 1);

    // A writer that blocks past the bound: busy, and no row is authenticated.
    let mut writer = WriterProcess::start(&db, "BEGIN EXCLUSIVE;");
    let blocked = observe("authenticated load, blocked", &db, || load(&reader));
    writer.execute("ROLLBACK;");
    assert_busy(&blocked);
    assert_eq!(asked.get(), 0);

    // The same row committed while the load waits: both are authenticated and returned.
    let sql = format!("PRAGMA synchronous = OFF; BEGIN EXCLUSIVE; {insert_second}");
    let mut writer = WriterProcess::start(&db, &sql);
    std::thread::scope(|scope| {
        let (started, has_started) = std::sync::mpsc::channel();
        scope.spawn(move || {
            has_started.recv().unwrap();
            std::thread::sleep(HOLD);
            writer.execute("COMMIT;");
        });
        let waited = observe("authenticated load, commit after 700 ms", &db, || {
            started.send(()).unwrap();
            load(&reader)
        });
        assert!(waited.elapsed >= HOLD, "the writer must have blocked");
        let mut expected = [first, second];
        expected.sort_unstable();
        let mut loaded = waited.result.unwrap();
        loaded.sort_unstable();
        assert_eq!(loaded, expected);
    });
    assert_eq!(asked.get(), 2);
}

#[test]
fn bad_stored_row_is_an_authentication_error_until_the_ledger_cannot_be_read() {
    let (known, bad) = ("aa".repeat(64), "bb".repeat(64));
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    store_revocation(&db, 0, &known);
    let id = store_revocation(&db, 1, &bad);
    let (reader, asked) = authenticating_reader(&db, &[&known]);

    let quiet = observe("bad row, no writer", &db, || reader.load_revocations());
    assert_unauthenticated(&quiet, id, 2);

    // A writer with a journal that does not block readers changes nothing about that report.
    let mut writer = WriterProcess::start(&db, UNSYNCED_WRITE);
    assert!(journal_of(&db).exists());
    let beside = observe_beside_writer("bad row, live writer", &db, || reader.load_revocations());
    let structural = observe_beside_writer("bad row, structural read", &db, || {
        reader.list_stored_revocations()
    });
    writer.execute("ROLLBACK;");
    assert_unauthenticated(&beside, id, 2);
    assert_eq!(structural.result.unwrap().len(), 2);
    assert_eq!(asked.replace(0), 4);

    // An interrupted write comes first: no row is read, so none is reported as bad.
    WriterProcess::start(&db, SPILLED_WRITE).kill();
    let abandoned = observe("bad row, killed writer", &db, || reader.load_revocations());
    assert_requires_recovery(&abandoned, &db);
    assert_eq!(asked.get(), 0);
}

/// Shortest time between a writer's release and the moment `take_lock` reports. It ends with the
/// first round below `enough`, of twenty at most, because load can only delay a round.
fn fastest_lock_after_release(
    db: &Path,
    enough: Duration,
    mut take_lock: impl FnMut() -> Instant,
) -> Duration {
    let mut fastest = Duration::MAX;
    for _ in 0..20 {
        let round = {
            let holder = Connection::open(db).unwrap();
            holder.execute_batch("BEGIN EXCLUSIVE;").unwrap();
            let (started, has_started) = std::sync::mpsc::channel();
            let release = std::thread::spawn(move || {
                has_started.recv().unwrap();
                std::thread::sleep(Duration::from_millis(340));
                // Before the release: a pause behind it cannot make a late lock look early.
                let releasing = Instant::now();
                holder.execute_batch("ROLLBACK;").unwrap();
                releasing
            });
            started.send(()).unwrap();
            let locked = take_lock();
            locked.saturating_duration_since(release.join().unwrap())
        };
        fastest = fastest.min(round);
        if fastest < enough {
            break;
        }
    }
    fastest
}

#[test]
fn blocked_handles_take_the_lock_soon_after_it_is_free() {
    // SQLite's own busy handler sleeps 100 ms from its twelfth attempt on, so 340 ms after the first
    // one its next attempt comes about 88 ms late in every round of an idle host. Under load a round can
    // hide that. The library tests hold the spans of both waits themselves.
    const LATE: Duration = Duration::from_millis(40);
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let reader = SqliteLedger::open_read_only(&db).unwrap();
    let read = fastest_lock_after_release(&db, LATE, || {
        let locked = reader.with_read_snapshot(|_| Ok(Instant::now()));
        locked.unwrap()
    });
    let (_, req, _) = fixture();
    let mut ledger = SqliteLedger::open_existing(&db).unwrap();
    let mut now = ts("2026-11-24T19:00:00Z");
    let write = fastest_lock_after_release(&db, LATE, || {
        let mut locked = None;
        now += 1;
        let denial = ledger.record_denial_atomic(Vec::new(), &req, now, "x".into(), |_| {
            locked = Some(Instant::now());
            Ok(())
        });
        denial.unwrap();
        locked.unwrap()
    });
    println!("fastest lock after release: read {read:?}, write {write:?}");
    assert!(
        read < LATE && write < LATE,
        "read {read:?}, write {write:?}"
    );
}

#[test]
fn blocked_writable_handle_gives_up_after_the_measured_wait() {
    let dir = TempDir::new().unwrap();
    let db = seeded_ledger(&dir);
    let (_, req, _) = fixture();
    let mut ledger = SqliteLedger::open_existing(&db).unwrap();
    let mut holder = WriterProcess::start(&db, "BEGIN EXCLUSIVE;");
    let now = ts("2026-11-24T19:00:00Z");
    let mut deny = || ledger.record_denial(Vec::new(), &req, now, "x".to_string());
    let blocked = observe("blocked writable handle", &db, &mut deny);
    assert_waited_out_bound(&blocked, "database is locked");

    // The next wait on this thread has its own 5 s, although the first one used all of them.
    let (started, has_started) = std::sync::mpsc::channel();
    let release = std::thread::spawn(move || {
        has_started.recv().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        holder.execute("ROLLBACK;");
    });
    started.send(()).unwrap();
    deny().unwrap();
    release.join().unwrap();
    assert_eq!(open_and_audit(&db).unwrap(), 2);
}
