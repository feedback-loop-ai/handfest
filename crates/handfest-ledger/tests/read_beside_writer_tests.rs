//! Public-API controls for read-only audits beside a writer. Only the public API is used, so the
//! file also compiles on revisions that predate the read gate.
#![cfg(target_os = "linux")]

use std::fmt::Debug;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use handfest_core::ast::{parse_rfc3339_utc, Decimal, KeyId, Scalar};
use handfest_core::cnl::parse_mandate;
use handfest_core::gate::{ActionRequest, VerifiedAnchorProof, VerifiedFacts, VerifiedMandate};
use handfest_core::{AssuranceLevel, Verdict};
use handfest_ledger::{LedgerError, SqliteLedger};
use rusqlite::Connection;
use tempfile::TempDir;

const ACTOR: &str = "ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const WRITER_DB_ENV: &str = "HANDFEST_BESIDE_WRITER_DB";
const WRITER_SQL_ENV: &str = "HANDFEST_BESIDE_WRITER_SQL";
const WRITER_READY: &str = "HANDFEST_BESIDE_WRITER_READY";
const WRITER_DONE: &str = "HANDFEST_BESIDE_WRITER_DONE";

/// Uncommitted change whose journal header is written but not yet synced.
const UNSYNCED_WRITE: &str = "BEGIN IMMEDIATE; INSERT INTO quota_calls VALUES ('uncommitted', 1);";
/// Uncommitted change that overflows the page cache, so SQLite syncs the journal header and takes
/// the lock that blocks readers.
const SPILLED_WRITE: &str = "PRAGMA cache_size = 5; BEGIN IMMEDIATE; \
    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000) \
    INSERT INTO quota_calls SELECT printf('uncommitted-%0100d', i), 1 FROM n;";

const BOUND: Duration = Duration::from_secs(5);
const BOUND_CEILING: Duration = Duration::from_secs(6);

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
    (VerifiedMandate { ast, proof }, req, facts)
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

    fn execute(&mut self, sql: &str) {
        writeln!(self.stdin, "{sql}").unwrap();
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
    conn.execute_batch("BEGIN; SELECT count(*) FROM receipts;")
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

    let opened = observe("live writer journal, new open", &db, || open_and_audit(&db));
    let read = observe("live writer journal, open reader", &db, || audit(&reader));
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
    if provable {
        assert_requires_recovery(&opened, &db);
        assert_requires_recovery(&read, &db);
    } else {
        assert_waited_out_bound(&opened, "writer not established: ");
        assert_snapshot(&read, 1);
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
}
