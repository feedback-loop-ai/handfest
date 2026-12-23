use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use handfest_core::ast::KeyId;
use handfest_core::gate::ActionRequest;
use handfest_core::revocation_auth::NoRevocationAuthenticator;
use rusqlite::Connection;
use tempfile::TempDir;

use super::super::{
    append_suffix, inspect_sqlite_header, inspect_sqlite_header_with,
    inspect_sqlite_header_with_opener, open_read_only_guarded, open_read_only_guarded_in,
    open_writable_guarded, open_writable_guarded_in, probe_rollback_journal_once,
    probe_rollback_journal_open_with, probe_rollback_journal_open_with_opener, JournalProbe,
};
use super::*;
use crate::lock_probe_test_util::{assert_cross_process_lock, LockProbeMode};
use crate::preflight_open::open_no_follow_read_only;
use crate::SqliteLedger;

thread_local! {
    /// Deleted files that calls of this thread left to the closing thread.
    pub(super) static HANDED_OVER: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How long a call that must wait is watched. A slow machine cannot make a correct build fail it.
const STILL_WAITING: Duration = Duration::from_millis(500);
/// Limit for a call that must not wait. The held call is released once a test gives up.
const NOT_HELD_UP: Duration = Duration::from_secs(10);

/// The side of a held call that waits inside it.
struct Door {
    entered: Sender<()>,
    released: Receiver<()>,
}

/// The side of a held call that the test keeps. Dropping it releases the call, also when an assertion
/// fails, so no test hangs.
struct Held {
    entered: Receiver<()>,
    _release: Sender<()>,
}

fn held_call() -> (Door, Held) {
    let (entered, has_entered) = channel();
    let (release, released) = channel();
    let held = Held {
        entered: has_entered,
        _release: release,
    };
    (Door { entered, released }, held)
}

impl Door {
    fn hold(&self) {
        let _ = self.entered.send(());
        let _ = self.released.recv();
    }

    fn open(&self, path: &Path) -> io::Result<File> {
        self.hold();
        open_no_follow_read_only(path)
    }
}

impl Held {
    fn wait_until_entered(&self) {
        finished(&self.entered, "the call to hold");
    }
}

/// Runs `call` in its own thread and hands its result over.
fn start<'s, T: Send + 's>(
    scope: &'s thread::Scope<'s, '_>,
    call: impl FnOnce() -> T + Send + 's,
) -> Receiver<T> {
    let (done, result) = channel();
    scope.spawn(move || {
        let _ = done.send(call());
    });
    result
}

fn finished<T>(result: &Receiver<T>, call: &str) -> T {
    match result.recv_timeout(NOT_HELD_UP) {
        Ok(value) => value,
        Err(err) => panic!("{call} was held up: {err}"),
    }
}

fn assert_waits<T>(result: &Receiver<T>, call: &str) {
    let answer = result.recv_timeout(STILL_WAITING);
    assert!(
        matches!(answer, Err(RecvTimeoutError::Timeout)),
        "{call} must wait"
    );
}

fn registry() -> &'static Mutex<ActiveHandleRegistry> {
    Box::leak(Box::default())
}

fn database(dir: &TempDir, name: &str) -> PathBuf {
    let path = dir.path().join(name);
    Connection::open(&path)
        .unwrap()
        .execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1);")
        .unwrap();
    fs::canonicalize(&path).unwrap()
}

fn plant_clean_journal(database: &Path) -> PathBuf {
    let journal = append_suffix(database, "-journal");
    fs::write(&journal, [0; 28]).unwrap();
    journal
}

/// An empty ledger with a journal of 28 zero bytes, which every read has to open and read.
fn ledger_with_clean_journal(dir: &TempDir) -> PathBuf {
    let path = dir.path().join("other.sqlite");
    drop(SqliteLedger::open(&path).unwrap());
    plant_clean_journal(&path);
    path
}

fn open_and_verify(ledger: &Path) -> Result<usize, LedgerError> {
    SqliteLedger::open_read_only(ledger)?.verify_integrity()
}

fn id_of(path: &Path) -> FileIdentity {
    FileIdentity::from_path(path).unwrap()
}

fn inode(path: &Path) -> InodeKey {
    let id = id_of(path);
    (id.dev, id.ino)
}

fn deferred(reg: &Mutex<ActiveHandleRegistry>) -> usize {
    reg.lock().unwrap().total_deferred_fds()
}

/// Retains one descriptor of each file, as a header inspection beside a writable handle does, and
/// leaves the registry idle without the drain that a handle's drop would run.
fn retain_and_leave_idle(reg: &Mutex<ActiveHandleRegistry>, files: &[&Path]) {
    reg.lock().unwrap().active_writers = 1;
    for path in files {
        defer_fd_in(reg, inode(path), File::open(path).unwrap()).unwrap();
    }
    reg.lock().unwrap().active_writers = 0;
}

fn close_here(_: InodeKey, files: Vec<File>) {
    drop(files);
}

/// A descriptor of `path` as a release or drain hands it over.
fn deleted_file(reg: &'static Mutex<ActiveHandleRegistry>, path: &Path) -> DeletedFile {
    DeletedFile {
        registry: reg,
        key: inode(path),
        descriptors: vec![File::open(path).unwrap()],
    }
}

/// Repeats `call` until the closing thread takes a file from it. Other tests share that thread, and
/// with a full queue a call closes its file itself.
fn until_handed_over(mut call: impl FnMut()) {
    let before = HANDED_OVER.get();
    wait_until("the closing thread to be given a file", || {
        call();
        HANDED_OVER.get() > before
    });
}

fn wait_until(awaited: &str, mut reached: impl FnMut() -> bool) {
    let started = Instant::now();
    while !reached() {
        assert!(started.elapsed() < NOT_HELD_UP, "waited for {awaited}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// Registers a writable handle and takes SQLite's RESERVED lock with it.
fn register_and_reserve(
    reg: &'static Mutex<ActiveHandleRegistry>,
    path: &Path,
) -> (Connection, ActiveHandleGuard) {
    let opened = open_writable_guarded_in(reg, path, || Ok(Connection::open(path)?));
    let (conn, guard) = opened.unwrap();
    conn.execute_batch("BEGIN IMMEDIATE;").unwrap();
    (conn, guard)
}

/// While `slow` is held in its call, another ledger is opened and verified through the public API. The
/// read runs in the scope of the held call, which a failure here releases.
fn assert_read_while_held<'s, T>(
    scope: &'s thread::Scope<'s, '_>,
    other: &'s Path,
    slow: &Receiver<T>,
) {
    let read = start(scope, move || open_and_verify(other));
    assert_eq!(finished(&read, "a read of another ledger").unwrap(), 0);
    assert!(slow.try_recv().is_err(), "the call must still be held");
}

#[test]
fn journal_open_held_on_one_ledger_leaves_another_readable() {
    let dir = TempDir::new().unwrap();
    let journal = &plant_clean_journal(&dir.path().join("held.sqlite"));
    let other = &ledger_with_clean_journal(&dir);
    thread::scope(|scope| {
        let (door, held) = held_call();
        let slow = start(scope, move || {
            let open = |path: &Path| door.open(path);
            let (reg, caller) = (active_handles(), ReadCaller::Open);
            probe_rollback_journal_open_with_opener(reg, journal, false, caller, open)
        });
        held.wait_until_entered();
        assert_read_while_held(scope, other, &slow);
        drop(held);
        let probe = finished(&slow, "the released journal open").unwrap();
        assert_eq!(probe, JournalProbe::Clean);
    });
}

#[test]
fn writable_open_held_or_waiting_for_a_lock_leaves_another_ledger_readable() {
    let dir = TempDir::new().unwrap();
    let slow_db = &database(&dir, "slow.sqlite");
    let other = &ledger_with_clean_journal(&dir);
    thread::scope(|scope| {
        let (door, held) = held_call();
        let slow = start(scope, move || {
            let opened = open_writable_guarded(slow_db, || {
                door.hold();
                Ok(())
            });
            opened.map(drop)
        });
        held.wait_until_entered();
        assert_read_while_held(scope, other, &slow);
        drop(held);
        finished(&slow, "the released writable open").unwrap();
    });

    // The connection open of the second one waits for a lock that another connection holds.
    thread::scope(|scope| {
        let holder = Connection::open(slow_db).unwrap();
        holder.execute_batch("BEGIN EXCLUSIVE;").unwrap();
        let (started, has_started) = channel();
        let slow = start(scope, move || {
            let opened = open_writable_guarded(slow_db, || {
                let conn = Connection::open(slow_db)?;
                conn.busy_timeout(NOT_HELD_UP * 3)?;
                started.send(()).unwrap();
                conn.execute_batch("BEGIN IMMEDIATE; ROLLBACK;")?;
                Ok(conn)
            });
            opened.map(drop)
        });
        finished(&has_started, "the lock request");
        assert_read_while_held(scope, other, &slow);
        holder.execute_batch("ROLLBACK;").unwrap();
        finished(&slow, "the unblocked writable open").unwrap();
    });
}

#[test]
fn read_only_connection_open_held_on_one_ledger_leaves_another_readable() {
    let dir = TempDir::new().unwrap();
    let slow_db = &database(&dir, "slow.sqlite");
    let other = &ledger_with_clean_journal(&dir);
    thread::scope(|scope| {
        let (door, held) = held_call();
        let slow = start(scope, move || {
            let opened = open_read_only_guarded(slow_db, |_| {
                door.hold();
                Ok(())
            });
            opened.map(drop)
        });
        held.wait_until_entered();
        assert_read_while_held(scope, other, &slow);
        drop(held);
        finished(&slow, "the released read-only open").unwrap();
    });
}

#[test]
fn first_registration_waits_for_a_raw_access_of_its_own_inode_only() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let (db, other) = (database(&dir, "a.sqlite"), database(&dir, "b.sqlite"));
    let (db, other) = (&db, &other);
    let register = |path: &Path| ActiveHandleGuard::register(reg, id_of(path), false);
    thread::scope(|scope| {
        let (door, held) = held_call();
        let access = start(scope, move || {
            inspect_sqlite_header_with_opener(reg, db, |path| door.open(path))
        });
        held.wait_until_entered();
        let own = start(scope, move || register(db));
        let unrelated = start(scope, move || register(other));
        let _other_guard = finished(&unrelated, "a registration of another inode");
        assert_waits(&own, "a first registration of the inode in use");
        drop(held);
        let _own_guard = finished(&own, "the registration after the access");
        finished(&access, "the released access").unwrap();

        // A counted inode has no close pending, so a further handle does not wait.
        let (door, held) = held_call();
        let access = start(scope, move || {
            inspect_sqlite_header_with_opener(reg, db, |path| door.open(path))
        });
        held.wait_until_entered();
        let further = start(scope, move || register(db));
        let _further_guard = finished(&further, "a further registration");
        drop(held);
        finished(&access, "the access of a counted ledger").unwrap();
    });
}

#[test]
fn drain_closes_under_the_slot_and_holds_up_no_other_ledger() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let (db, other) = (database(&dir, "a.sqlite"), database(&dir, "b.sqlite"));
    let (db, other) = (&db, &other);
    retain_and_leave_idle(reg, &[db]);
    thread::scope(|scope| {
        let (door, held) = held_call();
        let closing = start(scope, move || {
            drain(reg, |file| {
                door.hold();
                drop(file);
            });
        });
        held.wait_until_entered();
        let opened = start(scope, move || {
            open_read_only_guarded_in(reg, other, |_| Ok(()))
        });
        let _reader = finished(&opened, "an open of another ledger").unwrap();
        let writer = start(scope, move || register_and_reserve(reg, db));
        assert_waits(&writer, "a first registration of the inode being closed");
        drop(held);
        let _writer = finished(&writer, "the registration after the close");
        finished(&closing, "the released drain");
        assert_cross_process_lock(db, LockProbeMode::Exclusive, true);
    });
}

#[test]
fn descriptor_whose_inode_is_unknown_stays_open_and_keeps_the_locks_of_a_counted_ledger() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let db = database(&dir, "counted.sqlite");
    let journal = dir.path().join("alias.sqlite-journal");
    fs::hard_link(&db, &journal).unwrap();
    let (_conn, _guard) = register_and_reserve(reg, &db);
    let open = open_no_follow_read_only;
    let no_fstat = |_: &File| Err(io::Error::other("fstat failed"));
    let assert_refused = |err: LedgerError, expected: String| {
        assert!(
            matches!(&err, LedgerError::Integrity(m) if *m == expected),
            "expected Integrity '{expected}', got: {err:?}"
        );
        assert_cross_process_lock(&db, LockProbeMode::Exclusive, true);
    };

    let header = inspect_sqlite_header_with(reg, &db, open, no_fstat);
    assert_refused(
        header.unwrap_err(),
        format!(
            "failed to stat open read-only ledger '{}': fstat failed",
            db.display()
        ),
    );
    for caller in [ReadCaller::Open, ReadCaller::Reader] {
        let probe = probe_rollback_journal_open_with(reg, &journal, false, caller, open, no_fstat);
        assert_refused(
            probe.unwrap_err(),
            format!(
                "cannot stat open rollback journal '{}': fstat failed",
                journal.display()
            ),
        );
    }
    let state = reg.lock().unwrap();
    assert_eq!((state.reserved, state.total_deferred_fds()), (0, 0));
    assert!(state.slots.is_empty());
}

#[test]
fn attaching_an_authenticator_keeps_the_handle_counted_and_the_writers_lock() {
    let dir = TempDir::new().unwrap();
    let ledger = SqliteLedger::open(dir.path().join("attached.sqlite")).unwrap();
    let db = fs::canonicalize(dir.path().join("attached.sqlite")).unwrap();
    let mut ledger = ledger.with_revocation_authenticator(NoRevocationAuthenticator);
    let request = ActionRequest {
        actor_key: KeyId::parse(&format!("ed25519:{}", "bb".repeat(32))).unwrap(),
        action: "pay.transfer".to_string(),
        resource_kind: "account".to_string(),
        resource_id: "ops-main".to_string(),
    };

    // A read-only open in this process inspects the header of a ledger that no handle counts, and
    // closing that descriptor would drop the lock of the transaction in progress.
    let denied = ledger.record_denial_atomic(Vec::new(), &request, 0, "x".to_string(), |_| {
        drop(open_read_only_guarded(&db, |_| Ok(()))?);
        assert_cross_process_lock(&db, LockProbeMode::Exclusive, true);
        Ok(())
    });
    denied.unwrap();

    // A writer of any other test also keeps descriptors open, so the count is what always decides.
    assert_eq!(active_handle_count(&db), 1);
    drop(ledger);
    assert_eq!(active_handle_count(&db), 0);
}

#[test]
fn release_holding_one_inode_is_skipped_by_other_probes_and_by_the_drain() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let (db, other) = (database(&dir, "a.sqlite"), database(&dir, "b.sqlite"));
    let (db, other) = (&db, &other);
    plant_clean_journal(other);
    retain_and_leave_idle(reg, &[db]);
    thread::scope(|scope| {
        let (door, held) = held_call();
        let releasing = start(scope, move || {
            let links = |file: &File| {
                door.hold();
                link_count(file)
            };
            release_unlinked_fds(reg, inode(db).0, links, close_here);
        });
        held.wait_until_entered();
        let opened = start(scope, move || {
            open_read_only_guarded_in(reg, other, |_| Ok(()))
        });
        let ((), last_handle) = finished(&opened, "a probe on the same device").unwrap();
        let dropped = start(scope, move || drop(last_handle));
        finished(&dropped, "the drop of the last handle");
        assert_eq!(deferred(reg), 1, "a skipped inode still counts for the cap");
        let writer = start(scope, move || register_and_reserve(reg, db));
        assert_waits(&writer, "a first registration of the inode in use");
        drop(held);
        let _writer = finished(&writer, "the registration after the release");
        finished(&releasing, "the released fstat");
        assert_eq!(deferred(reg), 1);
        assert_cross_process_lock(db, LockProbeMode::Exclusive, true);
    });
}

/// Registers from another thread, because the caller holds a slot.
fn register_elsewhere(
    reg: &'static Mutex<ActiveHandleRegistry>,
    id: &FileIdentity,
) -> ActiveHandleGuard {
    thread::scope(|scope| {
        let handle = scope.spawn(|| ActiveHandleGuard::register(reg, id.clone(), false));
        handle.join().unwrap()
    })
}

#[test]
fn release_keeps_an_inode_that_was_registered_after_it_was_listed() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let files = ["a.sqlite", "b.sqlite"].map(|name| database(&dir, name));
    let ids = files.each_ref().map(|path| id_of(path));
    retain_and_leave_idle(reg, &[&files[0], &files[1]]);
    for path in &files {
        fs::remove_file(path).unwrap();
    }
    let registered = std::cell::OnceCell::new();
    let links = |file: &File| {
        // Registers the inode that comes second while the first one is looked at.
        registered.get_or_init(|| {
            let first_is_first = file.metadata().unwrap().ino() == ids[0].ino;
            register_elsewhere(reg, &ids[usize::from(first_is_first)])
        });
        link_count(file)
    };
    release_unlinked_fds(reg, ids[0].dev, links, close_here);
    let kept = registered.get().unwrap().device_and_inode().unwrap();
    assert_eq!(reg.lock().unwrap().retaining_inodes(), [kept]);
}

#[test]
fn handle_registered_during_a_drain_ends_it() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let names = ["a.sqlite", "b.sqlite", "c.sqlite"];
    let [first, second, registered] = names.map(|name| database(&dir, name));
    retain_and_leave_idle(reg, &[&first, &second]);
    let mut guards = Vec::new();
    drain(reg, |file| {
        guards.push(register_elsewhere(reg, &id_of(&registered)));
        drop(file);
    });
    assert_eq!(guards.len(), 1);
    assert_eq!(deferred(reg), 1, "the next inode keeps its descriptor");
    drop(guards);
    assert_eq!(deferred(reg), 0);
}

#[test]
fn failed_writable_open_drains_what_was_retained_during_it() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let (db, read) = (database(&dir, "a.sqlite"), database(&dir, "b.sqlite"));
    let failed = open_writable_guarded_in(reg, &db, || {
        inspect_sqlite_header(reg, &read)?;
        assert_eq!(deferred(reg), 1, "a pending writable open retains");
        Err::<(), _>(LedgerError::Storage("open failed".to_string()))
    });
    assert!(matches!(failed, Err(LedgerError::Storage(m)) if m == "open failed"));
    let state = reg.lock().unwrap();
    assert_eq!((state.active_writers, state.total_deferred_fds()), (0, 0));
    assert!(state.slots.is_empty());
}

#[test]
fn swapped_path_decides_under_the_slot_of_the_file_it_opened() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let (db, swapped) = (database(&dir, "a.sqlite"), database(&dir, "b.sqlite"));
    let (db, swapped) = (&db, &swapped);
    thread::scope(|scope| {
        let (door, held) = held_call();
        let access = start(scope, move || {
            inspect_sqlite_header_with_opener(reg, db, |path| door.open(path))
        });
        held.wait_until_entered();
        let raced = start(scope, move || {
            inspect_sqlite_header_with_opener(reg, swapped, |path| {
                fs::remove_file(path)?;
                fs::hard_link(db, path)?;
                open_no_follow_read_only(path)
            })
        });
        assert_waits(&raced, "an access that opened the inode in use");
        drop(held);
        let id = finished(&raced, "the swapped access").unwrap();
        assert_eq!(id, id_of(db));
        finished(&access, "the released access").unwrap();
    });
    assert!(reg.lock().unwrap().slots.is_empty());
}

#[test]
fn slots_are_removed_once_empty_and_unreferenced() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let db = database(&dir, "a.sqlite");
    let ((), _writer) = open_writable_guarded_in(reg, &db, || Ok(())).unwrap();
    for _ in 0..70 {
        let journal = plant_clean_journal(&db);
        let probe = probe_rollback_journal_once(reg, &journal, ReadCaller::Open).unwrap();
        assert_eq!(probe, JournalProbe::Clean);
        fs::remove_file(&journal).unwrap();
    }
    // The closing thread holds the slot of a deleted journal only while it closes it.
    wait_until("the slots of the journals to go", || {
        reg.lock().unwrap().slots.len() <= 1
    });

    let key = inode(&db);
    let (first, second) = (slot_of(reg, key), slot_of(reg, key));
    release_slot(reg, key, first);
    let again = slot_of(reg, key);
    assert!(Arc::ptr_eq(&again, &second), "a slot in use stays");
    release_slot(reg, key, again);
    release_slot(reg, key, second);
    assert!(!reg.lock().unwrap().slots.contains_key(&key));
}

#[test]
fn slot_stays_usable_after_a_panic_under_it() {
    let reg = registry();
    let key = (1, 1);
    let panicked = std::panic::catch_unwind(|| with_slot(reg, key, |_| panic!("under the slot")));
    assert!(panicked.is_err());
    // The panic kept the reference from being given back, so the poisoned slot is still there.
    let emptied = try_with_slot(reg, key, |retained| retained.is_empty());
    assert_eq!(emptied, Some(true));
    assert!(reg.lock().unwrap().slots.is_empty());
}

/// A registry beside a writable handle with 63 of 64 places used.
fn one_place_left(dir: &TempDir) -> (&'static Mutex<ActiveHandleRegistry>, ActiveHandleGuard) {
    let reg = registry();
    let db = database(dir, "writer.sqlite");
    let ((), guard) = open_writable_guarded_in(reg, &db, || Ok(())).unwrap();
    let fill = database(dir, "fill.sqlite");
    for _ in 1..MAX_DEFERRED_FDS {
        defer_fd_in(reg, inode(&fill), File::open(&fill).unwrap()).unwrap();
    }
    assert_eq!(deferred(reg), MAX_DEFERRED_FDS - 1);
    (reg, guard)
}

#[test]
fn raw_open_in_flight_reserves_the_last_place_under_the_cap() {
    let dir = TempDir::new().unwrap();
    let (reg, _writer) = one_place_left(&dir);
    let journals = ["a.sqlite", "b.sqlite"].map(|name| plant_clean_journal(&dir.path().join(name)));
    let (held_journal, caller) = (&journals[0], ReadCaller::Open);
    thread::scope(|scope| {
        let (door, held) = held_call();
        let first = start(scope, move || {
            let open = |path: &Path| door.open(path);
            probe_rollback_journal_open_with_opener(reg, held_journal, false, caller, open)
        });
        held.wait_until_entered();
        let second = probe_rollback_journal_once(reg, &journals[1], caller);
        assert!(
            matches!(&second, Err(LedgerError::Storage(m)) if m.contains("fd cap (64)")),
            "expected the cap error, got: {second:?}"
        );
        drop(held);
        let probe = finished(&first, "the released probe").unwrap();
        assert_eq!(probe, JournalProbe::Clean);
    });
    assert_eq!(deferred(reg), MAX_DEFERRED_FDS);
    assert_eq!(reg.lock().unwrap().reserved, 0);
}

#[test]
fn open_readers_probe_in_flight_reserves_no_place() {
    let dir = TempDir::new().unwrap();
    let (reg, _writer) = one_place_left(&dir);
    let journal = &plant_clean_journal(&dir.path().join("a.sqlite"));
    let other = &database(&dir, "b.sqlite");
    thread::scope(|scope| {
        let (door, held) = held_call();
        let probe = start(scope, move || {
            let open = |path: &Path| door.open(path);
            probe_rollback_journal_open_with_opener(reg, journal, false, ReadCaller::Reader, open)
        });
        held.wait_until_entered();
        let opened = start(scope, move || {
            open_read_only_guarded_in(reg, other, |_| Ok(()))
        });
        finished(&opened, "a new open beside the probe").unwrap();
        assert!(probe.try_recv().is_err(), "the probe must still be held");
        drop(held);
        finished(&probe, "the released probe").unwrap();
    });
    assert_eq!(deferred(reg), MAX_DEFERRED_FDS);
}

/// A new open that reads a journal through an open reader's descriptor opens nothing, so while it is in
/// flight the last place stays free for another open.
#[test]
fn new_open_that_reuses_an_open_readers_journal_reserves_no_place() {
    let dir = TempDir::new().unwrap();
    let (reg, _writer) = one_place_left(&dir);
    let journal = &plant_clean_journal(&dir.path().join("a.sqlite"));
    let other = &database(&dir, "b.sqlite");
    probe_rollback_journal_once(reg, journal, ReadCaller::Reader).unwrap();
    assert_eq!(
        reg.lock().unwrap().reader_journal_fds.get(&inode(journal)),
        Some(&1),
        "the reader's descriptor is kept outside the cap"
    );
    thread::scope(|scope| {
        let (door, held) = held_call();
        let probe = start(scope, move || {
            let open = |_: &Path| panic!("the kept descriptor must be used");
            let fstat = |file: &File| {
                door.hold();
                file.metadata()
            };
            probe_rollback_journal_open_with(reg, journal, false, ReadCaller::Open, open, fstat)
        });
        held.wait_until_entered();
        let opened = start(scope, move || {
            open_read_only_guarded_in(reg, other, |_| Ok(()))
        });
        finished(&opened, "a new open beside the probe").unwrap();
        assert!(probe.try_recv().is_err(), "the probe must still be held");
        drop(held);
        let probe = finished(&probe, "the released probe").unwrap();
        assert_eq!(probe, JournalProbe::Clean);
    });
    assert_eq!(deferred(reg), MAX_DEFERRED_FDS);
    assert_eq!(reg.lock().unwrap().reserved, 0);
}

#[test]
fn release_closes_unlinked_descriptors_of_the_probed_device_only() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let db = database(&dir, "a.sqlite");
    let (device, _) = inode(&db);
    retain_and_leave_idle(reg, &[&db]);
    release_unlinked_fds(reg, device, link_count, close_here);
    assert_eq!(deferred(reg), 1, "a linked file is kept");
    fs::remove_file(&db).unwrap();
    release_unlinked_fds(reg, device + 1, link_count, close_here);
    assert_eq!(deferred(reg), 1, "a file on another device is kept");
    release_unlinked_fds(reg, device, link_count, close_here);
    assert_eq!(deferred(reg), 0);
}

/// On a busy disk the last close of a deleted file was seen to take almost the whole of a probe that
/// overran. The close is held here in place of the disk.
#[test]
fn held_close_of_a_deleted_file_holds_up_no_release() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let db = database(&dir, "a.sqlite");
    let (device, _) = inode(&db);
    retain_and_leave_idle(reg, &[&db]);
    let unknown = |_: &File| Err(io::ErrorKind::Other.into());
    release_unlinked_fds(reg, device, unknown, close_here);
    assert_eq!(
        deferred(reg),
        1,
        "a file is kept while its links are unknown"
    );
    fs::remove_file(&db).unwrap();
    let (door, held) = held_call();
    let (closing, files_closing) = channel();
    let closer = start_closer(move |file| {
        closing.send(file.descriptors.len()).unwrap();
        door.hold();
        file.close();
    });
    thread::scope(|scope| {
        let released = start(scope, || {
            release_unlinked_fds(reg, device, link_count, |key, descriptors| {
                let file = DeletedFile {
                    registry: reg,
                    key,
                    descriptors,
                };
                hand_over(closer.as_ref(), file);
            });
        });
        finished(&released, "the release of a deleted file");
        held.wait_until_entered();
        assert_eq!(files_closing.recv(), Ok(1), "the thread closes the file");
        assert_eq!(
            deferred(reg),
            0,
            "a file that waits to be closed keeps no place"
        );
        drop(held);
    });
}

#[test]
fn journal_probe_leaves_deleted_files_to_the_closing_thread() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let journal = plant_clean_journal(&database(&dir, "b.sqlite"));
    until_handed_over(|| {
        let db = database(&dir, "a.sqlite");
        retain_and_leave_idle(reg, &[&db]);
        fs::remove_file(&db).unwrap();
        probe_rollback_journal_once(reg, &journal, ReadCaller::Open).unwrap();
        assert_eq!(deferred(reg), 0);
    });
}

/// The drop of the last handle promises that nothing is retained once it returns.
#[test]
fn drain_closes_every_retained_file_itself_deleted_ones_included() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let files = ["a.sqlite", "b.sqlite"].map(|name| database(&dir, name));
    let mut expected = files.each_ref().map(|path| inode(path));
    expected.sort_unstable();
    retain_and_leave_idle(reg, &[&files[0], &files[1]]);
    fs::remove_file(&files[0]).unwrap();
    let mut closed = Vec::new();
    drain(reg, |file| {
        let meta = file.metadata().unwrap();
        closed.push((meta.dev(), meta.ino()));
    });
    closed.sort_unstable();
    assert_eq!(closed, expected);
    assert_eq!(deferred(reg), 0);
}

/// A pending writable open makes every raw open retain its descriptor, for as long as it takes. The
/// journals that another ledger's writer deletes meanwhile must not fill the cap.
#[test]
fn journal_generations_beside_a_pending_writable_open_are_released() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let journal = dir.path().join("a.sqlite-journal");
    let _pending = PendingWriterGuard::acquire(reg);
    for caller in [ReadCaller::Open, ReadCaller::Reader] {
        for generation in 0..=MAX_DEFERRED_FDS {
            fs::write(&journal, [0; 28]).unwrap();
            let probe = probe_rollback_journal_once(reg, &journal, caller);
            assert!(
                matches!(probe, Ok(JournalProbe::Clean)),
                "{caller:?}, generation {generation}: {probe:?}"
            );
            fs::remove_file(&journal).unwrap();
        }
        let retained = reg.lock().unwrap().retaining_inodes().len();
        assert!(retained < MAX_DEFERRED_FDS / 2, "{caller:?}: {retained}");
    }
}

/// A writable open that already resolved its path may still count a file that is deleted since.
#[test]
fn file_counted_after_it_was_handed_over_is_retained_again() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let db = database(&dir, "a.sqlite");
    let writer = PendingWriterGuard::acquire(reg).commit(id_of(&db));
    until_handed_over(|| {
        let file = deleted_file(reg, &db);
        close_deleted(reg, file.key, file.descriptors);
    });
    wait_until("the descriptor to be retained", || deferred(reg) > 0);
    drop(writer);
    assert_eq!(deferred(reg), 0);
}

/// The first count of an inode waits for the slot, so the close has to happen under it.
#[test]
fn closing_a_deleted_file_waits_for_its_slot() {
    let reg = registry();
    let dir = TempDir::new().unwrap();
    let file = deleted_file(reg, &database(&dir, "a.sqlite"));
    thread::scope(|scope| {
        let (door, held) = held_call();
        let key = file.key;
        scope.spawn(move || with_slot(reg, key, |_| door.hold()));
        held.wait_until_entered();
        let closed = start(scope, || file.close());
        assert_waits(&closed, "the close");
        drop(held);
        finished(&closed, "the close after the slot is free");
    });
    assert_eq!(deferred(reg), 0);
}

#[test]
fn deleted_files_are_closed_by_the_caller_without_a_thread_or_with_a_full_queue() {
    let reg = registry();
    let holding = |descriptors| DeletedFile {
        registry: reg,
        key: (1, 1),
        descriptors,
    };
    let (door, held) = held_call();
    let closer = start_closer(move |_| door.hold());
    hand_over(closer.as_ref(), holding(Vec::new()));
    held.wait_until_entered();
    let (done, filled) = channel();
    // Not scoped: a file that nobody closes would keep the read below, and a scope, waiting for ever.
    thread::spawn(move || {
        for _ in 0..MAX_DEFERRED_FDS {
            hand_over(closer.as_ref(), holding(Vec::new()));
        }
        for closer in [closer.as_ref(), None] {
            let (mut reader, writer) = io::pipe().unwrap();
            let writer = File::from(std::os::fd::OwnedFd::from(writer));
            hand_over(closer, holding(vec![writer]));
            io::Read::read_to_end(&mut reader, &mut Vec::new()).unwrap();
        }
        done.send(()).unwrap();
    });
    finished(&filled, "a hand-over to a full queue");
}
