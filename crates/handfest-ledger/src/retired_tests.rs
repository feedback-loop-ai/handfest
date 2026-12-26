use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::thread;
use std::time::Duration;

use handfest_core::ast::KeyId;
use handfest_core::gate::ActionRequest;
use rusqlite::{Connection, TransactionBehavior};
use tempfile::TempDir;

use super::super::active_handles;
use super::{lock_registry, with_slot, UncheckedConnection};
use crate::lock_probe_test_util::{assert_cross_process_lock, LockProbeMode};
use crate::{LedgerError, SqliteLedger};

fn ledger(dir: &TempDir) -> PathBuf {
    let path = dir.path().join("ledger.sqlite");
    drop(SqliteLedger::open(&path).unwrap());
    path
}

fn inode(path: &Path) -> (u64, u64) {
    let meta = fs::metadata(path).unwrap();
    (meta.dev(), meta.ino())
}

fn retired(path: &Path) -> usize {
    let state = lock_registry(active_handles());
    state.retired.get(&inode(path)).map_or(0, Vec::len)
}

/// How many descriptors this process has open on the file. `/proc/self/fd` needs no open of it.
#[cfg(target_os = "linux")]
fn descriptors(path: &Path) -> usize {
    let file = inode(path);
    let open = fs::read_dir("/proc/self/fd").unwrap();
    open.filter(|entry| {
        let named = fs::metadata(entry.as_ref().unwrap().path());
        named.is_ok_and(|meta| (meta.dev(), meta.ino()) == file)
    })
    .count()
}

/// SQLite closes a descriptor without its lock mutex when no lock is held. So the drop of a handle
/// must close nothing while another handle can take a lock, and the next transaction must.
#[cfg(target_os = "linux")]
#[test]
fn a_dropped_handle_closes_nothing_until_a_lock_of_its_file_is_held() {
    let dir = TempDir::new().unwrap();
    let path = ledger(&dir);
    let kept = SqliteLedger::open(&path).unwrap();
    assert_eq!(descriptors(&path), 1);

    drop(SqliteLedger::open(&path).unwrap());
    assert_eq!(descriptors(&path), 2, "no lock is held, so nothing closes");
    drop(SqliteLedger::open_read_only(&path).unwrap());
    assert_eq!(descriptors(&path), 2, "each open closes what was left");
    for _ in 0..200 {
        drop(SqliteLedger::open_read_only(&path).unwrap());
        drop(SqliteLedger::open_existing(&path).unwrap());
    }
    assert_eq!(descriptors(&path), 2, "retired connections do not pile up");

    drop(kept);
    assert_eq!(descriptors(&path), 0, "the last handle closes everything");
    assert_eq!(retired(&path), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn a_write_and_a_read_close_what_other_handles_left() {
    let dir = TempDir::new().unwrap();
    let path = ledger(&dir);
    let mut writer = SqliteLedger::open(&path).unwrap();
    let reader = SqliteLedger::open_read_only(&path).unwrap();

    drop(SqliteLedger::open(&path).unwrap());
    assert_eq!((retired(&path), descriptors(&path)), (1, 3));
    reader.verify_integrity().unwrap();
    assert_eq!((retired(&path), descriptors(&path)), (0, 2));

    drop(SqliteLedger::open(&path).unwrap());
    let actor_key = format!("ed25519:{}", "ab".repeat(32));
    let request = ActionRequest {
        actor_key: KeyId::parse(&actor_key).unwrap(),
        action: "git.pr.merge".to_string(),
        resource_kind: "repo".to_string(),
        resource_id: "feedback-loop-ai/handfest".to_string(),
    };
    let stays_locked = |_: crate::LoadChainHashes<'_>| {
        assert_eq!(retired(&path), 0, "closed under this transaction's lock");
        assert_cross_process_lock(&path, LockProbeMode::Immediate, true);
        Ok::<_, LedgerError>(())
    };
    writer
        .record_denial_atomic(Vec::new(), &request, 1, "no".to_string(), stays_locked)
        .unwrap();
    assert_eq!(descriptors(&path), 2);
}

/// The last handle closes under the slot of its file, which a new first handle waits for.
#[test]
fn the_last_handle_and_a_first_one_wait_for_the_slot_of_their_file() {
    let dir = TempDir::new().unwrap();
    let path = ledger(&dir);
    let last = SqliteLedger::open(&path).unwrap();
    let (done, has_done) = channel();
    thread::scope(|scope| {
        with_slot(active_handles(), inode(&path), |_| {
            let closed = done.clone();
            scope.spawn(move || {
                drop(last);
                closed.send(()).unwrap();
            });
            let early = has_done.recv_timeout(Duration::from_millis(300));
            assert!(early.is_err(), "the close must wait for the slot");
        });
        has_done.recv().unwrap();
        with_slot(active_handles(), inode(&path), |_| {
            scope.spawn(|| {
                SqliteLedger::open(&path).unwrap();
                done.send(()).unwrap();
            });
            let early = has_done.recv_timeout(Duration::from_millis(300));
            assert!(early.is_err(), "the first open must wait for the slot");
        });
        has_done.recv().unwrap();
    });
}

/// A retired connection holds no lock, also when its write was cut off in exclusive mode.
#[test]
fn a_handle_that_kept_its_lock_gives_it_up_when_it_is_retired() {
    let dir = TempDir::new().unwrap();
    let path = ledger(&dir);
    let _kept = SqliteLedger::open(&path).unwrap();
    let mut cut_off = SqliteLedger::open(&path).unwrap();
    let (conn, _) = cut_off.connection_mut().unwrap();
    conn.pragma_update(None, "locking_mode", "EXCLUSIVE")
        .unwrap();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Exclusive);
    tx.unwrap().commit().unwrap();
    assert_cross_process_lock(&path, LockProbeMode::Immediate, true);

    drop(cut_off);
    assert_eq!(retired(&path), 1);
    assert_cross_process_lock(&path, LockProbeMode::Immediate, false);
}

/// The file of a connection whose open failed its check is unknown, so its close could drop the lock
/// of any ledger.
#[cfg(target_os = "linux")]
#[test]
fn a_connection_that_fails_the_check_of_its_open_is_never_closed() {
    let dir = TempDir::new().unwrap();
    let path = ledger(&dir);
    drop(UncheckedConnection::new(Connection::open(&path).unwrap()));
    assert_eq!(descriptors(&path), 1);
    drop(UncheckedConnection::new(Connection::open(&path).unwrap()).checked());
    assert_eq!(descriptors(&path), 1);
}
