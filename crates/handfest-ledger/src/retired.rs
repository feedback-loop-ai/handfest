//! Closing SQLite connections without losing a lock of another connection.
//!
//! Before 3.55.1, SQLite's `unixClose` finds that the process holds no lock on the file, leaves the
//! mutex that its lock calls take, and closes the descriptor only then. A lock that another thread
//! takes in between is dropped by that close, and SQLite does not notice: another process can then
//! write inside the same transaction. So a connection is closed only
//!
//! - by the last handle of its file, under the slot that a new first handle waits for, or
//! - while a transaction of the process holds a lock on that file. SQLite then keeps the descriptor
//!   and closes it itself, under that mutex, once the last lock is given up.
//!
//! Until one of the two comes, the connection of a dropped handle is retired: it stays open in the
//! registry and holds no lock.

#[cfg(unix)]
use std::time::Duration;

use rusqlite::Connection;

use super::{lock_registry, ActiveHandleGuard, ActiveHandleRegistry};
#[cfg(unix)]
use super::{with_slot, InodeKey};

/// A connection whose file is not established yet, because its open has not been checked. If that
/// check fails, no slot can protect the close, so the connection stays open for the life of the
/// process.
pub(crate) struct UncheckedConnection(Option<Connection>);

impl UncheckedConnection {
    pub(crate) fn new(conn: Connection) -> Self {
        Self(Some(conn))
    }

    pub(crate) fn checked(mut self) -> Connection {
        self.0.take().expect("only this call takes the connection")
    }
}

impl Drop for UncheckedConnection {
    fn drop(&mut self) {
        #[cfg(unix)]
        std::mem::forget(self.0.take());
    }
}

impl ActiveHandleGuard {
    /// Closes the connection of this handle, or retires it while the file has another handle. The
    /// handle stays registered until the guard drops.
    pub(crate) fn close(&self, conn: Connection) {
        #[cfg(unix)]
        {
            // If this fails, the lock can stay until the last handle drops. Other writers then report
            // the ledger as busy, and no charge is lost.
            let _ = release_locks(&conn);
            let mut state = lock_registry(self.registry);
            if self.is_shared(&state) {
                self.retire(&mut state, conn);
                return;
            }
            drop(state);
            with_slot(self.registry, self.inode(), |_| self.close_alone(conn));
        }
        #[cfg(not(unix))]
        drop(conn);
    }

    /// Closes the retired connections of this file. The caller's transaction holds a lock on it.
    pub(crate) fn close_retired(&self) {
        #[cfg(unix)]
        {
            let retired = lock_registry(self.registry).retired.remove(&self.inode());
            drop(retired);
        }
    }

    /// Ends the count of this handle. The last one closes what other handles retired.
    pub(super) fn end_count(&self) {
        #[cfg(unix)]
        {
            let mut state = lock_registry(self.registry);
            if state.retired.contains_key(&self.inode()) && !self.is_shared(&state) {
                drop(state);
                with_slot(self.registry, self.inode(), |_| {
                    let mut state = lock_registry(self.registry);
                    let is_last = !self.is_shared(&state);
                    self.uncount(&mut state);
                    let retired = is_last.then(|| state.retired.remove(&self.inode()));
                    drop(state);
                    drop(retired);
                });
                return;
            }
            self.uncount(&mut state);
        }
        #[cfg(not(unix))]
        self.uncount(&mut lock_registry(self.registry));
    }

    fn uncount(&self, state: &mut ActiveHandleRegistry) {
        if let Some(count) = state.counts.get_mut(&self.id) {
            *count -= 1;
            if *count == 0 {
                state.counts.remove(&self.id);
            }
        }
    }
}

#[cfg(unix)]
impl ActiveHandleGuard {
    fn inode(&self) -> InodeKey {
        (self.id.dev, self.id.ino)
    }

    /// Whether the file has another handle, which may take a lock at any time.
    fn is_shared(&self, state: &ActiveHandleRegistry) -> bool {
        state.counts.get(&self.id).is_some_and(|&count| count > 1)
    }

    fn retire(&self, state: &mut ActiveHandleRegistry, conn: Connection) {
        state.retired.entry(self.inode()).or_default().push(conn);
    }

    /// Runs under the slot of the file. The count of the only handle is suspended meanwhile, so that
    /// every new handle is a first one and waits for the slot.
    fn close_alone(&self, conn: Connection) {
        let mut state = lock_registry(self.registry);
        if self.is_shared(&state) {
            self.retire(&mut state, conn);
            return;
        }
        self.uncount(&mut state);
        let retired = state.retired.remove(&self.inode());
        drop(state);
        drop((conn, retired));
        let mut state = lock_registry(self.registry);
        *state.counts.entry(self.id.clone()).or_default() += 1;
    }
}

/// Ends a transaction and the exclusive mode that outlast a failed or interrupted write. A retired
/// connection that kept its lock would shut every writer out.
#[cfg(unix)]
fn release_locks(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::ZERO)?;
    if !conn.is_autocommit() {
        conn.execute_batch("ROLLBACK")?;
    }
    let mode: String = conn.query_row("PRAGMA locking_mode", [], |row| row.get(0))?;
    if mode.eq_ignore_ascii_case("exclusive") {
        conn.pragma_update(None, "locking_mode", "NORMAL")?;
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "retired_tests.rs"]
mod tests;
