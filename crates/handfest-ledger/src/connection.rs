//! The SQLite connection of one ledger handle together with its registration.

use rusqlite::Connection;

use crate::preflight::ActiveHandleGuard;

/// The registration of a handle, where it has one.
#[derive(Clone, Copy)]
pub(crate) struct Registration<'a>(Option<&'a ActiveHandleGuard>);

impl Registration<'_> {
    /// Closes connections that dropped handles left behind. The caller's transaction holds a lock on
    /// the file.
    pub(crate) fn close_retired(self) {
        if let Some(guard) = self.0 {
            guard.close_retired();
        }
    }
}

/// The connection of one handle. Dropping it closes the connection through the registration, which
/// alone knows when that is safe.
pub(crate) struct LedgerConnection {
    conn: Option<Connection>,
    /// None for an in-memory ledger.
    guard: Option<ActiveHandleGuard>,
}

impl LedgerConnection {
    pub(crate) fn new(conn: Connection, guard: Option<ActiveHandleGuard>) -> Self {
        let conn = Some(conn);
        Self { conn, guard }
    }

    pub(crate) fn get(&self) -> Option<&Connection> {
        self.conn.as_ref()
    }

    /// The connection for a write, with the registration that closes what other handles left.
    pub(crate) fn get_mut(&mut self) -> Option<(&mut Connection, Registration<'_>)> {
        Some((self.conn.as_mut()?, Registration(self.guard.as_ref())))
    }

    pub(crate) fn registration(&self) -> Registration<'_> {
        Registration(self.guard.as_ref())
    }

    pub(crate) fn is_file_backed(&self) -> bool {
        self.guard.is_some()
    }

    /// The handle stays registered until it drops.
    pub(crate) fn close(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        match &self.guard {
            Some(guard) => guard.close(conn),
            None => drop(conn),
        }
    }
}

impl Drop for LedgerConnection {
    fn drop(&mut self) {
        self.close();
    }
}
