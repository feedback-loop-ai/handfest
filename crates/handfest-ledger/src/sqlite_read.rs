//! Read operations of [`SqliteLedger`], and the read-only open that admits them through
//! [`ReadGate`].

use std::fs;
use std::path::Path;
use std::time::Duration;

use handfest_core::ast::KeyId;
use handfest_core::gate::RevocationSnapshot;
use handfest_core::revocation_auth::{NoRevocationAuthenticator, RevocationAuthenticator};
use rusqlite::{Connection, OpenFlags, Transaction};

use super::SqliteLedger;
use crate::audit::{
    run_audit, run_full_audit_with, run_verified_chain_hashes_with, run_verified_list_receipts,
};
use crate::connection::LedgerConnection;
use crate::history::RecordedDecision;
use crate::preflight::{open_read_only_guarded, ReadCaller, UncheckedConnection};
use crate::preflight_open::map_read_only_canonicalize_error;
use crate::read_gate::ReadGate;
use crate::revocations::{load_authenticated_revocations, verify_and_load_revocations};
use crate::schema::{verify_schema_integrity, LedgerLayout};
use crate::writer_lock::LockSource;
use crate::{AuditSnapshot, LedgerChainHashes, LedgerError, StoredRevocation, TrackRecord};

#[path = "operation_read.rs"]
mod operation;

impl SqliteLedger<NoRevocationAuthenticator> {
    /// Opens an existing SQLite ledger in strict read-only mode.
    ///
    /// Never creates missing database files, never runs write PRAGMAs, never executes DDL, never
    /// recovers a journal, and never creates `-wal` or `-shm` sidecar files. Symlinks are resolved
    /// before opening, and a pre-open 100-byte SQLite header + sidecar check rejects
    /// missing/truncated files, non-SQLite files, WAL-format headers, non-empty `-wal` files, and
    /// symlinked, non-file, unreadable or database-header rollback journals before SQLite opens the
    /// database.
    ///
    /// # Waiting for writers
    ///
    /// The call waits for writers for at most 5 s in total, and so does every read on the returned
    /// handle (see [`SqliteLedger`]). The 5 s includes the time writers spend syncing, so where one
    /// sync takes about 100 ms or more, healthy contention can exceed it. A ledger still blocked then
    /// is [`LedgerError::Storage`] starting `ledger busy:`. A journal that stays abandoned for 500 ms
    /// is [`LedgerError::Integrity`] and requires recovery. Closing deleted files is not counted, and a
    /// refused open that was the process's last handle does it before it returns (see
    /// [`SqliteLedger`]).
    ///
    /// If a journal's writer is not established (no lock table, a PID namespace other than the
    /// initial one, or a table without this reader's own lock), the open waits for that journal to
    /// clear. If it is still there after 5 s and SQLite would grant the read, the open fails with
    /// [`LedgerError::Storage`] starting `writer not established:`. A read on a handle that is already
    /// open then returns the committed snapshot: at once where the environment rules out a proof, and
    /// after 500 ms where repeated lookups never list its own lock. It fails like the open once the
    /// same call has proven that no writer exists, or at 5 s.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        Self::open_read_only_with(path.as_ref(), LockSource::system())
    }

    pub(crate) fn open_read_only_with(
        path: &Path,
        source: LockSource,
    ) -> Result<Self, LedgerError> {
        let canonical =
            fs::canonicalize(path).map_err(|err| map_read_only_canonicalize_error(path, &err))?;

        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let (conn, handle_guard) = open_read_only_guarded(&canonical, |p| {
            let conn = Connection::open_with_flags(p, flags)?;
            Ok(UncheckedConnection::new(conn))
        })?;
        let gate = ReadGate::new(&canonical, handle_guard.device_and_inode(), source);
        let ledger = Self {
            conn: LedgerConnection::new(conn.checked(), Some(handle_guard)),
            path: canonical,
            read_gate: Some(gate),
            authenticator: NoRevocationAuthenticator,
        };
        // The gate owns the only wait for writers.
        let conn = ledger.connection()?;
        conn.busy_timeout(Duration::ZERO)?;
        conn.pragma_update(None, "query_only", "ON")?;
        ledger.begin_read(ReadCaller::Open)?.commit()?;
        Ok(ledger)
    }
}

/// Reads that do not depend on a verifier. They are structural: stored revocation signatures are not
/// checked.
impl<A> SqliteLedger<A> {
    /// Starts the read transaction of one operation. On a read-only handle it already holds
    /// SQLite's SHARED lock when it is returned.
    pub(super) fn begin_read(&self, caller: ReadCaller) -> Result<Transaction<'_>, LedgerError> {
        let conn = self.connection()?;
        match &self.read_gate {
            Some(gate) => {
                let tx = gate.begin(conn, caller)?;
                self.conn.registration().close_retired();
                Ok(tx)
            }
            None => Ok(conn.unchecked_transaction()?),
        }
    }

    fn read_revocations<T>(
        &self,
        read: impl FnOnce(&Transaction<'_>, LedgerLayout) -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        let tx = self.begin_read(ReadCaller::Reader)?;
        let layout = verify_schema_integrity(&tx)?;
        layout.require_readable(self.path())?;
        let revocations = read(&tx, layout)?;
        tx.commit()?;
        Ok(revocations)
    }

    /// Loads and integrity-verifies all persisted [`StoredRevocation`] records inside a single
    /// read transaction. Structural: signatures are not checked.
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn list_stored_revocations(&self) -> Result<Vec<StoredRevocation>, LedgerError> {
        self.read_revocations(|tx, layout| Ok(verify_and_load_revocations(tx, layout)?.stored))
    }

    /// Verifies receipt `seq` contiguity (`1..=count`), hash-chain continuity from genesis
    /// (`None`) to tip, every `ReceiptV2` hash, `sqlite_sequence` high-water mark,
    /// `quota_calls` consistency, `quota_sums` structural validity and, on an upgraded ledger, that
    /// each identity record belongs to one decision, inside a single read transaction. Structural:
    /// stored revocation signatures are not checked.
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn verify_integrity(&self) -> Result<usize, LedgerError> {
        self.audit_snapshot(None).map(|(count, _)| count)
    }

    /// Computes an integrity-verified [`TrackRecord`] projection for `actor_key` from persisted
    /// receipts inside a single consistent read snapshot.
    ///
    /// [`TrackRecord::distinct_mandates`] counts distinct leaf mandates (`chain_ids.last()`)
    /// across all `Permit` and `Deny` receipts for `actor_key` (excluding intermediate delegator
    /// and root mandates).
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn track_record(&self, actor_key: &KeyId) -> Result<TrackRecord, LedgerError> {
        self.audit_snapshot(Some(actor_key))
            .map(|(_, record)| record.expect("an actor was given"))
    }

    /// Runs [`Self::verify_integrity`] and an optional [`Self::track_record`] projection inside a
    /// single read transaction so concurrent writers cannot split the verified receipt count and
    /// the actor projection across two snapshots. Structural: signatures are not checked.
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn audit_snapshot(
        &self,
        actor_key: Option<&KeyId>,
    ) -> Result<(usize, Option<TrackRecord>), LedgerError> {
        let tx = self.begin_read(ReadCaller::Reader)?;
        run_audit(tx, self.path(), actor_key, || {})
    }

    /// Integrity-verifies the entire ledger and returns every [`RecordedDecision`] in ascending
    /// `seq` order inside a single consistent read transaction.
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn list_receipts(&self) -> Result<Vec<RecordedDecision>, LedgerError> {
        run_verified_list_receipts(self.begin_read(ReadCaller::Reader)?, self.path())
    }

    /// Integrity-verifies the entire ledger inside a single consistent read snapshot and returns
    /// the ordered 32-byte receipt hashes (`seq = 1..=N`) and revocation entry hashes
    /// (`seq = 1..=M`).
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn verified_chain_hashes(&self) -> Result<LedgerChainHashes, LedgerError> {
        self.with_read_snapshot(|hashes| Ok(hashes.clone()))
    }

    /// Integrity-verifies the entire ledger inside a single read transaction (`SHARED` lock) and
    /// invokes `with_hashes` before committing/releasing the read lock.
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]). Neither counts
    /// `with_hashes`.
    pub fn with_read_snapshot<T, F>(&self, with_hashes: F) -> Result<T, LedgerError>
    where
        F: FnOnce(&LedgerChainHashes) -> Result<T, LedgerError>,
    {
        let tx = self.begin_read(ReadCaller::Reader)?;
        run_verified_chain_hashes_with(tx, self.path(), with_hashes)
    }

    /// Structurally verifies the entire ledger and returns verified receipt count, optional actor
    /// [`TrackRecord`], stored revocations, and optional [`LedgerChainHashes`] inside a single
    /// consistent read transaction. Stored revocation signatures are not checked.
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn audit_full_snapshot(
        &self,
        actor_key: Option<&KeyId>,
        include_chain_hashes: bool,
    ) -> Result<AuditSnapshot, LedgerError> {
        self.audit_full_snapshot_in_read_tx(actor_key, include_chain_hashes, |_| Ok(()))
            .map(|(snapshot, ())| snapshot)
    }

    pub(crate) fn audit_full_snapshot_in_read_tx<T, F>(
        &self,
        actor_key: Option<&KeyId>,
        include_chain_hashes: bool,
        inside_tx: F,
    ) -> Result<(AuditSnapshot, T), LedgerError>
    where
        F: FnOnce(&LedgerChainHashes) -> Result<T, LedgerError>,
    {
        let tx = self.begin_read(ReadCaller::Reader)?;
        run_full_audit_with(tx, self.path(), actor_key, include_chain_hashes, inside_tx)
    }
}

impl<A: RevocationAuthenticator> SqliteLedger<A> {
    /// Loads, integrity-verifies and authenticates all persisted revocations as a
    /// [`RevocationSnapshot`] inside a single read transaction.
    ///
    /// On a read-only handle, waits for writers for at most 5 s in total, or for 500 ms where the lock
    /// table never lists the handle's own lock beside a journal (see [`SqliteLedger`]).
    pub fn load_revocations(&self) -> Result<RevocationSnapshot, LedgerError> {
        self.read_revocations(|tx, layout| {
            load_authenticated_revocations(tx, layout, &self.authenticator)
        })
    }
}
