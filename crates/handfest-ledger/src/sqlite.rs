//! Transactional rollback-journal SQLite implementation of [`ReceiptLedger`].

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{
    ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::RevocationId;
use handfest_core::revocation_auth::{NoRevocationAuthenticator, RevocationAuthenticator};
use handfest_core::Verdict;
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Transaction};

use crate::audit::{
    run_audit_tx, run_full_audit_tx_with, run_verified_chain_hashes_with,
    run_verified_list_receipts, LedgerSource,
};
use crate::history::RecordedDecision;
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::preflight::{open_read_only_guarded, open_writable_guarded, ActiveHandleGuard};
use crate::preflight_open::{
    map_open_existing_error, map_read_only_canonicalize_error, validate_file_path,
};
use crate::revocations::{load_authenticated_revocations, verify_and_load_revocations};
use crate::schema::{
    classify_layout, verify_or_create_layout, verify_schema_integrity, LedgerLayout,
};
use crate::{
    AtomicDenialWithRevocations, AtomicEvalRequest, AuditSnapshot, CommitOutcome,
    LedgerChainHashes, LedgerError, LoadChainHashes, ReadSnapshotLedger, ReceiptLedger,
    StoredRevocation, TrackRecord, TransactionalLedger,
};

const BUSY_TIMEOUT_MS: u64 = 5_000;
const IN_MEMORY_PATH: &str = ":memory:";
pub(crate) const EXISTING_LEDGER_OPEN_FLAGS: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

/// Transactional SQLite receipt ledger with atomic chain-wide quota tracking.
///
/// Uses standard SQLite rollback-journal mode (`PRAGMA journal_mode = DELETE`,
/// `PRAGMA synchronous = FULL`) so read-only auditing works natively on `0444` files in `0555`
/// directories and across concurrent OS processes with zero `-wal`/`-shm` sidecars.
///
/// `A` says who verifies stored revocation signatures. Every constructor returns the default,
/// [`NoRevocationAuthenticator`]: such a ledger records and audits, and decides while it holds no
/// revocation, but refuses every enforcing operation once one is stored. Attach a verifier with
/// [`Self::with_revocation_authenticator`] to enforce against stored revocations.
pub struct SqliteLedger<A = NoRevocationAuthenticator> {
    // Field order matters: `conn` drops before `handle_guard` so the in-process handle entry,
    // active-writer count, and any deferred raw header fds remain registered until SQLite finishes
    // closing the connection and releasing POSIX locks.
    conn: Option<Connection>,
    /// The absolute path that the handle resolved when it opened, or `:memory:`.
    path: PathBuf,
    handle_guard: Option<ActiveHandleGuard>,
    authenticator: A,
}

impl<A> fmt::Debug for SqliteLedger<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteLedger").finish_non_exhaustive()
    }
}

fn closed_handle() -> LedgerError {
    LedgerError::Storage("ledger handle is closed; open the ledger again".to_string())
}

impl SqliteLedger<NoRevocationAuthenticator> {
    /// Opens (or creates) a rollback-journal SQLite ledger at `path`.
    ///
    /// Rejects empty or `":memory:"` paths (use [`Self::open_in_memory`] for ephemeral execution),
    /// disables SQLite URI parsing, and verifies `PRAGMA journal_mode = DELETE`.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref();
        validate_file_path(path, "SqliteLedger::open")?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let opened = open_writable_guarded(path, || {
            Connection::open_with_flags(path, flags).map_err(LedgerError::from)
        })?;
        Self::from_opened(path, opened)?.init("delete", true)
    }

    /// Opens an already-initialized rollback-journal SQLite ledger at `path` without creating
    /// missing files or running `CREATE TABLE` on empty schemas.
    pub fn open_existing(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref();
        validate_file_path(path, "SqliteLedger::open_existing")?;
        Self::open_existing_unclassified(path)?.init("delete", false)
    }

    /// Opens an existing file for writing and runs no statement on it.
    pub(crate) fn open_existing_unclassified(path: &Path) -> Result<Self, LedgerError> {
        let opened = open_writable_guarded(path, || {
            Connection::open_with_flags(path, EXISTING_LEDGER_OPEN_FLAGS)
                .map_err(|err| map_open_existing_error(path, err))
        })?;
        let ledger = Self::from_opened(path, opened)?;
        ledger.prepare_connection()?;
        Ok(ledger)
    }

    fn from_opened(
        path: &Path,
        (conn, handle_guard): (Connection, ActiveHandleGuard),
    ) -> Result<Self, LedgerError> {
        // Bind `Self` immediately so `conn` always drops before `handle_guard` on any error.
        let mut ledger = Self {
            conn: Some(conn),
            path: PathBuf::new(),
            handle_guard: Some(handle_guard),
            authenticator: NoRevocationAuthenticator,
        };
        ledger.path = fs::canonicalize(path).map_err(|err| {
            LedgerError::Storage(format!(
                "failed to canonicalize ledger path '{}': {err}",
                path.display()
            ))
        })?;
        Ok(ledger)
    }

    /// Opens an existing SQLite ledger in strict read-only mode.
    ///
    /// Never creates missing database files, never runs write PRAGMAs, never executes DDL, and
    /// never creates `-wal` or `-shm` sidecar files. Symlinks are resolved before opening, and a
    /// pre-open 100-byte SQLite header + sidecar check rejects missing/truncated files, non-SQLite
    /// files, WAL-format headers, non-empty `-wal` files, and hot unrecovered rollback journals
    /// before SQLite opens the database.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self, LedgerError> {
        let path = path.as_ref();
        let canonical =
            fs::canonicalize(path).map_err(|err| map_read_only_canonicalize_error(path, &err))?;

        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let (conn, handle_guard) = open_read_only_guarded(&canonical, |p| {
            Connection::open_with_flags(p, flags).map_err(LedgerError::from)
        })?;
        // Bind `Self` immediately so `conn` always drops before `handle_guard` on any error.
        let ledger = Self {
            conn: Some(conn),
            path: canonical,
            handle_guard: Some(handle_guard),
            authenticator: NoRevocationAuthenticator,
        };
        let conn = ledger.connection()?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
        conn.pragma_update(None, "query_only", "ON")?;
        let journal_mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
        if journal_mode.eq_ignore_ascii_case("wal") {
            return Err(LedgerError::Integrity(format!(
                "read-only ledger '{}' uses WAL mode; rollback-journal mode required",
                ledger.path.display()
            )));
        }
        let _: Option<i64> = conn
            .query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |row| row.get(0))
            .optional()?;
        Ok(ledger)
    }

    /// Opens an in-memory SQLite ledger for testing or ephemeral execution.
    pub fn open_in_memory() -> Result<Self, LedgerError> {
        let ledger = Self {
            conn: Some(Connection::open_in_memory()?),
            path: PathBuf::from(IN_MEMORY_PATH),
            handle_guard: None,
            authenticator: NoRevocationAuthenticator,
        };
        ledger.init("memory", true)
    }

    /// Classifies the file before any statement that can write, then sets the journal mode and
    /// checks or creates the v2 layout.
    fn init(
        mut self,
        expected_journal_mode: &str,
        allow_create_schema: bool,
    ) -> Result<Self, LedgerError> {
        self.prepare_connection()?;
        let layout = self.classify()?;
        if layout != LedgerLayout::Empty || !allow_create_schema {
            layout.require_writable(&self.path)?;
        }
        self.set_rollback_mode(expected_journal_mode)?;
        let (conn, path) = self.connection_mut()?;
        verify_or_create_layout(conn, path, allow_create_schema)?;
        Ok(self)
    }
}

/// Operations that do not depend on a verifier. The reads and audits here are structural: they
/// check encoding, ordering, totals and the unkeyed hash chain, and do not verify stored revocation
/// signatures. They keep working on a ledger that the enforcing operations refuse.
impl<A> SqliteLedger<A> {
    /// Replaces the verifier that enforcing operations use for stored revocation signatures.
    pub fn with_revocation_authenticator<B: RevocationAuthenticator>(
        self,
        authenticator: B,
    ) -> SqliteLedger<B> {
        SqliteLedger {
            conn: self.conn,
            path: self.path,
            handle_guard: self.handle_guard,
            authenticator,
        }
    }

    /// Settings that write nothing. A refused open must leave a write-ahead log as it is.
    fn prepare_connection(&self) -> Result<(), LedgerError> {
        let conn = self.connection()?;
        conn.busy_timeout(Duration::from_millis(BUSY_TIMEOUT_MS))?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        if self.is_file_backed() && conn.is_readonly(rusqlite::MAIN_DB)? {
            return Err(LedgerError::Storage(
                "ledger database opened read-only; writable access required".to_string(),
            ));
        }
        Ok(())
    }

    /// Classifies the layout in one read transaction.
    pub(crate) fn classify(&self) -> Result<LedgerLayout, LedgerError> {
        let tx = self.connection()?.unchecked_transaction()?;
        let layout = classify_layout(&tx)?;
        tx.commit()?;
        Ok(layout)
    }

    pub(crate) fn set_rollback_mode(&self, expected: &str) -> Result<(), LedgerError> {
        let conn = self.connection()?;
        let actual: String =
            conn.query_row("PRAGMA journal_mode = DELETE;", [], |row| row.get(0))?;
        if !actual.eq_ignore_ascii_case(expected) {
            return Err(LedgerError::Storage(format!(
                "failed to set SQLite journal_mode to '{expected}'; got '{actual}'"
            )));
        }
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(())
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn is_file_backed(&self) -> bool {
        self.handle_guard.is_some()
    }

    pub(crate) fn connection(&self) -> Result<&Connection, LedgerError> {
        self.conn.as_ref().ok_or_else(closed_handle)
    }

    pub(crate) fn connection_mut(&mut self) -> Result<(&mut Connection, &Path), LedgerError> {
        self.write_parts().map(|(conn, path, _)| (conn, path))
    }

    /// The connection of a write with the ledger's path and its verifier.
    pub(crate) fn write_parts(&mut self) -> Result<(&mut Connection, &Path, &A), LedgerError> {
        let conn = self.conn.as_mut().ok_or_else(closed_handle)?;
        Ok((conn, &self.path, &self.authenticator))
    }

    pub(crate) fn source(&self) -> Result<LedgerSource<'_>, LedgerError> {
        Ok(LedgerSource {
            conn: self.connection()?,
            path: &self.path,
        })
    }

    /// Closes the connection, which releases its lock. Every later call on the handle fails.
    pub(crate) fn close(&mut self) {
        self.conn = None;
    }

    /// Opens the file that this handle had open, without creating one, to read a commit back.
    pub(crate) fn reopen_after_failed_commit(&self) -> Result<SqliteLedger, LedgerError> {
        SqliteLedger::open_existing_unclassified(&self.path)
    }

    /// Gives up the lock that outlasted a commit: the normal mode takes effect at the next read.
    pub(crate) fn release_write_lock(&mut self) {
        let release = |conn: &Connection| -> Result<(), LedgerError> {
            #[cfg(test)]
            faults::check(Step::Release)?;
            conn.pragma_update(None, "locking_mode", "NORMAL")?;
            conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))?;
            Ok(())
        };
        if self.conn.as_ref().map(release).is_none_or(|r| r.is_err()) {
            self.close();
        }
    }

    /// Atomically persists a verified revocation into the tamper-evident `revocations` hash chain
    /// without modifying any quota counters or receipts.
    pub fn record_revocation(
        &mut self,
        revocation: &VerifiedRevocation,
        signature_hex: &str,
    ) -> Result<RevocationId, LedgerError> {
        self.record_revocation_atomic(
            revocation,
            signature_hex,
            |_| Ok(()),
            |(), _, _| Ok(None::<()>),
            |(), _| Ok(()),
        )
    }

    /// Loads and integrity-verifies all persisted [`StoredRevocation`] records inside a single
    /// read transaction. Structural: signatures are not checked.
    pub fn list_stored_revocations(&self) -> Result<Vec<StoredRevocation>, LedgerError> {
        self.read_revocations(|tx, layout| Ok(verify_and_load_revocations(tx, layout)?.stored))
    }

    fn read_revocations<T>(
        &self,
        read: impl FnOnce(&Transaction<'_>, LedgerLayout) -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        let tx = self.connection()?.unchecked_transaction()?;
        let layout = verify_schema_integrity(&tx)?;
        layout.require_readable(&self.path)?;
        let revocations = read(&tx, layout)?;
        tx.commit()?;
        Ok(revocations)
    }

    /// Verifies receipt `seq` contiguity (`1..=count`), hash-chain continuity from genesis
    /// (`None`) to tip, every `ReceiptV2` hash, `sqlite_sequence` high-water mark,
    /// `quota_calls` consistency, and `quota_sums` structural validity inside a single read
    /// transaction. Stored revocation signatures are not checked.
    pub fn verify_integrity(&self) -> Result<usize, LedgerError> {
        self.audit_snapshot(None).map(|(count, _)| count)
    }

    /// Atomically builds a pre-gate denial [`ReceiptV2`] via
    /// `handfest_core::gate::build_denial_receipt_v2`, persists it linked to the current hash-chain
    /// tip without modifying quotas, and returns the persisted receipt. Reads no stored revocations.
    pub fn record_denial(
        &mut self,
        chain_ids: Vec<MandateId>,
        request: &ActionRequest,
        now: i64,
        reason: String,
    ) -> Result<ReceiptV2, LedgerError> {
        self.record_denial_atomic(chain_ids, request, now, reason, |_| Ok(()))
    }

    /// Computes an integrity-verified [`TrackRecord`] projection for `actor_key` from persisted
    /// receipts inside a single consistent read snapshot.
    ///
    /// [`TrackRecord::distinct_mandates`] counts distinct leaf mandates (`chain_ids.last()`)
    /// across all `Permit` and `Deny` receipts for `actor_key` (excluding intermediate delegator
    /// and root mandates).
    pub fn track_record(&self, actor_key: &KeyId) -> Result<TrackRecord, LedgerError> {
        self.audit_snapshot(Some(actor_key))
            .map(|(_, record)| record.expect("an actor was given"))
    }

    /// Runs [`Self::verify_integrity`] and an optional [`Self::track_record`] projection inside a
    /// single read transaction so concurrent writers cannot split the verified receipt count and
    /// the actor projection across two snapshots. Structural: signatures are not checked.
    pub fn audit_snapshot(
        &self,
        actor_key: Option<&KeyId>,
    ) -> Result<(usize, Option<TrackRecord>), LedgerError> {
        run_audit_tx(self.source()?, actor_key, || {})
    }

    /// Integrity-verifies the entire ledger and returns every [`RecordedDecision`] in ascending `seq` order inside a single consistent read transaction.
    pub fn list_receipts(&self) -> Result<Vec<RecordedDecision>, LedgerError> {
        run_verified_list_receipts(self.source()?)
    }

    /// Integrity-verifies the entire ledger inside a single consistent read snapshot and returns
    /// the ordered 32-byte receipt hashes (`seq = 1..=N`) and revocation entry hashes
    /// (`seq = 1..=M`).
    pub fn verified_chain_hashes(&self) -> Result<LedgerChainHashes, LedgerError> {
        self.with_read_snapshot(|hashes| Ok(hashes.clone()))
    }

    /// Integrity-verifies the entire ledger inside a single read transaction (`SHARED` lock) and
    /// invokes `with_hashes` before committing/releasing the read lock.
    pub fn with_read_snapshot<T, F>(&self, with_hashes: F) -> Result<T, LedgerError>
    where
        F: FnOnce(&LedgerChainHashes) -> Result<T, LedgerError>,
    {
        run_verified_chain_hashes_with(self.source()?, with_hashes)
    }

    /// Integrity-verifies the entire ledger and returns verified receipt count, optional actor
    /// [`TrackRecord`], stored revocations, and optional [`LedgerChainHashes`] inside a single
    /// consistent read transaction. Stored revocation signatures are not checked.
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
        run_full_audit_tx_with(self.source()?, actor_key, include_chain_hashes, inside_tx)
    }
}

/// Enforcing operations. Each authenticates every stored revocation, on the rows its own
/// transaction read, and refuses with [`LedgerError::RevocationAuthentication`] if one fails.
impl<A: RevocationAuthenticator> SqliteLedger<A> {
    /// Atomically loads prior quotas, evaluates `chain` via `handfest_core::gate::authorize_v2_with_reason`,
    /// persists the hash-chained `ReceiptV2`, and on `Permit` increments quotas across
    /// every `MandateId` in `chain`.
    ///
    /// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
    pub fn evaluate_and_record(
        &mut self,
        chain: &[VerifiedMandate],
        request: &ActionRequest,
        facts: &VerifiedFacts,
        now: i64,
    ) -> Result<(Verdict, ReceiptV2), LedgerError> {
        self.evaluate_and_record_with_revocations(
            chain,
            request,
            facts,
            &RevocationSnapshot::new(),
            now,
        )
    }

    /// Atomically loads persisted revocations (verifying integrity and signatures), merges
    /// `extra_revocations`, loads prior quotas, evaluates `chain` via
    /// `handfest_core::gate::authorize_v2_with_reason`, persists the hash-chained
    /// `ReceiptV2`, and on `Permit` increments quotas across every `MandateId` in `chain`.
    ///
    /// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
    pub fn evaluate_and_record_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        request: &ActionRequest,
        facts: &VerifiedFacts,
        extra_revocations: &RevocationSnapshot,
        now: i64,
    ) -> Result<(Verdict, ReceiptV2), LedgerError> {
        self.evaluate_and_record_atomic(
            AtomicEvalRequest {
                chain,
                request,
                facts,
                extra_revocations,
                now,
            },
            |_| Ok(()),
            |(), _, _, _, _| Ok(None::<()>),
            |(), _| Ok(()),
        )
    }

    /// Loads, integrity-verifies and authenticates all persisted revocations as a
    /// [`RevocationSnapshot`] inside a single read transaction.
    pub fn load_revocations(&self) -> Result<RevocationSnapshot, LedgerError> {
        self.read_revocations(|tx, layout| {
            load_authenticated_revocations(tx, layout, &self.authenticator)
        })
    }

    /// Atomically verifies the schema, authenticates persisted revocations, merges
    /// `extra_revocations`, resolves the effective pre-gate denial reason (`verify_chain_runtime` error > active revocation >
    /// `fallback_reason`), and persists the hash-chained denial receipt inside a single
    /// `BEGIN EXCLUSIVE` transaction without modifying quota counters.
    pub fn record_denial_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        actor_key: &KeyId,
        request: &ActionRequest,
        extra_revocations: &RevocationSnapshot,
        now: i64,
        fallback_reason: String,
    ) -> Result<(String, ReceiptV2), LedgerError> {
        self.record_denial_with_revocations_atomic(
            AtomicDenialWithRevocations {
                chain,
                actor_key,
                request,
                extra_revocations,
                now,
                fallback_reason,
            },
            |_| Ok(()),
        )
    }
}

impl<A: RevocationAuthenticator> ReceiptLedger for SqliteLedger<A> {
    fn evaluate_and_record_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        request: &ActionRequest,
        facts: &VerifiedFacts,
        extra_revocations: &RevocationSnapshot,
        now: i64,
    ) -> Result<(Verdict, ReceiptV2), LedgerError> {
        Self::evaluate_and_record_with_revocations(
            self,
            chain,
            request,
            facts,
            extra_revocations,
            now,
        )
    }

    fn record_revocation(
        &mut self,
        revocation: &VerifiedRevocation,
        signature_hex: &str,
    ) -> Result<RevocationId, LedgerError> {
        Self::record_revocation(self, revocation, signature_hex)
    }

    fn load_revocations(&self) -> Result<RevocationSnapshot, LedgerError> {
        Self::load_revocations(self)
    }

    fn list_stored_revocations(&self) -> Result<Vec<StoredRevocation>, LedgerError> {
        Self::list_stored_revocations(self)
    }

    fn record_denial(
        &mut self,
        chain_ids: Vec<MandateId>,
        request: &ActionRequest,
        now: i64,
        reason: String,
    ) -> Result<ReceiptV2, LedgerError> {
        Self::record_denial(self, chain_ids, request, now, reason)
    }

    fn record_denial_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        actor_key: &KeyId,
        request: &ActionRequest,
        extra_revocations: &RevocationSnapshot,
        now: i64,
        fallback_reason: String,
    ) -> Result<(String, ReceiptV2), LedgerError> {
        Self::record_denial_with_revocations(
            self,
            chain,
            actor_key,
            request,
            extra_revocations,
            now,
            fallback_reason,
        )
    }

    fn track_record(&self, actor_key: &KeyId) -> Result<TrackRecord, LedgerError> {
        Self::track_record(self, actor_key)
    }

    fn audit_snapshot(
        &self,
        actor_key: Option<&KeyId>,
    ) -> Result<(usize, Option<TrackRecord>), LedgerError> {
        Self::audit_snapshot(self, actor_key)
    }

    fn verified_chain_hashes(&self) -> Result<LedgerChainHashes, LedgerError> {
        Self::verified_chain_hashes(self)
    }
}

impl<A: RevocationAuthenticator> ReadSnapshotLedger for SqliteLedger<A> {
    fn with_read_snapshot<T, F>(&self, with_hashes: F) -> Result<T, LedgerError>
    where
        F: FnOnce(&LedgerChainHashes) -> Result<T, LedgerError>,
    {
        Self::with_read_snapshot(self, with_hashes)
    }
}

impl<A: RevocationAuthenticator> TransactionalLedger for SqliteLedger<A> {
    fn evaluate_and_record_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<(Verdict, ReceiptV2), LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(
            P,
            &Verdict,
            &ReceiptV2,
            [u8; 32],
            LoadChainHashes<'_>,
        ) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>,
    {
        Self::evaluate_and_record_atomic(self, eval, before_insert, before_commit, after_commit)
    }

    fn record_revocation_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        revocation: &VerifiedRevocation,
        signature_hex: &str,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<RevocationId, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(P, Option<[u8; 32]>, LoadChainHashes<'_>) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>,
    {
        Self::record_revocation_atomic(
            self,
            revocation,
            signature_hex,
            before_insert,
            before_commit,
            after_commit,
        )
    }

    fn record_denial_atomic<FPre>(
        &mut self,
        chain_ids: Vec<MandateId>,
        request: &ActionRequest,
        now: i64,
        reason: String,
        before_insert: FPre,
    ) -> Result<ReceiptV2, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        Self::record_denial_atomic(self, chain_ids, request, now, reason, before_insert)
    }

    fn record_denial_with_revocations_atomic<FPre>(
        &mut self,
        denial: AtomicDenialWithRevocations<'_>,
        before_insert: FPre,
    ) -> Result<(String, ReceiptV2), LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        Self::record_denial_with_revocations_atomic(self, denial, before_insert)
    }
}

#[cfg(test)]
#[path = "sqlite_tests.rs"]
mod tests;
