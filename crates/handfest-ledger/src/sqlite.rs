//! Transactional rollback-journal SQLite implementation of [`ReceiptLedger`].

use std::cell::Cell;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{
    ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::RevocationId;
use handfest_core::revocation_auth::{NoRevocationAuthenticator, RevocationAuthenticator};
use handfest_core::Verdict;
use rusqlite::config::DbConfig;
use rusqlite::{Connection, OpenFlags};

#[cfg(test)]
use crate::audit::{run_audit_tx, LedgerSource};
use crate::connection::{LedgerConnection, Registration};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::preflight::{open_writable_guarded, ActiveHandleGuard, ReadCaller, UncheckedConnection};
use crate::preflight_open::{map_open_existing_error, validate_file_path};
use crate::read_gate::ReadGate;
use crate::schema::{classify_layout, verify_or_create_layout, LedgerLayout};
use crate::{
    AtomicDenialWithRevocations, AtomicEvalRequest, CommitOutcome, LedgerChainHashes, LedgerError,
    LoadChainHashes, ReadSnapshotLedger, ReceiptLedger, StoredRevocation, TrackRecord,
    TransactionalLedger,
};

pub(crate) const IN_MEMORY_PATH: &str = ":memory:";
/// Longest time a writable handle waits for another connection's lock.
const LOCK_WAIT: Duration = Duration::from_secs(5);
/// Short enough to meet the gaps between back-to-back transactions of other writers.
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(1);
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
///
/// # Reading beside a writer
///
/// One call on a handle from [`Self::open_read_only`], including the open itself, waits for writers
/// for at most 5 s in total. That limit counts every lock attempt and the 500 ms for which a journal
/// must look abandoned before it is reported. It does not count verification or a caller's callback.
///
/// The 5 s includes the time other writers spend syncing to disk. Where one sync takes about 100 ms
/// or more, healthy contention can exceed the limit and is then reported as `ledger busy:`.
///
/// A call can also return late because it closes a file that has been deleted, which a busy disk can
/// hold up. That happens in three places:
///
/// - a refused open that was the process's last handle closes every descriptor still kept;
/// - in a process with no writable handle, a call closes the journal it read, which a writer may have
///   deleted meanwhile;
/// - a call that finds kept descriptors of deleted files leaves them to a separate thread, but closes
///   them itself if that thread cannot be started or 64 files already wait for it.
///
/// | A read-only call meets | Result |
/// | --- | --- |
/// | a writer that does not block readers, or releases within 5 s | the committed snapshot |
/// | a writer that blocks for longer | [`LedgerError::Storage`] starting `ledger busy:` |
/// | a journal left by an interrupted writer | [`LedgerError::Integrity`]: requires recovery |
/// | a journal whose writer is not established | see below |
///
/// SQLite reads past a journal whose header was never synced, so only the locks of the file tell
/// whether such a journal still has a writer. On Linux the kernel is asked about the file and its lock
/// table is read. A writer that either of them names always counts. That there is none is
/// trusted only in the initial PID namespace, and only when the table lists this reader's own lock.
/// Without a lock table (every platform but Linux), in another PID namespace (most containers), or
/// without the own lock in the table, the writer is not established. Then
///
/// - a new open waits for the journal to clear and fails after 5 s with [`LedgerError::Storage`]
///   starting `writer not established:`;
/// - a handle that is already open returns the committed snapshot, but only where the evidence is
///   permanently unavailable: at once without a lock table or in another PID namespace, and after
///   500 ms where repeated lookups never list its own lock. Once a lookup of that call has proven
///   that no writer exists, or if 5 s pass first, it fails like a new open.
///
/// A call that reaches the 5 s without a result is named by SQLite's last answer: `ledger busy:`
/// where SQLite still refuses the read, and `writer not established:` where it grants the read.
///
/// A process without a free file descriptor cannot check a journal. That is
/// [`LedgerError::Storage`] with the operating system's error, and says nothing about the journal.
pub struct SqliteLedger<A = NoRevocationAuthenticator> {
    /// The connection with its registration, which stays until the connection is closed.
    conn: LedgerConnection,
    /// The absolute path that the handle resolved when it opened, or `:memory:`.
    path: PathBuf,
    /// Admits the reads of a read-only handle. Writable and in-memory handles have none.
    read_gate: Option<ReadGate>,
    authenticator: A,
}

type WriteParts<'a, A> = (&'a mut Connection, &'a Path, &'a A, Registration<'a>);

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
            let conn = Connection::open_with_flags(path, flags)?;
            Ok(UncheckedConnection::new(conn))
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
                .map(UncheckedConnection::new)
                .map_err(|err| map_open_existing_error(path, err))
        })?;
        let mut ledger = Self::from_opened(path, opened)?;
        ledger.prepare_connection()?;
        Ok(ledger)
    }

    fn from_opened(
        path: &Path,
        (conn, handle_guard): (UncheckedConnection, ActiveHandleGuard),
    ) -> Result<Self, LedgerError> {
        let mut ledger = Self {
            conn: LedgerConnection::new(conn.checked(), Some(handle_guard)),
            path: PathBuf::new(),
            read_gate: None,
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

    /// Opens an in-memory SQLite ledger for testing or ephemeral execution.
    pub fn open_in_memory() -> Result<Self, LedgerError> {
        let ledger = Self {
            conn: LedgerConnection::new(Connection::open_in_memory()?, None),
            path: PathBuf::from(IN_MEMORY_PATH),
            read_gate: None,
            authenticator: NoRevocationAuthenticator,
        };
        ledger.init("memory", true)
    }

    /// Classifies the file before any statement that can write, then sets the journal mode and
    /// checks the v2 or the upgraded layout or creates the v2 layout.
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
            read_gate: self.read_gate,
            authenticator,
        }
    }

    /// Settings that write nothing. A refused open must leave a write-ahead log as it is.
    fn prepare_connection(&mut self) -> Result<(), LedgerError> {
        let file_backed = self.is_file_backed();
        let (conn, _) = self.connection_mut()?;
        conn.busy_handler(Some(wait_for_lock))?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        if file_backed && conn.is_readonly(rusqlite::MAIN_DB)? {
            return Err(LedgerError::Storage(
                "ledger database opened read-only; writable access required".to_string(),
            ));
        }
        Ok(())
    }

    /// Classifies the layout in one read transaction.
    pub(crate) fn classify(&self) -> Result<LedgerLayout, LedgerError> {
        let tx = self.begin_read(ReadCaller::Reader)?;
        let layout = classify_layout(&tx)?;
        // The classification has read the schema, so `tx` holds a lock.
        self.conn.registration().close_retired();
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
        self.conn.is_file_backed()
    }

    pub(crate) fn connection(&self) -> Result<&Connection, LedgerError> {
        self.conn.get().ok_or_else(closed_handle)
    }

    pub(crate) fn connection_mut(&mut self) -> Result<(&mut Connection, &Path), LedgerError> {
        self.write_parts().map(|(conn, path, _, _)| (conn, path))
    }

    /// The connection of a write with the ledger's path, its verifier and the registration.
    pub(crate) fn write_parts(&mut self) -> Result<WriteParts<'_, A>, LedgerError> {
        let (conn, registration) = self.conn.get_mut().ok_or_else(closed_handle)?;
        Ok((conn, &self.path, &self.authenticator, registration))
    }

    #[cfg(test)]
    pub(crate) fn source(&self) -> Result<LedgerSource<'_>, LedgerError> {
        Ok(LedgerSource {
            conn: self.connection()?,
            path: &self.path,
        })
    }

    /// Closes the connection, which releases its lock. Every later call on the handle fails.
    pub(crate) fn close(&mut self) {
        self.conn.close();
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
        if self.conn.get().map(release).is_none_or(|r| r.is_err()) {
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
}

/// Enforcing operations. Each authenticates every stored revocation, on the rows its own
/// transaction read, and refuses with [`LedgerError::RevocationAuthentication`] if one fails.
impl<A: RevocationAuthenticator> SqliteLedger<A> {
    /// Atomically loads the quota counters and the usage of limits over a period, evaluates `chain`
    /// via `handfest_core::gate::authorize_v2_with_reason`,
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
    /// `extra_revocations`, loads the quota counters and the usage of limits over a period,
    /// evaluates `chain` via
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

/// Busy handler of writable handles. SQLite's own timeout handler sleeps up to 100 ms between
/// attempts, so it can miss every moment at which a busy ledger is free.
fn wait_for_lock(earlier_attempts: i32) -> bool {
    #[cfg(test)]
    if let Some(watch) = crate::read_gate::watched::current() {
        return keeps_waiting(earlier_attempts, watch.now(), |span| watch.pause(span));
    }
    keeps_waiting(earlier_attempts, Instant::now(), std::thread::sleep)
}

fn keeps_waiting(earlier_attempts: i32, now: Instant, pause: impl FnOnce(Duration)) -> bool {
    thread_local! {
        static WAIT_START: Cell<Option<Instant>> = const { Cell::new(None) };
    }
    let start = WAIT_START
        .get()
        .filter(|_| earlier_attempts > 0)
        .unwrap_or(now);
    WAIT_START.set(Some(start));
    if now.duration_since(start) >= LOCK_WAIT {
        return false;
    }
    pause(LOCK_POLL_INTERVAL);
    true
}

#[path = "sqlite_read.rs"]
mod read;
#[path = "replay_read.rs"]
mod replay_read;

pub use replay_read::{ReplayEntry, ReplayReadError, ReplaySnapshot};

#[cfg(test)]
#[path = "sqlite_tests.rs"]
mod tests;
