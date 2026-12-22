//! Bounded admission of read-only operations beside a writer.
//!
//! Every read on a read-only handle starts its transaction here. SQLite's SHARED lock decides
//! whether the database can be read. The rollback journal and the lock evidence decide whether a
//! journal belongs to a live writer or was left by an interrupted one.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{ffi, Connection, ErrorCode, OptionalExtension, Transaction};

use crate::preflight::{
    append_suffix, probe_rollback_journal, JournalProbe, JournalStamp, ReadCaller,
};
use crate::writer_lock::{LockSource, WriterLock};
use crate::LedgerError;

/// Longest time one call waits for writers, counting every lock attempt and the recovery grace.
const WRITER_WAIT: Duration = Duration::from_secs(5);
/// How long the same journal must look abandoned on every pass before it is refused.
const RECOVERY_GRACE: Duration = Duration::from_millis(500);
/// Short enough to meet the gaps between back-to-back writer transactions.
const POLL_INTERVAL: Duration = Duration::from_micros(50);

/// Admits the reads of one read-only handle.
pub(crate) struct ReadGate {
    ledger: PathBuf,
    journal: PathBuf,
    file: Option<(u64, u64)>,
    source: LockSource,
}

/// SQLite's answer to a request for the SHARED lock that does not wait.
enum SharedLock<T> {
    Taken(T),
    Busy,
    RollbackRequired,
}

/// What one pass saw: the journal, SQLite's answer and, for a hot journal, its writer.
enum Pass<T> {
    CleanShared(T),
    CleanBusy,
    CleanRollback,
    HotBusy,
    /// A writer is listed and SQLite granted SHARED.
    ListedShared(T),
    ListedRollback,
    /// SQLite granted SHARED, but a writer can be neither listed nor ruled out.
    UnprovenShared(T),
    /// No writer is listed, and SQLite requires a rollback or the evidence rules a writer out.
    /// `after` is the journal as probed again after the lookup.
    Unheld {
        before: JournalStamp,
        after: JournalProbe,
    },
}

/// The journal that every pass since `since` found abandoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecoveryRecord {
    stamp: JournalStamp,
    since: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum Decision<T> {
    Accept(T),
    Refuse(Refusal),
    Retry(Option<RecoveryRecord>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    RecoveryRequired,
    WriterNotEstablished,
    Busy,
}

impl ReadGate {
    pub(crate) fn new(ledger: &Path, file: Option<(u64, u64)>, source: LockSource) -> Self {
        Self {
            ledger: ledger.to_path_buf(),
            journal: append_suffix(ledger, "-journal"),
            file,
            source,
        }
    }

    /// Returns a transaction that holds SQLite's SHARED lock on a committed snapshot.
    ///
    /// `conn` must have no busy timeout, so that this gate owns the only wait.
    pub(crate) fn begin<'c>(
        &self,
        conn: &'c Connection,
        caller: ReadCaller,
    ) -> Result<Transaction<'c>, LedgerError> {
        self.begin_with(conn, caller, |shared_held| {
            self.source.writer_of(self.file, shared_held)
        })
    }

    fn begin_with<'c>(
        &self,
        conn: &'c Connection,
        caller: ReadCaller,
        mut lookup: impl FnMut(bool) -> Result<WriterLock, LedgerError>,
    ) -> Result<Transaction<'c>, LedgerError> {
        let deadline = Instant::now() + WRITER_WAIT;
        let mut record = None;
        loop {
            let pass = self.observe(conn, caller, &mut lookup)?;
            match decide(pass, caller, record, Instant::now(), deadline) {
                Decision::Accept(tx) => return Ok(tx),
                Decision::Refuse(refusal) => return Err(self.refusal_error(refusal)),
                Decision::Retry(next) => record = next,
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    fn observe<'c>(
        &self,
        conn: &'c Connection,
        caller: ReadCaller,
        lookup: &mut impl FnMut(bool) -> Result<WriterLock, LedgerError>,
    ) -> Result<Pass<Transaction<'c>>, LedgerError> {
        let probe = || probe_rollback_journal(&self.journal, caller);
        Ok(match (probe()?, self.try_shared(conn, caller)?) {
            (JournalProbe::Clean, SharedLock::Taken(tx)) => Pass::CleanShared(tx),
            (JournalProbe::Clean, SharedLock::Busy) => Pass::CleanBusy,
            (JournalProbe::Clean, SharedLock::RollbackRequired) => Pass::CleanRollback,
            (JournalProbe::Hot(_), SharedLock::Busy) => Pass::HotBusy,
            (JournalProbe::Hot(before), SharedLock::Taken(tx)) => match lookup(true)? {
                WriterLock::Held => Pass::ListedShared(tx),
                WriterLock::Unknown => Pass::UnprovenShared(tx),
                WriterLock::Absent => Pass::Unheld {
                    before,
                    after: probe()?,
                },
            },
            (JournalProbe::Hot(before), SharedLock::RollbackRequired) => match lookup(false)? {
                WriterLock::Held => Pass::ListedRollback,
                WriterLock::Unknown | WriterLock::Absent => Pass::Unheld {
                    before,
                    after: probe()?,
                },
            },
        })
    }

    /// Starts a deferred transaction and takes SHARED with its first read. A new open also checks
    /// the journal mode, before it reads the schema.
    fn try_shared<'c>(
        &self,
        conn: &'c Connection,
        caller: ReadCaller,
    ) -> Result<SharedLock<Transaction<'c>>, LedgerError> {
        let tx = conn.unchecked_transaction()?;
        if caller == ReadCaller::Open {
            let mode = tx.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0));
            match shared_lock(mode)? {
                SharedLock::Taken(mode) if mode.eq_ignore_ascii_case("wal") => {
                    return Err(LedgerError::Integrity(format!(
                        "read-only ledger '{}' uses WAL mode; rollback-journal mode required",
                        self.ledger.display()
                    )));
                }
                SharedLock::Taken(_) => {}
                SharedLock::Busy => return Ok(SharedLock::Busy),
                SharedLock::RollbackRequired => return Ok(SharedLock::RollbackRequired),
            }
        }
        let schema = tx
            .query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |_| Ok(()))
            .optional();
        Ok(match shared_lock(schema)? {
            SharedLock::Taken(_) => SharedLock::Taken(tx),
            SharedLock::Busy => SharedLock::Busy,
            SharedLock::RollbackRequired => SharedLock::RollbackRequired,
        })
    }

    fn refusal_error(&self, refusal: Refusal) -> LedgerError {
        let wait = WRITER_WAIT.as_secs();
        match refusal {
            Refusal::RecoveryRequired => LedgerError::Integrity(format!(
                "hot rollback journal '{}' requires recovery before read-only audit",
                self.journal.display()
            )),
            Refusal::WriterNotEstablished => LedgerError::Storage(format!(
                "writer not established: rollback journal '{}' may need recovery; no writer \
                 holding it could be confirmed within the {wait} s wait",
                self.journal.display()
            )),
            Refusal::Busy => LedgerError::Storage(format!(
                "ledger busy: '{}' could not be read within the {wait} s wait for writers",
                self.ledger.display()
            )),
        }
    }
}

/// Separates the two answers the gate waits on from every other SQLite error.
fn shared_lock<T>(read: rusqlite::Result<T>) -> Result<SharedLock<T>, LedgerError> {
    let err = match read {
        Ok(value) => return Ok(SharedLock::Taken(value)),
        Err(err) => err,
    };
    match err.sqlite_error() {
        Some(sqlite) if sqlite.code == ErrorCode::DatabaseBusy => Ok(SharedLock::Busy),
        Some(sqlite) if sqlite.extended_code == ffi::SQLITE_READONLY_ROLLBACK => {
            Ok(SharedLock::RollbackRequired)
        }
        _ => Err(err.into()),
    }
}

/// Decides one pass. A transaction that is not accepted rolls back here, when it drops.
fn decide<T>(
    pass: Pass<T>,
    caller: ReadCaller,
    record: Option<RecoveryRecord>,
    now: Instant,
    deadline: Instant,
) -> Decision<T> {
    let (abandoned, at_deadline) = match (pass, caller) {
        (Pass::CleanShared(tx) | Pass::ListedShared(tx), _)
        | (Pass::UnprovenShared(tx), ReadCaller::Reader) => return Decision::Accept(tx),
        (Pass::UnprovenShared(_), ReadCaller::Open) => (None, Refusal::WriterNotEstablished),
        (Pass::Unheld { before, after }, _) => (
            (after == JournalProbe::Hot(before)).then_some(before),
            Refusal::Busy,
        ),
        (Pass::CleanBusy | Pass::CleanRollback | Pass::HotBusy | Pass::ListedRollback, _) => {
            (None, Refusal::Busy)
        }
    };
    let record = abandoned.map(|stamp| {
        record
            .filter(|known| known.stamp == stamp)
            .unwrap_or(RecoveryRecord { stamp, since: now })
    });
    if record.is_some_and(|known| now.duration_since(known.since) >= RECOVERY_GRACE) {
        return Decision::Refuse(Refusal::RecoveryRequired);
    }
    if now >= deadline {
        return Decision::Refuse(at_deadline);
    }
    Decision::Retry(record)
}

#[cfg(test)]
#[path = "read_gate_tests.rs"]
mod tests;
