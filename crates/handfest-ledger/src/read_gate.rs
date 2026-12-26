//! Bounded admission of read-only operations beside a writer.
//!
//! Every read on a read-only handle starts its transaction here. SQLite's SHARED lock decides
//! whether the database can be read. The rollback journal and the lock evidence decide whether a
//! journal belongs to a live writer or was left by an interrupted one.

#[cfg(target_os = "linux")]
use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{ffi, Connection, ErrorCode, OptionalExtension, Transaction};

use crate::preflight::{
    append_suffix, probe_rollback_journal, JournalProbe, JournalStamp, ReadCaller,
};
use crate::preflight_open::{require_free_descriptor, NULL_DEVICE};
use crate::writer_lock::{LockSource, WriterLock};
use crate::LedgerError;

/// Longest time one call waits for writers, counting every lock attempt and the recovery grace.
const WRITER_WAIT: Duration = Duration::from_secs(5);
/// How long the same journal must look abandoned on every pass before it is refused.
const RECOVERY_GRACE: Duration = Duration::from_millis(500);
/// Short enough to meet the gaps between back-to-back writer transactions.
const POLL_INTERVAL: Duration = Duration::from_micros(50);
/// Shortest time between the starts of two lookups of one call. A lookup can stall under load, so the
/// passes in between ask SQLite only.
const LOOKUP_SPACING: Duration = Duration::from_millis(1);
/// Longest time that must pass between two reads of the lock table about one journal. Each read holds
/// up every file lock of the host. Well below [`RECOVERY_GRACE`], so that a grace still has many.
const MAX_TABLE_SPACING: Duration = Duration::from_millis(32);

/// Admits the reads of one read-only handle.
pub(crate) struct ReadGate {
    ledger: PathBuf,
    journal: PathBuf,
    file: Option<(u64, u64)>,
    source: LockSource,
    /// The path once named another file, so the kernel is not asked about it any more.
    #[cfg(target_os = "linux")]
    path_replaced: Cell<bool>,
}

/// How a call reads the time and pauses between two passes. Only tests replace the system's.
struct Timing<'a> {
    now: &'a dyn Fn() -> Instant,
    pause: &'a dyn Fn(Duration),
}

const SYSTEM_TIMING: Timing<'static> = Timing {
    now: &Instant::now,
    pause: &std::thread::sleep,
};

/// The questions of a lookup. The first two name a writer, or answer `None` where they cannot be
/// asked. Only the last one can prove that no writer exists.
trait Evidence {
    /// Whether another process holds a writer's lock on the ledger.
    fn other_process_writes(&mut self) -> Option<bool>;
    /// Whether this process holds one. `shared_held` says whether the caller holds SHARED.
    fn own_process_writes(&mut self, shared_held: bool) -> Option<bool>;
    /// Reads the lock table.
    fn table(&mut self, shared_held: bool) -> Result<WriterLock, LedgerError>;
}

impl Evidence for &ReadGate {
    #[cfg(target_os = "linux")]
    fn other_process_writes(&mut self) -> Option<bool> {
        self.source.own_descriptors.as_ref()?;
        if self.path_replaced.get() {
            return None;
        }
        crate::preflight::other_process_writes(&self.ledger, self.file?).unwrap_or_else(|_| {
            self.path_replaced.set(true);
            None
        })
    }

    #[cfg(target_os = "linux")]
    fn own_process_writes(&mut self, shared_held: bool) -> Option<bool> {
        self.source.own_writer(self.file?, shared_held)
    }

    /// No table is read on these targets, so nothing is saved by asking.
    #[cfg(not(target_os = "linux"))]
    fn other_process_writes(&mut self) -> Option<bool> {
        None
    }

    #[cfg(not(target_os = "linux"))]
    fn own_process_writes(&mut self, _shared_held: bool) -> Option<bool> {
        None
    }

    fn table(&mut self, shared_held: bool) -> Result<WriterLock, LedgerError> {
        self.source.writer_of(self.file, shared_held)
    }
}

/// When the lookups of one call were made, and how long the lock table is left alone.
struct Lookups {
    last: Option<Instant>,
    /// The last read of the table: the journal it was about, and when.
    table: Option<(JournalStamp, Instant)>,
    table_spacing: Duration,
}

impl Lookups {
    const NONE: Self = Self {
        last: None,
        table: None,
        table_spacing: LOOKUP_SPACING,
    };

    /// Looks for the writer of this journal. `None` if it is too early, or if no other process writes
    /// and it is too early to read the table again.
    ///
    /// The time between two reads of the table doubles while the journal stays the same. That is safe
    /// only because the direct questions miss no writer: where one of them has no answer, the table is
    /// read at every lookup. So it is after a read that missed the caller's own lock, because an open
    /// reader is admitted when all of them do. `grace_over` says that this journal has looked abandoned
    /// for the whole grace: only a read of the table can confirm it, so that read is not put off.
    ///
    /// This process is asked last, because the answer costs time for each of its descriptors. It is
    /// needed only where the table names no writer and may then be left alone.
    fn ask(
        &mut self,
        evidence: &mut impl Evidence,
        stamp: JournalStamp,
        shared_held: bool,
        now: Instant,
        grace_over: bool,
    ) -> Result<Option<WriterLock>, LedgerError> {
        let since = |earlier| now.duration_since(earlier);
        if self.last.is_some_and(|last| since(last) < LOOKUP_SPACING) {
            return Ok(None);
        }
        self.last = Some(now);
        let others = evidence.other_process_writes();
        if others == Some(true) {
            // If this writer dies, its journal is asked about at once.
            self.table = None;
            return Ok(Some(WriterLock::Held));
        }
        let same_journal = self.table.filter(|(asked, _)| *asked == stamp);
        let too_early = same_journal.is_some_and(|(_, at)| since(at) < self.table_spacing);
        if others.is_some() && too_early && !grace_over {
            return Ok(None);
        }
        let mut answer = evidence.table(shared_held)?;
        let mut may_wait = others.is_some() && answer != WriterLock::OwnLockMissed;
        if may_wait && answer != WriterLock::Held {
            match evidence.own_process_writes(shared_held) {
                Some(true) => answer = WriterLock::Held,
                Some(false) => {}
                None => may_wait = false,
            }
        }
        self.table_spacing = if may_wait && same_journal.is_some() {
            (self.table_spacing * 2).min(MAX_TABLE_SPACING)
        } else {
            LOOKUP_SPACING
        };
        self.table = Some((stamp, now));
        Ok(Some(answer))
    }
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
    /// The journal is hot, and it is too early for a lookup that could say more. `granted` says
    /// whether SQLite granted SHARED, here and in [`Pass::Unheld`].
    Unasked {
        stamp: JournalStamp,
        granted: bool,
    },
    /// A writer is listed and SQLite granted SHARED.
    ListedShared(T),
    ListedRollback,
    /// SQLite granted SHARED, but `answer` neither lists a writer nor rules one out.
    UnprovenShared {
        tx: T,
        stamp: JournalStamp,
        answer: WriterLock,
    },
    /// No writer is listed, and SQLite requires a rollback or the evidence rules a writer out.
    /// `after` is the journal as probed again after the lookup.
    Unheld {
        before: JournalStamp,
        after: JournalProbe,
        granted: bool,
        answer: WriterLock,
    },
}

impl<T> Pass<T> {
    /// The answer of this pass's lookup, if it made one.
    fn answer(&self) -> Option<WriterLock> {
        match self {
            Self::CleanShared(_)
            | Self::CleanBusy
            | Self::CleanRollback
            | Self::HotBusy
            | Self::Unasked { .. } => None,
            Self::ListedShared(_) | Self::ListedRollback => Some(WriterLock::Held),
            Self::UnprovenShared { answer, .. } | Self::Unheld { answer, .. } => Some(*answer),
        }
    }
}

/// What the lookups of one call have shown so far. It only moves towards [`Shown::Absence`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shown {
    Nothing,
    /// Only misses of the reader's own lock have counted, the first one at this instant.
    MissedSince(Instant),
    /// A writer was listed.
    Writer,
    /// One lookup proved that no writer existed, so this host can prove it.
    Absence,
}

impl Shown {
    fn after(self, answer: Option<WriterLock>, now: Instant) -> Self {
        match answer {
            Some(WriterLock::Absent) => Self::Absence,
            Some(WriterLock::Held) if self != Self::Absence => Self::Writer,
            Some(WriterLock::OwnLockMissed) if self == Self::Nothing => Self::MissedSince(now),
            Some(
                WriterLock::Held
                | WriterLock::OwnLockMissed
                | WriterLock::Unprovable
                | WriterLock::NoReadLock,
            )
            | None => self,
        }
    }

    /// Whether an open reader may read past a hot journal whose writer `answer` left open: only
    /// where the evidence is permanently unavailable. Either the environment rules out a proof and
    /// none was ever made, or the own lock has been missed for the whole grace with nothing else
    /// shown. A single miss is no such evidence.
    fn admits_reader(self, answer: WriterLock, now: Instant) -> bool {
        match answer {
            WriterLock::Unprovable => self != Self::Absence,
            WriterLock::OwnLockMissed => {
                matches!(self, Self::MissedSince(since) if now.duration_since(since) >= RECOVERY_GRACE)
            }
            WriterLock::NoReadLock | WriterLock::Held | WriterLock::Absent => false,
        }
    }
}

/// A journal that looked abandoned at `since`, with nothing against it on any pass after that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RecoveryRecord {
    stamp: JournalStamp,
    since: Instant,
}

/// What a call carries from one pass to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Progress {
    shown: Shown,
    record: Option<RecoveryRecord>,
}

impl Progress {
    const START: Self = Self {
        shown: Shown::Nothing,
        record: None,
    };

    fn record_of(&self, stamp: JournalStamp) -> Option<RecoveryRecord> {
        self.record.filter(|known| known.stamp == stamp)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Decision<T> {
    Accept(T),
    Refuse(Refusal),
    Retry(Progress),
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
            #[cfg(target_os = "linux")]
            path_replaced: Cell::new(false),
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
        let begin = |timing: &Timing<'_>| self.begin_asking(conn, caller, timing, &mut &*self);
        #[cfg(test)]
        if let Some(watch) = watched::current() {
            watch.entered(caller);
            return begin(&Timing {
                now: &|| watch.now(),
                pause: &|span| watch.pause(span),
            });
        }
        begin(&SYSTEM_TIMING)
    }

    fn begin_asking<'c>(
        &self,
        conn: &'c Connection,
        caller: ReadCaller,
        timing: &Timing<'_>,
        evidence: &mut impl Evidence,
    ) -> Result<Transaction<'c>, LedgerError> {
        let deadline = (timing.now)() + WRITER_WAIT;
        let mut progress = Progress::START;
        let mut lookups = Lookups::NONE;
        loop {
            let pass = self.observe(conn, caller, timing, &progress, &mut lookups, evidence)?;
            match decide(pass, caller, progress, (timing.now)(), deadline) {
                Decision::Accept(tx) => return Ok(tx),
                Decision::Refuse(refusal) => return Err(self.refusal_error(refusal)),
                Decision::Retry(next) => progress = next,
            }
            (timing.pause)(POLL_INTERVAL);
        }
    }

    fn observe<'c>(
        &self,
        conn: &'c Connection,
        caller: ReadCaller,
        timing: &Timing<'_>,
        progress: &Progress,
        lookups: &mut Lookups,
        evidence: &mut impl Evidence,
    ) -> Result<Pass<Transaction<'c>>, LedgerError> {
        let probe = probe_rollback_journal(&self.journal, caller)?;
        let (before, tx) = match (probe, self.try_shared(conn, caller)?) {
            (JournalProbe::Clean, SharedLock::Taken(tx)) => return Ok(Pass::CleanShared(tx)),
            (JournalProbe::Clean, SharedLock::Busy) => return Ok(Pass::CleanBusy),
            (JournalProbe::Clean, SharedLock::RollbackRequired) => return Ok(Pass::CleanRollback),
            (JournalProbe::Hot(_), SharedLock::Busy) => return Ok(Pass::HotBusy),
            (JournalProbe::Hot(before), SharedLock::Taken(tx)) => (before, Some(tx)),
            (JournalProbe::Hot(before), SharedLock::RollbackRequired) => (before, None),
        };
        let granted = tx.is_some();
        let now = (timing.now)();
        let grace_over = progress
            .record_of(before)
            .is_some_and(|known| now.duration_since(known.since) >= RECOVERY_GRACE);
        let Some(answer) = lookups.ask(evidence, before, granted, now, grace_over)? else {
            return Ok(Pass::Unasked {
                stamp: before,
                granted,
            });
        };
        Ok(match (answer, tx) {
            (WriterLock::Held, Some(tx)) => Pass::ListedShared(tx),
            (WriterLock::Held, None) => Pass::ListedRollback,
            (
                WriterLock::Unprovable | WriterLock::OwnLockMissed | WriterLock::NoReadLock,
                Some(tx),
            ) => Pass::UnprovenShared {
                tx,
                stamp: before,
                answer,
            },
            (WriterLock::Absent, Some(_))
            | (
                WriterLock::Absent
                | WriterLock::Unprovable
                | WriterLock::OwnLockMissed
                | WriterLock::NoReadLock,
                None,
            ) => Pass::Unheld {
                before,
                after: probe_rollback_journal(&self.journal, caller)?,
                granted,
                answer,
            },
        })
    }

    /// Starts a deferred transaction and takes SHARED with its first read. A new open also checks
    /// the journal mode, before it reads the schema.
    ///
    /// SQLite requires a rollback also when it has no descriptor left to look at the journal with, so
    /// that answer counts only once a descriptor can be opened.
    fn try_shared<'c>(
        &self,
        conn: &'c Connection,
        caller: ReadCaller,
    ) -> Result<SharedLock<Transaction<'c>>, LedgerError> {
        let tx = conn.unchecked_transaction()?;
        let mode = match caller {
            ReadCaller::Open => tx
                .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))
                .map(Some),
            ReadCaller::Reader => Ok(None),
        };
        if matches!(&mode, Ok(Some(mode)) if mode.eq_ignore_ascii_case("wal")) {
            return Err(LedgerError::Integrity(format!(
                "read-only ledger '{}' uses WAL mode; rollback-journal mode required",
                self.ledger.display()
            )));
        }
        // A mode that could not be read ends the pass, so no ledger is admitted with it unchecked.
        let read = mode.and_then(|_| {
            tx.query_row("SELECT 1 FROM sqlite_master LIMIT 1", [], |_| Ok(()))
                .optional()
        });
        Ok(match shared_lock(read)? {
            SharedLock::Taken(_) => SharedLock::Taken(tx),
            SharedLock::Busy => SharedLock::Busy,
            SharedLock::RollbackRequired => {
                require_free_descriptor(&self.journal, Path::new(NULL_DEVICE))?;
                SharedLock::RollbackRequired
            }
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
///
/// Recovery is reported only for a journal that this pass, too, found without a writer. At the
/// deadline SQLite's answer on this pass names the result: it still refuses the read, or it grants
/// it and only the writer is not established.
fn decide<T>(
    pass: Pass<T>,
    caller: ReadCaller,
    progress: Progress,
    now: Instant,
    deadline: Instant,
) -> Decision<T> {
    let shown = progress.shown.after(pass.answer(), now);
    // A granted read contradicts a record that rests on SQLite's rollback answer alone. A proof of
    // absence outlasts a lookup that shows nothing.
    let kept = |stamp| {
        progress
            .record_of(stamp)
            .filter(|_| shown == Shown::Absence)
    };
    let (record, granted) = match pass {
        Pass::CleanShared(tx) | Pass::ListedShared(tx) => return Decision::Accept(tx),
        Pass::UnprovenShared { tx, stamp, answer } => {
            if caller == ReadCaller::Reader && shown.admits_reader(answer, now) {
                return Decision::Accept(tx);
            }
            (kept(stamp), true)
        }
        Pass::Unasked {
            stamp,
            granted: true,
        } => (kept(stamp), true),
        Pass::Unasked {
            stamp,
            granted: false,
        } => (progress.record_of(stamp), false),
        Pass::Unheld {
            before,
            after,
            granted,
            ..
        } => {
            let record = (after == JournalProbe::Hot(before)).then(|| {
                let fresh = RecoveryRecord {
                    stamp: before,
                    since: now,
                };
                progress.record_of(before).unwrap_or(fresh)
            });
            if record.is_some_and(|known| now.duration_since(known.since) >= RECOVERY_GRACE) {
                return Decision::Refuse(Refusal::RecoveryRequired);
            }
            (record, granted)
        }
        Pass::CleanBusy | Pass::CleanRollback | Pass::HotBusy | Pass::ListedRollback => {
            (None, false)
        }
    };
    if now < deadline {
        Decision::Retry(Progress { shown, record })
    } else if granted {
        Decision::Refuse(Refusal::WriterNotEstablished)
    } else {
        Decision::Refuse(Refusal::Busy)
    }
}

/// Lets a test watch the calls that its own thread makes, and keep their time. The lock wait of
/// writable handles keeps the same time.
#[cfg(test)]
pub(crate) mod watched {
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use super::ReadCaller;

    pub(crate) trait Watch {
        /// A call enters the gate. This thread holds no lock of the ledger here.
        fn entered(&self, _caller: ReadCaller) {}

        /// An audit is about to read. It holds a lock only if it has passed the gate.
        fn reading(&self) {}

        fn now(&self) -> Instant {
            Instant::now()
        }

        /// A pass was refused, and the call waits for `span` before the next one.
        fn pause(&self, span: Duration) {
            std::thread::sleep(span);
        }
    }

    thread_local! {
        static WATCH: RefCell<Option<Rc<dyn Watch>>> = const { RefCell::new(None) };
    }

    /// Ends the watch when it drops.
    pub(super) struct Installed(());

    impl Drop for Installed {
        fn drop(&mut self) {
            WATCH.set(None);
        }
    }

    #[must_use]
    pub(super) fn install(watch: Rc<dyn Watch>) -> Installed {
        let earlier = WATCH.replace(Some(watch));
        assert!(earlier.is_none(), "one watch at a time");
        Installed(())
    }

    pub(crate) fn current() -> Option<Rc<dyn Watch>> {
        WATCH.with_borrow(Clone::clone)
    }
}

#[cfg(test)]
#[path = "read_gate_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "read_rounds_tests.rs"]
mod rounds_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "read_gate_v2_tests.rs"]
mod v2_tests;
