//! What a call of a wait gate tells the server.

use std::fmt;
use std::time::Duration;

use handfest_core::gate::ResourceRefusal;
use handfest_ledger::LedgerError;

use super::table::RegistrationId;
use crate::resource::{GateRecord, RefusedCall};

/// Result of [`WaitGate::register`](super::WaitGate::register).
#[derive(Debug)]
#[must_use]
pub struct Registering {
    pub outcome: Result<RegistrationId, NotRegistered>,
    /// Every ending not yet reported, cancellations excepted. Wake these callers.
    pub ended: Vec<Ended>,
}

/// Why no registration was opened. Nothing was charged.
#[derive(Debug)]
#[must_use]
pub enum NotRegistered {
    /// A clock read lower than before.
    ClockWentBack,
    TooManyOpen,
    TooManyForCaller,
    /// The answer of the revocation source cannot be used.
    Revocations(SourceFault),
    /// The gate refused the watched resource and recorded the denial.
    Refused(Box<RefusedCall>),
    /// The ledger failed. Whether it holds a denial is unknown.
    LedgerUnknown(LedgerError),
}

/// Result of [`WaitGate::deliver`](super::WaitGate::deliver) and
/// [`WaitGate::handoff`](super::WaitGate::handoff). Its debug form shows neither the value nor the
/// error of the use, so neither needs one.
#[must_use]
pub struct Attempt<T, E> {
    pub outcome: Outcome<T, E>,
    /// Every ending not yet reported, cancellations excepted. Wake these callers.
    pub ended: Vec<Ended>,
}

impl<T, E> fmt::Debug for Attempt<T, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attempt")
            .field("outcome", &self.outcome)
            .field("ended", &self.ended)
            .finish()
    }
}

/// What became of one event. A permit, also that of [`Outcome::Used`], shows that the use was
/// allowed and never that anything was delivered or sent.
#[must_use]
pub enum Outcome<T, E> {
    /// The gate was not asked. Nothing was recorded or charged.
    NotAttempted(NotAttempted),
    /// The gate refused. The denial is recorded and nothing was charged.
    Refused(RefusedCall),
    /// The ledger failed and the use did not run. Whether the decision was recorded and charged is
    /// unknown.
    LedgerUnknown(LedgerError),
    /// The permit is committed and charged, and the use did not run.
    Withheld {
        cause: Withholding,
        record: GateRecord,
    },
    /// The permit is committed and charged, and the use ran once.
    Used {
        used: Result<T, E>,
        record: GateRecord,
    },
}

impl<T, E> fmt::Debug for Outcome<T, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAttempted(cause) => f.debug_tuple("NotAttempted").field(cause).finish(),
            Self::Refused(refused) => f.debug_tuple("Refused").field(refused).finish(),
            Self::LedgerUnknown(error) => f.debug_tuple("LedgerUnknown").field(error).finish(),
            Self::Withheld { cause, record } => f
                .debug_struct("Withheld")
                .field("cause", cause)
                .field("record", record)
                .finish(),
            Self::Used { used, record } => f
                .debug_struct("Used")
                .field("use_succeeded", &used.is_ok())
                .field("record", record)
                .finish(),
        }
    }
}

/// Why the gate was not asked about an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum NotAttempted {
    /// This wait gate has no such open registration.
    NotOpen,
    /// The lifetime of the registration has passed.
    Lapsed,
    /// A clock read lower than before.
    ClockWentBack,
    /// The event's resource is outside the watched resource.
    Unwatched,
    /// The answer of the revocation source cannot be used.
    Revocations(SourceFault),
}

/// Why an answer of the revocation source cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum SourceFault {
    Unavailable,
    /// The answer is older than the maximum revocation age.
    TooOld,
    /// The answer states a time later than the wall clock.
    FromTheFuture,
}

/// Why the use of a committed permit did not run. Where several causes hold, the first one in this
/// order is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Withholding {
    Cancelled,
    /// A clock read lower than before.
    ClockWentBack,
    /// The lifetime of the registration has passed.
    Lapsed,
    /// The answer of the revocation source has grown too old.
    StaleSourceReading,
    /// The stored revocations that the decision read have grown too old, or the ledger never read
    /// its clock.
    StaleStoredRevocations,
    /// The fact source failed, also where the grants need no fact.
    FactSourceFailed,
    /// The gate's judgment, asked again at the present time, no longer permits. None means that it
    /// could not be computed.
    Judgment(Option<ResourceRefusal>),
}

/// One registration that has ended, for good.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct Ended {
    pub id: RegistrationId,
    pub cause: EndCause,
}

/// Why a registration ended. A cancellation answers for itself and is not listed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum EndCause {
    /// A refusal that the ledger holds.
    Refused(ResourceRefusal),
    /// A refusal for which the ledger is not known to hold a denial.
    Unrecorded(ResourceRefusal),
    Lapsed,
    ClockWentBack,
    /// The one attempt of a handoff was made. This says nothing about its outcome.
    HandedOff,
}

/// Result of [`WaitGate::check`](super::WaitGate::check). Nothing was disclosed or charged.
#[derive(Debug)]
#[must_use]
pub struct CheckReport {
    /// Every ending not yet reported, cancellations excepted. Wake these callers.
    pub ended: Vec<Ended>,
    /// The denials that this check recorded.
    pub records: Vec<(RegistrationId, GateRecord)>,
    /// The source gave no usable answer. The check went on with what it could read.
    pub source_failure: Option<SourceFault>,
    /// The stored revocations could not be read, so that nothing was judged, or a denial could not
    /// be recorded.
    pub ledger_failure: Option<LedgerError>,
    /// The value of the monotonic clock by which the next check is due.
    pub next_due: Duration,
}
