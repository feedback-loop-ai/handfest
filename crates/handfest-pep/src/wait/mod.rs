//! Waits, streams and queued handoffs, each delivery decided on current state (HF-208).
//!
//! A [`WaitGate`] stands beside the resource gate and uses one. It holds registrations, which permit
//! nothing. Every delivery and handoff is a whole call of the gate with its own record and charge,
//! judged once more before the use. A check ends the registrations that the gate would now refuse.

mod attempt;
mod check;
mod confirm;
mod limits;
mod outcome;
mod source;
mod table;
mod time;

use std::sync::atomic::{AtomicU64, Ordering};

use handfest_core::profile::{ProfileFacts, ProfileRegistry};
use handfest_core::receipt::EvidenceBlinding;
use handfest_core::trust::TrustBinding;
use handfest_ledger::{
    LedgerError, ResourceCall, ResourceLedger, Screening, StoredRevocationReader,
};

pub use attempt::Event;
pub use limits::{LimitsError, WaitLimits};
pub use outcome::{
    Attempt, CheckReport, EndCause, Ended, NotAttempted, NotRegistered, Outcome, Registering,
    SourceFault, Withholding,
};
pub use source::{RevocationSource, RevocationSourceUnavailable, ServerRevocations, SourceReading};
pub use table::{Cancelled, Canceller, RegistrationId};
pub use time::{MonotonicClock, SystemMonotonicClock};

use crate::clock::Clock;
use crate::resource::{GateCall, RefusedCall, ResourceGate};
use source::Remembered;
use table::{Registration, Table};
use time::{Clocks, Mark};

/// The number of the next wait gate of this process.
static GATES: AtomicU64 = AtomicU64::new(0);

/// Holds the open registrations of a server and serves their events through one [`ResourceGate`].
///
/// A registration is kept in memory alone. It ends for good with a refusal that is not about one
/// event, its lifetime, a cancellation, a clock that goes back, the one attempt of a handoff, or
/// this value. Each call returns the registrations that ended, so that the server can wake their
/// callers; the wait gate calls nobody and runs no thread of its own.
///
/// Both clocks run inside the ledger's transactions, as [`ResourceLedger`] states. After a change of
/// the trust policy or the definition, build a new wait gate and have callers register again.
pub struct WaitGate<L, C, M> {
    gate: ResourceGate<L, C>,
    monotonic: M,
    mark: Mark,
    limits: WaitLimits,
    remembered: Remembered,
    table: Table,
}

/// The members of a wait gate that one call uses side by side.
struct Parts<'a, L, C, M> {
    ledger: &'a mut L,
    policy: &'a TrustBinding,
    registry: &'a ProfileRegistry,
    clocks: Clocks<'a, C, M>,
    limits: &'a WaitLimits,
    remembered: &'a mut Remembered,
    table: &'a Table,
}

impl<L: ResourceLedger, C: Clock, M: MonotonicClock> Parts<'_, L, C, M> {
    /// Has the ledger judge the watched resource and record a refusal. None means that nothing
    /// refuses and nothing was written.
    fn screen(
        &mut self,
        registration: &Registration,
        blinding: EvidenceBlinding,
    ) -> Result<Option<RefusedCall>, LedgerError> {
        let request = registration.watched_request();
        let clock = || self.clocks.read().wall;
        let screened = self.ledger.screen_resource(ResourceCall {
            question: registration.question(self.policy, self.registry, &request, blinding),
            extra_revocations: &self.remembered.revocations,
            clock: &clock,
        })?;
        Ok(match screened {
            Screening::Clear(_) => None,
            Screening::Refused(recorded) => Some(RefusedCall::new(recorded, ProfileFacts::new())),
        })
    }
}

impl<L, C, M> WaitGate<L, C, M> {
    fn parts(&mut self) -> Parts<'_, L, C, M> {
        Parts {
            ledger: &mut self.gate.ledger,
            policy: &self.gate.policy,
            registry: &self.gate.registry,
            clocks: Clocks {
                wall: &self.gate.clock,
                monotonic: &self.monotonic,
                mark: &self.mark,
            },
            limits: &self.limits,
            remembered: &mut self.remembered,
            table: &self.table,
        }
    }

    /// Runs one call. A clock that went back ends every registration, also where a call that
    /// panicked has read it, and every ending not yet reported is returned.
    fn settled<T>(&mut self, call: impl FnOnce(&mut Self) -> T) -> (T, Vec<Ended>) {
        self.table.settle_clock(&self.mark);
        let outcome = call(self);
        self.table.settle_clock(&self.mark);
        (outcome, self.table.take_ended())
    }

    /// A handle that cancels registrations from any thread.
    #[must_use]
    pub fn canceller(&self) -> Canceller {
        Canceller(self.table.clone())
    }
}

impl<L, C, M> WaitGate<L, C, M>
where
    L: ResourceLedger + StoredRevocationReader,
    C: Clock,
    M: MonotonicClock,
{
    /// Takes `gate` for itself. The revocations given to the gate apply for as long as this value.
    pub fn new(
        mut gate: ResourceGate<L, C>,
        monotonic: M,
        limits: WaitLimits,
        revocations: ServerRevocations,
    ) -> Self {
        let remembered = Remembered {
            source: revocations,
            revocations: std::mem::take(&mut gate.revocations),
        };
        Self {
            mark: Mark::starting(&gate.clock, &monotonic),
            gate,
            monotonic,
            limits,
            remembered,
            table: Table::new(GATES.fetch_add(1, Ordering::Relaxed)),
        }
    }

    /// Opens a registration for the caller, grants, action and kind of `call`. Its operation names
    /// the watched resource: an ID that ends in `/` covers every ID that begins with it, and any
    /// other covers itself alone.
    ///
    /// The gate judges the watched resource as it judges a call before it opens a resource, so the
    /// grants and the trust policy must cover it. A refusal is recorded. A registration that opens
    /// records and charges nothing, and permits nothing: each event needs its own delivery.
    pub fn register(&mut self, call: GateCall<'_>) -> Registering {
        let (outcome, ended) = self.settled(|waits| waits.open(call));
        Registering { outcome, ended }
    }

    fn open(&mut self, call: GateCall<'_>) -> Result<RegistrationId, NotRegistered> {
        let mut parts = self.parts();
        let (limits, table, mark) = (parts.limits, parts.table, parts.clocks.mark);
        let opened = parts.clocks.read();
        if mark.went_back() {
            return Err(NotRegistered::ClockWentBack);
        }
        table.end_lapsed(opened, limits);
        table.has_room(call.caller, limits)?;
        if let Some(answer) = parts.remembered.ask(opened) {
            let now = parts.clocks.read();
            if mark.went_back() {
                return Err(NotRegistered::ClockWentBack);
            }
            answer
                .judge(now, limits.max_revocation_age)
                .map_err(NotRegistered::Revocations)?;
        }
        let registration = Registration::new(&call, opened);
        match parts.screen(&registration, call.blinding) {
            Err(error) => return Err(NotRegistered::LedgerUnknown(error)),
            Ok(Some(refused)) => return Err(NotRegistered::Refused(Box::new(refused))),
            Ok(None) => {}
        }
        if mark.went_back() {
            return Err(NotRegistered::ClockWentBack);
        }
        Ok(table.open(registration))
    }
}

/// Its cancellers then know no registration.
impl<L, C, M> Drop for WaitGate<L, C, M> {
    fn drop(&mut self) {
        self.table.clear();
    }
}
