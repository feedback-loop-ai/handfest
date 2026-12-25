//! Waits and subscriptions: one entry for each registration of the wait gate, the choice of the
//! events that are offered to it, and the notice that it ended.
//!
//! A push is written inside the gate's use, and nothing is queued. The gate reports an ending at
//! once, and only the operator hears of it. When the caller is told depends on
//! [`Registration::is_due`] alone.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::Duration;

use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::{
    Attempt, Canceller, Clock, EndCause, Ended, Event, GateCall, MonotonicClock, NotRegistered,
    Operation, Outcome, Permit, Registering, RegistrationId, ViewUnavailable, WaitGate,
};

use crate::closed::{Channel, Part, Reply};
use crate::server::Ledger;
use crate::store::{last_part, Store, View};

/// Names one waiting request of this server, in the order in which they opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Handle(u64);

/// The connections of the callers who wait. What it is given has left the server.
pub(crate) trait Outlet {
    fn send(&mut self, handle: Handle, channel: Channel, reply: &Reply);
}

/// What the server tells its operator, and never a caller or an adapter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Notes {
    /// The resource ID and the cause of each row that a list left out.
    pub(crate) left_out: Vec<(String, String)>,
    /// The resource ID of each message of which something was read.
    pub(crate) opened: Vec<String>,
    pub(crate) endings: Vec<(Handle, String)>,
    /// Permits whose use did not run.
    pub(crate) withheld: Vec<(Handle, String)>,
    /// How often the ledger failed.
    pub(crate) ledger_faults: u32,
}

/// One registration as the server remembers it, from its opening until its notice.
struct Registration {
    id: RegistrationId,
    /// The watched folder, which ends in `/`.
    watched: String,
    part: Part,
    /// A wait is answered. A subscription has a stream.
    channel: Channel,
    /// Both clocks, read after the registration had opened.
    opened: (i64, Duration),
    ended: bool,
}

impl Registration {
    /// Whether the lifetime has passed on either clock. A clock that reads below its reading at
    /// the opening counts as zero, so that setting one back hastens no notice.
    fn is_due(&self, (wall, monotonic): (i64, Duration), lifetime: Duration) -> bool {
        let wall = wall.checked_sub(self.opened.0);
        let wall = wall.and_then(|passed| u64::try_from(passed).ok());
        let wall = Duration::from_secs(wall.unwrap_or(0));
        wall.max(monotonic.saturating_sub(self.opened.1)) >= lifetime
    }
}

pub(crate) struct Events<C, M> {
    waits: WaitGate<Ledger, C, M>,
    clock: C,
    monotonic: M,
    lifetime: Duration,
    next: u64,
    /// The order of the handles is the order of offering and of the notices.
    open: BTreeMap<Handle, Registration>,
}

impl<C: Clock, M: MonotonicClock> Events<C, M> {
    /// `lifetime` is the longest one of the wait gate, and the clocks are its clocks.
    pub(crate) fn new(
        waits: WaitGate<Ledger, C, M>,
        (clock, monotonic): (C, M),
        lifetime: Duration,
    ) -> Self {
        Self {
            waits,
            clock,
            monotonic,
            lifetime,
            next: 0,
            open: BTreeMap::new(),
        }
    }

    fn now(&self) -> (i64, Duration) {
        (self.clock.now_unix(), self.monotonic.monotonic_now())
    }

    /// Registers for `part` of each message below the resource of `call`. One that opens sends
    /// nothing. The error is the reply to one that does not.
    pub(crate) fn register(
        &mut self,
        call: GateCall<'_>,
        (part, channel): (Part, Channel),
        notes: &mut Notes,
    ) -> Result<Handle, Reply> {
        let Registering { outcome, ended } = self.waits.register(call);
        self.note(ended, notes);
        let id = outcome.map_err(|cause| match cause {
            NotRegistered::LedgerUnknown(_) => {
                notes.ledger_faults += 1;
                Reply::Unavailable
            }
            NotRegistered::ClockWentBack
            | NotRegistered::TooManyOpen
            | NotRegistered::TooManyForCaller
            | NotRegistered::Revocations(_)
            | NotRegistered::Refused(_) => Reply::Refused,
        })?;
        let handle = Handle(self.next);
        self.next += 1;
        let registration = Registration {
            id,
            watched: call.operation.resource_id.clone(),
            part,
            channel,
            opened: self.now(),
            ended: false,
        };
        self.open.insert(handle, registration);
        Ok(handle)
    }

    /// Offers one stored message to each open registration of its folder whose part it carries.
    /// Each offer is a decision of its own.
    pub(crate) fn offer(
        &mut self,
        store: &Store,
        resource_id: &str,
        blinding: &mut dyn FnMut() -> EvidenceBlinding,
        outlet: &mut dyn Outlet,
        notes: &mut Notes,
    ) {
        let concerned = self.open.iter().filter(|(_, registration)| {
            !registration.ended
                && resource_id.starts_with(&registration.watched)
                && store.carries(resource_id, registration.part)
        });
        let concerned = concerned.map(|(handle, to)| (*handle, to.id, to.part, to.channel));
        for (handle, id, part, channel) in concerned.collect::<Vec<_>>() {
            let event = Event {
                resource_id,
                blinding: blinding(),
            };
            let clock = &self.clock;
            let open = |operation: &Operation| {
                let view = store.open(clock, &operation.resource_id, part)?;
                notes.opened.push(operation.resource_id.clone());
                Ok::<_, ViewUnavailable>(view)
            };
            let push = |view: &mut View<'_, C>, _: Permit<'_>| {
                let reply = Reply::Event {
                    message: last_part(resource_id).to_string(),
                    part,
                    value: view.value(),
                };
                outlet.send(handle, channel, &reply);
                Ok::<_, Infallible>(())
            };
            let Attempt { outcome, ended } = self.waits.deliver(id, event, open, push);
            self.note(ended, notes);
            match outcome {
                // A wait has had its one event.
                Outcome::Used { .. } if channel == Channel::Answer => {
                    let _ = self.waits.canceller().cancel_by_server(id);
                    self.open.remove(&handle);
                }
                Outcome::Used { .. } | Outcome::Refused(_) | Outcome::NotAttempted(_) => {}
                Outcome::Withheld { cause, .. } => {
                    notes.withheld.push((handle, format!("{cause:?}")));
                }
                Outcome::LedgerUnknown(_) => notes.ledger_faults += 1,
            }
        }
    }

    /// Runs the gate's check, then tells each caller whose lifetime has passed that its wait ended.
    pub(crate) fn tick(
        &mut self,
        blinding: &mut dyn FnMut() -> EvidenceBlinding,
        outlet: &mut dyn Outlet,
        notes: &mut Notes,
    ) {
        let report = self.waits.check(|_| blinding());
        notes.ledger_faults += u32::from(report.ledger_failure.is_some());
        self.note(report.ended, notes);
        let now = self.now();
        let entries = self.open.iter();
        let due = entries.filter(|(_, registration)| registration.is_due(now, self.lifetime));
        let due = due.map(|(handle, registration)| (*handle, registration.channel));
        for (handle, channel) in due.collect::<Vec<_>>() {
            self.open.remove(&handle);
            outlet.send(handle, channel, &Reply::Ended);
        }
    }

    /// Notes endings for the operator. No caller is told, and no notice is moved.
    fn note(&mut self, ended: Vec<Ended>, notes: &mut Notes) {
        for Ended { id, cause } in ended {
            let mut entries = self.open.iter_mut();
            if let Some((handle, registration)) = entries.find(|(_, entry)| entry.id == id) {
                registration.ended = true;
                notes.endings.push((*handle, cause_words(&cause)));
            }
        }
    }

    /// The means to cancel one registration that is open or waits for its notice.
    pub(crate) fn canceller(&self, handle: Handle) -> Option<(Canceller, RegistrationId)> {
        let registration = self.open.get(&handle)?;
        Some((self.waits.canceller(), registration.id))
    }
}

/// The name of the cause, with the code of a refusal.
fn cause_words(cause: &EndCause) -> String {
    match cause {
        EndCause::Refused(refusal) => format!("Refused {}", refusal.code),
        EndCause::Unrecorded(refusal) => format!("Unrecorded {}", refusal.code),
        EndCause::Lapsed | EndCause::ClockWentBack | EndCause::HandedOff => format!("{cause:?}"),
    }
}
