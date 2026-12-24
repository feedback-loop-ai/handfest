//! One delivery or handoff.

use std::cell::Cell;

use handfest_core::profile::ProfileFacts;
use handfest_core::receipt::EvidenceBlinding;
use handfest_ledger::{LedgerError, ResourceCall, ResourceLedger};

use super::confirm::{find, is_standing, judge_again};
use super::limits::WaitLimits;
use super::outcome::{Attempt, EndCause, NotAttempted, Outcome, Withholding};
use super::source::Remembered;
use super::table::{Registration, RegistrationId, Settle, Table};
use super::time::{is_over, Clocks, MonotonicClock, Reading};
use super::{Parts, WaitGate};
use crate::clock::Clock;
use crate::facts::{FactProvider, FactQuery, FactsUnavailable};
use crate::resource::{run_order, GateOutcome, Operation, Permit, ViewUnavailable};

/// One event that is offered to a registration.
#[derive(Clone, Copy)]
pub struct Event<'a> {
    /// The event's own resource. It must lie in the watched resource.
    pub resource_id: &'a str,
    /// Fresh for each call, unpredictable, and kept with the recorded inputs.
    pub blinding: EvidenceBlinding,
}

/// Whether the attempt ends its registration.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Delivery,
    Handoff,
}

/// Notes that the server's view could not answer. The resource gate lets grants that need no fact
/// pass then; a wait gate does not.
struct Noting<'a, V> {
    view: V,
    failed: &'a Cell<bool>,
}

impl<V: FactProvider> FactProvider for Noting<'_, V> {
    fn observe(&mut self, query: &FactQuery<'_>) -> Result<ProfileFacts, FactsUnavailable> {
        let answer = self.view.observe(query);
        self.failed.set(answer.is_err());
        answer
    }
}

impl<L: ResourceLedger, C: Clock, M: MonotonicClock> WaitGate<L, C, M> {
    /// Decides one event of an open registration and, only after its own permit is committed and
    /// charged and a last judgment has passed, runs `use_view` once. The use discloses that event
    /// and no other. A stream is one delivery after another.
    ///
    /// 1. The registration must be open, its lifetime not passed, no clock below an earlier reading,
    ///    and the event's resource inside the watched one. The revocation source must answer now.
    ///    Otherwise the gate is not asked.
    /// 2. The whole call of [`ResourceGate::enforce`](crate::ResourceGate::enforce) runs for the
    ///    registered caller, grants, action and kind on the event's resource: a denial is recorded,
    ///    or a permit committed and charged.
    /// 3. The same judgment is asked again in memory, on what that transaction read and at the
    ///    present time. A cancellation, a passed lifetime or window, a reading older than the
    ///    maximum revocation age or a failed fact source withholds the use. The charge stands.
    /// 4. `use_view` runs. Nothing in Handfest can stop it any more.
    ///
    /// A withheld event is not kept. To disclose it, offer it again, which decides and charges anew.
    ///
    /// One wait gate runs one delivery at a time. The next one waits until the use has returned, and
    /// a use cannot deliver itself (`E0499`):
    ///
    /// ```
    /// # use handfest_ledger::ResourceLedger;
    /// # use handfest_pep::{Clock, Event, FactProvider, MonotonicClock, Operation, RegistrationId, ViewUnavailable, WaitGate};
    /// fn twice<L: ResourceLedger, C: Clock, M: MonotonicClock, V: FactProvider>(
    ///     waits: &mut WaitGate<L, C, M>,
    ///     id: RegistrationId,
    ///     event: Event<'_>,
    ///     open: impl Fn(&Operation) -> Result<V, ViewUnavailable>,
    /// ) {
    ///     let _ = waits.deliver(id, event, &open, |_, _| Ok::<(), ()>(()));
    ///     let _ = waits.deliver(id, event, &open, |_, _| Ok::<(), ()>(()));
    /// }
    /// ```
    ///
    /// ```compile_fail
    /// # use handfest_ledger::ResourceLedger;
    /// # use handfest_pep::{Clock, Event, FactProvider, MonotonicClock, Operation, RegistrationId, ViewUnavailable, WaitGate};
    /// fn twice<L: ResourceLedger, C: Clock, M: MonotonicClock, V: FactProvider>(
    ///     waits: &mut WaitGate<L, C, M>,
    ///     id: RegistrationId,
    ///     event: Event<'_>,
    ///     open: impl Fn(&Operation) -> Result<V, ViewUnavailable>,
    /// ) {
    ///     let _ = waits.deliver(id, event, &open, |_, _| {
    ///         let _ = waits.deliver(id, event, &open, |_, _| Ok::<(), ()>(()));
    ///         Ok::<(), ()>(())
    ///     });
    /// }
    /// ```
    pub fn deliver<V: FactProvider, T, E>(
        &mut self,
        id: RegistrationId,
        event: Event<'_>,
        open: impl FnOnce(&Operation) -> Result<V, ViewUnavailable>,
        use_view: impl for<'call> FnOnce(&mut V, Permit<'call>) -> Result<T, E>,
    ) -> Attempt<T, E> {
        let run = |waits: &mut Self| waits.attempt(Kind::Delivery, id, event, open, use_view);
        let (outcome, ended) = self.settled(run);
        Attempt { outcome, ended }
    }

    /// Makes the one attempt at an effect that cannot be taken back, such as sending a queued
    /// message. It follows the order of [`Self::deliver`], and `use_view` performs the effect.
    ///
    /// The registration ends as soon as the gate has been asked, whatever the outcome, and also if
    /// the server's code panics. If the gate was not asked, it stays open unless it had to end or the
    /// revocation source panicked.
    ///
    /// Once the use has started, only the server can know whether its effect happened. A permit in
    /// the ledger does not tell.
    pub fn handoff<V: FactProvider, T, E>(
        &mut self,
        id: RegistrationId,
        event: Event<'_>,
        open: impl FnOnce(&Operation) -> Result<V, ViewUnavailable>,
        use_view: impl for<'call> FnOnce(&mut V, Permit<'call>) -> Result<T, E>,
    ) -> Attempt<T, E> {
        let run = |waits: &mut Self| waits.attempt(Kind::Handoff, id, event, open, use_view);
        let (outcome, ended) = self.settled(run);
        Attempt { outcome, ended }
    }

    fn attempt<V: FactProvider, T, E>(
        &mut self,
        kind: Kind,
        id: RegistrationId,
        event: Event<'_>,
        open: impl FnOnce(&Operation) -> Result<V, ViewUnavailable>,
        use_view: impl for<'call> FnOnce(&mut V, Permit<'call>) -> Result<T, E>,
    ) -> Outcome<T, E> {
        let Parts {
            ledger,
            policy,
            registry,
            clocks,
            limits,
            remembered,
            table,
        } = self.parts();
        let Some(registration) = table.get(id) else {
            return Outcome::NotAttempted(NotAttempted::NotOpen);
        };
        let mut settle = Settle {
            table,
            mark: clocks.mark,
            id,
            closes: kind == Kind::Handoff,
        };
        let source = match prepare(
            &registration,
            event.resource_id,
            &clocks,
            limits,
            remembered,
        ) {
            Ok(source) => source,
            Err(cause) => {
                if cause == NotAttempted::Lapsed {
                    table.end(id, EndCause::Lapsed);
                }
                settle.closes = false;
                return Outcome::NotAttempted(cause);
            }
        };

        let operation = registration.operation_on(event.resource_id);
        let request = registration.request_for(&operation);
        let question = registration.question(policy, registry, &request, event.blinding);
        let read_at = Cell::new(None);
        let facts_failed = Cell::new(false);
        let call = ResourceCall {
            question,
            extra_revocations: &remembered.revocations,
            clock: &|| {
                let now = clocks.read();
                read_at.set(Some(now));
                now.wall
            },
        };
        let open = |operation: &Operation| {
            // The age counts from the committing transaction and never from the screen.
            read_at.set(None);
            let view = open(operation)?;
            let failed = &facts_failed;
            Ok(Noting { view, failed })
        };
        let result = run_order(
            ledger,
            call,
            &operation,
            open,
            |noting, permit, committed| {
                let now = clocks.read();
                let stale = |since: Reading| is_over(since, now, limits.max_revocation_age);
                let lapsed = registration.has_lapsed(now, limits);
                let went_back = clocks.mark.went_back();
                let stale_source = source.is_some_and(stale);
                let stale_stored = read_at.get().is_none_or(stale);
                let facts_failed = facts_failed.get();
                let finding = find([
                    went_back.then_some(Withholding::ClockWentBack),
                    lapsed.then_some(Withholding::Lapsed),
                    stale_source.then_some(Withholding::StaleSourceReading),
                    stale_stored.then_some(Withholding::StaleStoredRevocations),
                    facts_failed.then_some(Withholding::FactSourceFailed),
                    judge_again(&question, &committed, permit.receipt(), now.wall),
                ]);
                let confirmed = table.confirm(id, finding);
                confirmed.map(|()| use_view(&mut noting.view, permit))
            },
        );
        told(table, id, result)
    }
}

/// What the server is told, once a refusal that is standing has ended the registration.
fn told<T, E>(
    table: &Table,
    id: RegistrationId,
    result: Result<GateOutcome<Result<T, E>, Box<Withholding>>, LedgerError>,
) -> Outcome<T, E> {
    match result {
        Err(error) => Outcome::LedgerUnknown(error),
        Ok(GateOutcome::Refused(refused)) => {
            if is_standing(&refused.refusal.cause) {
                table.end(id, EndCause::Refused(refused.refusal.clone()));
            }
            Outcome::Refused(refused)
        }
        Ok(GateOutcome::Permitted { used, record }) => match used {
            Err(cause) => Outcome::Withheld {
                cause: *cause,
                record,
            },
            Ok(used) => Outcome::Used { used, record },
        },
    }
}

/// Everything that must hold before the gate is asked. Returns the moment from which the age of the
/// source's answer counts, or none without a source.
fn prepare<C: Clock, M: MonotonicClock>(
    registration: &Registration,
    resource_id: &str,
    clocks: &Clocks<'_, C, M>,
    limits: &WaitLimits,
    remembered: &mut Remembered,
) -> Result<Option<Reading>, NotAttempted> {
    let in_time = |now: Reading| {
        if clocks.mark.went_back() {
            Err(NotAttempted::ClockWentBack)
        } else if registration.has_lapsed(now, limits) {
            Err(NotAttempted::Lapsed)
        } else {
            Ok(now)
        }
    };
    let asked = in_time(clocks.read())?;
    if !registration.covers(resource_id) {
        return Err(NotAttempted::Unwatched);
    }
    let Some(answer) = remembered.ask(asked) else {
        return Ok(None);
    };
    let now = in_time(clocks.read())?;
    let since = answer.judge(now, limits.max_revocation_age);
    since.map(Some).map_err(NotAttempted::Revocations)
}
