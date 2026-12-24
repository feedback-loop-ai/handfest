//! The recheck of every open registration while it waits.

use std::time::Duration;

use handfest_core::gate::{
    screen_resource, QuotaSnapshot, ResourceScreen, ResourceState, RevocationSnapshot,
};
use handfest_core::receipt::EvidenceBlinding;
use handfest_ledger::{ResourceLedger, StoredRevocationReader};

use super::outcome::{CheckReport, EndCause};
use super::table::RegistrationId;
use super::time::{MonotonicClock, Reading};
use super::{Parts, WaitGate};
use crate::clock::Clock;
use crate::resource::RefusedCall;

impl<L, C, M> WaitGate<L, C, M>
where
    L: ResourceLedger + StoredRevocationReader,
    C: Clock,
    M: MonotonicClock,
{
    /// Rechecks every open registration and ends each that the gate would now refuse. It discloses
    /// and charges nothing.
    ///
    /// It reads the stored revocations once, without the ledger's exclusive lock, asks the
    /// revocation source once and judges in memory what [`Self::register`] judged. Only the denial
    /// of a registration that ends is written. Registrations whose lifetime has passed end with no
    /// record, and so do all of them when a clock went back.
    ///
    /// A source that fails is reported and does not stop the recheck. If the stored revocations
    /// cannot be read, nothing is judged. If a denial cannot be recorded, its registration still
    /// ends, and so does every other refused one, with no further write.
    ///
    /// `blinding` gives a fresh, unpredictable value for each registration. Call this at least once
    /// in each maximum revocation age, and at once after a suspend: a revocation ends an idle wait
    /// only here.
    pub fn check(
        &mut self,
        mut blinding: impl FnMut(RegistrationId) -> EvidenceBlinding,
    ) -> CheckReport {
        let (mut report, ended) = self.settled(|waits| {
            let first = waits.parts().clocks.read();
            let max_age = Duration::from_secs(waits.limits.max_revocation_age);
            let mut report = CheckReport {
                ended: Vec::new(),
                records: Vec::new(),
                source_failure: None,
                ledger_failure: None,
                next_due: first.monotonic.saturating_add(max_age),
            };
            if let Some((now, revocations)) = waits.read_all(first, &mut report) {
                waits.judge_all(now, &revocations, &mut blinding, &mut report);
            }
            report
        });
        report.ended = ended;
        report
    }

    /// Ends lapsed registrations and reads every revocation that it can. None means that no
    /// registration can be judged.
    fn read_all(
        &mut self,
        first: Reading,
        report: &mut CheckReport,
    ) -> Option<(Reading, RevocationSnapshot)> {
        let Parts {
            ledger,
            clocks,
            limits,
            remembered,
            table,
            ..
        } = self.parts();
        if clocks.mark.went_back() {
            return None;
        }
        table.end_lapsed(first, limits);
        let stored = ledger.stored_revocations();
        let answer = remembered.ask(clocks.read());
        let now = clocks.read();
        let stored = stored.map_err(|error| report.ledger_failure = Some(error));
        if clocks.mark.went_back() {
            return None;
        }
        table.end_lapsed(now, limits);
        let judged = answer.map(|answer| answer.judge(now, limits.max_revocation_age));
        report.source_failure = judged.and_then(Result::err);
        let mut revocations = stored.ok()?;
        revocations.extend_from(&remembered.revocations);
        Some((now, revocations))
    }

    fn judge_all(
        &mut self,
        now: Reading,
        revocations: &RevocationSnapshot,
        blinding: &mut impl FnMut(RegistrationId) -> EvidenceBlinding,
        report: &mut CheckReport,
    ) {
        let state = ResourceState {
            usage: &QuotaSnapshot::new(),
            revocations,
            prev_receipt_hash: None,
            now: now.wall,
        };
        for (id, registration) in self.table.all() {
            let blinding = blinding(id);
            let request = registration.watched_request();
            let (policy, registry) = (&self.gate.policy, &self.gate.registry);
            let question = registration.question(policy, registry, &request, blinding);
            // An error cannot arise for what passed registration. It would end nothing: a check
            // permits nothing, and the next delivery judges in full.
            let Ok(ResourceScreen::Refused(refused)) = screen_resource(&question, &state) else {
                continue;
            };
            if report.ledger_failure.is_none() && self.table.get(id).is_some() {
                // The ledger judges again and has the last word. Where it finds nothing to refuse,
                // the registration stays.
                match self.parts().screen(&registration, blinding) {
                    Ok(None) => {}
                    Ok(Some(RefusedCall { refusal, record })) => {
                        self.table.end(id, EndCause::Refused(refusal));
                        report.records.push((id, record));
                    }
                    Err(error) => report.ledger_failure = Some(error),
                }
            }
            if report.ledger_failure.is_some() {
                let cause = EndCause::Unrecorded(refused.refusal);
                self.table.end(id, cause);
            }
            // Every registration ends for this when the check returns.
            if self.mark.went_back() {
                return;
            }
        }
    }
}
