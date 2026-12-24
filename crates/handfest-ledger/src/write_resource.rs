//! The write transactions of a resource gate on [`SqliteLedger`].

use handfest_core::ast::MandateId;
use handfest_core::gate::{
    authorize_resource, refuse_unavailable_resource, refuse_unverified_resource, screen_resource,
    QuotaSnapshot, RefusedResource, ResourceRuling, ResourceScreen, ResourceState,
    RevocationSnapshot,
};
use handfest_core::profile::ProfileFacts;
use rusqlite::Transaction;

use super::{append_and_charge, invalid_receipt, mandate_id, PendingWrite};
use crate::history::{load_tip, LedgerTip};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::quotas::load_quota_snapshot;
use crate::revocations::load_authenticated_revocations;
use crate::schema::LedgerLayout;
use crate::window::load_window_usage;
use crate::{
    CommitOutcome, LedgerError, LoadChainHashes, Recorded, ResourceCall, ResourceLedger,
    RevocationAuthenticator, Screening, SqliteLedger, TransactionalResourceLedger, UnverifiedCall,
};

#[path = "write_list.rs"]
mod list;

/// What one transaction read for its judgment.
struct Read {
    tip: LedgerTip,
    usage: QuotaSnapshot,
    revocations: RevocationSnapshot,
    now: i64,
}

impl Read {
    /// Authenticates every stored revocation, then reads the previous entry and, last, the clock.
    fn take<A: RevocationAuthenticator>(
        tx: &Transaction<'_>,
        authenticator: &A,
        call: &ResourceCall<'_>,
        usage: QuotaSnapshot,
    ) -> Result<Self, LedgerError> {
        Self::take_with(tx, authenticator, call.extra_revocations, call.clock, usage)
    }

    fn take_with<A: RevocationAuthenticator>(
        tx: &Transaction<'_>,
        authenticator: &A,
        extra_revocations: &RevocationSnapshot,
        clock: &dyn Fn() -> i64,
        usage: QuotaSnapshot,
    ) -> Result<Self, LedgerError> {
        let mut revocations = load_authenticated_revocations(tx, LedgerLayout::V2, authenticator)?;
        revocations.extend_from(extra_revocations);
        #[cfg(test)]
        faults::check(Step::RevocationsRead)?;
        Ok(Self {
            tip: load_tip(tx)?,
            usage,
            revocations,
            now: clock(),
        })
    }

    const fn state(&self) -> ResourceState<'_> {
        ResourceState {
            usage: &self.usage,
            revocations: &self.revocations,
            prev_receipt_hash: self.tip.receipt_hash,
            now: self.now,
        }
    }

    fn record<T>(self, outcome: T) -> Recorded<T> {
        Recorded {
            outcome,
            usage: self.usage,
            revocations: self.revocations,
        }
    }
}

fn append_refusal(
    tx: &Transaction<'_>,
    refused: &RefusedResource,
    tip: &LedgerTip,
) -> Result<(), LedgerError> {
    let reason = Some(refused.refusal.reason.as_str());
    append_and_charge(
        tx,
        &refused.receipt,
        reason,
        tip.entry_hash,
        &QuotaSnapshot::new(),
    )
    .map(|_| ())
}

impl<A: RevocationAuthenticator> ResourceLedger for SqliteLedger<A> {
    fn record_resource_unverified(
        &mut self,
        call: UnverifiedCall<'_>,
    ) -> Result<RefusedResource, LedgerError> {
        self.record_resource_unverified_atomic(call, |_| Ok(()))
    }

    fn screen_resource<'a>(
        &mut self,
        call: ResourceCall<'a>,
    ) -> Result<Screening<'a>, LedgerError> {
        self.screen_resource_atomic(call, |_| Ok(()))
    }

    fn record_resource_unavailable(
        &mut self,
        call: ResourceCall<'_>,
    ) -> Result<Recorded<RefusedResource>, LedgerError> {
        self.record_resource_unavailable_atomic(call, |_| Ok(()))
    }

    fn record_resource_decision(
        &mut self,
        call: ResourceCall<'_>,
        facts: &ProfileFacts,
    ) -> Result<Recorded<ResourceRuling>, LedgerError> {
        self.record_resource_decision_atomic(
            call,
            facts,
            |_| Ok(()),
            |(), _, _| Ok(None::<()>),
            |(), _| Ok(()),
        )
    }
}

impl<A: RevocationAuthenticator> TransactionalResourceLedger for SqliteLedger<A> {
    fn record_resource_unverified_atomic<FPre>(
        &mut self,
        call: UnverifiedCall<'_>,
        before_insert: FPre,
    ) -> Result<RefusedResource, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        self.write_unanchored(|tx, load_hashes, _| {
            let tip = load_tip(tx)?;
            let refused = refuse_unverified_resource(
                call.policy,
                call.caller_tenant,
                call.request,
                (call.clock)(),
                tip.receipt_hash,
            )
            .map_err(|err| invalid_receipt(&err))?;
            before_insert(load_hashes)?;
            append_refusal(tx, &refused, &tip)?;
            Ok(refused)
        })
    }

    fn screen_resource_atomic<'a, FPre>(
        &mut self,
        call: ResourceCall<'a>,
        before_insert: FPre,
    ) -> Result<Screening<'a>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        self.write_unanchored(|tx, load_hashes, authenticator| {
            let read = Read::take(tx, authenticator, &call, QuotaSnapshot::new())?;
            let screen = screen_resource(&call.question, &read.state())
                .map_err(|err| invalid_receipt(&err))?;
            match screen {
                ResourceScreen::Clear(resolved) => Ok(Screening::Clear(resolved)),
                ResourceScreen::Refused(refused) => {
                    before_insert(load_hashes)?;
                    append_refusal(tx, &refused, &read.tip)?;
                    Ok(Screening::Refused(read.record(refused)))
                }
            }
        })
    }

    fn record_resource_unavailable_atomic<FPre>(
        &mut self,
        call: ResourceCall<'_>,
        before_insert: FPre,
    ) -> Result<Recorded<RefusedResource>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        self.write_unanchored(|tx, load_hashes, authenticator| {
            let read = Read::take(tx, authenticator, &call, QuotaSnapshot::new())?;
            let refused = refuse_unavailable_resource(&call.question, &read.state())
                .map_err(|err| invalid_receipt(&err))?;
            before_insert(load_hashes)?;
            append_refusal(tx, &refused, &read.tip)?;
            Ok(read.record(refused))
        })
    }

    fn record_resource_decision_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        call: ResourceCall<'_>,
        facts: &ProfileFacts,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<Recorded<ResourceRuling>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(P, &ResourceRuling, [u8; 32]) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>,
    {
        self.write(
            |tx, load_hashes, authenticator| {
                let ids: Vec<MandateId> = call.question.chain.iter().map(mandate_id).collect();
                let usage = load_quota_snapshot(tx, &ids)?;
                let mut read = Read::take(tx, authenticator, &call, usage)?;
                // What still counts in a period depends on the decision time.
                load_window_usage(tx, [call.question.chain], read.now, &mut read.usage)?;
                let ruling = authorize_resource(&call.question, facts, &read.state())
                    .map_err(|err| invalid_receipt(&err))?;
                let (receipt, reason) = match &ruling {
                    ResourceRuling::Permit(receipt) => (receipt, None),
                    ResourceRuling::Refused(refused) => {
                        (&refused.receipt, Some(refused.refusal.reason.as_str()))
                    }
                };
                let pre_state = before_insert(load_hashes)?;
                let entry =
                    append_and_charge(tx, receipt, reason, read.tip.entry_hash, &read.usage)?;
                let guard = before_commit(pre_state, &ruling, *entry.entry_hash.as_bytes())?;
                let pending = guard.map(|guard| PendingWrite { entry, guard });
                Ok((read.record(ruling), pending))
            },
            after_commit,
        )
    }
}

#[cfg(all(test, unix))]
#[path = "write_resource_tests.rs"]
mod tests;
