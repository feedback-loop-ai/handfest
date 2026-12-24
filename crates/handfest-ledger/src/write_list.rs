//! The write transactions of a list gate on [`SqliteLedger`].
//!
//! They read, append and charge with the functions of the resource gate's transactions.

use handfest_core::ast::MandateId;
use handfest_core::gate::{
    authorize_list, refuse_list_source, screen_list, Candidate, ListRuling, ListScreen,
    ListSourceFault, QuotaSnapshot, RefusedList,
};
use rusqlite::Transaction;

use super::super::{append_and_charge, invalid_receipt, mandate_id, PendingWrite};
use super::Read;
use crate::history::LedgerTip;
use crate::quotas::load_quota_snapshot;
use crate::window::load_window_usage;
use crate::{
    CommitOutcome, LedgerError, ListCall, ListLedger, ListScreening, LoadChainHashes, Recorded,
    RevocationAuthenticator, SqliteLedger, TransactionalListLedger,
};

impl Read {
    fn for_list<A: RevocationAuthenticator>(
        tx: &Transaction<'_>,
        authenticator: &A,
        call: &ListCall<'_>,
        usage: QuotaSnapshot,
    ) -> Result<Self, LedgerError> {
        Self::take_with(tx, authenticator, call.extra_revocations, call.clock, usage)
    }
}

fn append_refusal(
    tx: &Transaction<'_>,
    refused: &RefusedList,
    tip: &LedgerTip,
) -> Result<(), LedgerError> {
    let reason = Some(refused.refusal.reason.as_str());
    let nothing = QuotaSnapshot::new();
    append_and_charge(tx, &refused.receipt, reason, tip.entry_hash, &nothing).map(|_| ())
}

impl<A: RevocationAuthenticator> ListLedger for SqliteLedger<A> {
    fn screen_list<'a>(&mut self, call: ListCall<'a>) -> Result<ListScreening<'a>, LedgerError> {
        self.screen_list_atomic(call, |_| Ok(()))
    }

    fn record_list_fault(
        &mut self,
        call: ListCall<'_>,
        fault: ListSourceFault,
    ) -> Result<Recorded<RefusedList>, LedgerError> {
        self.record_list_fault_atomic(call, fault, |_| Ok(()))
    }

    fn record_list_decision(
        &mut self,
        call: ListCall<'_>,
        candidates: &[Candidate],
    ) -> Result<Recorded<ListRuling>, LedgerError> {
        self.record_list_decision_atomic(
            call,
            candidates,
            |_| Ok(()),
            |(), _, _| Ok(None::<()>),
            |(), _| Ok(()),
        )
    }
}

impl<A: RevocationAuthenticator> TransactionalListLedger for SqliteLedger<A> {
    fn screen_list_atomic<'a, FPre>(
        &mut self,
        call: ListCall<'a>,
        before_insert: FPre,
    ) -> Result<ListScreening<'a>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        self.write_unanchored(|tx, load_hashes, authenticator| {
            let read = Read::for_list(tx, authenticator, &call, QuotaSnapshot::new())?;
            let screen =
                screen_list(&call.question, &read.state()).map_err(|err| invalid_receipt(&err))?;
            match screen {
                ListScreen::Clear(clear) => Ok(ListScreening::Clear(clear)),
                ListScreen::Refused(refused) => {
                    before_insert(load_hashes)?;
                    append_refusal(tx, &refused, &read.tip)?;
                    Ok(ListScreening::Refused(read.record(refused)))
                }
            }
        })
    }

    fn record_list_fault_atomic<FPre>(
        &mut self,
        call: ListCall<'_>,
        fault: ListSourceFault,
        before_insert: FPre,
    ) -> Result<Recorded<RefusedList>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        self.write_unanchored(|tx, load_hashes, authenticator| {
            let read = Read::for_list(tx, authenticator, &call, QuotaSnapshot::new())?;
            let refused = refuse_list_source(&call.question, fault, &read.state())
                .map_err(|err| invalid_receipt(&err))?;
            before_insert(load_hashes)?;
            append_refusal(tx, &refused, &read.tip)?;
            Ok(read.record(refused))
        })
    }

    fn record_list_decision_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        call: ListCall<'_>,
        candidates: &[Candidate],
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<Recorded<ListRuling>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(P, &ListRuling, [u8; 32]) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>,
    {
        self.write(
            |tx, load_hashes, authenticator| {
                let ids: Vec<MandateId> = call.question.chain.iter().map(mandate_id).collect();
                let usage = load_quota_snapshot(tx, &ids)?;
                let mut read = Read::for_list(tx, authenticator, &call, usage)?;
                // What still counts in a period depends on the decision time.
                load_window_usage(tx, [call.question.chain], read.now, &mut read.usage)?;
                let ruling = authorize_list(&call.question, candidates, &read.state())
                    .map_err(|err| invalid_receipt(&err))?;
                let (receipt, reason) = match &ruling {
                    ListRuling::Permit { receipt, .. } => (receipt, None),
                    ListRuling::Refused { refused, .. } => {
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
#[path = "write_list_tests.rs"]
mod tests;
