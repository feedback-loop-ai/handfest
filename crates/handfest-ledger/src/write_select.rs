//! The selection transaction of [`SqliteLedger`], beside the single-chain one.
//!
//! It shares the exclusive write, the judgment and the record step with
//! `SqliteLedger::evaluate_in_transaction`. A step added there belongs here too, and in
//! `write_operation.rs`, which shares the choice and the record step with this file.

use handfest_core::ast::MandateId;
use handfest_core::gate::QuotaSnapshot;
use handfest_core::receipt::ReceiptV2;
use handfest_core::select::{
    actor_mismatch_reason, select, CandidateSet, Selection, SelectionError, SelectionInputs,
};
use handfest_core::Verdict;

use super::{record_ruling, PendingWrite};
use crate::history::load_tip;
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::quotas::load_quota_snapshot;
use crate::revocations::load_authenticated_revocations;
use crate::schema::LedgerLayout;
use crate::window::load_window_usage;
use crate::{
    resolve_pre_gate_denial_reason, AtomicSelectRequest, CommitOutcome, LedgerError,
    LoadChainHashes, RevocationAuthenticator, SelectError, SelectionLedger, SqliteLedger,
    TransactionalSelectionLedger,
};

impl<A: RevocationAuthenticator> SelectionLedger for SqliteLedger<A> {
    fn select_and_record(
        &mut self,
        eval: AtomicSelectRequest<'_>,
    ) -> Result<Selection, SelectError> {
        self.select_and_record_atomic(
            eval,
            |_| Ok(()),
            |(), _, _, _, _| Ok(None::<()>),
            |(), _| Ok(()),
        )
    }
}

impl<A: RevocationAuthenticator> TransactionalSelectionLedger for SqliteLedger<A> {
    fn select_and_record_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        eval: AtomicSelectRequest<'_>,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<Selection, SelectError>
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
        let set = eval.candidates;
        let outcome = self.write(
            |tx, load_hashes, authenticator| {
                let pre_state = before_insert(load_hashes)?;
                let tip = load_tip(tx)?;
                let usage = if eval.request.actor_key == *set.actor_key() {
                    let ids = set.candidates().iter().flat_map(|one| one.chain_ids());
                    let ids: Vec<MandateId> = ids.copied().collect();
                    let mut usage = load_quota_snapshot(tx, &ids)?;
                    let chains = set.candidates().iter().map(|one| one.chain());
                    load_window_usage(tx, chains, eval.now, &mut usage)?;
                    usage
                } else {
                    QuotaSnapshot::new()
                };
                let mut revocations =
                    load_authenticated_revocations(tx, LedgerLayout::V2, authenticator)?;
                revocations.extend_from(eval.extra_revocations);
                #[cfg(test)]
                faults::check(Step::RevocationsRead)?;

                let inputs = SelectionInputs {
                    request: eval.request,
                    facts: eval.facts,
                    usage: &usage,
                    revocations: &revocations,
                    now: eval.now,
                    prev_receipt_hash: tip.receipt_hash,
                    trust: eval.trust,
                };
                let selection = match choose(set, inputs) {
                    Ok(selection) => selection,
                    // Nothing was written, so the transaction ends without a change.
                    Err(refused) => return Ok((Err(refused), None)),
                };

                let ruling = selection.ruling();
                let entry = record_ruling(tx, ruling, &usage, tip.entry_hash)?;
                let (verdict, receipt) = (&ruling.verdict, &ruling.receipt);
                let hash = *entry.entry_hash.as_bytes();
                let guard = before_commit(pre_state, verdict, receipt, hash, load_hashes)?;
                let pending = guard.map(|guard| PendingWrite { entry, guard });
                Ok((Ok(selection), pending))
            },
            after_commit,
        );
        outcome
            .map_err(SelectError::Ledger)?
            .map_err(SelectError::Refused)
    }
}

/// Chooses a chain of `set` over the usage and revocations that the caller's transaction loaded.
///
/// Where one candidate is offered to another actor, the recorded reason is the one that
/// [`resolve_pre_gate_denial_reason`] gives.
pub(super) fn choose(
    set: &CandidateSet,
    inputs: SelectionInputs<'_>,
) -> Result<Selection, SelectionError> {
    let mut selection = select(set, inputs)?;
    if let (Selection::ActorMismatch(ruling), [only]) = (&mut selection, set.candidates()) {
        let reason = resolve_pre_gate_denial_reason(
            only.chain(),
            set.actor_key(),
            inputs.revocations,
            inputs.now,
            actor_mismatch_reason(&inputs.request.actor_key, set.actor_key()),
        );
        ruling.verdict = Verdict::Deny { reason };
    }
    Ok(selection)
}

#[cfg(all(test, unix))]
#[path = "write_select_tests.rs"]
mod tests;
