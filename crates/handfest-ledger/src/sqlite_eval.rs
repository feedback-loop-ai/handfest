//! The one evaluation transaction of [`SqliteLedger`], with and without an operator trust policy.

use handfest_core::revocation_auth::RevocationAuthenticator;
use handfest_core::trust::{GateInputs, TrustBinding, TrustRuling};

use super::{
    apply_quota_updates, authorize_with_revocations, collect_verified_chain_hashes_in_conn,
    commit_tx_or_rollback_guard, compute_quota_updates, insert_receipt,
    load_authenticated_revocations, load_latest_receipt_hash, load_quota_snapshot,
    verify_schema_integrity, AtomicEvalRequest, DecisionReceipt, LedgerChainHashes, LedgerError,
    MandateId, SqliteLedger, TransactionBehavior, Verdict,
};
use crate::{TransactionalTrustPolicyLedger, TrustPolicyLedger};

impl<A: RevocationAuthenticator> TrustPolicyLedger for SqliteLedger<A> {
    fn evaluate_and_record_with_trust(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: &TrustBinding,
    ) -> Result<TrustRuling, LedgerError> {
        self.evaluate_and_record_atomic_with_trust(eval, binding, |_| Ok(()), |(), _, _, _| Ok(()))
            .map(|(ruling, ())| ruling)
    }
}

impl<A: RevocationAuthenticator> TransactionalTrustPolicyLedger for SqliteLedger<A> {
    fn evaluate_and_record_atomic_with_trust<P, G, FPre, FPost>(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: &TrustBinding,
        before_insert: FPre,
        before_commit: FPost,
    ) -> Result<(TrustRuling, G), LedgerError>
    where
        FPre: FnOnce(&dyn Fn() -> Result<LedgerChainHashes, LedgerError>) -> Result<P, LedgerError>,
        FPost: FnOnce(
            P,
            &Verdict,
            &DecisionReceipt,
            &dyn Fn() -> Result<LedgerChainHashes, LedgerError>,
        ) -> Result<G, LedgerError>,
    {
        evaluate_in_transaction(self, eval, Some(binding), before_insert, before_commit)
    }
}

/// Rules on `eval` inside one `BEGIN EXCLUSIVE` transaction, under `binding` when there is one,
/// and records the receipt. Every stored revocation is authenticated first, so one that fails
/// refuses the call before any receipt or charge. Only a permit is charged.
pub(super) fn evaluate_in_transaction<A: RevocationAuthenticator, P, G, FPre, FPost>(
    ledger: &mut SqliteLedger<A>,
    eval: AtomicEvalRequest<'_>,
    binding: Option<&TrustBinding>,
    before_insert: FPre,
    before_commit: FPost,
) -> Result<(TrustRuling, G), LedgerError>
where
    FPre: FnOnce(&dyn Fn() -> Result<LedgerChainHashes, LedgerError>) -> Result<P, LedgerError>,
    FPost: FnOnce(
        P,
        &Verdict,
        &DecisionReceipt,
        &dyn Fn() -> Result<LedgerChainHashes, LedgerError>,
    ) -> Result<G, LedgerError>,
{
    let tx = ledger
        .conn
        .transaction_with_behavior(TransactionBehavior::Exclusive)?;

    verify_schema_integrity(&tx)?;
    let load_hashes = || collect_verified_chain_hashes_in_conn(&tx);
    let pre_state = before_insert(&load_hashes)?;

    let prev_receipt_hash = load_latest_receipt_hash(&tx)?;
    let chain_ids: Vec<MandateId> = eval.chain.iter().map(|vm| vm.ast.mandate_id()).collect();
    let usage = load_quota_snapshot(&tx, &chain_ids)?;
    let mut revocations = load_authenticated_revocations(&tx, &ledger.authenticator)?;
    revocations.extend_from(eval.extra_revocations);

    let inputs = GateInputs {
        chain: eval.chain,
        request: eval.request,
        facts: eval.facts,
        usage: &usage,
        revocations: &revocations,
        now: eval.now,
        prev_receipt_hash,
    };
    let ruling = binding.map_or_else(|| rule_unpinned(inputs), |policy| policy.authorize(inputs));

    let quota_updates = if ruling.verdict == Verdict::Permit {
        Some(compute_quota_updates(
            eval.chain, &chain_ids, eval.facts, &usage,
        )?)
    } else {
        None
    };

    insert_receipt(
        &tx,
        &ruling.receipt,
        &eval.request.resource_kind,
        &eval.request.resource_id,
    )?;

    if let Some(updates) = quota_updates {
        apply_quota_updates(&tx, &updates)?;
    }

    let guard = before_commit(pre_state, &ruling.verdict, &ruling.receipt, &load_hashes)?;
    let guard = commit_tx_or_rollback_guard(tx, guard)?;
    Ok((ruling, guard))
}

/// The grant chain's own ruling, with no owner binding and no evidence requirement.
fn rule_unpinned(inputs: GateInputs<'_>) -> TrustRuling {
    let (verdict, receipt) = authorize_with_revocations(
        inputs.chain,
        inputs.request,
        inputs.facts,
        inputs.usage,
        inputs.revocations,
        inputs.now,
        inputs.prev_receipt_hash,
    );
    TrustRuling {
        verdict,
        receipt,
        denial: None,
    }
}
