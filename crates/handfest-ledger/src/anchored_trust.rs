//! Witnessed evaluation under an operator trust policy.
//!
//! The pre-insert check, the staged checkpoint and its commit are those of the policy-free call.

use handfest_core::trust::{TrustBinding, TrustRuling};

use super::{
    commit_staged_write, load_and_validate_existing_for_write, stage_permit_checkpoint,
    AnchoredLedger, AtomicEvalRequest, CheckpointWitness, LedgerError, WitnessPolicy,
};
use crate::{TransactionalTrustPolicyLedger, TrustPolicyLedger};

impl<L: TransactionalTrustPolicyLedger, W: CheckpointWitness> TrustPolicyLedger
    for AnchoredLedger<L, W>
{
    fn evaluate_and_record_with_trust(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: &TrustBinding,
    ) -> Result<TrustRuling, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.evaluate_and_record_with_trust(eval, binding);
        }

        let Self {
            inner,
            witness,
            policy,
            storage,
        } = self;
        let active_policy = *policy;

        let (ruling, staged) = inner.evaluate_and_record_atomic_with_trust(
            eval,
            binding,
            |load_pre_hashes| {
                load_and_validate_existing_for_write(storage, active_policy, load_pre_hashes)
            },
            |pre_state, verdict, receipt, _load_post_hashes| {
                stage_permit_checkpoint(
                    storage,
                    witness,
                    active_policy,
                    pre_state,
                    verdict,
                    receipt,
                )
            },
        )?;

        commit_staged_write(storage, staged);
        Ok(ruling)
    }
}
