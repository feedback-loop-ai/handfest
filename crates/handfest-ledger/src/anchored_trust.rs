//! Witnessed evaluation under an operator trust policy.
//!
//! The check before the write, the staged checkpoint and its settlement are those of the
//! policy-free call.

use handfest_core::trust::{TrustBinding, TrustRuling};

use super::{AnchoredLedger, AtomicEvalRequest, CheckpointWitness, LedgerError, WitnessPolicy};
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

        let (inner, anchor) = self.split();
        let result = inner.evaluate_and_record_atomic_with_trust(
            eval,
            binding,
            |load_hashes| anchor.check_before_write(load_hashes),
            |pre_state, verdict, receipt, entry_hash, _| {
                anchor.anchor_decision(pre_state, verdict, receipt, entry_hash)
            },
            |staged, outcome| anchor.settle(staged, outcome),
        );
        let kept = anchor.kept.take();
        self.keep(kept);
        result
    }
}
