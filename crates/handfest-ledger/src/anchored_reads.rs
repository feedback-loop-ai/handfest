//! Witnessed evaluation that returns the reads of its decision.
//!
//! The check before the write, the staged checkpoint and its settlement are those of the other
//! witnessed calls.

use handfest_core::trust::{TrustBinding, TrustRuling};

use super::{AnchoredLedger, AtomicEvalRequest, CheckpointWitness, LedgerError, WitnessPolicy};
use crate::{DecisionReads, DecisionReadsLedger, TransactionalDecisionReadsLedger};

impl<L: TransactionalDecisionReadsLedger, W: CheckpointWitness> DecisionReadsLedger
    for AnchoredLedger<L, W>
{
    fn evaluate_and_record_with_reads(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: Option<&TrustBinding>,
    ) -> Result<(TrustRuling, DecisionReads), LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.evaluate_and_record_with_reads(eval, binding);
        }

        let (inner, anchor) = self.split();
        let result = inner.evaluate_and_record_atomic_with_reads(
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
