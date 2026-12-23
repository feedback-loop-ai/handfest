//! Witnessed choice of one grant chain among several.
//!
//! The check before the write, the staged checkpoint of a permit and its settlement are those of
//! the single-chain call.

use handfest_core::select::Selection;

use super::{AnchoredLedger, CheckpointWitness, WitnessPolicy};
use crate::{AtomicSelectRequest, SelectError, SelectionLedger, TransactionalSelectionLedger};

impl<L: TransactionalSelectionLedger, W: CheckpointWitness> SelectionLedger
    for AnchoredLedger<L, W>
{
    fn select_and_record(
        &mut self,
        eval: AtomicSelectRequest<'_>,
    ) -> Result<Selection, SelectError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.select_and_record(eval);
        }

        let (inner, anchor) = self.split();
        let result = inner.select_and_record_atomic(
            eval,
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
