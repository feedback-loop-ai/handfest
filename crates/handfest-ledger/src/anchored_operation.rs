//! Witnessed calls under an operation identity.
//!
//! The check before the write, the staged checkpoint of a permit and its settlement are those of
//! the single-chain call. The check runs first in the transaction, so it also guards a replay
//! and a check for fresh authority, and it comes before the host's clock is read.

use super::{AnchoredLedger, CheckpointWitness, WitnessPolicy};
use crate::{
    Authorization, DispatchAuthority, FreshAuthorityError, OperationCall, OperationError,
    OperationLedger, OperationRecord, TransactionalOperationLedger,
};

impl<L: TransactionalOperationLedger, W: CheckpointWitness> OperationLedger
    for AnchoredLedger<L, W>
{
    fn authorize_operation(
        &mut self,
        call: OperationCall<'_>,
        now: &dyn Fn() -> i64,
    ) -> Result<Authorization, OperationError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.authorize_operation(call, now);
        }

        let (inner, anchor) = self.split();
        let result = inner.authorize_operation_atomic(
            call,
            now,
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

    fn fresh_authority(
        &mut self,
        call: OperationCall<'_>,
        recorded: &OperationRecord,
        now: &dyn Fn() -> i64,
    ) -> Result<DispatchAuthority, FreshAuthorityError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.fresh_authority(call, recorded, now);
        }
        let (inner, anchor) = self.split();
        inner.fresh_authority_atomic(call, recorded, now, |load_hashes| {
            anchor.check_before_write(load_hashes).map(|_| ())
        })
    }
}
