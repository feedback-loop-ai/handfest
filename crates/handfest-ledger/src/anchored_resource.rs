//! Witnessed writes of a resource gate.
//!
//! The check before the write, the staged checkpoint and its settlement are those of every other
//! witnessed decision: only a permit can be anchored, under the same policy.

use handfest_core::gate::{RefusedResource, ResourceRuling};
use handfest_core::profile::ProfileFacts;

use super::{AnchoredLedger, CheckpointWitness, LedgerError, WitnessPolicy};
use crate::{
    Recorded, ResourceCall, ResourceLedger, Screening, TransactionalResourceLedger, UnverifiedCall,
};

#[path = "anchored_list.rs"]
mod list;

impl<L: TransactionalResourceLedger, W: CheckpointWitness> ResourceLedger for AnchoredLedger<L, W> {
    fn record_resource_unverified(
        &mut self,
        call: UnverifiedCall<'_>,
    ) -> Result<RefusedResource, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.record_resource_unverified(call);
        }
        let (inner, anchor) = self.split();
        inner.record_resource_unverified_atomic(call, |load_hashes| {
            anchor.check_before_write(load_hashes).map(|_| ())
        })
    }

    fn screen_resource<'a>(
        &mut self,
        call: ResourceCall<'a>,
    ) -> Result<Screening<'a>, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.screen_resource(call);
        }
        let (inner, anchor) = self.split();
        inner.screen_resource_atomic(call, |load_hashes| {
            anchor.check_before_write(load_hashes).map(|_| ())
        })
    }

    fn record_resource_unavailable(
        &mut self,
        call: ResourceCall<'_>,
    ) -> Result<Recorded<RefusedResource>, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.record_resource_unavailable(call);
        }
        let (inner, anchor) = self.split();
        inner.record_resource_unavailable_atomic(call, |load_hashes| {
            anchor.check_before_write(load_hashes).map(|_| ())
        })
    }

    fn record_resource_decision(
        &mut self,
        call: ResourceCall<'_>,
        facts: &ProfileFacts,
    ) -> Result<Recorded<ResourceRuling>, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.record_resource_decision(call, facts);
        }
        let (inner, anchor) = self.split();
        let result = inner.record_resource_decision_atomic(
            call,
            facts,
            |load_hashes| anchor.check_before_write(load_hashes),
            |pre_state, ruling, entry_hash| match ruling {
                ResourceRuling::Refused(_) => Ok(None),
                ResourceRuling::Permit(receipt) => {
                    anchor.anchor_permit(pre_state, receipt, entry_hash)
                }
            },
            |staged, outcome| anchor.settle(staged, outcome),
        );
        let kept = anchor.kept.take();
        self.keep(kept);
        result
    }
}
