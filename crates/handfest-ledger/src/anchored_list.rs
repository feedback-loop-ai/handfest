//! Witnessed writes of a list gate, anchored and settled like those of a resource gate.

use handfest_core::gate::{Candidate, ListRuling, ListSourceFault, RefusedList};

use super::{AnchoredLedger, CheckpointWitness, LedgerError, WitnessPolicy};
use crate::{ListCall, ListLedger, ListScreening, Recorded, TransactionalListLedger};

impl<L: TransactionalListLedger, W: CheckpointWitness> ListLedger for AnchoredLedger<L, W> {
    fn screen_list<'a>(&mut self, call: ListCall<'a>) -> Result<ListScreening<'a>, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.screen_list(call);
        }
        let (inner, anchor) = self.split();
        inner.screen_list_atomic(call, |load_hashes| {
            anchor.check_before_write(load_hashes).map(|_| ())
        })
    }

    fn record_list_fault(
        &mut self,
        call: ListCall<'_>,
        fault: ListSourceFault,
    ) -> Result<Recorded<RefusedList>, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.record_list_fault(call, fault);
        }
        let (inner, anchor) = self.split();
        inner.record_list_fault_atomic(call, fault, |load_hashes| {
            anchor.check_before_write(load_hashes).map(|_| ())
        })
    }

    fn record_list_decision(
        &mut self,
        call: ListCall<'_>,
        candidates: &[Candidate],
    ) -> Result<Recorded<ListRuling>, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.record_list_decision(call, candidates);
        }
        let (inner, anchor) = self.split();
        let result = inner.record_list_decision_atomic(
            call,
            candidates,
            |load_hashes| anchor.check_before_write(load_hashes),
            |pre_state, ruling, entry_hash| match ruling {
                ListRuling::Refused { .. } => Ok(None),
                ListRuling::Permit { receipt, .. } => {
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
