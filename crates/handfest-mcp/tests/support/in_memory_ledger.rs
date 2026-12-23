//! Minimal in-memory [`ReceiptLedger`] double without SQLite.

use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{
    build_denial_receipt_v2, ActionRequest, QuotaSnapshot, VerifiedFacts, VerifiedMandate,
};
use handfest_core::receipt::{ReceiptV2, VerdictV2};
use handfest_core::Verdict;
use handfest_ledger::{LedgerError, ReceiptLedger, TrackRecord};

#[derive(Default)]
pub(crate) struct InMemoryLedger {
    pub(crate) receipts: Vec<ReceiptV2>,
    pub(crate) reasons: Vec<Option<String>>,
}

impl ReceiptLedger for InMemoryLedger {
    fn evaluate_and_record_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        request: &ActionRequest,
        facts: &VerifiedFacts,
        extra_revocations: &handfest_core::gate::RevocationSnapshot,
        now: i64,
    ) -> Result<(Verdict, ReceiptV2), LedgerError> {
        let prev = self.receipts.last().map(ReceiptV2::receipt_hash);
        let (verdict, receipt) = handfest_core::gate::authorize_v2_with_reason(
            chain,
            request,
            facts,
            &QuotaSnapshot::new(),
            extra_revocations,
            now,
            prev,
        );
        self.receipts.push(receipt.clone());
        self.reasons.push(match &verdict {
            Verdict::Permit => None,
            Verdict::Deny { reason } => Some(reason.clone()),
        });
        Ok((verdict, receipt))
    }

    fn record_revocation(
        &mut self,
        revocation: &handfest_core::gate::VerifiedRevocation,
        _signature_hex: &str,
    ) -> Result<handfest_core::revocation::RevocationId, LedgerError> {
        revocation
            .ast
            .try_revocation_id()
            .map_err(|err| LedgerError::Integrity(err.to_string()))
    }

    fn load_revocations(&self) -> Result<handfest_core::gate::RevocationSnapshot, LedgerError> {
        Ok(handfest_core::gate::RevocationSnapshot::new())
    }

    fn list_stored_revocations(
        &self,
    ) -> Result<Vec<handfest_ledger::StoredRevocation>, LedgerError> {
        Ok(Vec::new())
    }

    fn record_denial(
        &mut self,
        chain_ids: Vec<MandateId>,
        request: &ActionRequest,
        now: i64,
        reason: String,
    ) -> Result<ReceiptV2, LedgerError> {
        let prev = self.receipts.last().map(ReceiptV2::receipt_hash);
        let receipt = build_denial_receipt_v2(chain_ids, request, now, prev)
            .map_err(|err| LedgerError::Integrity(err.to_string()))?;
        self.receipts.push(receipt.clone());
        self.reasons.push(Some(reason));
        Ok(receipt)
    }

    fn record_denial_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        actor_key: &KeyId,
        request: &ActionRequest,
        extra_revocations: &handfest_core::gate::RevocationSnapshot,
        now: i64,
        fallback_reason: String,
    ) -> Result<(String, ReceiptV2), LedgerError> {
        let chain_ids = chain.iter().map(|vm| vm.ast.mandate_id()).collect();
        let reason = handfest_ledger::resolve_pre_gate_denial_reason(
            chain,
            actor_key,
            extra_revocations,
            now,
            fallback_reason,
        );
        let bound_request = ActionRequest {
            actor_key: actor_key.clone(),
            action: request.action.clone(),
            resource_kind: request.resource_kind.clone(),
            resource_id: request.resource_id.clone(),
        };
        let receipt = self.record_denial(chain_ids, &bound_request, now, reason.clone())?;
        Ok((reason, receipt))
    }

    fn track_record(&self, actor_key: &KeyId) -> Result<TrackRecord, LedgerError> {
        let (_, rec) = self.audit_snapshot(Some(actor_key))?;
        Ok(rec.expect("actor_key was provided"))
    }

    fn audit_snapshot(
        &self,
        actor_key: Option<&KeyId>,
    ) -> Result<(usize, Option<TrackRecord>), LedgerError> {
        let mut expected_prev = None;
        for receipt in &self.receipts {
            if receipt.prev_receipt_hash() != expected_prev
                || ReceiptV2::decode(&receipt.encode()).as_ref() != Ok(receipt)
            {
                return Err(LedgerError::Integrity("broken in-memory chain".to_string()));
            }
            expected_prev = Some(receipt.receipt_hash());
        }
        let rec = actor_key.map(|key| {
            let mut permits = 0u64;
            let mut denies = 0u64;
            let mut leaves = std::collections::BTreeSet::new();
            let mut first = None::<i64>;
            let mut last = None::<i64>;
            for r in self.receipts.iter().filter(|r| r.actor_key() == key) {
                match r.verdict() {
                    VerdictV2::Permit => permits += 1,
                    VerdictV2::Deny(_) => denies += 1,
                }
                if let Some(leaf) = r.chain_ids().last() {
                    leaves.insert(*leaf);
                }
                first = Some(first.map_or(r.timestamp(), |c| c.min(r.timestamp())));
                last = Some(last.map_or(r.timestamp(), |c| c.max(r.timestamp())));
            }
            TrackRecord {
                actor_key: key.clone(),
                total_decisions: permits + denies,
                permits,
                denies,
                distinct_mandates: u64::try_from(leaves.len()).unwrap_or(u64::MAX),
                first_timestamp: first,
                last_timestamp: last,
            }
        });
        Ok((self.receipts.len(), rec))
    }

    fn verified_chain_hashes(&self) -> Result<handfest_ledger::LedgerChainHashes, LedgerError> {
        self.audit_snapshot(None)?;
        let last_permit_seq = self.receipts.iter().enumerate().rev().find_map(|(i, r)| {
            (r.verdict() == VerdictV2::Permit).then_some(u64::try_from(i + 1).unwrap())
        });
        Ok(handfest_ledger::LedgerChainHashes {
            receipt_hashes: self
                .receipts
                .iter()
                .map(|r| *r.receipt_hash().as_bytes())
                .collect(),
            revocation_hashes: Vec::new(),
            last_permit_seq,
            v2: None,
        })
    }
}
