//! Verified version-aware receipt views and the cursor that checks a mixed `v1`-to-`v2` chain.

use alloc::vec::Vec;

use crate::ast::{KeyId, MandateId};
use crate::gate::DecisionReceipt;
use crate::Verdict;

use super::{
    ChargeKnowledge, EvidenceKnowledge, EvidenceState, ReceiptError, ReceiptInput, ReceiptResource,
    ReceiptV2, ReceiptVersion, VerifiedVerdict,
};

#[derive(Clone, PartialEq, Eq)]
enum VerifiedReceiptInner {
    V1(DecisionReceipt),
    V2(ReceiptV2),
}

/// Immutable, version-aware view produced only after validating a receipt and its chain link.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifiedReceipt {
    inner: VerifiedReceiptInner,
}

impl VerifiedReceipt {
    const fn from_v1(receipt: DecisionReceipt) -> Self {
        Self {
            inner: VerifiedReceiptInner::V1(receipt),
        }
    }

    const fn from_v2(receipt: ReceiptV2) -> Self {
        Self {
            inner: VerifiedReceiptInner::V2(receipt),
        }
    }

    #[must_use]
    pub const fn version(&self) -> ReceiptVersion {
        match self.inner {
            VerifiedReceiptInner::V1(_) => ReceiptVersion::V1,
            VerifiedReceiptInner::V2(_) => ReceiptVersion::V2,
        }
    }

    #[must_use]
    pub const fn prev_receipt_hash(&self) -> Option<MandateId> {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => r.prev_receipt_hash,
            VerifiedReceiptInner::V2(r) => r.prev_receipt_hash,
        }
    }

    #[must_use]
    pub const fn receipt_hash(&self) -> MandateId {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => r.receipt_hash,
            VerifiedReceiptInner::V2(r) => r.receipt_hash,
        }
    }

    #[must_use]
    pub fn chain_ids(&self) -> &[MandateId] {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => &r.chain_ids,
            VerifiedReceiptInner::V2(r) => &r.chain_ids,
        }
    }

    #[must_use]
    pub const fn actor_key(&self) -> &KeyId {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => &r.actor_key,
            VerifiedReceiptInner::V2(r) => &r.actor_key,
        }
    }

    #[must_use]
    pub fn action(&self) -> &str {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => &r.action,
            VerifiedReceiptInner::V2(r) => &r.action,
        }
    }

    #[must_use]
    pub const fn resource(&self) -> ReceiptResource<'_> {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => ReceiptResource::LegacyRendered(r.resource.as_str()),
            VerifiedReceiptInner::V2(r) => ReceiptResource::Structured {
                kind: r.resource_kind.as_str(),
                id: r.resource_id.as_str(),
            },
        }
    }

    #[must_use]
    pub const fn timestamp(&self) -> i64 {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => r.timestamp,
            VerifiedReceiptInner::V2(r) => r.timestamp,
        }
    }

    #[must_use]
    pub const fn verdict(&self) -> VerifiedVerdict<'_> {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => VerifiedVerdict::V1(&r.verdict),
            VerifiedReceiptInner::V2(r) => VerifiedVerdict::V2(r.verdict),
        }
    }

    #[must_use]
    pub fn charges(&self) -> ChargeKnowledge<'_> {
        match &self.inner {
            VerifiedReceiptInner::V1(_) => ChargeKnowledge::Unavailable,
            VerifiedReceiptInner::V2(r) => ChargeKnowledge::Known(r.charges()),
        }
    }

    #[must_use]
    pub const fn evidence(&self) -> EvidenceKnowledge {
        match &self.inner {
            VerifiedReceiptInner::V1(_) => EvidenceKnowledge::Unavailable,
            VerifiedReceiptInner::V2(r) => match r.evidence {
                EvidenceState::NotEvaluated => EvidenceKnowledge::NotEvaluated,
                EvidenceState::Evaluated(digest) => EvidenceKnowledge::Evaluated(digest),
            },
        }
    }

    #[must_use]
    pub const fn as_v1(&self) -> Option<&DecisionReceipt> {
        match &self.inner {
            VerifiedReceiptInner::V1(r) => Some(r),
            VerifiedReceiptInner::V2(_) => None,
        }
    }

    #[must_use]
    pub const fn as_v2(&self) -> Option<&ReceiptV2> {
        match &self.inner {
            VerifiedReceiptInner::V1(_) => None,
            VerifiedReceiptInner::V2(r) => Some(r),
        }
    }
}

/// Stateful cursor verifying a mixed v1-to-v2 receipt chain in sequence order.
///
/// Any refused receipt leaves cursor state completely unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiptCursor {
    last_hash: Option<MandateId>,
    last_version: Option<ReceiptVersion>,
}

impl ReceiptCursor {
    /// Creates an empty verification cursor expecting a genesis receipt (`prev = None`).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_hash: None,
            last_version: None,
        }
    }

    /// Returns the last verified receipt hash, or `None` if no receipt has been accepted yet.
    #[must_use]
    pub const fn last_hash(&self) -> Option<MandateId> {
        self.last_hash
    }

    /// Returns the version of the last verified receipt, or `None` if empty.
    #[must_use]
    pub const fn last_version(&self) -> Option<ReceiptVersion> {
        self.last_version
    }

    /// Verifies one receipt against its format rules, hash, version monotonicity, and predecessor
    /// link, advancing the cursor only if every check succeeds.
    pub fn append(&mut self, input: ReceiptInput<'_>) -> Result<VerifiedReceipt, ReceiptError> {
        match input {
            ReceiptInput::V1(receipt) => self.append_v1(receipt),
            ReceiptInput::V2(bytes) => self.append_v2(bytes),
        }
    }

    /// Compares the verified chain tip against an independently supplied trusted tip without
    /// modifying cursor state.
    pub fn verify_tip(&self, expected_tip: Option<MandateId>) -> Result<(), ReceiptError> {
        if self.last_hash == expected_tip {
            Ok(())
        } else {
            Err(ReceiptError::TipMismatch)
        }
    }

    fn append_v1(&mut self, receipt: &DecisionReceipt) -> Result<VerifiedReceipt, ReceiptError> {
        if matches!(receipt.verdict, Verdict::Permit) && receipt.chain_ids.is_empty() {
            return Err(ReceiptError::EmptyPermitChain);
        }
        if !receipt.verify_hash() {
            return Err(ReceiptError::HashMismatch);
        }
        if self.last_version == Some(ReceiptVersion::V2) {
            return Err(ReceiptError::VersionRegression);
        }
        if receipt.prev_receipt_hash != self.last_hash {
            return Err(ReceiptError::PredecessorMismatch);
        }
        self.last_hash = Some(receipt.receipt_hash);
        self.last_version = Some(ReceiptVersion::V1);
        Ok(VerifiedReceipt::from_v1(receipt.clone()))
    }

    fn append_v2(&mut self, bytes: &[u8]) -> Result<VerifiedReceipt, ReceiptError> {
        let receipt = ReceiptV2::decode(bytes)?;
        self.commit_v2(receipt)
    }

    #[cfg(test)]
    pub(super) fn append_v2_result(
        &mut self,
        decoded: Result<ReceiptV2, ReceiptError>,
    ) -> Result<VerifiedReceipt, ReceiptError> {
        self.commit_v2(decoded?)
    }

    fn commit_v2(&mut self, receipt: ReceiptV2) -> Result<VerifiedReceipt, ReceiptError> {
        if receipt.prev_receipt_hash != self.last_hash {
            return Err(ReceiptError::PredecessorMismatch);
        }
        self.last_hash = Some(receipt.receipt_hash);
        self.last_version = Some(ReceiptVersion::V2);
        Ok(VerifiedReceipt::from_v2(receipt))
    }
}

/// Verifies an entire sequence of mixed-version receipts from genesis through `expected_tip`.
pub fn verify_receipt_chain<'a>(
    inputs: impl IntoIterator<Item = ReceiptInput<'a>>,
    expected_tip: Option<MandateId>,
) -> Result<Vec<VerifiedReceipt>, ReceiptError> {
    let mut cursor = ReceiptCursor::new();
    let mut views = Vec::new();
    for input in inputs {
        views.push(cursor.append(input)?);
    }
    cursor.verify_tip(expected_tip)?;
    Ok(views)
}
