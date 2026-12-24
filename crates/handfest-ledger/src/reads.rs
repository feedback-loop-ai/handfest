//! Evaluation that also returns what its transaction read (HF-212), so that a caller can record
//! the inputs of the decision without a second read.

use std::fmt;

use handfest_core::ast::MandateId;
use handfest_core::gate::QuotaSnapshot;
use handfest_core::receipt::ReceiptV2;
use handfest_core::trust::{TrustBinding, TrustRuling};
use handfest_core::Verdict;

use crate::{
    AtomicEvalRequest, CommitOutcome, LedgerError, LoadChainHashes, RevocationAuthenticator,
    SqliteLedger, StoredRevocation, TransactionalTrustPolicyLedger, TrustPolicyLedger,
};

/// What one evaluation transaction read before it ruled.
#[derive(Clone, PartialEq, Eq)]
pub struct DecisionReads {
    /// Usage of the chain before the decision. An absent row stays absent.
    pub usage: QuotaSnapshot,
    /// Every stored revocation in ledger order, each authenticated by this transaction.
    pub revocations: Vec<StoredRevocation>,
    pub previous_receipt_hash: Option<MandateId>,
}

impl fmt::Debug for DecisionReads {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecisionReads").finish_non_exhaustive()
    }
}

/// [`TrustPolicyLedger`] that hands out the reads of a decision with its ruling.
///
/// Every implementation must rule and record exactly as [`TrustPolicyLedger`] does, or without a
/// binding as [`crate::ReceiptLedger::evaluate_and_record_with_revocations`] does, and must return
/// the reads of that same transaction. A call that fails returns neither.
pub trait DecisionReadsLedger: TrustPolicyLedger {
    /// Atomically rules on `eval`, under `binding` when there is one, and records the receipt.
    fn evaluate_and_record_with_reads(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: Option<&TrustBinding>,
    ) -> Result<(TrustRuling, DecisionReads), LedgerError>;
}

/// [`DecisionReadsLedger`] whose hooks can also run around the ruling.
pub trait TransactionalDecisionReadsLedger:
    TransactionalTrustPolicyLedger + DecisionReadsLedger
{
    /// Executes [`DecisionReadsLedger::evaluate_and_record_with_reads`] with the hooks and the
    /// atomicity contract of [`crate::TransactionalLedger::evaluate_and_record_atomic`].
    fn evaluate_and_record_atomic_with_reads<P, G, FPre, FPost, FAfter>(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: Option<&TrustBinding>,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<(TrustRuling, DecisionReads), LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(
            P,
            &Verdict,
            &ReceiptV2,
            [u8; 32],
            LoadChainHashes<'_>,
        ) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>;
}

impl<A: RevocationAuthenticator> DecisionReadsLedger for SqliteLedger<A> {
    fn evaluate_and_record_with_reads(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: Option<&TrustBinding>,
    ) -> Result<(TrustRuling, DecisionReads), LedgerError> {
        self.evaluate_in_transaction(
            eval,
            binding,
            |_| Ok(()),
            |(), _, _, _, _| Ok(None::<()>),
            |(), _| Ok(()),
        )
    }
}

impl<A: RevocationAuthenticator> TransactionalDecisionReadsLedger for SqliteLedger<A> {
    fn evaluate_and_record_atomic_with_reads<P, G, FPre, FPost, FAfter>(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: Option<&TrustBinding>,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<(TrustRuling, DecisionReads), LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(
            P,
            &Verdict,
            &ReceiptV2,
            [u8; 32],
            LoadChainHashes<'_>,
        ) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>,
    {
        self.evaluate_in_transaction(eval, binding, before_insert, before_commit, after_commit)
    }
}
