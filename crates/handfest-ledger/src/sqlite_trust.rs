//! Evaluation of [`SqliteLedger`] under an operator trust policy, in the transaction of its
//! `evaluate_and_record` calls.

use handfest_core::receipt::ReceiptV2;
use handfest_core::trust::{TrustBinding, TrustRuling};
use handfest_core::Verdict;

use crate::{
    AtomicEvalRequest, CommitOutcome, LedgerError, LoadChainHashes, RevocationAuthenticator,
    SqliteLedger, TransactionalTrustPolicyLedger, TrustPolicyLedger,
};

impl<A: RevocationAuthenticator> TrustPolicyLedger for SqliteLedger<A> {
    fn evaluate_and_record_with_trust(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: &TrustBinding,
    ) -> Result<TrustRuling, LedgerError> {
        self.evaluate_and_record_atomic_with_trust(
            eval,
            binding,
            |_| Ok(()),
            |(), _, _, _, _| Ok(None::<()>),
            |(), _| Ok(()),
        )
    }
}

impl<A: RevocationAuthenticator> TransactionalTrustPolicyLedger for SqliteLedger<A> {
    fn evaluate_and_record_atomic_with_trust<P, G, FPre, FPost, FAfter>(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: &TrustBinding,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<TrustRuling, LedgerError>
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
        self.evaluate_in_transaction(
            eval,
            Some(binding),
            before_insert,
            before_commit,
            after_commit,
        )
        .map(|(ruling, _)| ruling)
    }
}
