//! The seam through which a ledger chooses one grant chain among several, in the transaction that
//! records and charges it.

use std::fmt;

use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts};
use handfest_core::receipt::ReceiptV2;
use handfest_core::select::{CandidateSet, Selection, SelectionError};
use handfest_core::trust::TrustBinding;
use handfest_core::Verdict;

use crate::{CommitOutcome, LedgerError, LoadChainHashes, ReceiptLedger, TransactionalLedger};

/// Bundled inputs for [`SelectionLedger::select_and_record`].
///
/// Without `trust` the call establishes no owner binding and no evidence requirement.
#[derive(Clone, Copy)]
pub struct AtomicSelectRequest<'a> {
    pub candidates: &'a CandidateSet,
    pub request: &'a ActionRequest,
    pub facts: &'a VerifiedFacts,
    pub extra_revocations: &'a RevocationSnapshot,
    pub trust: Option<&'a TrustBinding>,
    pub now: i64,
}

/// Why a selection gave no result.
#[derive(Debug)]
pub enum SelectError {
    /// The rule refused the request as a whole. Nothing was recorded or charged.
    Refused(SelectionError),
    /// The ledger failed. Nothing was recorded or charged, unless the failure is that of the commit
    /// itself or of publishing its checkpoint, which the error then says. No permit was given.
    Ledger(LedgerError),
}

impl fmt::Display for SelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refused) => refused.fmt(f),
            Self::Ledger(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SelectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Refused(refused) => Some(refused),
            Self::Ledger(err) => Some(err),
        }
    }
}

/// Choice of one eligible chain, for [`ReceiptLedger`] backends that support it.
///
/// Every implementation must uphold the same fail-closed contract:
/// - Rule only through [`handfest_core::select::select`].
/// - In one exclusive write transaction: authenticate every stored revocation as [`ReceiptLedger`]
///   requires, read the lifetime usage of every mandate of every candidate, derive the usage of
///   each limit over a period from the recorded charges or supply none (the gate then refuses),
///   choose, record one receipt with its reason and apply that receipt's own charges. Usage read
///   before the transaction is stale: two requests could then spend one last call, or one be denied
///   beside an eligible chain.
/// - Read no usage for a request of another actor than the set was built for, and with one
///   candidate record the reason that [`crate::resolve_pre_gate_denial_reason`] gives.
/// - Record nothing on an error, and never try another candidate after a failed record.
pub trait SelectionLedger: ReceiptLedger {
    /// Atomically chooses among `eval.candidates` and records the one resulting [`ReceiptV2`].
    fn select_and_record(
        &mut self,
        eval: AtomicSelectRequest<'_>,
    ) -> Result<Selection, SelectError>;
}

/// [`TransactionalLedger`] whose hooks can also run around a selection.
pub trait TransactionalSelectionLedger: TransactionalLedger + SelectionLedger {
    /// Executes [`SelectionLedger::select_and_record`] with the hooks and the atomicity contract of
    /// [`TransactionalLedger::evaluate_and_record_atomic`]. `before_commit` sees the one ruling that
    /// is recorded and does not run when the rule refuses the request.
    fn select_and_record_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        eval: AtomicSelectRequest<'_>,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<Selection, SelectError>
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
