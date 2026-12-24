//! The ledger seam of a server that lists its own rows under a profiled grant (HF-204).

use handfest_core::gate::{
    Candidate, ListClear, ListQuestion, ListRuling, ListSourceFault, RefusedList,
    RevocationSnapshot,
};

use crate::{CommitOutcome, LedgerError, LoadChainHashes, Recorded, TransactionalLedger};

/// One call of a list gate on a verified chain.
#[derive(Clone, Copy)]
pub struct ListCall<'a> {
    pub question: ListQuestion<'a>,
    /// Revocations that the server knows itself. They apply beside the stored ones.
    pub extra_revocations: &'a RevocationSnapshot,
    /// Reads the decision time in UTC seconds. The ledger calls it inside its transaction.
    pub clock: &'a dyn Fn() -> i64,
}

/// Outcome of [`ListLedger::screen_list`]. It has no `Debug` form, like [`Recorded`].
#[expect(
    clippy::large_enum_variant,
    reason = "one short-lived value per call; a box would only complicate matching a refusal"
)]
pub enum ListScreening<'a> {
    /// Nothing refuses yet and nothing was written. This is **not** a permit, and no row has been
    /// judged.
    Clear(ListClear<'a>),
    Refused(Recorded<RefusedList>),
}

/// Judges and records the calls of a list gate. This is the only way the gate appends, but for
/// envelopes that did not verify: those go to [`crate::ResourceLedger::record_resource_unverified`].
///
/// Every implementation must uphold the same fail-closed contract as [`crate::ResourceLedger`]:
/// - Each method is one exclusive transaction. All that it reads, judges and writes belongs to that
///   transaction, and it persists completely or not at all.
/// - It judges with the function of `handfest_core::gate` that the method names, and appends exactly
///   the receipt of that judgment with its reason. No caller hands it a receipt, a page or a
///   judgment of a row.
/// - It authenticates every stored revocation on the rows it read before it judges, and fails with
///   [`LedgerError::RevocationAuthentication`] if one does not verify.
/// - It applies exactly the charges of the receipt. A refusal charges nothing.
/// - `Ok` with a permit, and so with a page, means that the commit is known to have succeeded. A
///   commit that failed, or whose outcome is unknown, is an error, and no error says that nothing was
///   recorded.
///
/// The server's clock, the verifier of stored revocations and, on a witnessed ledger, the witness run
/// inside these transactions while the caller may hold its view of the rows. **Each must finish within
/// a bounded time and must never wait for that view or for this ledger.** No match, order, fact or
/// field function of the server runs inside them. Judging a full call of 1,000 candidates takes the
/// longest, and every other writer waits for it.
///
/// The compiler cannot enforce any of this on another backend or on a server. Their authors owe it.
pub trait ListLedger {
    /// Judges with [`handfest_core::gate::screen_list`] and records a refusal. If nothing refuses, it
    /// writes nothing.
    fn screen_list<'a>(&mut self, call: ListCall<'a>) -> Result<ListScreening<'a>, LedgerError>;

    /// Records the refusal of [`handfest_core::gate::refuse_list_source`].
    fn record_list_fault(
        &mut self,
        call: ListCall<'_>,
        fault: ListSourceFault,
    ) -> Result<Recorded<RefusedList>, LedgerError>;

    /// Judges with [`handfest_core::gate::authorize_list`] on `candidates` and the prior usage,
    /// records the result and charges a permit. The usage it returns is that of every grant,
    /// whatever it decides. The other two methods read and return none.
    fn record_list_decision(
        &mut self,
        call: ListCall<'_>,
        candidates: &[Candidate],
    ) -> Result<Recorded<ListRuling>, LedgerError>;
}

/// [`ListLedger`] with the hooks of [`TransactionalLedger`], inside the same transactions.
///
/// `before_insert` runs before any mutation, and only when a row is about to be appended: never on a
/// screen that is clear.
pub trait TransactionalListLedger: TransactionalLedger + ListLedger {
    fn screen_list_atomic<'a, FPre>(
        &mut self,
        call: ListCall<'a>,
        before_insert: FPre,
    ) -> Result<ListScreening<'a>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>;

    fn record_list_fault_atomic<FPre>(
        &mut self,
        call: ListCall<'_>,
        fault: ListSourceFault,
        before_insert: FPre,
    ) -> Result<Recorded<RefusedList>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>;

    /// `before_commit` sees the ruling and the new entry hash. `after_commit` settles its guard as
    /// in [`TransactionalLedger::evaluate_and_record_atomic`].
    fn record_list_decision_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        call: ListCall<'_>,
        candidates: &[Candidate],
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<Recorded<ListRuling>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(P, &ListRuling, [u8; 32]) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>;
}
