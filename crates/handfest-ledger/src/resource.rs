//! The ledger seam of the resource gate: one operation on one resource under a profiled grant
//! (HF-203). A list or a search has a seam of its own, [`ListLedger`](crate::ListLedger).

use handfest_core::gate::{
    ActionRequest, QuotaSnapshot, RefusedResource, ResourceQuestion, ResourceRuling,
    RevocationSnapshot,
};
use handfest_core::profile::{ProfileFacts, ResolvedProfiledChain};
use handfest_core::trust::{TenantId, TrustBinding};

use crate::{CommitOutcome, LedgerError, LoadChainHashes, TransactionalLedger};

/// One call of a resource gate on a verified chain.
#[derive(Clone, Copy)]
pub struct ResourceCall<'a> {
    pub question: ResourceQuestion<'a>,
    /// Revocations that the server knows itself. They apply beside the stored ones.
    pub extra_revocations: &'a RevocationSnapshot,
    /// Reads the decision time in UTC seconds. The ledger calls it inside its transaction.
    pub clock: &'a dyn Fn() -> i64,
}

/// One call whose envelopes did not verify, so that there is no chain.
#[derive(Clone, Copy)]
pub struct UnverifiedCall<'a> {
    pub policy: &'a TrustBinding,
    pub caller_tenant: Option<&'a TenantId>,
    pub request: &'a ActionRequest,
    /// See [`ResourceCall::clock`].
    pub clock: &'a dyn Fn() -> i64,
}

/// A recorded outcome with what its judgment read. The receipt holds the previous receipt hash and
/// the decision time. It has no `Debug` form, because usage tells how much of a quota is spent.
pub struct Recorded<T> {
    pub outcome: T,
    /// The usage read before the judgment. The two methods that decide return that of every grant,
    /// whatever they decide: [`ResourceLedger::record_resource_decision`] and
    /// [`ListLedger::record_list_decision`](crate::ListLedger::record_list_decision). Every other
    /// method returns none.
    pub usage: QuotaSnapshot,
    /// The authenticated stored revocations and the extra ones.
    pub revocations: RevocationSnapshot,
}

/// Outcome of [`ResourceLedger::screen_resource`].
#[expect(
    clippy::large_enum_variant,
    reason = "one short-lived value per call; a box would only complicate matching a refusal"
)]
pub enum Screening<'a> {
    /// Nothing refuses yet and nothing was written. This is **not** a permit.
    Clear(ResolvedProfiledChain<'a>),
    Refused(Recorded<RefusedResource>),
}

/// Judges and records the calls of a resource gate. This is the only way the gate appends. A list
/// gate records its calls through [`ListLedger`](crate::ListLedger), but for those whose envelopes did
/// not verify: it records them here too, with [`Self::record_resource_unverified`].
///
/// Every implementation must uphold the same fail-closed contract:
/// - Each method is one exclusive transaction. All that it reads, judges and writes belongs to that
///   transaction, and it persists completely or not at all.
/// - It judges with the function of `handfest_core::gate` that the method names, and appends exactly
///   the receipt of that judgment with its reason. No caller hands it a receipt.
/// - Except for [`Self::record_resource_unverified`], it authenticates every stored revocation on the
///   rows it read before it judges, and fails with [`LedgerError::RevocationAuthentication`] if one
///   does not verify, also where the refusal would not depend on a revocation.
/// - Except for that method too, it reads [`ResourceCall::clock`] after it has authenticated the
///   stored revocations, inside that transaction. A wait gate measures their age from this reading.
/// - It derives the usage of each limit over a period from its recorded charges, at the time that it
///   decides on, or supplies none, and the gate then refuses that limit.
/// - It applies exactly the charges of the receipt. A refusal charges nothing.
/// - `Ok` with a permit means that the commit is known to have succeeded. A commit that failed, or
///   whose outcome is unknown, is an error, and no error says that nothing was recorded.
///
/// The server's clock, the verifier of stored revocations and, on a witnessed ledger, the witness run
/// inside these transactions, and in the last two methods while the caller may hold a lock on its
/// resource. **Each must finish within a bounded time and must never wait, on its own thread or
/// through another, for that hold, for a lock on a resource, or for this ledger through any
/// handle.** Otherwise it blocks with the ledger lock held, and every other writer fails.
///
/// The compiler cannot enforce any of this on another backend or on a server. Their authors owe it.
pub trait ResourceLedger {
    /// Records the refusal of [`handfest_core::gate::refuse_unverified_resource`]. It names no
    /// mandate and consults no stored revocation.
    fn record_resource_unverified(
        &mut self,
        call: UnverifiedCall<'_>,
    ) -> Result<RefusedResource, LedgerError>;

    /// Judges with [`handfest_core::gate::screen_resource`] and records a refusal. If nothing
    /// refuses, it writes nothing.
    fn screen_resource<'a>(&mut self, call: ResourceCall<'a>)
        -> Result<Screening<'a>, LedgerError>;

    /// Records the refusal of [`handfest_core::gate::refuse_unavailable_resource`].
    fn record_resource_unavailable(
        &mut self,
        call: ResourceCall<'_>,
    ) -> Result<Recorded<RefusedResource>, LedgerError>;

    /// Judges with [`handfest_core::gate::authorize_resource`] on `facts` and the prior usage,
    /// records the result and charges a permit.
    fn record_resource_decision(
        &mut self,
        call: ResourceCall<'_>,
        facts: &ProfileFacts,
    ) -> Result<Recorded<ResourceRuling>, LedgerError>;
}

/// [`ResourceLedger`] with the hooks of [`TransactionalLedger`], inside the same transactions.
///
/// `before_insert` runs before any mutation, and only when a row is about to be appended: never on a
/// screen that is clear.
pub trait TransactionalResourceLedger: TransactionalLedger + ResourceLedger {
    fn record_resource_unverified_atomic<FPre>(
        &mut self,
        call: UnverifiedCall<'_>,
        before_insert: FPre,
    ) -> Result<RefusedResource, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>;

    fn screen_resource_atomic<'a, FPre>(
        &mut self,
        call: ResourceCall<'a>,
        before_insert: FPre,
    ) -> Result<Screening<'a>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>;

    fn record_resource_unavailable_atomic<FPre>(
        &mut self,
        call: ResourceCall<'_>,
        before_insert: FPre,
    ) -> Result<Recorded<RefusedResource>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>;

    /// `before_commit` sees the ruling and the new entry hash. `after_commit` settles its guard as
    /// in [`TransactionalLedger::evaluate_and_record_atomic`].
    fn record_resource_decision_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        call: ResourceCall<'_>,
        facts: &ProfileFacts,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<Recorded<ResourceRuling>, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(P, &ResourceRuling, [u8; 32]) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>;
}
