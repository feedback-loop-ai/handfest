//! Authorization of one request over several grant chains of one actor.

use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts};
use handfest_core::select::{CandidateSet, Selection};
use handfest_core::trust::TrustBinding;
use handfest_ledger::{AtomicSelectRequest, SelectError, SelectionLedger};

use crate::clock::Clock;

/// Chooses the first eligible chain of `candidates` by the order of their mandate IDs, records the
/// one decision in `ledger` at the time of `clock` and charges only the chosen chain.
///
/// The choice is [`handfest_core::select::select`], made inside the ledger's write transaction. The
/// caller of a request cannot name the grant it wants spent, but the content of the request decides
/// which chains can serve it.
///
/// The host has these duties:
/// - Choose the candidate set from a source that the requesting actor cannot write. Offering a
///   chain offers its whole authority: a parent beside its narrower child allows what the child
///   does not.
/// - Verify every chain, for example with
///   [`verify_mandate_chain_with`](crate::verify_mandate_chain_with), before it builds the set.
/// - Supply `extra_revocations`, `facts` and `clock` itself. Whoever controls one of them can make
///   an earlier chain ineligible, and the next one is then charged. Whoever controls the clock can
///   also make a full limit over a period free again.
///
/// `None` for `trust` establishes no owner binding and no evidence requirement.
pub fn authorize_candidates<L: SelectionLedger, C: Clock + ?Sized>(
    ledger: &mut L,
    candidates: &CandidateSet,
    request: &ActionRequest,
    facts: &VerifiedFacts,
    extra_revocations: &RevocationSnapshot,
    trust: Option<&TrustBinding>,
    clock: &C,
) -> Result<Selection, SelectError> {
    ledger.select_and_record(AtomicSelectRequest {
        candidates,
        request,
        facts,
        extra_revocations,
        trust,
        now: clock.now_unix(),
    })
}
