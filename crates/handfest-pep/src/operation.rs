//! Authorization of one intended action that a host may have to ask for more than once.

use handfest_ledger::{
    Authorization, DispatchAuthority, FreshAuthorityError, OperationCall, OperationError,
    OperationLedger, OperationRecord,
};

use crate::clock::Clock;

/// Decides the operation that `call` names, records and charges it once, or returns what an earlier
/// call recorded for it.
///
/// `clock` is handed to the ledger, which reads it inside its write transaction just before it
/// judges, and not at all for a replay or a conflict. A receipt can so carry a later time than that
/// of the request.
///
/// Handfest calls no provider and does not know whether one was called. The host has these duties:
/// - Keep the identity, the inputs, the payload and a reference to the key durably before the first
///   call, and use one identity for one intended action of one authenticated actor.
/// - Keep the key secret and unchanged for as long as anyone can retry.
/// - Build the candidates as for [`authorize_candidates`](crate::authorize_candidates), and supply
///   every other input itself.
/// - Compute the payload digest from the bytes that it will send.
/// - Never take [`Authorization::Replayed`] for permission: ask [`check_fresh_authority`].
/// - Claim the handoff durably, for one claimant, before it calls the provider, and never send a
///   claimed operation again without proof from the provider or a person's decision.
/// - Give a clock that returns promptly and does not use the ledger, which is locked meanwhile.
pub fn authorize_operation<L: OperationLedger, C: Clock + ?Sized>(
    ledger: &mut L,
    call: OperationCall<'_>,
    clock: &C,
) -> Result<Authorization, OperationError> {
    ledger.authorize_operation(call, &|| clock.now_unix())
}

/// Judges the recorded permit of the operation again and gives authority for its handoff if the
/// grant, the revocations and the policy of `call` still allow it. It records and charges nothing.
///
/// `recorded` is the permit that the host holds from the authority of the committing call, from a
/// replay or from [`SqliteLedger::find_operation`](handfest_ledger::SqliteLedger::find_operation).
/// `clock` is read as [`authorize_operation`] reads it. The answer holds for that moment: claim and
/// send without delay, or ask again. A host that must notice what changes while it claims asks once
/// more after the claim. A host that passes no policy gets no policy check.
pub fn check_fresh_authority<L: OperationLedger, C: Clock + ?Sized>(
    ledger: &mut L,
    call: OperationCall<'_>,
    recorded: &OperationRecord,
    clock: &C,
) -> Result<DispatchAuthority, FreshAuthorityError> {
    ledger.fresh_authority(call, recorded, &|| clock.now_unix())
}
