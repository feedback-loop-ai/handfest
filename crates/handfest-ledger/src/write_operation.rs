//! The transactions of an identified call and of a check for fresh authority of [`SqliteLedger`],
//! beside the plain writes.
//!
//! The call shares the exclusive write, the choice and the record step with the selection transaction.
//! What both add comes first: the verification of the whole ledger and the lookup of the identity.
//! The host's clock is read in one place, after both. The usage of limits over a period is counted at
//! that reading, and then the judgment is made.

use std::path::Path;

use handfest_core::ast::{Decimal, MandateId};
use handfest_core::gate::{QuotaSnapshot, RevocationSnapshot};
use handfest_core::receipt::{MandateChargeGroup, ReceiptV2, VerdictV2};
use handfest_core::select::{judge_chain, Selection, SelectionInputs};
use handfest_core::trust::GateInputs;
use handfest_core::Verdict;
use rusqlite::{params, Transaction};

use super::select::choose;
use super::{append_and_charge_under, recorded_reason, InsertedEntry, PendingWrite};
use crate::history::{entry_hash, load_tip, operation_entry_hash, IdentityRecord};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::operations::{find_recorded, position_after, require_operations};
use crate::quotas::load_quota_snapshot;
use crate::revocations::load_authenticated_revocations;
use crate::schema::{classify_layout, LedgerLayout};
use crate::window::{load_window_usage, load_window_usage_beside};
use crate::{
    Authorization, CommitOutcome, DispatchAuthority, FreshAuthorityError, LedgerError,
    LoadChainHashes, OperationCall, OperationError, OperationLedger, OperationRecord,
    RevocationAuthenticator, SqliteLedger, TransactionalOperationLedger,
};

impl<A: RevocationAuthenticator> OperationLedger for SqliteLedger<A> {
    fn authorize_operation(
        &mut self,
        call: OperationCall<'_>,
        now: &dyn Fn() -> i64,
    ) -> Result<Authorization, OperationError> {
        self.authorize_operation_atomic(
            call,
            now,
            |_| Ok(()),
            |(), _, _, _, _| Ok(None::<()>),
            |(), _| Ok(()),
        )
    }

    fn fresh_authority(
        &mut self,
        call: OperationCall<'_>,
        recorded: &OperationRecord,
        now: &dyn Fn() -> i64,
    ) -> Result<DispatchAuthority, FreshAuthorityError> {
        self.fresh_authority_atomic(call, recorded, now, |_| Ok(()))
    }
}

impl<A: RevocationAuthenticator> TransactionalOperationLedger for SqliteLedger<A> {
    fn authorize_operation_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        call: OperationCall<'_>,
        now: &dyn Fn() -> i64,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<Authorization, OperationError>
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
        let identity = IdentityRecord {
            identity_digest: call.operation.digest(),
            commitment: *call.commitment().as_bytes(),
        };
        let path = self.path().to_path_buf();
        let outcome = self.write(
            |tx, load_hashes, authenticator| {
                let pre_state = before_insert(load_hashes)?;
                let decided = verify_first(tx, &path, load_hashes, authenticator, &call)
                    .and_then(|verified| replay_or_decide(tx, &call, &identity, &verified, now));
                let recorded = match decided {
                    Ok(Decided::Replayed(record)) => {
                        return Ok((Ok(Authorization::Replayed(record)), None));
                    }
                    Ok(Decided::Recorded(recorded)) => recorded,
                    Err(OperationError::Ledger(err)) => return Err(err),
                    // Nothing was written, so the transaction ends without a change.
                    Err(refused) => return Ok((Err(refused), None)),
                };
                let (entry, ruling) = (recorded.entry, recorded.selection.ruling());
                let (verdict, receipt) = (&ruling.verdict, &ruling.receipt);
                let hash = *entry.entry_hash.as_bytes();
                let guard = before_commit(pre_state, verdict, receipt, hash, load_hashes)?;
                let pending = guard.map(|guard| PendingWrite { entry, guard });
                Ok((Ok(recorded.into_authorization(&call)), pending))
            },
            after_commit,
        );
        outcome?
    }

    fn fresh_authority_atomic<FPre>(
        &mut self,
        call: OperationCall<'_>,
        recorded: &OperationRecord,
        now: &dyn Fn() -> i64,
        before_check: FPre,
    ) -> Result<DispatchAuthority, FreshAuthorityError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        let commitment = *call.commitment().as_bytes();
        let path = self.path().to_path_buf();
        let outcome = self.write(
            |tx, load_hashes, authenticator| {
                before_check(load_hashes)?;
                let checked = verify_first(tx, &path, load_hashes, authenticator, &call)
                    .map_err(FreshAuthorityError::from)
                    .and_then(|verified| {
                        let record = current_permit(tx, &call, &commitment, &verified, recorded)?;
                        judge_again(tx, &call, record, &verified, now)
                    });
                // Nothing was written, so the transaction ends without a change.
                Ok((checked, None::<PendingWrite<()>>))
            },
            |(), _| Ok(()),
        );
        outcome?
    }
}

/// What a transaction knows once the whole ledger is verified in it.
struct Verified {
    /// The authenticated stored revocations with those of the host.
    revocations: RevocationSnapshot,
    v1_count: u64,
}

/// Requires the upgraded layout, authenticates the stored revocations and verifies the whole
/// ledger, so that a missing row of any kind is never read as a missing record.
fn verify_first<A: RevocationAuthenticator>(
    tx: &Transaction<'_>,
    path: &Path,
    load_hashes: LoadChainHashes<'_>,
    authenticator: &A,
    call: &OperationCall<'_>,
) -> Result<Verified, OperationError> {
    require_operations(classify_layout(tx)?, path)?;
    let mut revocations =
        load_authenticated_revocations(tx, LedgerLayout::V2Operations, authenticator)?;
    revocations.extend_from(call.extra_revocations);
    #[cfg(test)]
    faults::check(Step::RevocationsRead)?;
    let v1_count = load_hashes()?.v2.map_or(0, |v2| v2.v1_count);
    #[cfg(test)]
    faults::check(Step::OperationVerified)?;
    Ok(Verified {
        revocations,
        v1_count,
    })
}

enum Decided {
    Replayed(OperationRecord),
    Recorded(Recorded),
}

/// The one receipt that this transaction appended.
struct Recorded {
    selection: Selection,
    entry: InsertedEntry,
    position: u64,
}

impl Recorded {
    fn into_authorization(self, call: &OperationCall<'_>) -> Authorization {
        let reason = recorded_reason(self.selection.ruling()).map(str::to_string);
        let ruling = match self.selection {
            Selection::ActorMismatch(ruling) => {
                return Authorization::ActorMismatch {
                    reason: reason.unwrap_or_default(),
                    receipt: Box::new(ruling.receipt),
                };
            }
            Selection::Ruled(ruling) | Selection::NoMatch { ruling, .. } => ruling,
        };
        let record = OperationRecord::new(self.position, ruling.receipt, reason);
        match ruling.verdict {
            Verdict::Permit => {
                Authorization::Permitted(DispatchAuthority::new(record, call.payload))
            }
            Verdict::Deny { .. } => Authorization::Denied(record),
        }
    }
}

/// Returns the record of the identity or, where there is none, makes one.
///
/// A request of another actor than the candidates' is recorded without a lookup and binds nothing.
fn replay_or_decide(
    tx: &Transaction<'_>,
    call: &OperationCall<'_>,
    identity: &IdentityRecord,
    verified: &Verified,
    now: &dyn Fn() -> i64,
) -> Result<Decided, OperationError> {
    let actor = call.candidates.actor_key();
    if call.request.actor_key != *actor {
        return decide(tx, call, None, verified, now).map(Decided::Recorded);
    }
    let found = find_recorded(tx, verified.v1_count, actor, call.operation)?;
    #[cfg(test)]
    faults::check(Step::OperationLookedUp)?;
    match found {
        Some((commitment, _)) if commitment != identity.commitment => Err(OperationError::Conflict),
        Some((_, record)) => Ok(Decided::Replayed(record)),
        None => decide(tx, call, Some(identity), verified, now).map(Decided::Recorded),
    }
}

/// Chooses at the one reading of the host's clock and appends the result, with `identity` where the
/// request comes from the candidates' actor.
fn decide(
    tx: &Transaction<'_>,
    call: &OperationCall<'_>,
    identity: Option<&IdentityRecord>,
    verified: &Verified,
    now: &dyn Fn() -> i64,
) -> Result<Recorded, OperationError> {
    let set = call.candidates;
    let tip = load_tip(tx)?;
    let mut usage = QuotaSnapshot::new();
    if identity.is_some() {
        let ids = set.candidates().iter().flat_map(|one| one.chain_ids());
        usage = load_quota_snapshot(tx, &ids.copied().collect::<Vec<MandateId>>())?;
    }
    let now = now();
    if identity.is_some() {
        let chains = set.candidates().iter().map(|one| one.chain());
        load_window_usage(tx, chains, now, &mut usage)?;
    }
    let inputs = SelectionInputs {
        request: call.request,
        facts: call.facts,
        usage: &usage,
        revocations: &verified.revocations,
        now,
        prev_receipt_hash: tip.receipt_hash,
        trust: call.trust,
    };
    let selection = choose(set, inputs)?;

    let ruling = selection.ruling();
    let (receipt_hash, reason) = (ruling.receipt.receipt_hash(), recorded_reason(ruling));
    let hash = match identity {
        None => entry_hash(tip.entry_hash, receipt_hash, reason),
        Some(identity) => operation_entry_hash(tip.entry_hash, receipt_hash, reason, identity),
    };
    let entry = append_and_charge_under(tx, &ruling.receipt, reason, hash, &usage)?;
    if let Some(identity) = identity {
        insert_identity(tx, call, identity, entry)?;
    }
    Ok(Recorded {
        selection,
        entry,
        position: position_after(verified.v1_count, entry.seq),
    })
}

fn insert_identity(
    tx: &Transaction<'_>,
    call: &OperationCall<'_>,
    identity: &IdentityRecord,
    entry: InsertedEntry,
) -> Result<(), LedgerError> {
    tx.execute(
        "INSERT INTO operations (entry_seq, actor_key, identity_digest, commitment)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            entry.seq,
            call.candidates.actor_key().to_string(),
            identity.identity_digest,
            identity.commitment
        ],
    )?;
    #[cfg(test)]
    faults::check(Step::OperationInserted)?;
    Ok(())
}

/// The recorded permit of the operation, if it is the one that the host holds.
fn current_permit(
    tx: &Transaction<'_>,
    call: &OperationCall<'_>,
    commitment: &[u8; 32],
    verified: &Verified,
    held: &OperationRecord,
) -> Result<OperationRecord, FreshAuthorityError> {
    let actor = call.candidates.actor_key();
    if call.request.actor_key != *actor {
        return Err(FreshAuthorityError::ActorMismatch);
    }
    let found = find_recorded(tx, verified.v1_count, actor, call.operation)?;
    #[cfg(test)]
    faults::check(Step::OperationLookedUp)?;
    let (stored, record) = found.ok_or(FreshAuthorityError::NoRecord)?;
    if stored != *commitment {
        return Err(OperationError::Conflict.into());
    }
    if !record.is_permit() {
        return Err(FreshAuthorityError::RecordedDenial);
    }
    if record.receipt().receipt_hash() != held.receipt().receipt_hash() {
        return Err(FreshAuthorityError::OtherRecord);
    }
    Ok(record)
}

/// Judges the recorded chain at the one reading of the host's clock. The receipt that the judgment
/// builds is dropped.
fn judge_again(
    tx: &Transaction<'_>,
    call: &OperationCall<'_>,
    record: OperationRecord,
    verified: &Verified,
    now: &dyn Fn() -> i64,
) -> Result<DispatchAuthority, FreshAuthorityError> {
    let receipt = record.receipt();
    let candidates = call.candidates.candidates();
    let candidate = candidates
        .iter()
        .find(|one| one.chain_ids() == receipt.chain_ids())
        .ok_or_else(|| {
            LedgerError::Integrity("a recorded permit names no chain of its commitment".to_string())
        })?;
    let mut usage = load_quota_snapshot(tx, candidate.chain_ids())?;
    let now = now();
    let judged = Some(receipt.receipt_hash());
    load_window_usage_beside(tx, [candidate.chain()], now, &mut usage, judged)?;
    remove_charges(&mut usage, receipt.charges())?;
    let inputs = GateInputs {
        chain: candidate.chain(),
        request: call.request,
        facts: call.facts,
        usage: &usage,
        revocations: &verified.revocations,
        now,
        prev_receipt_hash: None,
    };
    let ruling = judge_chain(call.trust, inputs);
    match ruling.receipt.verdict() {
        VerdictV2::Permit => Ok(DispatchAuthority::new(record, call.payload)),
        VerdictV2::Deny(code) => Err(FreshAuthorityError::Refused {
            code,
            reason: recorded_reason(&ruling).unwrap_or_default().to_string(),
            denial: ruling.denial,
        }),
    }
}

/// Takes what the operation itself was charged out of the counters of `usage`, so that a limit which
/// it reached does not refuse it. Its share of a limit over a period was never counted.
fn remove_charges(
    usage: &mut QuotaSnapshot,
    charges: &[MandateChargeGroup],
) -> Result<(), LedgerError> {
    let below = |id: &MandateId| {
        LedgerError::QuotaAccounting(format!("the counters of {id} are below a recorded charge"))
    };
    for group in charges {
        let id = group.mandate_id();
        let calls = usage.calls_for(&id).checked_sub(group.calls());
        usage.set_calls(id, calls.ok_or_else(|| below(&id))?);
        for charge in group.sums() {
            let (unit, field, amount) = (charge.unit(), charge.field(), charge.amount());
            let negated = Decimal::new(-amount.mantissa(), amount.scale());
            let rest = negated
                .ok()
                .and_then(|negated| usage.sum_for(&id, unit, field).checked_add(&negated))
                .ok_or_else(|| {
                    LedgerError::QuotaAccounting(format!(
                        "the {unit} sum({field}) counter of {id} has no exact value without a recorded charge"
                    ))
                })?;
            if rest.is_negative() {
                return Err(below(&id));
            }
            usage.set_sum(id, unit, field, rest);
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
#[path = "write_operation_tests.rs"]
mod tests;
