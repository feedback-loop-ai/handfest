//! The transaction of an identified call of [`SqliteLedger`], beside the plain writes.
//!
//! It shares the exclusive write, the choice and the record step with the selection transaction.
//! What it adds comes first: the verification of the whole ledger and the lookup of the identity.
//! The host's clock is read in one place, after both and just before the judgment.

use std::path::Path;

use handfest_core::ast::MandateId;
use handfest_core::gate::{QuotaSnapshot, RevocationSnapshot};
use handfest_core::receipt::ReceiptV2;
use handfest_core::select::{Selection, SelectionInputs};
use handfest_core::Verdict;
use rusqlite::{params, Transaction};

use super::select::choose;
use super::{record_ruling_under, recorded_reason, InsertedEntry, PendingWrite};
use crate::history::{entry_hash, load_tip, operation_entry_hash, IdentityRecord};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::operations::{find_recorded, position_after, require_operations};
use crate::quotas::load_quota_snapshot;
use crate::revocations::load_authenticated_revocations;
use crate::schema::{classify_layout, LedgerLayout};
use crate::{
    Authorization, CommitOutcome, DispatchAuthority, LedgerError, LoadChainHashes, OperationCall,
    OperationError, OperationLedger, OperationRecord, RevocationAuthenticator, SqliteLedger,
    TransactionalOperationLedger,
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
    let usage = match identity {
        None => QuotaSnapshot::new(),
        Some(_) => {
            let ids = set.candidates().iter().flat_map(|one| one.chain_ids());
            load_quota_snapshot(tx, &ids.copied().collect::<Vec<MandateId>>())?
        }
    };
    let inputs = SelectionInputs {
        request: call.request,
        facts: call.facts,
        usage: &usage,
        revocations: &verified.revocations,
        now: now(),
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
    let entry = record_ruling_under(tx, ruling, &usage, hash)?;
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
