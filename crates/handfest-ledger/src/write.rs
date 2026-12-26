//! The decision and revocation write transactions of [`SqliteLedger`].

use std::fmt;
use std::path::Path;

use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{
    build_denial_receipt_v2, check_receipt_timestamp, ActionRequest, QuotaSnapshot,
    VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::RevocationId;
use handfest_core::select::judge_chain;
use handfest_core::trust::{GateInputs, TrustBinding, TrustRuling};
use handfest_core::Verdict;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use crate::audit::{reconcile_in_tx, LedgerSource};
use crate::history::{entry_hash, load_tip};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::quotas::{apply_quota_updates, compute_quota_updates, load_quota_snapshot};
use crate::revocations::{
    load_authenticated_records, load_authenticated_revocations, record_revocation_tx,
};
use crate::schema::{verify_schema_integrity, LedgerLayout};
use crate::window::load_window_usage;
use crate::{
    resolve_pre_gate_denial_reason, AtomicDenialWithRevocations, AtomicEvalRequest, CommitOutcome,
    DecisionReads, LedgerChainHashes, LedgerError, LoadChainHashes, RevocationAuthenticator,
    SqliteLedger,
};

#[path = "write_operation.rs"]
mod operation;
#[path = "write_resource.rs"]
mod resource;
#[path = "write_select.rs"]
mod select;

/// The row that a write inserted, by which a failed commit is looked up again.
#[derive(Clone, Copy)]
pub(crate) struct InsertedEntry {
    table: &'static str,
    seq: i64,
    entry_hash: MandateId,
}

/// An inserted entry with what the caller must settle once its commit is known.
struct PendingWrite<G> {
    entry: InsertedEntry,
    guard: G,
}

/// Enforcing writes. Each authenticates every stored revocation on the rows its own transaction
/// read, before it rules, and refuses with [`LedgerError::RevocationAuthentication`] if one fails.
impl<A: RevocationAuthenticator> SqliteLedger<A> {
    /// Executes [`Self::evaluate_and_record_with_revocations`] inside a `BEGIN EXCLUSIVE`
    /// transaction with the hooks of [`crate::TransactionalLedger::evaluate_and_record_atomic`].
    ///
    /// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
    pub fn evaluate_and_record_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<(Verdict, ReceiptV2), LedgerError>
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
        self.evaluate_in_transaction(eval, None, before_insert, before_commit, after_commit)
            .map(|(ruling, _)| (ruling.verdict, ruling.receipt))
    }

    /// The one transaction of the `evaluate_and_record` calls: authenticates every stored
    /// revocation, rules on `eval`, under `binding` when there is one, records the receipt with its
    /// reason and applies the receipt's own charges. A selection, an identified call and a resource
    /// gate have their own. What it read is returned with the ruling.
    pub(crate) fn evaluate_in_transaction<P, G, FPre, FPost, FAfter>(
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
        self.write(
            |tx, load_hashes, authenticator| {
                let pre_state = before_insert(load_hashes)?;
                let tip = load_tip(tx)?;
                let chain_ids: Vec<MandateId> = eval.chain.iter().map(mandate_id).collect();
                let mut usage = load_quota_snapshot(tx, &chain_ids)?;
                load_window_usage(tx, [eval.chain], eval.now, &mut usage)?;
                let (mut revocations, stored) =
                    load_authenticated_records(tx, LedgerLayout::V2, authenticator)?;
                revocations.extend_from(eval.extra_revocations);
                #[cfg(test)]
                faults::check(Step::RevocationsRead)?;

                let inputs = GateInputs {
                    chain: eval.chain,
                    request: eval.request,
                    facts: eval.facts,
                    usage: &usage,
                    revocations: &revocations,
                    now: eval.now,
                    prev_receipt_hash: tip.receipt_hash,
                };
                let ruling = judge_chain(binding, inputs);
                let entry = record_ruling(tx, &ruling, &usage, tip.entry_hash)?;

                let (verdict, receipt) = (&ruling.verdict, &ruling.receipt);
                let hash = *entry.entry_hash.as_bytes();
                let guard = before_commit(pre_state, verdict, receipt, hash, load_hashes)?;
                let pending = guard.map(|guard| PendingWrite { entry, guard });
                let reads = DecisionReads {
                    usage,
                    revocations: stored,
                    previous_receipt_hash: tip.receipt_hash,
                };
                Ok(((ruling, reads), pending))
            },
            after_commit,
        )
    }

    /// Executes [`Self::record_denial_with_revocations`] inside a `BEGIN EXCLUSIVE` transaction
    /// and invokes `before_insert` prior to inserting the denial receipt.
    pub fn record_denial_with_revocations_atomic<FPre>(
        &mut self,
        denial: AtomicDenialWithRevocations<'_>,
        before_insert: FPre,
    ) -> Result<(String, ReceiptV2), LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        self.write_unanchored(|tx, load_hashes, authenticator| {
            before_insert(load_hashes)?;
            let mut revocations =
                load_authenticated_revocations(tx, LedgerLayout::V2, authenticator)?;
            revocations.extend_from(denial.extra_revocations);
            let reason = resolve_pre_gate_denial_reason(
                denial.chain,
                denial.actor_key,
                &revocations,
                denial.now,
                denial.fallback_reason,
            );
            let request = bind_actor(denial.request, denial.actor_key);
            let chain_ids = denial.chain.iter().map(mandate_id).collect();
            let receipt = append_denial(tx, chain_ids, &request, denial.now, &reason)?;
            Ok((reason, receipt))
        })
    }
}

impl<A> SqliteLedger<A> {
    /// Executes [`Self::record_revocation`] inside a `BEGIN EXCLUSIVE` transaction with the hooks
    /// of [`crate::TransactionalLedger::record_revocation_atomic`].
    pub fn record_revocation_atomic<P, G, FPre, FPost, FAfter>(
        &mut self,
        revocation: &VerifiedRevocation,
        signature_hex: &str,
        before_insert: FPre,
        before_commit: FPost,
        after_commit: FAfter,
    ) -> Result<RevocationId, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<P, LedgerError>,
        FPost: FnOnce(P, Option<[u8; 32]>, LoadChainHashes<'_>) -> Result<Option<G>, LedgerError>,
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>,
    {
        self.write(
            |tx, load_hashes, _| {
                let pre_state = before_insert(load_hashes)?;
                let (revocation_id, inserted) =
                    record_revocation_tx(tx, revocation, signature_hex)?;
                #[cfg(test)]
                faults::check(Step::EntryInserted)?;
                let entry = inserted.map(|hash| InsertedEntry {
                    table: LedgerLayout::V2.revocation_table(),
                    seq: tx.last_insert_rowid(),
                    entry_hash: MandateId(hash),
                });
                let guard = before_commit(pre_state, inserted, load_hashes)?;
                let pending = entry
                    .zip(guard)
                    .map(|(entry, guard)| PendingWrite { entry, guard });
                Ok((revocation_id, pending))
            },
            after_commit,
        )
    }

    /// Executes [`Self::record_denial`] inside a `BEGIN EXCLUSIVE` transaction and invokes
    /// `before_insert` prior to inserting the denial receipt.
    pub fn record_denial_atomic<FPre>(
        &mut self,
        chain_ids: Vec<MandateId>,
        request: &ActionRequest,
        now: i64,
        reason: String,
        before_insert: FPre,
    ) -> Result<ReceiptV2, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>,
    {
        self.write_unanchored(|tx, load_hashes, _| {
            before_insert(load_hashes)?;
            append_denial(tx, chain_ids, request, now, &reason)
        })
    }

    fn write_unanchored<T>(
        &mut self,
        body: impl FnOnce(&Transaction<'_>, LoadChainHashes<'_>, &A) -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        self.write(
            |tx, load_hashes, authenticator| {
                Ok((
                    body(tx, load_hashes, authenticator)?,
                    None::<PendingWrite<()>>,
                ))
            },
            |(), _| Ok(()),
        )
    }

    /// Runs `body` in one exclusive transaction of a ledger that a current writer may write and
    /// commits it.
    ///
    /// Without a pending write the commit is a plain one. With one the write lock outlasts the
    /// commit, so that `after_commit` settles the pending write before anyone reads the result.
    fn write<T, G>(
        &mut self,
        body: impl FnOnce(
            &Transaction<'_>,
            LoadChainHashes<'_>,
            &A,
        ) -> Result<(T, Option<PendingWrite<G>>), LedgerError>,
        after_commit: impl FnOnce(G, CommitOutcome) -> Result<(), LedgerError>,
    ) -> Result<T, LedgerError> {
        let (conn, path, authenticator, registration) = self.write_parts()?;
        #[cfg(test)]
        faults::check(Step::Begin)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        registration.close_retired();
        verify_schema_integrity(&tx)?.require_writable(path)?;
        // Declared after `tx`: an early return settles the guard before the lock is released.
        let (output, pending) = body(&tx, &|| load_chain_hashes(&tx, path), authenticator)?;
        let Some(PendingWrite { entry, guard }) = pending else {
            commit(&tx)?;
            return Ok(output);
        };

        tx.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
        let committed = commit(&tx);
        drop(tx);
        if let Err(original) = committed {
            return Err(self.settle_failed_commit(entry, guard, after_commit, original));
        }
        let published = after_commit(guard, CommitOutcome::Committed);
        self.release_write_lock();
        published.map(|()| output)
    }

    /// Learns from a new reading whether the commit that failed with `original` persisted, and
    /// lets `after_commit` act on it while that reading's lock is held.
    fn settle_failed_commit<G>(
        &mut self,
        entry: InsertedEntry,
        guard: G,
        after_commit: impl FnOnce(G, CommitOutcome) -> Result<(), LedgerError>,
        original: LedgerError,
    ) -> LedgerError {
        let mut second;
        let reader = if self.is_file_backed() {
            self.close();
            second = self.reopen_after_failed_commit().ok();
            second
                .as_mut()
                .and_then(|ledger| ledger.connection_mut().ok())
        } else {
            self.connection_mut().ok()
        };
        let tx = reader.and_then(|(conn, _)| {
            conn.transaction_with_behavior(TransactionBehavior::Exclusive)
                .ok()
        });
        let outcome = match tx.as_ref().map(|tx| holds_entry(tx, entry)) {
            Some(Ok(true)) => CommitOutcome::Persisted,
            Some(Ok(false)) => CommitOutcome::Absent,
            Some(Err(_)) | None => CommitOutcome::Unknown,
        };
        match (outcome, after_commit(guard, outcome)) {
            (CommitOutcome::Persisted | CommitOutcome::Unknown, Err(unpublished)) => unpublished,
            (_, Ok(()) | Err(_)) => original,
        }
    }
}

/// Appends the receipt of `ruling` with its reason and applies that receipt's own charges to the
/// `usage` it was decided on.
fn record_ruling(
    tx: &Transaction<'_>,
    ruling: &TrustRuling,
    usage: &QuotaSnapshot,
    previous_entry: MandateId,
) -> Result<InsertedEntry, LedgerError> {
    append_and_charge(
        tx,
        &ruling.receipt,
        recorded_reason(ruling),
        previous_entry,
        usage,
    )
}

/// The reason that the ledger keeps beside the receipt of `ruling`.
fn recorded_reason(ruling: &TrustRuling) -> Option<&str> {
    match &ruling.verdict {
        Verdict::Permit => None,
        Verdict::Deny { reason } => Some(reason),
    }
}

fn commit(tx: &Transaction<'_>) -> Result<(), LedgerError> {
    #[cfg(test)]
    faults::check(Step::Commit)?;
    tx.execute_batch("COMMIT")?;
    #[cfg(test)]
    faults::check(Step::CommitReport)?;
    Ok(())
}

fn holds_entry(tx: &Transaction<'_>, entry: InsertedEntry) -> Result<bool, LedgerError> {
    #[cfg(test)]
    faults::check(Step::ReadBack)?;
    let stored: Option<String> = tx
        .query_row(
            &format!("SELECT entry_hash FROM {} WHERE seq = ?1", entry.table),
            [entry.seq],
            |row| row.get(0),
        )
        .optional()?;
    Ok(stored == Some(entry.entry_hash.to_string()))
}

fn load_chain_hashes(tx: &Transaction<'_>, path: &Path) -> Result<LedgerChainHashes, LedgerError> {
    reconcile_in_tx(LedgerSource { conn: tx, path }).map(|audited| audited.chain_hashes)
}

fn mandate_id(vm: &VerifiedMandate) -> MandateId {
    vm.ast.mandate_id()
}

fn bind_actor(request: &ActionRequest, actor_key: &KeyId) -> ActionRequest {
    ActionRequest {
        actor_key: actor_key.clone(),
        ..request.clone()
    }
}

fn append_denial(
    tx: &Transaction<'_>,
    chain_ids: Vec<MandateId>,
    request: &ActionRequest,
    now: i64,
    reason: &str,
) -> Result<ReceiptV2, LedgerError> {
    let tip = load_tip(tx)?;
    check_receipt_timestamp(now).map_err(|err| invalid_receipt(&err))?;
    let receipt = build_denial_receipt_v2(chain_ids, request, now, tip.receipt_hash)
        .map_err(|err| invalid_receipt(&err))?;
    append_decision(tx, &receipt, Some(reason), tip.entry_hash)?;
    Ok(receipt)
}

/// A denial that no receipt can carry, because of its time.
fn invalid_receipt(err: &dyn fmt::Display) -> LedgerError {
    LedgerError::Integrity(format!("invalid denial receipt: {err}"))
}

/// Appends a decision with its reason after `previous_entry` and applies exactly the charges of its receipt
/// to the `usage` it was judged on.
fn append_and_charge(
    tx: &Transaction<'_>,
    receipt: &ReceiptV2,
    detail: Option<&str>,
    previous_entry: MandateId,
    usage: &QuotaSnapshot,
) -> Result<InsertedEntry, LedgerError> {
    let entry_hash = entry_hash(previous_entry, receipt.receipt_hash(), detail);
    append_and_charge_under(tx, receipt, detail, entry_hash, usage)
}

/// [`append_and_charge`] under an entry hash that the caller computed.
fn append_and_charge_under(
    tx: &Transaction<'_>,
    receipt: &ReceiptV2,
    detail: Option<&str>,
    entry_hash: MandateId,
    usage: &QuotaSnapshot,
) -> Result<InsertedEntry, LedgerError> {
    let updates = compute_quota_updates(receipt.charges(), usage)?;
    let entry = insert_entry(tx, receipt, detail, entry_hash)?;
    #[cfg(test)]
    faults::check(Step::EntryInserted)?;
    apply_quota_updates(tx, &updates)?;
    #[cfg(test)]
    faults::check(Step::CountersApplied)?;
    Ok(entry)
}

/// Appends a frame with the reason of its own evaluation, linked to the entry before it.
pub(crate) fn append_decision(
    tx: &Transaction<'_>,
    receipt: &ReceiptV2,
    detail: Option<&str>,
    previous_entry: MandateId,
) -> Result<InsertedEntry, LedgerError> {
    let entry_hash = entry_hash(previous_entry, receipt.receipt_hash(), detail);
    insert_entry(tx, receipt, detail, entry_hash)
}

fn insert_entry(
    tx: &Transaction<'_>,
    receipt: &ReceiptV2,
    detail: Option<&str>,
    entry_hash: MandateId,
) -> Result<InsertedEntry, LedgerError> {
    tx.execute(
        "INSERT INTO receipts_v2 (frame, detail, entry_hash) VALUES (?1, ?2, ?3)",
        params![receipt.encode(), detail, entry_hash.to_string()],
    )?;
    Ok(InsertedEntry {
        table: "receipts_v2",
        seq: tx.last_insert_rowid(),
        entry_hash,
    })
}

#[cfg(all(test, unix))]
#[path = "write_tests.rs"]
mod tests;
