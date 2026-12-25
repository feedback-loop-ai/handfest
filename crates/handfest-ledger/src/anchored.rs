//! [`AnchoredLedger<L, W>`] decorator transparently anchoring [`ReceiptLedger`] tips to a
//! [`CheckpointWitness`] and persisting proofs in a dedicated append-only checkpoint store.

use std::cell::Cell;
use std::path::PathBuf;

use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{
    ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::RevocationId;
use handfest_core::Verdict;

use crate::checkpoint_store::{
    build_checkpoint_from_hashes, ensure_monotonic_checkpoint, load_checkpoints_from_file_status,
    validate_stored_checkpoint_chain, verify_checkpoint_matches_chain, SidecarLoad,
};
use crate::log_files::check_names;
use crate::retained::{check_retained_copies, first_covers_revocation};
use crate::staged::{staged_file_exists, AnchoredWrite, StagedRecord, UnpublishedState};
use crate::witness::{
    validate_witness_kind, validate_witness_proof, CheckpointWitness, StoredCheckpoint,
    WitnessPolicy,
};
use crate::witness_audit::{
    require_log_path, resolve_loaded_sidecar_for_policy, verify_policy_tail_coverage,
    verify_records_against_chain, LogReading,
};
use crate::{
    AtomicDenialWithRevocations, AtomicEvalRequest, CommitOutcome, LedgerChainHashes, LedgerError,
    LoadChainHashes, ReadSnapshotLedger, ReceiptLedger, StoredRevocation, TrackRecord,
    TransactionalLedger,
};

#[path = "anchored_operation.rs"]
mod operation;
#[path = "anchored_reads.rs"]
mod reads;
#[path = "anchored_resource.rs"]
mod resource;
#[path = "anchored_select.rs"]
mod select;
#[path = "anchored_trust.rs"]
mod trust;

#[derive(Debug)]
enum CheckpointStorage {
    InMemory(Vec<StoredCheckpoint>),
    AppendOnlyFile(PathBuf),
}

enum StagedCheckpointWrite {
    InMemory(StoredCheckpoint),
    File(StagedRecord),
}

struct PreWriteState {
    existing: Vec<StoredCheckpoint>,
    pre_hashes: LedgerChainHashes,
}

/// The parts of an [`AnchoredLedger`] that its write hooks use.
struct Anchor<'a, W> {
    witness: &'a W,
    policy: WitnessPolicy,
    storage: &'a CheckpointStorage,
    /// An in-memory record that its write keeps, until the storage can be changed again.
    kept: Cell<Option<StoredCheckpoint>>,
}

/// Transparent [`ReceiptLedger`] decorator that optionally anchors ledger tip digests via a
/// [`CheckpointWitness`] without modifying the inner ledger's `receipts`, `quota_calls`,
/// `quota_sums`, identity rows, or `revocations` hash chains.
///
/// When configured with [`WitnessPolicy::Disabled`] (the default), zero witness calls and zero
/// checkpoint sidecar I/O occur.
#[derive(Debug)]
pub struct AnchoredLedger<L: TransactionalLedger, W: CheckpointWitness> {
    inner: L,
    witness: W,
    policy: WitnessPolicy,
    storage: CheckpointStorage,
}

impl<L: TransactionalLedger, W: CheckpointWitness> AnchoredLedger<L, W> {
    /// Wraps `inner` with an in-memory append-only checkpoint store.
    ///
    /// Fails closed if `policy` or (when enabled) `witness.witness_kind()` is invalid.
    pub fn new(inner: L, witness: W, policy: WitnessPolicy) -> Result<Self, LedgerError> {
        policy.validate()?;
        if policy != WitnessPolicy::Disabled {
            validate_witness_kind(witness.witness_kind())?;
        }
        Ok(Self {
            inner,
            witness,
            policy,
            storage: CheckpointStorage::InMemory(Vec::new()),
        })
    }

    /// Wraps `inner` with a dedicated append-only JSONL sidecar checkpoint file at
    /// `sidecar_path` (typically derived via [`crate::canonical_checkpoint_sidecar_path`]).
    ///
    /// Fails closed if `policy`, (when enabled) `witness.witness_kind()`, or `sidecar_path` is
    /// invalid.
    pub fn with_checkpoint_file(
        inner: L,
        witness: W,
        policy: WitnessPolicy,
        sidecar_path: impl Into<PathBuf>,
    ) -> Result<Self, LedgerError> {
        policy.validate()?;
        if policy != WitnessPolicy::Disabled {
            validate_witness_kind(witness.witness_kind())?;
        }
        let sidecar_path = sidecar_path.into();
        require_log_path(&sidecar_path)?;
        Ok(Self {
            inner,
            witness,
            policy,
            storage: CheckpointStorage::AppendOnlyFile(sidecar_path),
        })
    }

    /// Returns the active [`WitnessPolicy`].
    #[must_use]
    pub const fn policy(&self) -> WitnessPolicy {
        self.policy
    }

    /// Returns the number of currently persisted checkpoint records after validating their
    /// append-only hash chain and policy-required presence/tail coverage inside the ledger's
    /// `SHARED` read lock. A faulty retained copy refuses first. Staged files are not looked at.
    pub fn checkpoint_count(&self) -> Result<usize, LedgerError> {
        let (chain_hashes, loaded) = self.inner.with_read_snapshot(|hashes| {
            if let CheckpointStorage::AppendOnlyFile(log) = &self.storage {
                check_retained_copies(log)?;
            }
            let loaded = load_checkpoints_from_storage_status(&self.storage)?;
            Ok((hashes.clone(), loaded))
        })?;
        let records = resolve_loaded_sidecar_for_policy(self.policy, loaded, &chain_hashes)?;
        if let Some(last) = records.last() {
            verify_policy_tail_coverage(self.policy, last, &chain_hashes)?;
        }
        Ok(records.len())
    }

    /// Verifies the inner ledger's full hash chains and every persisted [`WitnessProof`](crate::WitnessProof) against
    /// the local receipt and revocation tips and `self.witness`.
    ///
    /// Reads the checkpoint sidecar while holding SQLite's `SHARED` read lock so concurrent
    /// `BEGIN EXCLUSIVE` writers never expose a half-written or out-of-sync pair. A faulty retained
    /// copy refuses ahead of every log error, and an unpublished checkpoint where nothing else fails.
    pub fn verify_witness_checkpoints(&self) -> Result<usize, LedgerError> {
        let (chain_hashes, (loaded, nothing_staged)) = self.inner.with_read_snapshot(|hashes| {
            let checks = match &self.storage {
                CheckpointStorage::InMemory(_) => {
                    (load_checkpoints_from_storage_status(&self.storage), Ok(()))
                }
                CheckpointStorage::AppendOnlyFile(log) => {
                    LogReading::take(log, hashes).into_checks(log)
                }
            };
            Ok((hashes.clone(), checks))
        })?;
        let verified = self.verify_loaded_checkpoints(loaded?, &chain_hashes)?;
        nothing_staged?;
        Ok(verified)
    }

    fn verify_loaded_checkpoints(
        &self,
        loaded: SidecarLoad,
        chain_hashes: &LedgerChainHashes,
    ) -> Result<usize, LedgerError> {
        let records = resolve_loaded_sidecar_for_policy(self.policy, loaded, chain_hashes)?;
        if records.is_empty() {
            return Ok(0);
        }

        let verified = verify_records_against_chain(&records, chain_hashes, |cp, proof| {
            validate_witness_proof(cp, proof, self.witness.witness_kind())?;
            self.witness.verify(cp, proof)?;
            Ok(())
        })?;

        if let Some(last) = records.last() {
            verify_policy_tail_coverage(self.policy, last, chain_hashes)?;
        }

        Ok(verified)
    }

    /// Lends the hooks of a write what they need, apart from the ledger that runs them.
    fn split(&mut self) -> (&mut L, Anchor<'_, W>) {
        let anchor = Anchor {
            witness: &self.witness,
            policy: self.policy,
            storage: &self.storage,
            kept: Cell::new(None),
        };
        (&mut self.inner, anchor)
    }

    /// Adds a record that a write kept to the in-memory storage.
    fn keep(&mut self, kept: Option<StoredCheckpoint>) {
        if let CheckpointStorage::InMemory(records) = &mut self.storage {
            records.extend(kept);
        }
    }
}

impl<L: TransactionalLedger, W: CheckpointWitness> ReceiptLedger for AnchoredLedger<L, W> {
    fn evaluate_and_record_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        request: &ActionRequest,
        facts: &VerifiedFacts,
        extra_revocations: &RevocationSnapshot,
        now: i64,
    ) -> Result<(Verdict, ReceiptV2), LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.evaluate_and_record_with_revocations(
                chain,
                request,
                facts,
                extra_revocations,
                now,
            );
        }

        let (inner, anchor) = self.split();
        let result = inner.evaluate_and_record_atomic(
            AtomicEvalRequest {
                chain,
                request,
                facts,
                extra_revocations,
                now,
            },
            |load_hashes| anchor.check_before_write(load_hashes),
            |pre_state, verdict, receipt, entry_hash, _| {
                anchor.anchor_decision(pre_state, verdict, receipt, entry_hash)
            },
            |staged, outcome| anchor.settle(staged, outcome),
        );
        let kept = anchor.kept.take();
        self.keep(kept);
        result
    }

    fn record_revocation(
        &mut self,
        revocation: &VerifiedRevocation,
        signature_hex: &str,
    ) -> Result<RevocationId, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.record_revocation(revocation, signature_hex);
        }

        let should_anchor = matches!(
            self.policy,
            WitnessPolicy::SyncStrict
                | WitnessPolicy::BatchEvery {
                    sync_revocations: true,
                    ..
                }
        );

        let (inner, anchor) = self.split();
        let result = inner.record_revocation_atomic(
            revocation,
            signature_hex,
            |load_hashes| anchor.check_before_write(load_hashes),
            |mut pre_state, inserted_entry_hash, _| {
                let Some(entry_hash) = inserted_entry_hash else {
                    return Ok(None);
                };
                if !should_anchor {
                    return Ok(None);
                }
                pre_state.pre_hashes.revocation_hashes.push(entry_hash);
                let timestamp = revocation.ast.effective_at();
                anchor
                    .stage(&pre_state, timestamp, AnchoredWrite::Revocation)
                    .map(Some)
            },
            |staged, outcome| anchor.settle(staged, outcome),
        );
        let kept = anchor.kept.take();
        self.keep(kept);
        result
    }

    fn load_revocations(&self) -> Result<RevocationSnapshot, LedgerError> {
        self.inner.load_revocations()
    }

    fn list_stored_revocations(&self) -> Result<Vec<StoredRevocation>, LedgerError> {
        self.inner.list_stored_revocations()
    }

    fn record_denial(
        &mut self,
        chain_ids: Vec<MandateId>,
        request: &ActionRequest,
        now: i64,
        reason: String,
    ) -> Result<ReceiptV2, LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.record_denial(chain_ids, request, now, reason);
        }
        let (inner, anchor) = self.split();
        inner.record_denial_atomic(chain_ids, request, now, reason, |load_hashes| {
            anchor.check_before_write(load_hashes).map(|_| ())
        })
    }

    fn record_denial_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        actor_key: &KeyId,
        request: &ActionRequest,
        extra_revocations: &RevocationSnapshot,
        now: i64,
        fallback_reason: String,
    ) -> Result<(String, ReceiptV2), LedgerError> {
        if self.policy == WitnessPolicy::Disabled {
            return self.inner.record_denial_with_revocations(
                chain,
                actor_key,
                request,
                extra_revocations,
                now,
                fallback_reason,
            );
        }
        let (inner, anchor) = self.split();
        inner.record_denial_with_revocations_atomic(
            AtomicDenialWithRevocations {
                chain,
                actor_key,
                request,
                extra_revocations,
                now,
                fallback_reason,
            },
            |load_hashes| anchor.check_before_write(load_hashes).map(|_| ()),
        )
    }

    fn track_record(&self, actor_key: &KeyId) -> Result<TrackRecord, LedgerError> {
        self.inner.track_record(actor_key)
    }

    fn audit_snapshot(
        &self,
        actor_key: Option<&KeyId>,
    ) -> Result<(usize, Option<TrackRecord>), LedgerError> {
        self.inner.audit_snapshot(actor_key)
    }

    fn verified_chain_hashes(&self) -> Result<LedgerChainHashes, LedgerError> {
        self.inner.verified_chain_hashes()
    }
}

impl<L: TransactionalLedger, W: CheckpointWitness> ReadSnapshotLedger for AnchoredLedger<L, W> {
    fn with_read_snapshot<T, F>(&self, with_hashes: F) -> Result<T, LedgerError>
    where
        F: FnOnce(&LedgerChainHashes) -> Result<T, LedgerError>,
    {
        self.inner.with_read_snapshot(with_hashes)
    }
}

impl<W: CheckpointWitness> Anchor<'_, W> {
    /// Refuses a witnessed write that anchors nothing as well as one that does, and likewise a
    /// replay of an identified call and a check for fresh authority: first for a faulty
    /// retained copy, then for an unpublished checkpoint, then for the log itself.
    fn check_before_write(
        &self,
        load_hashes: LoadChainHashes<'_>,
    ) -> Result<PreWriteState, LedgerError> {
        if let CheckpointStorage::AppendOnlyFile(log) = self.storage {
            check_retained_copies(log)?;
            if staged_file_exists(log)? {
                return Err(LedgerError::RepairRequired { log: log.clone() });
            }
        }
        let loaded = load_checkpoints_from_storage_status(self.storage)?;
        let pre_hashes = load_hashes()?;
        let existing = resolve_loaded_sidecar_for_policy(self.policy, loaded, &pre_hashes)?;
        for record in &existing {
            verify_checkpoint_matches_chain(record.seq, &record.checkpoint, &pre_hashes)?;
        }
        if let Some(last) = existing.last() {
            verify_policy_tail_coverage(self.policy, last, &pre_hashes)?;
        }
        Ok(PreWriteState {
            existing,
            pre_hashes,
        })
    }

    /// The step before the commit of every witnessed decision: only a permit can be anchored.
    fn anchor_decision(
        &self,
        pre_state: PreWriteState,
        verdict: &Verdict,
        receipt: &ReceiptV2,
        entry_hash: [u8; 32],
    ) -> Result<Option<StagedCheckpointWrite>, LedgerError> {
        match verdict {
            Verdict::Deny { .. } => Ok(None),
            Verdict::Permit => self.anchor_permit(pre_state, receipt, entry_hash),
        }
    }

    fn anchor_permit(
        &self,
        mut pre_state: PreWriteState,
        receipt: &ReceiptV2,
        entry_hash: [u8; 32],
    ) -> Result<Option<StagedCheckpointWrite>, LedgerError> {
        let hashes = &mut pre_state.pre_hashes;
        hashes
            .receipt_hashes
            .push(*receipt.receipt_hash().as_bytes());
        if let Some(v2) = &mut hashes.v2 {
            v2.entry_hashes.push(entry_hash);
        }
        let receipt_seq = u64::try_from(hashes.receipt_hashes.len())
            .map_err(|_| LedgerError::Integrity("receipt_seq overflow".to_string()))?;
        hashes.last_permit_seq = Some(receipt_seq);

        let last_seq = pre_state
            .existing
            .last()
            .map_or(0, |record| record.checkpoint.receipt_seq);
        if !policy_anchors_permit(self.policy, receipt_seq, last_seq)? {
            return Ok(None);
        }
        self.stage(&pre_state, receipt.timestamp(), AnchoredWrite::Permit)
            .map(Some)
    }

    /// Anchors the tips of `state` and stages the record that will publish the proof.
    fn stage(
        &self,
        state: &PreWriteState,
        timestamp: i64,
        write: AnchoredWrite,
    ) -> Result<StagedCheckpointWrite, LedgerError> {
        if let CheckpointStorage::AppendOnlyFile(log) = self.storage {
            check_names(log)?;
        }
        let cp = build_checkpoint_from_hashes(&state.pre_hashes, timestamp)?;
        cp.validate()?;
        let previous = state.existing.last();
        if let Some(prev) = previous {
            ensure_monotonic_checkpoint(prev.seq + 1, &prev.checkpoint, &cp)?;
        }
        let save = first_covers_revocation(previous.map(|record| &record.checkpoint), &cp);

        let proof = self.witness.anchor(&cp)?;
        validate_witness_proof(&cp, &proof, self.witness.witness_kind())?;

        let seq = u64::try_from(state.existing.len())
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or_else(|| LedgerError::Integrity("checkpoint sequence overflow".to_string()))?;
        let prev_record_hash = previous.map(|record| record.record_hash.clone());
        let record_hash =
            StoredCheckpoint::compute_record_hash(seq, prev_record_hash.as_deref(), &cp, &proof);
        let record = StoredCheckpoint {
            seq,
            prev_record_hash,
            record_hash,
            checkpoint: cp,
            proof,
        };
        match self.storage {
            CheckpointStorage::InMemory(_) => Ok(StagedCheckpointWrite::InMemory(record)),
            CheckpointStorage::AppendOnlyFile(log) => {
                StagedRecord::create(log, &record, write, save).map(StagedCheckpointWrite::File)
            }
        }
    }

    /// Publishes or gives up the staged record once its commit is known.
    fn settle(
        &self,
        staged: StagedCheckpointWrite,
        outcome: CommitOutcome,
    ) -> Result<(), LedgerError> {
        let record = match staged {
            StagedCheckpointWrite::File(staged) => return staged.settle(outcome),
            StagedCheckpointWrite::InMemory(record) => record,
        };
        let unpublished = |state| LedgerError::CheckpointUnpublished {
            state,
            log: PathBuf::from(":memory:"),
        };
        match outcome {
            CommitOutcome::Committed => {
                self.kept.set(Some(record));
                Ok(())
            }
            CommitOutcome::Persisted => {
                self.kept.set(Some(record));
                Err(unpublished(UnpublishedState::CommittedWithError))
            }
            CommitOutcome::Absent => Ok(()),
            CommitOutcome::Unknown => Err(unpublished(UnpublishedState::Unknown)),
        }
    }
}

fn policy_anchors_permit(
    policy: WitnessPolicy,
    receipt_seq: u64,
    last_seq: u64,
) -> Result<bool, LedgerError> {
    match policy {
        WitnessPolicy::Disabled => Ok(false),
        WitnessPolicy::SyncStrict => Ok(true),
        WitnessPolicy::BatchEvery {
            every_n_receipts, ..
        } => {
            let delta = receipt_seq.checked_sub(last_seq).ok_or_else(|| {
                LedgerError::Integrity(format!(
                    "ledger rollback detected under BatchEvery: local receipt_seq {receipt_seq} < last anchored receipt_seq {last_seq}"
                ))
            })?;
            Ok(delta >= every_n_receipts)
        }
    }
}

fn load_checkpoints_from_storage_status(
    storage: &CheckpointStorage,
) -> Result<SidecarLoad, LedgerError> {
    match storage {
        CheckpointStorage::InMemory(records) => {
            if records.is_empty() {
                return Ok(SidecarLoad::Missing);
            }
            validate_stored_checkpoint_chain(records)?;
            Ok(SidecarLoad::Records(records.clone()))
        }
        CheckpointStorage::AppendOnlyFile(path) => load_checkpoints_from_file_status(path),
    }
}
