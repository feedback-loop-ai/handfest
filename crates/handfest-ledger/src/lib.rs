//! Hash-chained receipt ledger abstraction, transactional SQLite store, atomic chain-wide quota
//! tracking, operations that are decided once for each identity, and offline audit replay.

#[cfg(test)]
extern crate self as handfest_ledger;

mod anchored;
mod audit;
mod checkpoint_store;
mod codec;
mod connection;
mod history;
mod list;
#[cfg(all(test, unix))]
mod lock_probe_test_util;
mod log_files;
mod operations;
#[cfg(feature = "witness-ots")]
mod ots;
mod preflight;
mod preflight_open;
mod quotas;
mod read_gate;
mod reads;
mod reconcile;
mod repair;
mod resource;
mod retained;
mod revocation_read;
mod revocations;
mod schema;
mod select;
mod sqlite;
mod sqlite_trust;
mod staged;
#[cfg(all(test, unix))]
#[expect(
    dead_code,
    reason = "every suite uses its own part of the shared module"
)]
#[path = "../tests/common/mod.rs"]
mod test_common;
mod transition;
mod upgrade;
mod window;
mod witness;
mod witness_audit;
mod write;
mod writer_lock;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{
    check_chain_revocations, verify_chain_runtime, ActionRequest, RevocationSnapshot,
    VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::RevocationId;
use handfest_core::trust::{TrustBinding, TrustRuling};
use serde::{Deserialize, Serialize};

pub use anchored::AnchoredLedger;
pub use handfest_core::revocation_auth::{
    NoRevocationAuthenticator, RevocationAuthError, RevocationAuthenticator,
};
pub use handfest_core::Verdict;
pub use history::RecordedDecision;
pub use list::{ListCall, ListLedger, ListScreening, TransactionalListLedger};
pub use log_files::{checkpoint_staged_paths, CheckpointStagedPaths};
pub use operations::{
    Authorization, DispatchAuthority, FreshAuthorityError, OperationCall, OperationError,
    OperationLedger, OperationRecord, TransactionalOperationLedger,
};
#[cfg(feature = "witness-ots")]
pub use ots::{
    CommandOutput, CommandRunner, OtsWitness, SystemCommandRunner, MAX_OTS_PROOF_BYTES,
    OTS_PROOF_MAGIC, OTS_WITNESS_KIND,
};
pub use preflight_open::open_no_follow_write_no_trunc;
pub use reads::{DecisionReads, DecisionReadsLedger, TransactionalDecisionReadsLedger};
pub use reconcile::{
    BoundaryPosition, CallCoverage, CommittedSum, HistoryState, LedgerCoverage, LedgerFormat,
    SumCoverage,
};
pub use repair::{
    repair_checkpoint, RepairOutcome, RepairRefusal, RepairStatus, StagedRecordFault,
};
pub use resource::{
    Recorded, ResourceCall, ResourceLedger, Screening, TransactionalResourceLedger, UnverifiedCall,
};
pub use retained::{LostRecord, RetainedCopyFault};
pub use revocation_read::StoredRevocationReader;
pub use revocations::StoredRevocation;
pub use schema::{json_file_name, printed_command, quote_path, JsonFileName};
pub use select::{AtomicSelectRequest, SelectError, SelectionLedger, TransactionalSelectionLedger};
pub use sqlite::{ReplayEntry, ReplayReadError, ReplaySnapshot, SqliteLedger};
pub use staged::{StagedKind, UnpublishedCheckpoint, UnpublishedState};
pub use transition::{TransitionRefusal, TransitionRequest};
pub use upgrade::UpgradeError;
pub use witness::{
    canonical_checkpoint_sidecar_path, default_checkpoint_sidecar_path, validate_witness_kind,
    validate_witness_proof, CheckpointWitness, LedgerCheckpoint, StoredCheckpoint, WitnessError,
    WitnessPolicy, WitnessProof, WitnessRegistry, CHECKPOINT_DIGEST_DOMAIN_PREFIX,
    EMPTY_RECEIPT_TIP_HASH,
};
pub use witness_audit::{
    audit_snapshot_with_checkpoint_path, verify_audit_snapshot_with_witness,
    verify_ledger_witness_checkpoints, CheckpointFilesReport, WitnessAuditFailure, WitnessCoverage,
};

use crate::codec::key_id_serde;

/// Errors returned by [`ReceiptLedger`] implementations.
#[derive(Debug)]
pub enum LedgerError {
    NotFound(String),
    Storage(String),
    Json(serde_json::Error),
    Integrity(String),
    RevocationEvidenceBindingMismatch,
    /// A stored revocation that an enforcing operation read could not be authenticated. Nothing
    /// was decided, recorded or charged. `seq` is the record's 1-based position.
    RevocationAuthentication {
        revocation_id: RevocationId,
        seq: u64,
        source: RevocationAuthError,
    },
    QuotaAccounting(String),
    Witness(WitnessError),
    /// The ledger at this path is in the v1 format, which accepts no write.
    TransitionRequired(PathBuf),
    /// The ledger at this path has no revocation history and cannot be transitioned.
    PreRevocation(PathBuf),
    /// An unpublished checkpoint is beside this log, so no witnessed write, replay of an identified
    /// call or check for fresh authority is accepted.
    RepairRequired {
        log: PathBuf,
    },
    /// The write is or may be in the ledger, but its checkpoint is not confirmed as published.
    CheckpointUnpublished {
        state: UnpublishedState,
        log: PathBuf,
    },
    /// Copies of saved records that fail their check, in name order and never empty.
    PublishedRecordLost {
        records: Vec<LostRecord>,
    },
    /// A name that a witnessed record would need beside the log cannot be created.
    CheckpointNameUnavailable {
        path: PathBuf,
        source: io::Error,
    },
    RepairRefused(RepairRefusal),
    TransitionRefused(TransitionRefusal),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(msg) => write!(f, "ledger not found: {msg}"),
            Self::Storage(msg) => write!(f, "ledger storage error: {msg}"),
            Self::Json(err) => write!(f, "json serialization error: {err}"),
            Self::Integrity(msg) => write!(f, "ledger integrity error: {msg}"),
            Self::RevocationEvidenceBindingMismatch => {
                f.write_str("ledger integrity error: revocation evidence binding mismatch")
            }
            Self::RevocationAuthentication {
                revocation_id,
                seq,
                source,
            } => write!(
                f,
                "ledger integrity error: stored revocation {revocation_id} at seq {seq} failed authentication: {source}"
            ),
            Self::QuotaAccounting(msg) => write!(f, "quota accounting error: {msg}"),
            Self::Witness(err) => write!(f, "witness error: {err}"),
            Self::TransitionRequired(path) => write!(
                f,
                "ledger {} uses the v1 format and must be transitioned before any write; run: {}",
                quote_path(path),
                printed_command("handfest transition-ledger --ledger", path, "")
            ),
            Self::PreRevocation(path) => write!(
                f,
                "ledger {} has no revocation history and cannot be transitioned; start a new ledger, in which quota usage starts at zero",
                quote_path(path)
            ),
            Self::RepairRequired { log } => write!(
                f,
                "checkpoint log {} has an unpublished checkpoint; witnessed writes are refused until it is repaired",
                quote_path(log)
            ),
            Self::CheckpointUnpublished { state, log } => {
                write!(f, "{state}; repair checkpoint log {}", quote_path(log))
            }
            Self::PublishedRecordLost { records } => retained::write_lost_records(f, records),
            Self::CheckpointNameUnavailable { path, source } => write!(
                f,
                "checkpoint file {} cannot be created ({source}), so no witnessed record can be saved beside this log; nothing was changed; follow \"Checkpoint file name limit\" in docs/reference/cli.md",
                quote_path(path)
            ),
            Self::RepairRefused(refusal) => refusal.fmt(f),
            Self::TransitionRefused(refusal) => refusal.fmt(f),
        }
    }
}

impl LedgerError {
    /// The message for the ledger at `path` that did not open: `attempt`, the path and the error.
    /// A layout refusal names the ledger itself, quoted, so it stands alone and stays on one line.
    #[must_use]
    pub fn open_message(&self, attempt: &str, path: &Path) -> String {
        match self {
            Self::TransitionRequired(_) | Self::PreRevocation(_) => self.to_string(),
            _ => format!("{attempt} '{}': {self}", path.display()),
        }
    }
}

impl std::error::Error for LedgerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(err) => Some(err),
            Self::Witness(err) => Some(err),
            Self::CheckpointNameUnavailable { source, .. } => Some(source),
            Self::RevocationAuthentication { source, .. } => Some(source),
            Self::NotFound(_)
            | Self::Storage(_)
            | Self::Integrity(_)
            | Self::RevocationEvidenceBindingMismatch
            | Self::QuotaAccounting(_)
            | Self::TransitionRequired(_)
            | Self::PreRevocation(_)
            | Self::RepairRequired { .. }
            | Self::CheckpointUnpublished { .. }
            | Self::PublishedRecordLost { .. }
            | Self::RepairRefused(_)
            | Self::TransitionRefused(_) => None,
        }
    }
}

impl From<rusqlite::Error> for LedgerError {
    fn from(err: rusqlite::Error) -> Self {
        if matches!(
            err,
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error {
                    code: rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase,
                    ..
                },
                _,
            )
        ) {
            return Self::Integrity(err.to_string());
        }
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for LedgerError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

impl From<WitnessError> for LedgerError {
    fn from(err: WitnessError) -> Self {
        Self::Witness(err)
    }
}

/// Ordered 32-byte SHA-256 hash-chain entries returned by [`ReceiptLedger::verified_chain_hashes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerChainHashes {
    pub receipt_hashes: Vec<[u8; 32]>,
    pub revocation_hashes: Vec<[u8; 32]>,
    /// 1-based receipt sequence number of the latest persisted `Verdict::Permit` receipt, or
    /// `None` if the ledger has zero `Permit` receipts (empty or `Deny`-only ledger).
    pub last_permit_seq: Option<u64>,
    /// The ledger entry chain. Absent on a v1 ledger.
    pub v2: Option<V2ChainHashes>,
}

/// The chain that commits v2 records with their reasons, their operation identities and keyed
/// commitments, and everything carried from v1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2ChainHashes {
    /// The global position of the last v1 record, or 0.
    pub v1_count: u64,
    pub boundary_hash: [u8; 32],
    /// The entry hashes of the positions after `v1_count`, in order.
    pub entry_hashes: Vec<[u8; 32]>,
}

impl V2ChainHashes {
    /// The hash that commits the ledger up to `receipt_seq`: the boundary hash at `v1_count`, an
    /// entry hash after it and nothing before it.
    #[must_use]
    pub fn tip_at(&self, receipt_seq: u64) -> Option<[u8; 32]> {
        match receipt_seq.checked_sub(self.v1_count)?.checked_sub(1) {
            None => Some(self.boundary_hash),
            Some(index) => self.entry_hashes.get(usize::try_from(index).ok()?).copied(),
        }
    }
}

/// Reads the verified chain hashes inside the open write transaction.
pub type LoadChainHashes<'a> = &'a dyn Fn() -> Result<LedgerChainHashes, LedgerError>;

/// What became of a transaction whose pending write [`TransactionalLedger`] hands over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitOutcome {
    /// `COMMIT` succeeded.
    Committed,
    /// `COMMIT` returned an error, and a new reading found the write in the ledger.
    Persisted,
    /// `COMMIT` returned an error, and a new reading did not find the write.
    Absent,
    /// `COMMIT` returned an error, and the ledger could not be read.
    Unknown,
}

/// Complete integrity-verified audit snapshot captured inside a single consistent read transaction.
///
/// Structural: `stored_revocations` were read without checking their signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditSnapshot {
    pub verified_receipts: usize,
    pub track_record: Option<TrackRecord>,
    pub stored_revocations: Vec<StoredRevocation>,
    pub chain_hashes: Option<LedgerChainHashes>,
    pub coverage: LedgerCoverage,
    /// The number of decisions that have an operation identity. Zero on a ledger that was not
    /// upgraded for them.
    pub identified_operations: usize,
}

/// Actor track-record projection derived from the persisted decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackRecord {
    #[serde(with = "key_id_serde")]
    pub actor_key: KeyId,
    pub total_decisions: u64,
    pub permits: u64,
    pub denies: u64,
    /// Number of distinct leaf mandates (`chain_ids.last()`) executed by this actor across its
    /// persisted `Permit` and `Deny` receipts (excluding intermediate delegator/root mandates).
    pub distinct_mandates: u64,
    pub first_timestamp: Option<i64>,
    pub last_timestamp: Option<i64>,
}

/// Backend-agnostic seam for hash-chained decision receipt storage, atomic chain-wide quota
/// accounting, and offline integrity replay.
///
/// Every implementation must uphold the same fail-closed contract:
/// - `evaluate_and_record` atomically loads the quota counters, derives the usage of each limit over
///   a period from its recorded charges or supplies none (the gate then refuses), evaluates via
///   `handfest_core::gate::authorize_v2_with_reason`, persists the hash-chained receipt, and updates quotas
///   across every `MandateId` in `chain` only on `Verdict::Permit`.
/// - `record_denial` atomically persists a hash-chained pre-gate denial receipt constructed via
///   `handfest_core::gate::build_denial_receipt_v2` without modifying quota counters.
/// - `verify_integrity`, `track_record`, and `audit_snapshot` verify full cryptographic hash-chain
///   continuity and exact `quota_calls` and v2 `quota_sums` reconciliation inside a
///   single atomic read snapshot, failing closed on any tamper or corruption.
/// - `evaluate_and_record`, `evaluate_and_record_with_revocations`,
///   `record_denial_with_revocations` and `load_revocations` use a stored revocation only after its
///   signature has been verified, by the verifier the ledger's owner selected, on the record read
///   in the same atomic operation that produces the result. A record that fails, or that cannot be
///   verified because no verifier is configured, refuses the whole operation with
///   [`LedgerError::RevocationAuthentication`]: no record is skipped and structure alone is never
///   enough. An implementation that holds no stored revocations has nothing to verify.
/// - `list_stored_revocations`, `verify_integrity`, `track_record`, `audit_snapshot` and
///   `verified_chain_hashes` are structural: they do not verify signatures. `record_denial`
///   consults no stored revocations.
///
/// The compiler cannot enforce the authentication duty on another backend; its author owes it.
pub trait ReceiptLedger {
    /// Atomically evaluates `chain` against `request` and `facts` at timestamp `now`, records the
    /// resulting hash-chained [`ReceiptV2`], and on `Verdict::Permit` increments quotas
    /// across every `MandateId` in `chain`.
    ///
    /// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
    fn evaluate_and_record(
        &mut self,
        chain: &[VerifiedMandate],
        request: &ActionRequest,
        facts: &VerifiedFacts,
        now: i64,
    ) -> Result<(Verdict, ReceiptV2), LedgerError> {
        self.evaluate_and_record_with_revocations(
            chain,
            request,
            facts,
            &RevocationSnapshot::new(),
            now,
        )
    }

    /// Atomically loads and authenticates persisted revocations, loads the quota counters
    /// and the usage of limits over a period, merges `extra_revocations`, evaluates `chain` via
    /// `handfest_core::gate::authorize_v2_with_reason`, records the resulting hash-chained
    /// [`ReceiptV2`], and on `Verdict::Permit` increments quotas across every `MandateId` in
    /// `chain`.
    ///
    /// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
    fn evaluate_and_record_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        request: &ActionRequest,
        facts: &VerifiedFacts,
        extra_revocations: &RevocationSnapshot,
        now: i64,
    ) -> Result<(Verdict, ReceiptV2), LedgerError>;

    /// Atomically persists a verified revocation into the tamper-evident ledger store without
    /// modifying any mandate quota counters.
    fn record_revocation(
        &mut self,
        revocation: &VerifiedRevocation,
        signature_hex: &str,
    ) -> Result<RevocationId, LedgerError>;

    /// Loads, integrity-verifies and authenticates all persisted revocations as a
    /// [`RevocationSnapshot`]. It takes no lock that excludes readers, because every ledger is also a
    /// [`StoredRevocationReader`].
    fn load_revocations(&self) -> Result<RevocationSnapshot, LedgerError>;

    /// Loads and integrity-verifies all persisted [`StoredRevocation`] records in canonical order.
    ///
    /// Structural: signatures are not checked, so the records must not be used to enforce.
    fn list_stored_revocations(&self) -> Result<Vec<StoredRevocation>, LedgerError>;

    /// Atomically builds a pre-gate denial receipt via
    /// `handfest_core::gate::build_denial_receipt_v2` linked to the current hash-chain tip and
    /// persists it without modifying persisted quota counters.
    fn record_denial(
        &mut self,
        chain_ids: Vec<MandateId>,
        request: &ActionRequest,
        now: i64,
        reason: String,
    ) -> Result<ReceiptV2, LedgerError>;

    /// Atomically authenticates persisted revocations, merges `extra_revocations`, resolves the
    /// effective pre-gate denial reason (`verify_chain_runtime(chain, actor_key, now)` error >
    /// active revocation > `fallback_reason`), derives `chain_ids` directly from `chain`, and
    /// persists a hash-chained denial receipt inside a single atomic transaction without modifying
    /// quota counters.
    ///
    /// Postcondition: the persisted and returned [`ReceiptV2`] always binds
    /// `receipt.actor_key` to `actor_key` (never to a mismatched `request.actor_key`), while
    /// preserving `request.action`, `request.resource_kind`, and `request.resource_id`.
    fn record_denial_with_revocations(
        &mut self,
        chain: &[VerifiedMandate],
        actor_key: &KeyId,
        request: &ActionRequest,
        extra_revocations: &RevocationSnapshot,
        now: i64,
        fallback_reason: String,
    ) -> Result<(String, ReceiptV2), LedgerError>;

    /// Verifies schema integrity, contiguous receipt ordering, full cryptographic hash-chain
    /// continuity from genesis to tip, every receipt hash, non-empty `chain_ids` on `Permit`
    /// receipts and exact `quota_calls` reconciliation against persisted `Permit` receipts inside a
    /// single read snapshot.
    ///
    /// `quota_sums` must equal the carried amounts plus the charges of every v2 receipt. A v1 ledger
    /// records no charge, so there only structural invariants are checked (valid `MandateId` backed
    /// by at least one persisted `Permit`, valid `unit`/`field` syntax, non-negative canonical
    /// `Decimal` total, and no duplicate keys). Each identity record of an upgraded ledger must
    /// belong to exactly one decision of the same actor.
    fn verify_integrity(&self) -> Result<usize, LedgerError> {
        self.audit_snapshot(None).map(|(count, _)| count)
    }

    /// Computes an integrity-verified [`TrackRecord`] projection for `actor_key` from persisted
    /// receipts inside a single consistent read snapshot.
    fn track_record(&self, actor_key: &KeyId) -> Result<TrackRecord, LedgerError>;

    /// Verifies ledger integrity and optionally computes a [`TrackRecord`] projection for
    /// `actor_key` inside a single consistent read snapshot.
    fn audit_snapshot(
        &self,
        actor_key: Option<&KeyId>,
    ) -> Result<(usize, Option<TrackRecord>), LedgerError>;

    /// Integrity-verifies the ledger inside a single consistent read snapshot and returns the
    /// ordered 32-byte SHA-256 receipt hashes (`seq = 1..=N`) and revocation entry hashes
    /// (`seq = 1..=M`) without exposing private receipt payloads.
    fn verified_chain_hashes(&self) -> Result<LedgerChainHashes, LedgerError>;
}

/// Bundled inputs for [`TransactionalLedger::evaluate_and_record_atomic`].
#[derive(Debug, Clone, Copy)]
pub struct AtomicEvalRequest<'a> {
    pub chain: &'a [VerifiedMandate],
    pub request: &'a ActionRequest,
    pub facts: &'a VerifiedFacts,
    pub extra_revocations: &'a RevocationSnapshot,
    pub now: i64,
}

/// Bundled inputs for [`TransactionalLedger::record_denial_with_revocations_atomic`].
#[derive(Debug)]
pub struct AtomicDenialWithRevocations<'a> {
    pub chain: &'a [VerifiedMandate],
    pub actor_key: &'a KeyId,
    pub request: &'a ActionRequest,
    pub extra_revocations: &'a RevocationSnapshot,
    pub now: i64,
    pub fallback_reason: String,
}

/// Synchronized read-snapshot seam for ledger backends (including read-only handles) that can hold
/// a consistent read lock/transaction across an external sidecar read.
///
/// Every implementation must keep its read lock/transaction (such as SQLite's `SHARED` lock) open
/// until `with_hashes` returns so external sidecar reads observe a writer-synchronized pair.
pub trait ReadSnapshotLedger {
    /// Integrity-verifies the ledger inside a single consistent read snapshot and invokes
    /// `with_hashes(&chain_hashes)` while the underlying read lock/snapshot is still held.
    fn with_read_snapshot<T, F>(&self, with_hashes: F) -> Result<T, LedgerError>
    where
        F: FnOnce(&LedgerChainHashes) -> Result<T, LedgerError>;
}

/// Transactional pre-insert and pre-commit hook seam for [`ReceiptLedger`] backends supporting
/// atomic rollback and serialized write locks across external sidecar coordination (such as
/// [`AnchoredLedger`]).
///
/// Every implementation must uphold the exact same fail-closed atomicity contract:
/// - Acquire an exclusive write lock (e.g. SQLite `BEGIN EXCLUSIVE`) before running
///   `before_insert` or mutating state, and hold it across `before_commit` and commit/rollback.
/// - Run `before_insert` BEFORE inserting any receipt, quota, or revocation rows so pre-insert
///   external sidecar checks catch even 1-row rollbacks + identical replays before any mutation.
/// - Drop a guard `G` whose transaction ends before `COMMIT` INSIDE the exclusive lock scope.
/// - Run `after_commit` with every guard that reaches `COMMIT`, before any reader or writer can
///   observe the result. After a failed `COMMIT`, tell it from a new reading under a new exclusive
///   lock whether the write persisted, and return its error unless the write is absent.
/// - On idempotent [`ReceiptLedger::record_revocation`] replay (no new row inserted), pass
///   `inserted_entry_hash = None` to `before_commit`.
/// - `evaluate_and_record_atomic` and `record_denial_with_revocations_atomic` owe the same
///   authentication of stored revocations as [`ReceiptLedger`], inside their exclusive transaction.
pub trait TransactionalLedger: ReceiptLedger + ReadSnapshotLedger {
    /// Executes [`ReceiptLedger::evaluate_and_record_with_revocations`] inside an exclusive write
    /// transaction, invoking `before_insert` prior to any mutation, `before_commit` with the
    /// verdict, receipt and new ledger entry hash prior to `COMMIT`, and `after_commit` with the
    /// guard that `before_commit` returned, if any, before the write lock is released.
    ///
    /// This call takes no trust policy: it establishes no owner binding and no evidence requirement.
    fn evaluate_and_record_atomic<P, G, FPre, FPost, FAfter>(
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
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>;

    /// Executes [`ReceiptLedger::record_revocation`] inside an exclusive write transaction,
    /// invoking `before_insert` prior to any mutation,
    /// `before_commit(pre_state, inserted_entry_hash, &load_post_hashes)` prior to `COMMIT` and
    /// `after_commit` before the write lock is released.
    fn record_revocation_atomic<P, G, FPre, FPost, FAfter>(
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
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>;

    /// Executes [`ReceiptLedger::record_denial`] inside an exclusive write transaction, invoking
    /// `before_insert` prior to inserting the denial receipt.
    fn record_denial_atomic<FPre>(
        &mut self,
        chain_ids: Vec<MandateId>,
        request: &ActionRequest,
        now: i64,
        reason: String,
        before_insert: FPre,
    ) -> Result<ReceiptV2, LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>;

    /// Executes [`ReceiptLedger::record_denial_with_revocations`] inside an exclusive write
    /// transaction, invoking `before_insert` prior to inserting the denial receipt.
    fn record_denial_with_revocations_atomic<FPre>(
        &mut self,
        denial: AtomicDenialWithRevocations<'_>,
        before_insert: FPre,
    ) -> Result<(String, ReceiptV2), LedgerError>
    where
        FPre: FnOnce(LoadChainHashes<'_>) -> Result<(), LedgerError>;
}

/// Evaluation under an operator trust policy, for [`ReceiptLedger`] backends that support one.
///
/// Every implementation must rule through [`TrustBinding::authorize`] inside the transaction of
/// [`ReceiptLedger::evaluate_and_record_with_revocations`], with the same quotas and revocations.
/// A refusal by the policy is recorded as a denial receipt and charges nothing.
pub trait TrustPolicyLedger: ReceiptLedger {
    /// Atomically rules on `eval` under `binding` and records the resulting [`ReceiptV2`].
    fn evaluate_and_record_with_trust(
        &mut self,
        eval: AtomicEvalRequest<'_>,
        binding: &TrustBinding,
    ) -> Result<TrustRuling, LedgerError>;
}

/// [`TransactionalLedger`] whose hooks can also run around a ruling under a trust policy.
pub trait TransactionalTrustPolicyLedger: TransactionalLedger + TrustPolicyLedger {
    /// Executes [`TrustPolicyLedger::evaluate_and_record_with_trust`] with the hooks and the
    /// atomicity contract of [`TransactionalLedger::evaluate_and_record_atomic`]. `before_commit`
    /// sees the verdict after the policy.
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
        FAfter: FnOnce(G, CommitOutcome) -> Result<(), LedgerError>;
}

/// Resolves the effective pre-gate denial reason with strict fail-closed precedence:
/// runtime chain verification error > active revocation > `fallback_reason`.
#[must_use]
pub fn resolve_pre_gate_denial_reason(
    chain: &[VerifiedMandate],
    actor_key: &KeyId,
    revocations: &RevocationSnapshot,
    now: i64,
    fallback_reason: String,
) -> String {
    match verify_chain_runtime(chain, actor_key, now) {
        Ok(()) => match check_chain_revocations(chain, revocations, now) {
            Ok(()) => fallback_reason,
            Err(rev_deny) => rev_deny.to_string(),
        },
        Err(chain_err) => chain_err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rusqlite_corrupt_and_notadb_errors_map_to_integrity_while_others_map_to_storage() {
        let corrupt = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            Some("database disk image is malformed".to_string()),
        );
        assert!(matches!(
            LedgerError::from(corrupt),
            LedgerError::Integrity(_)
        ));

        let notadb = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOTADB),
            Some("file is not a database".to_string()),
        );
        assert!(matches!(
            LedgerError::from(notadb),
            LedgerError::Integrity(_)
        ));

        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("database is locked".to_string()),
        );
        assert!(matches!(LedgerError::from(busy), LedgerError::Storage(_)));
    }

    #[test]
    fn checkpoint_refusals_have_exact_texts_codes_and_sources() {
        let log = PathBuf::from("/nowhere/log");
        let required = LedgerError::RepairRequired { log: log.clone() };
        assert_eq!(
            required.to_string(),
            "checkpoint log '/nowhere/log' has an unpublished checkpoint; witnessed writes are refused until it is repaired"
        );
        for (state, text) in [
            (UnpublishedState::Committed, "the write is recorded but its checkpoint was not published"),
            (UnpublishedState::CommittedWithError, "the commit reported an error but the write is in the ledger; durability is not confirmed"),
            (UnpublishedState::CommittedUnmarked, "the write is in the ledger but its checkpoint could not be marked or retained"),
            (UnpublishedState::Unknown, "the commit reported an error and the ledger could not be read; the write may or may not be recorded"),
        ] {
            let log = log.clone();
            let error = LedgerError::CheckpointUnpublished { state, log };
            let expected = format!("{text}; repair checkpoint log '/nowhere/log'");
            assert_eq!(error.to_string(), expected);
        }
        for (fault, code) in [
            (RetainedCopyFault::NotRegularFile, "not_regular_file"),
            (RetainedCopyFault::Unreadable, "unreadable"),
            (RetainedCopyFault::Malformed, "malformed"),
            (RetainedCopyFault::NotInLog, "not_in_log"),
        ] {
            let records = vec![LostRecord {
                path: PathBuf::from("/nowhere/copy"),
                suffix: "0".into(),
                fault,
            }];
            let text = LedgerError::PublishedRecordLost { records }.to_string();
            let start = format!("checkpoint copy '/nowhere/copy' fails its check ({code}): ");
            assert!(text.starts_with(&start), "{text}");
        }
        let unavailable = LedgerError::CheckpointNameUnavailable {
            path: log,
            source: io::ErrorKind::InvalidFilename.into(),
        };
        let source = std::error::Error::source(&unavailable).unwrap();
        let source = source.downcast_ref::<io::Error>().unwrap();
        assert_eq!(source.kind(), io::ErrorKind::InvalidFilename);
    }

    #[test]
    fn layout_refusal_stands_alone_when_a_ledger_does_not_open() {
        let path = PathBuf::from("/nowhere/two\nlines");
        for refusal in [
            LedgerError::TransitionRequired(path.clone()),
            LedgerError::PreRevocation(path.clone()),
        ] {
            let message = refusal.open_message("failed to open ledger", &path);
            assert_eq!(message, refusal.to_string());
            assert_eq!(message.lines().count(), 1, "{message}");
        }
        let other = LedgerError::NotFound("gone".into());
        assert_eq!(
            other.open_message("failed to open ledger", Path::new("/nowhere/ledger")),
            "failed to open ledger '/nowhere/ledger': ledger not found: gone"
        );
    }

    #[test]
    fn track_record_deserialization_rejects_unknown_fields() {
        let rec = TrackRecord {
            actor_key: KeyId::parse(
                "ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )
            .unwrap(),
            total_decisions: 1,
            permits: 1,
            denies: 0,
            distinct_mandates: 1,
            first_timestamp: Some(1_700_000_000),
            last_timestamp: Some(1_700_000_000),
        };
        let encoded = serde_json::to_string(&rec).unwrap();
        assert_eq!(serde_json::from_str::<TrackRecord>(&encoded).unwrap(), rec);

        let with_extra = format!(
            r#"{},"unexpected_field":true}}"#,
            &encoded[..encoded.len() - 1]
        );
        let err = serde_json::from_str::<TrackRecord>(&with_extra).unwrap_err();
        assert!(
            err.to_string().contains("unknown field"),
            "expected unknown field rejection, got: {err}"
        );
    }
}
