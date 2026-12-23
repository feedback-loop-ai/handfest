//! Offline checkpoint verification, the tail rule that writers, audit and transition share, and
//! what a witnessed audit can claim to cover.

use std::path::Path;

use handfest_core::ast::{KeyId, MandateId};

use crate::checkpoint_store::{
    load_checkpoints_from_file_status, validate_stored_checkpoint_chain,
    verify_checkpoint_matches_chain, SidecarLoad,
};
use crate::retained::{check_retained_copies, lost_records, LostRecord};
use crate::staged::{
    read_staged_files, StagedContent, StagedFiles, StagedKind, UnpublishedCheckpoint,
};
use crate::witness::{
    LedgerCheckpoint, StoredCheckpoint, WitnessPolicy, WitnessProof, WitnessRegistry,
};
use crate::{AuditSnapshot, LedgerChainHashes, LedgerError, ReadSnapshotLedger, SqliteLedger};

/// What the verified checkpoints of a log cover.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WitnessCoverage {
    pub checkpoints: usize,
    /// The position of the last verified checkpoint, or 0.
    pub through_seq: u64,
    pub through_revocation_seq: u64,
    /// Whether a verified checkpoint binds the ledger tip and with it everything carried from v1.
    pub includes_boundary: bool,
}

impl WitnessCoverage {
    fn of(records: &[StoredCheckpoint]) -> Self {
        let last = records.last().map(|record| &record.checkpoint);
        Self {
            checkpoints: records.len(),
            through_seq: last.map_or(0, |cp| cp.receipt_seq),
            through_revocation_seq: last.map_or(0, |cp| cp.revocation_seq),
            includes_boundary: last.is_some_and(|cp| cp.ledger_tip_hash.is_some()),
        }
    }
}

/// A failed witnessed audit.
#[derive(Debug)]
pub struct WitnessAuditFailure {
    pub error: LedgerError,
    /// Present only where `error` is an uncovered permit or revocation, or a missing or empty log,
    /// and every present record and any expected head verified.
    pub coverage: Option<WitnessCoverage>,
    /// The unpublished checkpoint beside the log, whatever else failed.
    pub unpublished: Option<UnpublishedCheckpoint>,
}

impl From<LedgerError> for WitnessAuditFailure {
    fn from(error: LedgerError) -> Self {
        Self {
            error,
            coverage: None,
            unpublished: None,
        }
    }
}

/// What plain audit reads beside a checkpoint log. Neither finding fails the audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointFilesReport {
    pub unpublished: Option<UnpublishedCheckpoint>,
    /// Every faulty retained copy in name order. Absent where the log's directory cannot be listed
    /// or a copy exists and the log cannot be read.
    pub lost: Option<Vec<LostRecord>>,
}

/// What an [`verify_ledger_witness_checkpoints`] caller asks of the log.
#[derive(Clone, Copy)]
struct SidecarVerifyOptions<'a> {
    require_non_empty: bool,
    require_strict_tail: bool,
    expected_checkpoint_head: Option<&'a MandateId>,
}

/// A failed log check with the coverage that it leaves.
struct LogFailure {
    error: LedgerError,
    coverage: Option<WitnessCoverage>,
}

impl From<LedgerError> for LogFailure {
    fn from(error: LedgerError) -> Self {
        Self {
            error,
            coverage: None,
        }
    }
}

/// The files beside a ledger, read while its lock is held. Failures are kept so that they can be
/// reported in the order of the checks.
pub(crate) struct LogReading {
    retained: Result<(), LedgerError>,
    loaded: Result<SidecarLoad, LedgerError>,
    unpublished: Result<Option<UnpublishedCheckpoint>, LedgerError>,
}

impl LogReading {
    pub(crate) fn take(log: &Path, hashes: &LedgerChainHashes) -> Self {
        Self {
            retained: check_retained_copies(log),
            loaded: load_checkpoints_from_file_status(log),
            unpublished: examine_unpublished(log, hashes),
        }
    }

    /// The loaded log, or the first failure of the checks that come before it, and the check that
    /// counts only where nothing else fails.
    pub(crate) fn into_checks(
        self,
        log: &Path,
    ) -> (Result<SidecarLoad, LedgerError>, Result<(), LedgerError>) {
        let loaded = match self.retained {
            Ok(()) => self.loaded,
            Err(lost) => Err(lost),
        };
        let nothing_staged = match self.unpublished {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err(LedgerError::RepairRequired {
                log: log.to_path_buf(),
            }),
            Err(err) => Err(err),
        };
        (loaded, nothing_staged)
    }
}

/// Reports a staged checkpoint record beside `log` and whether the ledger holds its write.
fn examine_unpublished(
    log: &Path,
    hashes: &LedgerChainHashes,
) -> Result<Option<UnpublishedCheckpoint>, LedgerError> {
    let (staged, in_ledger) = match read_staged_files(log)? {
        StagedFiles::None => return Ok(None),
        StagedFiles::Both => (StagedKind::Both, None),
        StagedFiles::One(staged) => match staged.content {
            StagedContent::Unreadable => (StagedKind::Unreadable, None),
            StagedContent::Partial { .. } => (StagedKind::Partial, None),
            StagedContent::Record { record, marked, .. } => {
                let kind = if marked {
                    StagedKind::Committed
                } else {
                    StagedKind::Pending
                };
                (kind, Some(ledger_holds(&record.checkpoint, hashes)))
            }
        },
    };
    Ok(Some(UnpublishedCheckpoint { staged, in_ledger }))
}

/// Whether the ledger holds everything that a well-formed record commits to.
pub(crate) fn ledger_holds(cp: &LedgerCheckpoint, hashes: &LedgerChainHashes) -> bool {
    cp.validate().is_ok() && verify_checkpoint_matches_chain(0, cp, hashes).is_ok()
}

pub(crate) fn require_log_path(log: &Path) -> Result<(), LedgerError> {
    if log.as_os_str().is_empty() {
        return Err(LedgerError::Storage(
            "checkpoint sidecar path must not be empty".to_string(),
        ));
    }
    Ok(())
}

/// Audits `ledger` as [`SqliteLedger::audit_full_snapshot`] and reports, from the same read
/// transaction, an unpublished checkpoint and every faulty retained copy beside `log`.
///
/// Changes no file, follows no link and verifies neither the log nor a witness proof. Structural:
/// stored revocation signatures are not checked.
///
/// When `ledger` is a handle from [`SqliteLedger::open_read_only`], the call waits for writers for at
/// most 5 s in total. Reading `log` and the files beside it is not counted.
pub fn audit_snapshot_with_checkpoint_path<A>(
    ledger: &SqliteLedger<A>,
    actor_key: Option<&KeyId>,
    log: &Path,
) -> Result<(AuditSnapshot, CheckpointFilesReport), LedgerError> {
    require_log_path(log)?;
    ledger.audit_full_snapshot_in_read_tx(actor_key, false, |hashes| {
        Ok(CheckpointFilesReport {
            unpublished: examine_unpublished(log, hashes)?,
            lost: lost_records(log).ok(),
        })
    })
}

/// Offline, read-only verifier checking all persisted [`StoredCheckpoint`] records in
/// `sidecar_path` against `ledger`'s verified receipt/revocation hash chains and `registry`.
///
/// Acquires the ledger's synchronized read lock FIRST ([`ReadSnapshotLedger::with_read_snapshot`])
/// and reads `sidecar_path` INSIDE that open read snapshot before releasing the lock. A faulty
/// retained copy refuses ahead of every log error, and an unpublished checkpoint where nothing else
/// fails. Structural: stored revocation signatures are not checked.
///
/// When `ledger` is a handle from [`SqliteLedger::open_read_only`], the call waits for writers for at
/// most 5 s in total. Reading and verifying `sidecar_path` is not counted.
pub fn verify_ledger_witness_checkpoints<L: ReadSnapshotLedger>(
    ledger: &L,
    sidecar_path: &Path,
    registry: &WitnessRegistry,
    require_non_empty: bool,
    require_strict_tail: bool,
    expected_checkpoint_head: Option<&MandateId>,
) -> Result<usize, LedgerError> {
    let (chain_hashes, reading) = ledger.with_read_snapshot(|hashes| {
        Ok((hashes.clone(), LogReading::take(sidecar_path, hashes)))
    })?;
    let (loaded, nothing_staged) = reading.into_checks(sidecar_path);
    let coverage = verify_loaded_sidecar_against_chain(
        sidecar_path,
        loaded?,
        &chain_hashes,
        SidecarVerifyOptions {
            require_non_empty,
            require_strict_tail,
            expected_checkpoint_head,
        },
        |cp, proof| registry.verify(cp, proof).map_err(LedgerError::from),
    )
    .map_err(|failure| failure.error)?;
    nothing_staged?;
    Ok(coverage.checkpoints)
}

/// Atomically captures a single consistent [`AuditSnapshot`] from `ledger` while holding SQLite's
/// `SHARED` read lock, reads `sidecar_path` INSIDE that open read transaction, and verifies all
/// persisted witness checkpoints against that exact snapshot.
///
/// Structural: checkpoints attest history, not signatures, and stored revocation signatures are not
/// checked here.
///
/// When `ledger` is a handle from [`SqliteLedger::open_read_only`], the call waits for writers for at
/// most 5 s in total. Reading and verifying `sidecar_path` is not counted.
pub fn verify_audit_snapshot_with_witness<A>(
    ledger: &SqliteLedger<A>,
    actor_key: Option<&KeyId>,
    sidecar_path: &Path,
    registry: &WitnessRegistry,
    require_strict_tail: bool,
    expected_checkpoint_head: Option<&MandateId>,
) -> Result<(AuditSnapshot, WitnessCoverage), WitnessAuditFailure> {
    let (snapshot, (chain_hashes, reading)) =
        ledger.audit_full_snapshot_in_read_tx(actor_key, true, |hashes| {
            Ok((hashes.clone(), LogReading::take(sidecar_path, hashes)))
        })?;
    let unpublished = reading.unpublished.as_ref().ok().copied().flatten();
    let (loaded, nothing_staged) = reading.into_checks(sidecar_path);
    let options = SidecarVerifyOptions {
        require_non_empty: true,
        require_strict_tail,
        expected_checkpoint_head,
    };
    let verified = loaded.map_err(LogFailure::from).and_then(|loaded| {
        verify_loaded_sidecar_against_chain(
            sidecar_path,
            loaded,
            &chain_hashes,
            options,
            |cp, proof| registry.verify(cp, proof).map_err(LedgerError::from),
        )
    });
    let checked = verified.and_then(|coverage| {
        nothing_staged?;
        Ok(coverage)
    });
    match checked {
        Ok(coverage) => Ok((snapshot, coverage)),
        Err(LogFailure { error, coverage }) => Err(WitnessAuditFailure {
            error,
            coverage,
            unpublished,
        }),
    }
}

/// Verifies a loaded log. A failure carries coverage only where it is a missing or empty log or an
/// uncovered permit or revocation and everything present verified, an expected head included.
fn verify_loaded_sidecar_against_chain<F>(
    sidecar_path: &Path,
    loaded: SidecarLoad,
    chain_hashes: &LedgerChainHashes,
    opts: SidecarVerifyOptions<'_>,
    verify_proof_fn: F,
) -> Result<WitnessCoverage, LogFailure>
where
    F: FnMut(&LedgerCheckpoint, &WitnessProof) -> Result<(), LedgerError>,
{
    let has_anchorable = policy_requires_checkpoint(WitnessPolicy::SyncStrict, chain_hashes);
    let nothing_covered = |error| LogFailure {
        error,
        coverage: opts
            .expected_checkpoint_head
            .is_none()
            .then(WitnessCoverage::default),
    };
    let records = match loaded {
        SidecarLoad::Missing => {
            if opts.expected_checkpoint_head.is_some()
                || ((opts.require_non_empty || opts.require_strict_tail) && has_anchorable)
            {
                return Err(nothing_covered(LedgerError::NotFound(format!(
                    "checkpoint sidecar '{}' not found",
                    sidecar_path.display()
                ))));
            }
            return Ok(WitnessCoverage::default());
        }
        SidecarLoad::Empty => {
            if opts.expected_checkpoint_head.is_some() || has_anchorable {
                return Err(nothing_covered(LedgerError::Integrity(format!(
                    "checkpoint sidecar '{}' is empty (possible truncation)",
                    sidecar_path.display()
                ))));
            }
            return Ok(WitnessCoverage::default());
        }
        SidecarLoad::Records(records) => records,
    };

    verify_records_against_chain(&records, chain_hashes, verify_proof_fn)?;
    let coverage = WitnessCoverage::of(&records);
    let head = verify_expected_checkpoint_head(&records, opts.expected_checkpoint_head);
    if opts.require_strict_tail {
        if let Some(last) = records.last() {
            verify_policy_tail_coverage(WitnessPolicy::SyncStrict, last, chain_hashes).map_err(
                |error| LogFailure {
                    error,
                    coverage: head.is_ok().then_some(coverage),
                },
            )?;
        }
    }
    head?;
    Ok(coverage)
}

pub(crate) fn policy_requires_checkpoint(policy: WitnessPolicy, chain: &LedgerChainHashes) -> bool {
    match policy {
        WitnessPolicy::Disabled => false,
        WitnessPolicy::SyncStrict => {
            chain.last_permit_seq.is_some() || !chain.revocation_hashes.is_empty()
        }
        WitnessPolicy::BatchEvery {
            every_n_receipts,
            sync_revocations,
        } => {
            chain.last_permit_seq.is_some_and(|s| s >= every_n_receipts)
                || (sync_revocations && !chain.revocation_hashes.is_empty())
        }
    }
}

pub(crate) fn resolve_loaded_sidecar_for_policy(
    policy: WitnessPolicy,
    loaded: SidecarLoad,
    chain: &LedgerChainHashes,
) -> Result<Vec<StoredCheckpoint>, LedgerError> {
    match loaded {
        SidecarLoad::Missing | SidecarLoad::Empty => {
            if policy_requires_checkpoint(policy, chain) {
                return Err(LedgerError::Integrity(
                    "checkpoint sidecar is missing or empty while ledger requires a checkpoint under active policy"
                        .to_string(),
                ));
            }
            Ok(Vec::new())
        }
        SidecarLoad::Records(records) => Ok(records),
    }
}

fn verify_expected_checkpoint_head(
    records: &[StoredCheckpoint],
    expected_head: Option<&MandateId>,
) -> Result<(), LedgerError> {
    let Some(expected) = expected_head else {
        return Ok(());
    };
    let Some(last) = records.last() else {
        return Err(LedgerError::Integrity(format!(
            "expected checkpoint head {expected} not found: checkpoint sidecar has no records"
        )));
    };
    let record_hash_matches = last.record_hash == expected.to_string();
    let digest_matches = &last.checkpoint.checkpoint_digest() == expected.as_bytes();
    if !record_hash_matches && !digest_matches {
        return Err(LedgerError::Integrity(format!(
            "expected checkpoint head mismatch: expected {expected}, latest record_hash is {} (checkpoint_digest sha256:{})",
            last.record_hash,
            last.checkpoint.checkpoint_digest_hex()
        )));
    }
    Ok(())
}

pub(crate) fn verify_policy_tail_coverage(
    policy: WitnessPolicy,
    last: &StoredCheckpoint,
    chain_hashes: &LedgerChainHashes,
) -> Result<(), LedgerError> {
    let local_receipts = u64::try_from(chain_hashes.receipt_hashes.len())
        .map_err(|_| LedgerError::Integrity("local receipt count overflow".to_string()))?;
    if local_receipts < last.checkpoint.receipt_seq {
        return Err(LedgerError::Integrity(format!(
            "checkpoint seq {}: ledger rollback or truncation detected (anchored receipt_seq {}, local receipt count {local_receipts})",
            last.seq, last.checkpoint.receipt_seq
        )));
    }
    let latest_permit_seq = chain_hashes.last_permit_seq.unwrap_or(0);
    let latest_revocation_seq = u64::try_from(chain_hashes.revocation_hashes.len())
        .map_err(|_| LedgerError::Integrity("local revocation count overflow".to_string()))?;
    if latest_revocation_seq < last.checkpoint.revocation_seq {
        return Err(LedgerError::Integrity(format!(
            "checkpoint seq {}: revocation rollback or truncation detected (anchored revocation_seq {}, local revocation count {latest_revocation_seq})",
            last.seq, last.checkpoint.revocation_seq
        )));
    }

    match policy {
        WitnessPolicy::Disabled => Ok(()),
        WitnessPolicy::SyncStrict => {
            if last.checkpoint.receipt_seq < latest_permit_seq {
                return Err(LedgerError::Integrity(format!(
                    "checkpoint sidecar tail-truncation detected: latest checkpoint covers receipt_seq {}, but ledger has Permit at receipt_seq {latest_permit_seq}",
                    last.checkpoint.receipt_seq
                )));
            }
            if last.checkpoint.revocation_seq < latest_revocation_seq {
                return Err(LedgerError::Integrity(format!(
                    "checkpoint sidecar tail-truncation detected: latest checkpoint covers revocation_seq {}, but ledger has revocation_seq {latest_revocation_seq}",
                    last.checkpoint.revocation_seq
                )));
            }
            Ok(())
        }
        WitnessPolicy::BatchEvery {
            every_n_receipts,
            sync_revocations,
        } => {
            if latest_permit_seq.saturating_sub(last.checkpoint.receipt_seq) >= every_n_receipts {
                return Err(LedgerError::Integrity(format!(
                    "checkpoint sidecar tail-truncation detected under BatchEvery({every_n_receipts}): latest checkpoint covers receipt_seq {}, but ledger has Permit at receipt_seq {latest_permit_seq}",
                    last.checkpoint.receipt_seq
                )));
            }
            if sync_revocations && last.checkpoint.revocation_seq < latest_revocation_seq {
                return Err(LedgerError::Integrity(format!(
                    "checkpoint sidecar tail-truncation detected under BatchEvery(sync_revocations=true): latest checkpoint covers revocation_seq {}, but ledger has revocation_seq {latest_revocation_seq}",
                    last.checkpoint.revocation_seq
                )));
            }
            Ok(())
        }
    }
}

pub(crate) fn verify_records_against_chain<F>(
    records: &[StoredCheckpoint],
    chain_hashes: &LedgerChainHashes,
    mut verify_proof_fn: F,
) -> Result<usize, LedgerError>
where
    F: FnMut(&LedgerCheckpoint, &WitnessProof) -> Result<(), LedgerError>,
{
    validate_stored_checkpoint_chain(records)?;
    for record in records {
        verify_checkpoint_matches_chain(record.seq, &record.checkpoint, chain_hashes)?;
        verify_proof_fn(&record.checkpoint, &record.proof)?;
    }
    Ok(records.len())
}
