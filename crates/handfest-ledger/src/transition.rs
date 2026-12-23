//! The one-way transition of a v1 ledger to the v2 layout.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use handfest_core::ast::MandateId;
use rusqlite::{Transaction, TransactionBehavior};

use crate::audit::{reconcile_in_tx, LedgerSource};
use crate::checkpoint_store::{load_log, open_log, read_log_bytes, SidecarLoad};
use crate::history::{insert_boundary, Boundary};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::log_files::{
    check_names, checkpoint_staged_paths, create_with_log_access, is_present, published_path,
    storage_error, sync_directory,
};
use crate::preflight_open::validate_file_path;
use crate::reconcile::Reconciled;
use crate::retained::{check_retained_copies, first_covers_revocation};
use crate::schema::{quote_path, verify_schema_integrity, LedgerLayout, V2_TABLES, V2_TOMBSTONES};
use crate::staged::staged_file_exists;
use crate::witness::{StoredCheckpoint, WitnessError, WitnessPolicy, WitnessRegistry};
use crate::witness_audit::{
    policy_requires_checkpoint, require_log_path, verify_policy_tail_coverage,
    verify_records_against_chain,
};
use crate::{LedgerChainHashes, LedgerCoverage, LedgerError, SqliteLedger, StoredRevocation};

/// Why a ledger was not transitioned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransitionRefusal {
    AlreadyTransitioned,
    /// The host's authentication refused a stored revocation, for this reason.
    RevocationRejected(String),
    /// The log verifies but leaves a permit or revocation uncovered. A position is 0 for none.
    UncoveredCheckpointTail {
        covered_receipt_seq: u64,
        covered_revocation_seq: u64,
        latest_permit_seq: u64,
        latest_revocation_seq: u64,
    },
    /// An unpublished checkpoint is beside this log.
    UnpublishedCheckpoint {
        log: PathBuf,
    },
}

impl fmt::Display for TransitionRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyTransitioned => {
                f.write_str("the ledger is already in the v2 format; nothing was changed")
            }
            Self::RevocationRejected(reason) => {
                write!(f, "a stored revocation was rejected: {reason}")
            }
            Self::UncoveredCheckpointTail {
                covered_receipt_seq,
                covered_revocation_seq,
                latest_permit_seq,
                latest_revocation_seq,
            } => write!(
                f,
                "the checkpoint log covers receipt {covered_receipt_seq} and revocation {covered_revocation_seq}, but the ledger has a permit at {latest_permit_seq} and a revocation at {latest_revocation_seq} (0 for none); a host that batches checkpoints must use its library call with its own policy and keep its log"
            ),
            Self::UnpublishedCheckpoint { log } => write!(
                f,
                "checkpoint log {} has an unpublished checkpoint, which must be repaired before the transition",
                quote_path(log)
            ),
        }
    }
}

fn refuse(refusal: TransitionRefusal) -> LedgerError {
    LedgerError::TransitionRefused(refusal)
}

/// What [`SqliteLedger::transition`] works on and judges by.
#[derive(Debug, Clone, Copy)]
pub struct TransitionRequest<'a> {
    pub ledger: &'a Path,
    /// The checkpoint log that the writers of this ledger use, or its canonical path.
    pub log: &'a Path,
    pub registry: &'a WitnessRegistry,
    /// The tail policy of the host: `SyncStrict` or `BatchEvery`.
    pub policy: WitnessPolicy,
}

impl SqliteLedger {
    /// Moves a v1 ledger to the v2 layout in one transaction and returns what it then covers.
    ///
    /// Every row, hash, link and sequence number is kept. `authenticate` checks the signatures of
    /// the stored revocations and gives its reason for a refusal. A retained copy is made of every
    /// record in the log that is the first to cover a revocation.
    pub fn transition(
        request: &TransitionRequest<'_>,
        authenticate: impl FnOnce(&[StoredRevocation]) -> Result<(), String>,
    ) -> Result<LedgerCoverage, LedgerError> {
        request.policy.validate()?;
        if request.policy == WitnessPolicy::Disabled {
            return Err(LedgerError::Witness(WitnessError::InvalidConfig(
                "the transition needs SyncStrict or BatchEvery; Disabled would verify no checkpoint tail"
                    .to_string(),
            )));
        }
        require_log_path(request.log)?;
        validate_file_path(request.ledger, "SqliteLedger::transition")?;

        let mut ledger = Self::open_existing_unclassified(request.ledger)?;
        require_v1(ledger.classify()?, ledger.path())?;
        ledger.set_rollback_mode("delete")?;
        #[cfg(test)]
        faults::check(Step::JournalModeSet)?;
        let (conn, path) = ledger.connection_mut()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Exclusive)?;
        require_v1(verify_schema_integrity(&tx)?, path)?;
        let source = LedgerSource { conn: &tx, path };
        let v1 = reconcile_in_tx(source)?;
        authenticate(&v1.revocations)
            .map_err(|reason| refuse(TransitionRefusal::RevocationRejected(reason)))?;
        let saved = verify_log(request, &v1.chain_hashes)?;

        rebuild(&tx, &v1)?;
        #[cfg(test)]
        faults::check(Step::LayoutRebuilt)?;
        let coverage = reconcile_in_tx(source)?.coverage;
        // Declared after `tx`: a failure removes the copies before the lock is released.
        let copies = Copies::make(request.log, &saved)?;
        #[cfg(test)]
        faults::check(Step::Commit)?;
        tx.execute_batch("COMMIT")?;
        copies.keep();
        Ok(coverage)
    }
}

fn require_v1(layout: LedgerLayout, path: &Path) -> Result<(), LedgerError> {
    match layout {
        LedgerLayout::V1 => Ok(()),
        LedgerLayout::V2 => Err(refuse(TransitionRefusal::AlreadyTransitioned)),
        LedgerLayout::Empty | LedgerLayout::PreRevocation => layout.require_readable(path),
    }
}

/// Checks everything beside the log and returns the raw lines that need a retained copy.
fn verify_log(
    request: &TransitionRequest<'_>,
    hashes: &LedgerChainHashes,
) -> Result<Vec<Vec<u8>>, LedgerError> {
    let log = request.log;
    check_retained_copies(log)?;
    if staged_file_exists(log)? {
        let log = log.to_path_buf();
        return Err(refuse(TransitionRefusal::UnpublishedCheckpoint { log }));
    }
    let raw = read_log_bytes(log)?;
    let records = match load_log(log, raw.as_deref())? {
        // A deleted log cannot be told from a ledger that was never witnessed.
        SidecarLoad::Missing if request.policy == WitnessPolicy::SyncStrict => {
            return Ok(Vec::new());
        }
        SidecarLoad::Missing | SidecarLoad::Empty => Vec::new(),
        SidecarLoad::Records(records) => records,
    };
    verify_records_against_chain(&records, hashes, |cp, proof| {
        request
            .registry
            .verify(cp, proof)
            .map_err(LedgerError::from)
    })?;
    require_covered_tail(request.policy, &records, hashes)?;

    let raw = raw.unwrap_or_default();
    let lines = raw.split_inclusive(|byte| *byte == b'\n');
    let mut previous = None;
    let mut saved = Vec::new();
    for (record, line) in records.iter().zip(lines) {
        let first = first_covers_revocation(previous, &record.checkpoint);
        if first && !is_present(&published_path(log, line))? {
            saved.push(line.to_vec());
        }
        previous = Some(&record.checkpoint);
    }
    if !saved.is_empty() {
        check_names(log)?;
    }
    Ok(saved)
}

/// Refuses a verified log that leaves more uncovered than `policy` accepts.
fn require_covered_tail(
    policy: WitnessPolicy,
    records: &[StoredCheckpoint],
    hashes: &LedgerChainHashes,
) -> Result<(), LedgerError> {
    let last = records.last();
    let covered = match last {
        Some(last) => verify_policy_tail_coverage(policy, last, hashes).is_ok(),
        None => !policy_requires_checkpoint(policy, hashes),
    };
    if covered {
        return Ok(());
    }
    let latest_revocation_seq = u64::try_from(hashes.revocation_hashes.len())
        .map_err(|_| LedgerError::Integrity("local revocation count overflow".to_string()))?;
    Err(refuse(TransitionRefusal::UncoveredCheckpointTail {
        covered_receipt_seq: last.map_or(0, |record| record.checkpoint.receipt_seq),
        covered_revocation_seq: last.map_or(0, |record| record.checkpoint.revocation_seq),
        latest_permit_seq: hashes.last_permit_seq.unwrap_or(0),
        latest_revocation_seq,
    }))
}

/// Builds the v2 layout from the audited v1 tables. The counter tables stay as they are.
fn rebuild(tx: &Transaction<'_>, v1: &Reconciled) -> Result<(), LedgerError> {
    for ddl in V2_TABLES {
        tx.execute_batch(ddl)?;
    }
    tx.execute_batch(
        "INSERT INTO receipts_v1 SELECT * FROM receipts ORDER BY seq;
         INSERT INTO revocation_log SELECT * FROM revocations ORDER BY seq;
         DROP TABLE receipts;
         DROP TABLE revocations;",
    )?;
    for ddl in V2_TOMBSTONES {
        tx.execute_batch(ddl)?;
    }
    insert_boundary(tx, &carried_boundary(v1)?)
}

/// Takes the audited v1 counters over as they stand.
fn carried_boundary(v1: &Reconciled) -> Result<Boundary, LedgerError> {
    let calls = v1.coverage.calls.iter();
    let sums = v1.coverage.sums.iter().map(|sum| {
        let key = (sum.mandate_id, sum.unit.clone(), sum.field.clone());
        (key, sum.stored)
    });
    Ok(Boundary {
        v1_count: u64::try_from(v1.receipts)
            .map_err(|_| LedgerError::Integrity("v1 record count overflow".to_string()))?,
        v1_tip: v1
            .chain_hashes
            .receipt_hashes
            .last()
            .copied()
            .map(MandateId),
        calls: calls.map(|call| (call.mandate_id, call.stored)).collect(),
        sums: sums.collect(),
    })
}

/// The retained copies that this run made. Dropping them unkept removes them again.
struct Copies<'a> {
    log: &'a Path,
    copying: PathBuf,
    made: Vec<PathBuf>,
    kept: bool,
}

impl<'a> Copies<'a> {
    fn make(log: &'a Path, lines: &[Vec<u8>]) -> Result<Self, LedgerError> {
        let mut copies = Self {
            log,
            copying: checkpoint_staged_paths(log).copying,
            made: Vec::new(),
            kept: lines.is_empty(),
        };
        for line in lines {
            copies.add(line)?;
        }
        if !lines.is_empty() {
            #[cfg(test)]
            faults::check(Step::CopyDirectorySync)?;
            sync_directory(log).map_err(|err| storage_error("sync the directory of", log, &err))?;
        }
        Ok(copies)
    }

    /// Writes one copy under a name that no check reads, and renames it once it is durable.
    fn add(&mut self, line: &[u8]) -> Result<(), LedgerError> {
        match fs::remove_file(&self.copying) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                return Err(storage_error("remove", &self.copying, &err));
            }
            Ok(()) | Err(_) => {}
        }
        let mut file = create_with_log_access(&self.copying, open_log(self.log)?.as_ref())?;
        #[cfg(test)]
        faults::check(Step::CopyWrite)?;
        file.write_all(line)
            .and_then(|()| {
                #[cfg(test)]
                faults::check_io(Step::CopySync)?;
                file.sync_all()
            })
            .map_err(|err| storage_error("write", &self.copying, &err))?;
        let target = published_path(self.log, line);
        #[cfg(test)]
        faults::check(Step::CopyRename)?;
        fs::rename(&self.copying, &target).map_err(|err| storage_error("retain", &target, &err))?;
        self.made.push(target);
        Ok(())
    }

    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Copies<'_> {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        // The transition is refused with its own error. A copy that stays is one of a line that the
        // log holds, and nothing reads the copying file.
        for path in self.made.iter().chain([&self.copying]) {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(all(test, unix))]
#[path = "transition_tests.rs"]
mod tests;
