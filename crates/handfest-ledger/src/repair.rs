//! Repair of an unpublished checkpoint: it publishes the staged record where the ledger holds its
//! write, sets it aside where that is known to be safe or chosen, and otherwise refuses unchanged.

use std::fmt;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use rusqlite::TransactionBehavior;

use crate::audit::{reconcile_in_tx, LedgerSource};
use crate::checkpoint_store::{
    create_log, open_log, open_log_for_append, parse_log, read_log_bytes, sync_log,
    validate_stored_checkpoint_chain, verify_checkpoint_matches_chain,
};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::log_files::{
    check_names, checkpoint_staged_paths, is_present, renew_access, set_aside_path, storage_error,
    sync_directory, take_owner,
};
use crate::preflight_open::validate_file_path;
use crate::retained::check_retained_copies;
use crate::schema::{printed_command, quote_path};
use crate::staged::{move_to, read_staged_files, retain, StagedContent, StagedFiles};
use crate::witness::{LedgerCheckpoint, StoredCheckpoint, WitnessPolicy};
use crate::witness_audit::{
    ledger_holds, policy_requires_checkpoint, require_log_path, verify_policy_tail_coverage,
};
use crate::{LedgerChainHashes, LedgerError, SqliteLedger};

/// What a repair did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairStatus {
    Published,
    AlreadyPublished,
    SetAside,
    NothingToRepair,
}

impl RepairStatus {
    /// The name of the status in reports.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::AlreadyPublished => "already_published",
            Self::SetAside => "set_aside",
            Self::NothingToRepair => "nothing_to_repair",
        }
    }
}

/// The result of a repair that did not refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairOutcome {
    pub status: RepairStatus,
    /// The hash of the staged record. Absent with nothing to repair or a partly written file.
    pub record_hash: Option<String>,
    /// The file that now holds the record.
    pub retained_file: Option<PathBuf>,
    /// The position of the last record of the log, or 0 without one.
    pub through_seq: u64,
    pub through_revocation_seq: u64,
    /// Whether a permit or revocation is later than that record.
    pub uncovered_tail: bool,
}

/// Why a staged file cannot be repaired as one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StagedRecordFault {
    Unreadable(PathBuf),
    BothPresent {
        pending: PathBuf,
        committed: PathBuf,
    },
    SetAsideNameTaken(PathBuf),
}

/// A repair that changed nothing. The ledger refusals name the ledger, the others a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairRefusal {
    InvalidLog(String),
    InvalidStagedRecord(StagedRecordFault),
    /// The ledger lacks a write that is known to have committed.
    CommittedRecordNotInLedger(PathBuf),
    /// The commit is not known and the ledger lacks more than that write's own entry.
    LedgerRestoredOrAltered(PathBuf),
    /// The commit is not known and the ledger lacks only that write's own entry.
    UnconfirmedRecordNotInLedger(PathBuf),
}

impl fmt::Display for RepairRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const KEEP: &str = "nothing was changed; keep every file and follow \"Unreadable unpublished checkpoint\" in docs/reference/cli.md";
        match self {
            Self::InvalidLog(message) => write!(f, "{message}; nothing was changed"),
            Self::InvalidStagedRecord(StagedRecordFault::Unreadable(path)) => write!(
                f,
                "unpublished checkpoint {} cannot be read as one record; {KEEP}",
                quote_path(path)
            ),
            Self::InvalidStagedRecord(StagedRecordFault::BothPresent { pending, committed }) => {
                write!(
                    f,
                    "{} and {} both exist; {KEEP}",
                    quote_path(pending),
                    quote_path(committed)
                )
            }
            Self::InvalidStagedRecord(StagedRecordFault::SetAsideNameTaken(path)) => write!(
                f,
                "{} already holds other bytes than the record to be set aside; nothing was changed; move that file aside, keeping it, and run the repair again",
                quote_path(path)
            ),
            Self::CommittedRecordNotInLedger(ledger) => write!(
                f,
                "ledger {} does not hold a write that its unpublished checkpoint records as committed; it may have been restored from an older copy; nothing was changed",
                quote_path(ledger)
            ),
            Self::LedgerRestoredOrAltered(ledger) => write!(
                f,
                "ledger {} lacks more than the write of its unpublished checkpoint; it was restored from an older copy or altered; nothing was changed",
                quote_path(ledger)
            ),
            Self::UnconfirmedRecordNotInLedger(ledger) => write!(
                f,
                "ledger {} does not hold the write of its unpublished checkpoint; either the write never committed or the ledger was restored from an older copy; nothing was changed; only after establishing that it was not restored, run: {}",
                quote_path(ledger),
                printed_command(
                    "handfest repair-checkpoint --ledger",
                    ledger,
                    " --set-aside-unconfirmed"
                )
            ),
        }
    }
}

fn refuse(refusal: RepairRefusal) -> LedgerError {
    LedgerError::RepairRefused(refusal)
}

/// Repairs the unpublished checkpoint beside `log`, if there is one, against the ledger at `ledger`.
///
/// It holds one exclusive ledger transaction throughout and writes nothing to the ledger. It only
/// ever appends to the log and deletes no record. It checks the structure of the ledger and not the
/// signatures of its stored revocations: a repaired checkpoint attests history, and enforcing
/// operations still authenticate every row. `set_aside_unconfirmed` allows it to set aside a
/// record whose write the ledger lacks where the commit is not known and nothing else is missing.
pub fn repair_checkpoint(
    ledger: &Path,
    log: &Path,
    set_aside_unconfirmed: bool,
) -> Result<RepairOutcome, LedgerError> {
    require_log_path(log)?;
    validate_file_path(ledger, "repair_checkpoint")?;
    let mut ledger = SqliteLedger::open_existing_unclassified(ledger)?;
    ledger.classify()?.require_readable(ledger.path())?;
    let (conn, path) = ledger.connection_mut()?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Exclusive)?;
    let hashes = reconcile_in_tx(LedgerSource { conn: &tx, path })?.chain_hashes;
    // `tx` never commits: dropping it gives up the lock without a write.
    Repair {
        ledger: path,
        log,
        hashes: &hashes,
        set_aside_unconfirmed,
    }
    .run()
}

struct Repair<'a> {
    ledger: &'a Path,
    log: &'a Path,
    hashes: &'a LedgerChainHashes,
    set_aside_unconfirmed: bool,
}

/// The log as its complete lines and the bytes after the last newline.
struct LogParts {
    records: Vec<StoredCheckpoint>,
    lines: Vec<u8>,
    tail: Vec<u8>,
}

impl LogParts {
    fn ends_with_line(&self, line: &[u8]) -> bool {
        self.lines
            .strip_suffix(line)
            .is_some_and(|before| before.is_empty() || before.ends_with(b"\n"))
    }
}

/// A complete staged record that repair is about to act on.
struct StagedLine {
    path: PathBuf,
    file: File,
    line: Vec<u8>,
    record: StoredCheckpoint,
    marked: bool,
}

impl Repair<'_> {
    fn run(&self) -> Result<RepairOutcome, LedgerError> {
        check_retained_copies(self.log)?;
        let log = self.read_log()?;
        let staged = match read_staged_files(self.log)? {
            StagedFiles::None if log.tail.is_empty() => {
                return Ok(self.outcome(RepairStatus::NothingToRepair, None, None, &log.records));
            }
            StagedFiles::None => {
                return Err(
                    self.invalid_log("ends in part of a line that no staged record explains")
                );
            }
            StagedFiles::Both => {
                let paths = checkpoint_staged_paths(self.log);
                let (pending, committed) = (paths.pending, paths.committed);
                return Err(invalid_staged_record(StagedRecordFault::BothPresent {
                    pending,
                    committed,
                }));
            }
            StagedFiles::One(staged) => staged,
        };
        check_names(self.log)?;
        let path = staged.path;
        match staged.content {
            // A commit only follows a complete synced line, so no write came of this one.
            StagedContent::Partial { file, bytes } if log.tail.is_empty() => {
                self.set_aside(&path, &file, &bytes, None, &log)
            }
            StagedContent::Partial { .. } | StagedContent::Unreadable => {
                Err(invalid_staged_record(StagedRecordFault::Unreadable(path)))
            }
            StagedContent::Record {
                file,
                line,
                record,
                marked,
            } => {
                let record = *record;
                let staged = StagedLine {
                    path,
                    file,
                    line,
                    record,
                    marked,
                };
                self.settle(&staged, log)
            }
        }
    }

    fn invalid_log(&self, fault: &str) -> LedgerError {
        refuse(RepairRefusal::InvalidLog(format!(
            "checkpoint sidecar '{}' {fault}",
            self.log.display()
        )))
    }

    fn read_log(&self) -> Result<LogParts, LedgerError> {
        let mut lines = read_log_bytes(self.log)
            .map_err(as_invalid_log)?
            .unwrap_or_default();
        let last_newline = lines.iter().rposition(|byte| *byte == b'\n');
        let tail = lines.split_off(last_newline.map_or(0, |last| last + 1));
        let records = if lines.is_empty() {
            Vec::new()
        } else {
            parse_log(self.log, &lines).map_err(as_invalid_log)?
        };
        for record in &records {
            verify_checkpoint_matches_chain(record.seq, &record.checkpoint, self.hashes)
                .map_err(as_invalid_log)?;
        }
        Ok(LogParts {
            records,
            lines,
            tail,
        })
    }

    /// Applies the first matching row of the repair table to a complete record.
    fn settle(&self, staged: &StagedLine, mut log: LogParts) -> Result<RepairOutcome, LedgerError> {
        if log.tail.is_empty() && log.ends_with_line(&staged.line) {
            self.publish(staged, &[])?;
            return self.retain(staged, RepairStatus::AlreadyPublished, &log.records);
        }
        self.require_extension(staged, &log)?;
        let checkpoint = &staged.record.checkpoint;
        if ledger_holds(checkpoint, self.hashes) {
            self.publish(staged, &staged.line[log.tail.len()..])?;
            log.records.push(staged.record.clone());
            return self.retain(staged, RepairStatus::Published, &log.records);
        }
        let ledger = self.ledger.to_path_buf();
        if staged.marked || !log.tail.is_empty() {
            return Err(refuse(RepairRefusal::CommittedRecordNotInLedger(ledger)));
        }
        let covered = log.records.last().map(|record| &record.checkpoint);
        if !lacks_only_own_entry(checkpoint, covered, self.hashes) {
            return Err(refuse(RepairRefusal::LedgerRestoredOrAltered(ledger)));
        }
        if !self.set_aside_unconfirmed {
            return Err(refuse(RepairRefusal::UnconfirmedRecordNotInLedger(ledger)));
        }
        let hash = Some(staged.record.record_hash.clone());
        self.set_aside(&staged.path, &staged.file, &staged.line, hash, &log)
    }

    /// Refuses a record that does not follow the last complete line, or a partial line that is not
    /// the start of this record.
    fn require_extension(&self, staged: &StagedLine, log: &LogParts) -> Result<(), LedgerError> {
        let mut extended = log.records.clone();
        extended.push(staged.record.clone());
        validate_stored_checkpoint_chain(&extended).map_err(as_invalid_log)?;
        if staged.line.starts_with(&log.tail) {
            Ok(())
        } else {
            Err(self.invalid_log("ends in part of a line that the staged record does not explain"))
        }
    }

    /// Appends the bytes that the log lacks, and makes the log and its name durable. A readable
    /// line does not show that: its writer may have died, or failed, before its sync.
    fn publish(&self, staged: &StagedLine, missing: &[u8]) -> Result<(), LedgerError> {
        let existing = open_log_for_append(self.log)?;
        renew_access(&staged.path, &staged.file, existing.as_ref())?;
        let mut file = if let Some(file) = existing {
            file
        } else {
            let file = create_log(self.log)?;
            take_owner(&file, &staged.file)
                .map_err(|err| storage_error("set the owner of", self.log, &err))?;
            file
        };
        #[cfg(test)]
        faults::check(Step::Append)?;
        file.write_all(missing)
            .map_err(|err| storage_error("append to", self.log, &err))?;
        sync_log(&file, self.log)?;
        #[cfg(test)]
        faults::check(Step::LogDirectorySync)?;
        sync_directory(self.log)
            .map_err(|err| storage_error("sync the directory of", self.log, &err))
    }

    fn retain(
        &self,
        staged: &StagedLine,
        status: RepairStatus,
        records: &[StoredCheckpoint],
    ) -> Result<RepairOutcome, LedgerError> {
        let target = retain(self.log, &staged.path, &staged.line)
            .map_err(|err| storage_error("retain", &staged.path, &err))?;
        let hash = staged.record.record_hash.clone();
        Ok(self.outcome(status, Some(hash), Some(target), records))
    }

    fn set_aside(
        &self,
        staged: &Path,
        file: &File,
        bytes: &[u8],
        record_hash: Option<String>,
        log: &LogParts,
    ) -> Result<RepairOutcome, LedgerError> {
        let target = set_aside_path(self.log, bytes);
        if is_present(&target)? && !holds_exactly(&target, bytes) {
            return Err(invalid_staged_record(StagedRecordFault::SetAsideNameTaken(
                target,
            )));
        }
        renew_access(staged, file, open_log(self.log)?.as_ref())?;
        move_to(self.log, staged, &target)
            .map_err(|err| storage_error("set aside", staged, &err))?;
        let status = RepairStatus::SetAside;
        Ok(self.outcome(status, record_hash, Some(target), &log.records))
    }

    fn outcome(
        &self,
        status: RepairStatus,
        record_hash: Option<String>,
        retained_file: Option<PathBuf>,
        records: &[StoredCheckpoint],
    ) -> RepairOutcome {
        let last = records.last();
        let policy = WitnessPolicy::SyncStrict;
        let uncovered_tail = match last {
            Some(last) => verify_policy_tail_coverage(policy, last, self.hashes).is_err(),
            None => policy_requires_checkpoint(policy, self.hashes),
        };
        RepairOutcome {
            status,
            record_hash,
            retained_file,
            through_seq: last.map_or(0, |record| record.checkpoint.receipt_seq),
            through_revocation_seq: last.map_or(0, |record| record.checkpoint.revocation_seq),
            uncovered_tail,
        }
    }
}

fn invalid_staged_record(fault: StagedRecordFault) -> LedgerError {
    refuse(RepairRefusal::InvalidStagedRecord(fault))
}

/// An I/O failure stays one. Anything else says that the log is not one that repair can extend.
fn as_invalid_log(err: LedgerError) -> LedgerError {
    if matches!(err, LedgerError::Storage(_)) {
        err
    } else {
        refuse(RepairRefusal::InvalidLog(err.to_string()))
    }
}

fn holds_exactly(path: &Path, bytes: &[u8]) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
        && fs::read(path).is_ok_and(|held| held == bytes)
}

/// How the ledger relates to one of the two positions that a checkpoint records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Held,
    OwnAndAbsent,
    Other,
}

/// Whether the ledger lacks nothing of the staged checkpoint but one entry that its own write would
/// have added after everything that the log covers.
fn lacks_only_own_entry(
    staged: &LedgerCheckpoint,
    covered: Option<&LedgerCheckpoint>,
    hashes: &LedgerChainHashes,
) -> bool {
    if staged.ledger_tip_hash.is_some() && hashes.v2.is_none() {
        return false;
    }
    let receipt = receipt_side(staged, covered.map_or(0, |cp| cp.receipt_seq), hashes);
    let revocation = revocation_side(staged, covered.map_or(0, |cp| cp.revocation_seq), hashes);
    matches!(
        (receipt, revocation),
        (Side::OwnAndAbsent, Side::Held) | (Side::Held, Side::OwnAndAbsent)
    )
}

fn receipt_side(staged: &LedgerCheckpoint, covered: u64, hashes: &LedgerChainHashes) -> Side {
    let position = staged.receipt_seq;
    let receipt_held =
        position == 0 || hash_at(&hashes.receipt_hashes, position) == Some(staged.receipt_hash);
    let tip_held = match (staged.ledger_tip_hash, &hashes.v2) {
        (None, None) => true,
        (None, Some(v2)) => position <= v2.v1_count,
        (Some(_), None) => false,
        (Some(tip), Some(v2)) => v2.tip_at(position) == Some(tip),
    };
    if receipt_held && tip_held {
        Side::Held
    } else if !receipt_held && can_be_own(position, covered, hashes.receipt_hashes.len()) {
        Side::OwnAndAbsent
    } else {
        // An earlier entry was altered under an unchanged receipt, or more than one is missing.
        Side::Other
    }
}

fn revocation_side(staged: &LedgerCheckpoint, covered: u64, hashes: &LedgerChainHashes) -> Side {
    let position = staged.revocation_seq;
    if hash_at(&hashes.revocation_hashes, position) == staged.revocation_tip_hash {
        Side::Held
    } else if can_be_own(position, covered, hashes.revocation_hashes.len()) {
        Side::OwnAndAbsent
    } else {
        Side::Other
    }
}

fn hash_at(hashes: &[[u8; 32]], position: u64) -> Option<[u8; 32]> {
    let index = usize::try_from(position.checked_sub(1)?).ok()?;
    hashes.get(index).copied()
}

/// A position after everything that the log covers, whose predecessor the ledger has.
fn can_be_own(position: u64, covered: u64, held: usize) -> bool {
    position > covered && u64::try_from(held).is_ok_and(|held| held + 1 >= position)
}

#[cfg(all(test, unix))]
#[path = "repair_tests.rs"]
mod tests;
