//! `handfest repair-checkpoint` and the lines that name it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use handfest_core::ast::format_rfc3339_utc;
use handfest_core::revocation::RevocationId;
use handfest_ledger::{
    canonical_checkpoint_sidecar_path, json_file_name, printed_command, quote_path,
    repair_checkpoint, LedgerError, RepairOutcome, RepairRefusal, UnpublishedState,
};
use serde_json::{json, Value};

#[derive(Debug, clap::Args)]
pub(crate) struct RepairCheckpointCliArgs {
    /// Path to the SQLite ledger database file whose unpublished checkpoint is repaired.
    #[arg(long)]
    pub(crate) ledger: PathBuf,
    /// Set aside a record whose write the ledger lacks, after establishing that the ledger was not
    /// restored from an older copy.
    #[arg(long, default_value_t = false)]
    pub(crate) set_aside_unconfirmed: bool,
}

/// The repair command for a ledger, with the canonical path where it resolves.
pub(crate) fn repair_command(ledger: &Path) -> String {
    printed_command(
        "handfest repair-checkpoint --ledger",
        &canonical(ledger),
        "",
    )
}

pub(crate) fn with_repair_command(outcome: &str, ledger: &Path) -> String {
    format!("{outcome}; run: {}", repair_command(ledger))
}

/// The refusal of a witnessed write while a checkpoint is unpublished.
pub(crate) fn repair_required_message(ledger: &Path) -> String {
    let refusal = format!(
        "ledger {} has an unpublished checkpoint; witnessed writes are refused until it is repaired",
        quote_path(&canonical(ledger))
    );
    with_repair_command(&refusal, ledger)
}

/// What `revoke` prints for a ledger error. Only a write that committed and was marked is reported
/// as needing no new revoke.
pub(crate) fn revoke_failure_message(
    ledger: &Path,
    id: RevocationId,
    applies_from: i64,
    err: &LedgerError,
) -> String {
    match err {
        LedgerError::RepairRequired { .. } => repair_required_message(ledger),
        LedgerError::CheckpointUnpublished { state, .. } => {
            let outcome = match state {
                UnpublishedState::Committed => format!(
                    "revocation {id} is stored and applies from {}; it needs no new revoke unless the ledger is restored from an older copy; its checkpoint was not published",
                    format_rfc3339_utc(applies_from)
                ),
                UnpublishedState::CommittedWithError => format!(
                    "the commit reported an error but revocation {id} is in the ledger; durability is not confirmed; check with handfest audit after repair"
                ),
                UnpublishedState::CommittedUnmarked => format!(
                    "revocation {id} is in the ledger but its checkpoint could not be marked or retained; after any restore of the ledger revoke it again"
                ),
                UnpublishedState::Unknown => format!(
                    "the commit reported an error and the ledger could not be read; revocation {id} may or may not be stored; check with handfest audit after repair, and revoke it again if it is absent or after any restore of the ledger"
                ),
            };
            with_repair_command(&outcome, ledger)
        }
        LedgerError::PublishedRecordLost { .. }
        | LedgerError::TransitionRequired(_)
        | LedgerError::PreRevocation(_) => err.to_string(),
        LedgerError::NotFound(_)
        | LedgerError::Storage(_)
        | LedgerError::Json(_)
        | LedgerError::Integrity(_)
        | LedgerError::RevocationEvidenceBindingMismatch
        | LedgerError::RevocationAuthentication { .. }
        | LedgerError::QuotaAccounting(_)
        | LedgerError::Witness(_)
        | LedgerError::CheckpointNameUnavailable { .. }
        | LedgerError::RepairRefused(_)
        | LedgerError::TransitionRefused(_) => {
            format!("failed to record revocation in ledger: {err}")
        }
    }
}

fn canonical(ledger: &Path) -> PathBuf {
    fs::canonicalize(ledger).unwrap_or_else(|_| ledger.to_path_buf())
}

/// A failed ledger command as its one JSON object on stderr.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommandFailure {
    pub(crate) error: &'static str,
    pub(crate) code: &'static str,
    pub(crate) message: String,
}

/// Prints the result of a ledger command: exit 0 with JSON on stdout or exit 1 with JSON on stderr.
pub(crate) fn report(result: Result<Value, CommandFailure>) -> ExitCode {
    match result {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(failure) => {
            let payload = json!({
                "error": failure.error,
                "code": failure.code,
                "message": failure.message,
            });
            eprintln!("{payload}");
            ExitCode::FAILURE
        }
    }
}

pub(crate) fn run_repair_cli(args: &RepairCheckpointCliArgs) -> ExitCode {
    let repaired = canonical_checkpoint_sidecar_path(&args.ledger)
        .and_then(|log| repair_checkpoint(&args.ledger, &log, args.set_aside_unconfirmed));
    report(
        repaired
            .map(|outcome| outcome_json(&outcome))
            .map_err(|err| CommandFailure {
                error: "checkpoint_repair_failed",
                code: classify_repair_error(&err),
                message: err.to_string(),
            }),
    )
}

pub(crate) fn outcome_json(outcome: &RepairOutcome) -> Value {
    let mut output = json!({
        "status": outcome.status.code(),
        "record_hash": outcome.record_hash,
        "retained_file": null,
        "through_seq": outcome.through_seq,
        "through_revocation_seq": outcome.through_revocation_seq,
        "uncovered_tail": outcome.uncovered_tail,
    });
    if let Some(path) = &outcome.retained_file {
        let name = json_file_name(path.as_os_str());
        output["retained_file"] = Value::from(name.text);
        if let Some(encoding) = name.encoding {
            output["encoding"] = Value::from(encoding);
        }
    }
    output
}

pub(crate) fn classify_repair_error(err: &LedgerError) -> &'static str {
    match err {
        LedgerError::NotFound(_) => "missing_ledger",
        LedgerError::Integrity(_)
        | LedgerError::RevocationEvidenceBindingMismatch
        | LedgerError::RevocationAuthentication { .. }
        | LedgerError::PreRevocation(_) => "invalid_ledger",
        LedgerError::PublishedRecordLost { .. } => "published_record_lost",
        LedgerError::CheckpointNameUnavailable { .. } => "checkpoint_name_unavailable",
        LedgerError::RepairRefused(refusal) => match refusal {
            RepairRefusal::InvalidLog(_) => "invalid_log",
            RepairRefusal::InvalidStagedRecord(_) => "invalid_staged_record",
            RepairRefusal::CommittedRecordNotInLedger(_) => "committed_record_not_in_ledger",
            RepairRefusal::LedgerRestoredOrAltered(_) => "ledger_restored_or_altered",
            RepairRefusal::UnconfirmedRecordNotInLedger(_) => "unconfirmed_record_not_in_ledger",
        },
        LedgerError::Storage(_)
        | LedgerError::Json(_)
        | LedgerError::QuotaAccounting(_)
        | LedgerError::Witness(_)
        | LedgerError::TransitionRequired(_)
        | LedgerError::RepairRequired { .. }
        | LedgerError::CheckpointUnpublished { .. }
        | LedgerError::TransitionRefused(_) => "storage_error",
    }
}

#[cfg(test)]
#[path = "repair_tests.rs"]
mod tests;
