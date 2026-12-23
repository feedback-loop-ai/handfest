//! `handfest transition-ledger` and the coverage that audit and transition report.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use handfest_ledger::{
    canonical_checkpoint_sidecar_path, json_file_name, CommittedSum, HistoryState, LedgerCoverage,
    LedgerError, LedgerFormat, LostRecord, SqliteLedger, SumCoverage, TransitionRefusal,
    TransitionRequest, UnpublishedCheckpoint, WitnessCoverage, WitnessPolicy, WitnessRegistry,
};
use serde_json::{json, Value};

use crate::repair::{report, with_repair_command, CommandFailure};
use crate::revoke::verify_stored_revocations_signatures;

#[derive(Debug, clap::Args)]
pub(crate) struct TransitionLedgerCliArgs {
    /// Path to the v1 SQLite ledger database file.
    #[arg(long)]
    pub(crate) ledger: PathBuf,
}

pub(crate) fn run_transition_cli(args: &TransitionLedgerCliArgs) -> ExitCode {
    let registry = WitnessRegistry::with_defaults();
    report(execute_transition(&args.ledger, &registry))
}

/// Transitions a ledger beside its canonical log, which strict writers use.
pub(crate) fn execute_transition(
    ledger: &Path,
    registry: &WitnessRegistry,
) -> Result<Value, CommandFailure> {
    let transitioned = canonical_checkpoint_sidecar_path(ledger).and_then(|log| {
        let request = TransitionRequest {
            ledger,
            log: &log,
            registry,
            policy: WitnessPolicy::SyncStrict,
        };
        SqliteLedger::transition(&request, |stored| {
            verify_stored_revocations_signatures(stored)
                .map(|_| ())
                .map_err(|err| err.to_string())
        })
    });
    match transitioned {
        Ok(coverage) => Ok(json!({
            "status": "transitioned",
            "coverage": coverage_json(&coverage),
        })),
        Err(err) => Err(CommandFailure {
            error: "ledger_transition_failed",
            code: classify_transition_error(&err),
            message: transition_failure_message(ledger, &err),
        }),
    }
}

fn transition_failure_message(ledger: &Path, err: &LedgerError) -> String {
    let is_unpublished = matches!(
        err,
        LedgerError::TransitionRefused(TransitionRefusal::UnpublishedCheckpoint { .. })
    );
    if is_unpublished {
        with_repair_command(&err.to_string(), ledger)
    } else {
        err.to_string()
    }
}

pub(crate) fn classify_transition_error(err: &LedgerError) -> &'static str {
    match err {
        LedgerError::NotFound(_) => "missing_ledger",
        LedgerError::PreRevocation(_) => "pre_revocation_ledger",
        LedgerError::Integrity(_) | LedgerError::RevocationEvidenceBindingMismatch => {
            "invalid_ledger"
        }
        LedgerError::Witness(_) => "witness_error",
        LedgerError::PublishedRecordLost { .. } => "published_record_lost",
        LedgerError::CheckpointNameUnavailable { .. } => "checkpoint_name_unavailable",
        LedgerError::TransitionRefused(refusal) => match refusal {
            TransitionRefusal::AlreadyTransitioned => "already_transitioned",
            TransitionRefusal::RevocationRejected(_) => "revocation_rejected",
            TransitionRefusal::UncoveredCheckpointTail { .. } => "uncovered_checkpoint_tail",
            TransitionRefusal::UnpublishedCheckpoint { .. } => "unpublished_checkpoint",
        },
        LedgerError::Storage(_)
        | LedgerError::Json(_)
        | LedgerError::QuotaAccounting(_)
        | LedgerError::TransitionRequired(_)
        | LedgerError::RepairRequired { .. }
        | LedgerError::CheckpointUnpublished { .. }
        | LedgerError::RepairRefused(_) => "storage_error",
    }
}

pub(crate) fn coverage_json(coverage: &LedgerCoverage) -> Value {
    let calls = coverage.calls.iter().map(|call| {
        json!({
            "mandate_id": call.mandate_id.to_string(),
            "carried": call.carried,
            "committed": call.committed,
            "stored": call.stored,
        })
    });
    json!({
        "format": match coverage.format {
            LedgerFormat::V1 => "v1",
            LedgerFormat::V2 => "v2",
        },
        "history": match coverage.history {
            HistoryState::Complete => "complete",
            HistoryState::Partial => "partial",
        },
        "boundary": coverage.boundary.map(|boundary| json!({
            "last_v1_seq": boundary.last_v1_seq,
            "last_v1_receipt_hash": boundary.last_v1_receipt_hash.to_string(),
        })),
        "calls": calls.collect::<Vec<_>>(),
        "sums": coverage.sums.iter().map(sum_json).collect::<Vec<_>>(),
    })
}

fn sum_json(sum: &SumCoverage) -> Value {
    let (committed, status) = match &sum.committed {
        CommittedSum::Exact(amount) => (Some(amount.to_string()), "exact"),
        CommittedSum::NotRecorded => (None, "not_recorded"),
        CommittedSum::NotRepresentable => (None, "not_representable"),
    };
    json!({
        "mandate_id": sum.mandate_id.to_string(),
        "unit": sum.unit,
        "field": sum.field,
        "history": match sum.history {
            HistoryState::Complete => "complete",
            HistoryState::Partial => "carried_not_reconstructed",
        },
        "carried": sum.carried.as_ref().map(ToString::to_string),
        "committed": committed,
        "committed_status": status,
        "stored": sum.stored.to_string(),
    })
}

pub(crate) fn external_coverage_json(coverage: &WitnessCoverage) -> Value {
    json!({
        "verified": coverage.checkpoints > 0,
        "through_seq": coverage.through_seq,
        "through_revocation_seq": coverage.through_revocation_seq,
        "includes_boundary": coverage.includes_boundary,
    })
}

pub(crate) fn unpublished_json(unpublished: &UnpublishedCheckpoint) -> Value {
    json!({
        "staged": unpublished.staged.code(),
        "in_ledger": unpublished.in_ledger,
    })
}

pub(crate) fn lost_checkpoints_json(lost: &[LostRecord]) -> Value {
    let entries = lost.iter().map(|record| {
        let name = json_file_name(&record.suffix);
        let mut entry = json!({"copy": name.text, "fault": record.fault.code()});
        if let Some(encoding) = name.encoding {
            entry["encoding"] = Value::from(encoding);
        }
        entry
    });
    entries.collect()
}
