//! `handfest upgrade-ledger`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use handfest_anchors::AnchorRevocationAuthenticator;
use handfest_ledger::{LedgerError, SqliteLedger, UpgradeError};
use serde_json::{json, Value};

use crate::repair::{report, CommandFailure};
use crate::transition::coverage_json;

#[derive(Debug, clap::Args)]
pub(crate) struct UpgradeLedgerCliArgs {
    /// Path to the v2 SQLite ledger database file.
    #[arg(long)]
    pub(crate) ledger: PathBuf,
}

pub(crate) fn run_upgrade_cli(args: &UpgradeLedgerCliArgs) -> ExitCode {
    report(execute_upgrade(&args.ledger))
}

fn execute_upgrade(ledger: &Path) -> Result<Value, CommandFailure> {
    SqliteLedger::upgrade(ledger, &AnchorRevocationAuthenticator::default_registry())
        .map(|coverage| json!({"status": "upgraded", "coverage": coverage_json(&coverage)}))
        .map_err(|err| CommandFailure {
            error: "ledger_upgrade_failed",
            code: classify_upgrade_error(&err),
            message: err.to_string(),
        })
}

fn classify_upgrade_error(err: &UpgradeError) -> &'static str {
    let err = match err {
        UpgradeError::AlreadyUpgraded => return "already_upgraded",
        UpgradeError::Ledger(err) => err,
    };
    match err {
        LedgerError::NotFound(_) => "missing_ledger",
        LedgerError::TransitionRequired(_) => "transition_required",
        LedgerError::PreRevocation(_) => "pre_revocation_ledger",
        LedgerError::Integrity(_) | LedgerError::RevocationEvidenceBindingMismatch => {
            "invalid_ledger"
        }
        LedgerError::RevocationAuthentication { .. } => "revocation_rejected",
        LedgerError::Storage(_)
        | LedgerError::Json(_)
        | LedgerError::QuotaAccounting(_)
        | LedgerError::Witness(_)
        | LedgerError::RepairRequired { .. }
        | LedgerError::CheckpointUnpublished { .. }
        | LedgerError::PublishedRecordLost { .. }
        | LedgerError::CheckpointNameUnavailable { .. }
        | LedgerError::RepairRefused(_)
        | LedgerError::TransitionRefused(_) => "storage_error",
    }
}
