//! `handfest replay`: recorded decisions replayed offline against a ledger, and the report.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use handfest_core::ast::{AstError, MandateId};
use handfest_pep::{
    load_accepted_trust, replay_ledger, AcceptedTrustError, DirectoryRecords, ReplayReport,
    ReplayedEntry, StatedTrust,
};
use serde_json::{json, Map, Value};

#[derive(Debug, Args)]
#[command(group = clap::ArgGroup::new("accepted").required(true).multiple(true))]
pub(crate) struct ReplayCliArgs {
    /// Path to the SQLite ledger database file. It is audited and never changed.
    #[arg(long)]
    ledger: PathBuf,
    /// Directory of the decision records that `--capture` wrote. It is never changed.
    #[arg(long)]
    records: PathBuf,
    /// Trust policy JSON file under which decisions are accepted (repeatable).
    #[arg(long = "accept-trust-policy", group = "accepted")]
    policies: Vec<PathBuf>,
    /// Tenant for which the multi-tenant policies are accepted (repeatable).
    #[arg(long = "tenant", requires = "policies")]
    tenants: Vec<String>,
    /// Accept decisions that were made without a trust policy.
    #[arg(long, default_value_t = false, group = "accepted")]
    accept_unpinned: bool,
    /// Replay only the decision with this receipt hash (`sha256:<hex>`).
    #[arg(
        long,
        value_parser = parse_receipt_hash,
        help = "Replay only the decision with this receipt hash (sha256:<hex>)"
    )]
    receipt: Option<MandateId>,
}

fn parse_receipt_hash(raw: &str) -> Result<MandateId, AstError> {
    MandateId::parse(raw)
}

pub(crate) fn run_replay_cli(args: &ReplayCliArgs) -> ExitCode {
    // First of all, so that a refusal reads neither the ledger nor a record.
    let accepted = match load_accepted_trust(&args.policies, &args.tenants, args.accept_unpinned) {
        Ok(accepted) => accepted,
        Err(err) => {
            eprintln!("{}", trust_refusal_json(&err));
            return ExitCode::FAILURE;
        }
    };
    let records = DirectoryRecords::for_replay(&args.records);
    let report = replay_ledger(&args.ledger, &records, &accepted, args.receipt.as_ref());
    println!("{:#}", report_json(&report));
    ExitCode::from(report.result().exit_status())
}

/// The code, and the path where one file is at fault. Neither a message nor file content.
fn trust_refusal_json(err: &AcceptedTrustError) -> Value {
    let mut line = json!({ "error": "replay_config_failed", "code": err.code() });
    if let Some(path) = err.path() {
        line["path"] = json!(path.display().to_string());
    }
    line
}

fn report_json(report: &ReplayReport) -> Value {
    let entries: Vec<Value> = report.entries().iter().map(entry_json).collect();
    let mut value = json!({
        "result": report.result().code(),
        "scope": report.scope().code(),
        "checks": {
            "order": report.order().code(),
            "charges": report.charges().code(),
            "totals": report.totals().code(),
            "checkpoint": report.checkpoint().code(),
        },
        "entries": entries,
        "carried_unreconstructed_sums": report.carried_unreconstructed_sums(),
        "other_files": report.other_files(),
    });
    if let Some(cause) = report.cause() {
        value["cause"] = json!(cause.code());
    }
    value
}

fn entry_json(entry: &ReplayedEntry) -> Value {
    let mut value = Map::new();
    if let Some(position) = entry.position {
        value.insert("position".into(), json!(position));
    }
    let hash = entry.receipt_hash.to_string();
    value.insert("receipt_hash".into(), json!(hash));
    value.insert("result".into(), json!(entry.cause.result().code()));
    value.insert("cause".into(), json!(entry.cause.code()));
    match &entry.trust {
        None => {}
        Some(StatedTrust::Unpinned) => {
            value.insert("trust".into(), json!("unpinned"));
        }
        Some(StatedTrust::Policy { policy, tenant }) => {
            value.insert("trust".into(), json!(policy.to_string()));
            if let Some(tenant) = tenant {
                value.insert("tenant".into(), json!(tenant.to_string()));
            }
        }
    }
    Value::Object(value)
}
