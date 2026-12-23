//! `handfest check`: one authorization request ruled on and recorded, and its ledger errors.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{ArgGroup, Args};
use handfest_anchors::{
    verify_chain, verify_revocations, AnchorRevocationAuthenticator, SignedMandate,
    SignedRevocation,
};
use handfest_core::ast::{parse_rfc3339_utc, KeyId};
use handfest_core::gate::{ActionRequest, RevocationSnapshot, VerifiedFacts};
use handfest_core::receipt::ReceiptV2;
use handfest_core::Verdict;
use handfest_ledger::{LedgerError, SqliteLedger, UnpublishedState};
use handfest_pep::{
    resolve_trust_inputs, Capture, CaptureFailure, CaptureSources, ChainEnvelopes,
    DirectoryRecords, PolicyDocument, RecordDirError, TrustConfigError, TrustFlags, TrustInputs,
};
use serde_json::{json, Value};

use crate::facts::parse_facts_arg;
use crate::load_signed_mandates;
use crate::policy_check::resolve_policy_map_request;
use crate::repair::{repair_required_message, with_repair_command};
use crate::revoke::{load_and_verify_revocations, load_envelope};
use crate::witness::{
    evaluate_with_witness, validate_witness_mode, WitnessMode, WitnessedEvalContext,
    WitnessedWriteError,
};

#[path = "check_candidates.rs"]
mod candidates;

use candidates::{cmd_check_candidates, CandidateFiles};

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("grant").args(["chain", "candidate"]).required(true)))]
pub(crate) struct CheckCliArgs {
    /// Path to the SQLite ledger database file.
    #[arg(long)]
    ledger: PathBuf,
    /// Ordered signed mandate JSON files (root first, leaf last).
    #[arg(long, num_args = 1..)]
    chain: Vec<PathBuf>,
    #[command(flatten)]
    candidates: CandidateFiles,
    /// Concrete requesting actor KeyId (e.g. ed25519:<hex>).
    #[arg(long)]
    actor_key: String,
    /// Concrete action identifier (e.g. git.pr.merge). Mutually exclusive with --policy-map.
    #[arg(
        long,
        required_unless_present = "policy_map",
        conflicts_with = "policy_map"
    )]
    action: Option<String>,
    /// Concrete resource kind (e.g. repo). Mutually exclusive with --policy-map.
    #[arg(
        long,
        required_unless_present = "policy_map",
        conflicts_with = "policy_map"
    )]
    resource_kind: Option<String>,
    /// Concrete resource identifier (e.g. feedback-loop-ai/handfest). Mutually exclusive with --policy-map.
    #[arg(
        long,
        required_unless_present = "policy_map",
        conflicts_with = "policy_map"
    )]
    resource_id: Option<String>,
    /// Gate-verified facts as a JSON object string (or @file / path to JSON file).
    #[arg(long, default_value = "{}", conflicts_with = "policy_map")]
    facts: String,
    /// Path to a ToolPolicyMap JSON file (shared schema with handfest-mcp).
    #[arg(long, requires = "tool_name")]
    policy_map: Option<PathBuf>,
    /// Concrete tool name to resolve against --policy-map.
    #[arg(long, requires = "policy_map")]
    tool_name: Option<String>,
    /// Tool arguments JSON object (or '-' to read raw UTF-8 JSON from stdin).
    #[arg(long, default_value = "{}", requires = "policy_map")]
    tool_input: String,
    /// Explicit evaluation UTC timestamp in RFC 3339 format (YYYY-MM-DDTHH:MM:SSZ).
    #[arg(long)]
    now: String,
    /// Fail closed unless the ledger already exists and has a valid initialized schema.
    #[arg(long, default_value_t = false)]
    require_existing_ledger: bool,
    /// Optional signed revocation JSON files to enforce alongside ledger revocations (repeatable).
    #[arg(long = "revocation")]
    revocations: Vec<PathBuf>,
    /// Optional external checkpoint witness backend (`none` default, or `ots` with feature `witness-ots`).
    #[arg(long, value_enum, default_value_t = WitnessMode::None)]
    witness: WitnessMode,
    /// Trust policy JSON file naming who owns each resource and what evidence an action needs.
    #[arg(long)]
    trust_policy: Option<PathBuf>,
    /// Tenant to apply a multi-tenant trust policy for.
    #[arg(long)]
    tenant: Option<String>,
    /// Run without a trust policy: no owner binding and no evidence requirement.
    #[arg(long, default_value_t = false)]
    unpinned: bool,
    /// Existing directory that receives a record of the decision, for `handfest replay`.
    /// A record holds one chain, so this cannot be combined with --candidate.
    #[arg(long, value_name = "DIR", conflicts_with = "candidate")]
    capture: Option<PathBuf>,
}

pub(crate) fn run_check_cli(args: CheckCliArgs) -> Result<ExitCode, String> {
    let source = resolve_check_source(
        args.policy_map,
        args.tool_name,
        args.tool_input,
        args.action,
        args.resource_kind,
        args.resource_id,
        args.facts,
    )?;
    let check = CheckArgs {
        ledger: args.ledger,
        chain: args.chain,
        actor_key: args.actor_key,
        source,
        now: args.now,
        require_existing_ledger: args.require_existing_ledger,
        revocations: args.revocations,
        witness: args.witness,
        trust: TrustFlags {
            trust_policy: args.trust_policy,
            tenant: args.tenant,
            unpinned: args.unpinned,
        },
    };
    if !args.candidates.is_empty() {
        return cmd_check_candidates(&check, &args.candidates);
    }
    match args.capture {
        None => cmd_check(&check),
        Some(dir) => check_with_capture(&check, Some(&dir)),
    }
}

fn resolve_check_source(
    policy_map: Option<PathBuf>,
    tool_name: Option<String>,
    tool_input: String,
    action: Option<String>,
    resource_kind: Option<String>,
    resource_id: Option<String>,
    facts: String,
) -> Result<CheckSource, String> {
    match (policy_map, tool_name) {
        (Some(policy_map), Some(tool_name)) => Ok(CheckSource::PolicyMap {
            policy_map,
            tool_name,
            tool_input,
        }),
        (None, None) => Ok(CheckSource::Direct {
            action: action.ok_or_else(|| "missing --action".to_string())?,
            resource_kind: resource_kind.ok_or_else(|| "missing --resource-kind".to_string())?,
            resource_id: resource_id.ok_or_else(|| "missing --resource-id".to_string())?,
            facts,
        }),
        _ => Err("--policy-map and --tool-name must be supplied together".to_string()),
    }
}

pub(crate) enum CheckSource {
    Direct {
        action: String,
        resource_kind: String,
        resource_id: String,
        facts: String,
    },
    PolicyMap {
        policy_map: PathBuf,
        tool_name: String,
        tool_input: String,
    },
}

pub(crate) struct CheckArgs {
    pub(crate) ledger: PathBuf,
    pub(crate) chain: Vec<PathBuf>,
    pub(crate) actor_key: String,
    pub(crate) source: CheckSource,
    pub(crate) now: String,
    pub(crate) require_existing_ledger: bool,
    pub(crate) revocations: Vec<PathBuf>,
    pub(crate) witness: WitnessMode,
    pub(crate) trust: TrustFlags,
}

/// Why `check` ends before a decision.
#[derive(Debug)]
enum CheckStop {
    /// The line that the caller prints.
    Message(String),
    /// Structured output is already on standard error.
    Printed,
}

impl From<String> for CheckStop {
    fn from(message: String) -> Self {
        Self::Message(message)
    }
}

fn finish(decided: Result<ExitCode, CheckStop>) -> Result<ExitCode, String> {
    match decided {
        Ok(code) => Ok(code),
        Err(CheckStop::Message(message)) => Err(message),
        Err(CheckStop::Printed) => Ok(ExitCode::FAILURE),
    }
}

/// What both forms of `check` settle before they read a grant.
struct CheckInputs {
    trust: TrustInputs,
    /// Where the record of the decision goes, when one is asked for.
    records: Option<DirectoryRecords>,
    now: i64,
    request: ActionRequest,
    facts: VerifiedFacts,
}

fn resolve_check_inputs(
    args: &CheckArgs,
    capture_dir: Option<&Path>,
) -> Result<CheckInputs, CheckStop> {
    // First of all, so that a refusal leaves no ledger file behind.
    let trust = resolve_trust_inputs(&args.trust).map_err(|err| {
        emit_trust_config_error(&err);
        CheckStop::Printed
    })?;
    let records = capture_dir
        .map(DirectoryRecords::for_capture)
        .transpose()
        .map_err(|err| {
            emit_capture_config_error(&err);
            CheckStop::Printed
        })?;
    validate_witness_mode(args.witness)?;
    let actor_key = KeyId::parse(&args.actor_key)
        .map_err(|err| format!("invalid --actor-key '{}': {err}", args.actor_key))?;
    let now = parse_rfc3339_utc(&args.now)
        .map_err(|err| format!("invalid --now '{}': {err}", args.now))?;
    let (request, facts) = match &args.source {
        CheckSource::Direct {
            action,
            resource_kind,
            resource_id,
            facts,
        } => {
            let parsed_facts = parse_facts_arg(facts)?;
            let req = ActionRequest {
                actor_key,
                action: action.clone(),
                resource_kind: resource_kind.clone(),
                resource_id: resource_id.clone(),
            };
            (req, parsed_facts)
        }
        CheckSource::PolicyMap {
            policy_map,
            tool_name,
            tool_input,
        } => resolve_policy_map_request(policy_map, &actor_key, tool_name, tool_input).map_err(
            |err| {
                err.emit_stderr();
                CheckStop::Printed
            },
        )?,
    };
    Ok(CheckInputs {
        trust,
        records,
        now,
        request,
        facts,
    })
}

fn open_check_ledger(
    args: &CheckArgs,
) -> Result<SqliteLedger<AnchorRevocationAuthenticator>, CheckStop> {
    let ledger = if args.require_existing_ledger {
        SqliteLedger::open_existing(&args.ledger).map_err(|err| {
            emit_existing_ledger_open_error(&args.ledger, &err);
            CheckStop::Printed
        })?
    } else {
        SqliteLedger::open(&args.ledger)
            .map_err(|err| err.open_message("failed to open ledger", &args.ledger))?
    };
    Ok(ledger.with_revocation_authenticator(AnchorRevocationAuthenticator::default_registry()))
}

/// The admitted revocations with their envelopes. Each file is read once, because it can be a pipe
/// and because the record must hold what was verified.
fn admit_and_hold_revocations(
    paths: &[PathBuf],
) -> Result<(RevocationSnapshot, Vec<SignedRevocation>), String> {
    let mut admitted = RevocationSnapshot::new();
    let mut held = Vec::with_capacity(paths.len());
    for path in paths {
        let signed: SignedRevocation =
            load_envelope(path, "SignedRevocation").map_err(|err| err.to_string())?;
        let verified = verify_revocations(std::slice::from_ref(&signed)).map_err(|err| {
            let path = path.display();
            format!("revocation signature verification failed for '{path}': {err}")
        })?;
        admitted.extend_from(&verified);
        held.push(signed);
    }
    Ok((admitted, held))
}

/// A capture that holds what this decision is made from, in signed and exact form.
fn capture_into(
    records: DirectoryRecords,
    signed: Vec<SignedMandate>,
    revocations: Vec<SignedRevocation>,
    policy: Option<PolicyDocument>,
) -> Result<Capture, String> {
    let sources = CaptureSources {
        chain: ChainEnvelopes::new(signed),
        revocations,
        policy,
    };
    Capture::new(records, sources, Box::new(report_failed_record))
        .map_err(|err| format!("trust policy error: {err}"))
}

/// A denial is printed all the same, even where this line cannot be written, and a permit is not.
fn report_failed_record(failure: &CaptureFailure) {
    let _ = writeln!(io::stderr().lock(), "{}", failure.to_json_line());
}

/// Rules on one request and records nothing outside the ledger.
pub(crate) fn cmd_check(args: &CheckArgs) -> Result<ExitCode, String> {
    check_with_capture(args, None)
}

/// Rules on one request, and records the decision in `capture_dir` where one is named.
fn check_with_capture(args: &CheckArgs, capture_dir: Option<&Path>) -> Result<ExitCode, String> {
    finish(check_chain(args, capture_dir))
}

fn check_chain(args: &CheckArgs, capture_dir: Option<&Path>) -> Result<ExitCode, CheckStop> {
    let inputs = resolve_check_inputs(args, capture_dir)?;
    let signed = load_signed_mandates(&args.chain).map_err(|err| err.to_string())?;
    let verified =
        verify_chain(&signed).map_err(|err| format!("signature verification failed: {err}"))?;
    let TrustInputs { mode, policy } = inputs.trust;
    let (extra_revocations, capture) = match inputs.records {
        None => (load_and_verify_revocations(&args.revocations)?, None),
        Some(records) => {
            let (admitted, held) = admit_and_hold_revocations(&args.revocations)?;
            let capture = capture_into(records, signed, held, policy)?;
            (admitted, Some(capture))
        }
    };

    let ledger = open_check_ledger(args)?;
    let eval_ctx = WitnessedEvalContext {
        ledger_path: &args.ledger,
        witness_mode: args.witness,
        verified: &verified,
        request: &inputs.request,
        facts: &inputs.facts,
        extra_revocations: &extra_revocations,
        now: inputs.now,
        trust: &mode,
        capture: capture.as_ref(),
    };
    match evaluate_with_witness(ledger, &eval_ctx) {
        Ok((verdict, receipt)) => Ok(print_decision(&verdict, &decision_json(&verdict, &receipt))),
        Err(WitnessedWriteError::Capture(failure)) => {
            report_failed_record(&failure);
            Err(CheckStop::Printed)
        }
        Err(err) => Err(err
            .into_message(|err| check_failure_message(&args.ledger, err))
            .into()),
    }
}

fn decision_json(verdict: &Verdict, receipt: &ReceiptV2) -> Value {
    let receipt_hash = receipt.receipt_hash().to_string();
    match verdict {
        Verdict::Permit => json!({
            "verdict": "permit",
            "receipt_hash": receipt_hash,
        }),
        Verdict::Deny { reason } => json!({
            "verdict": "deny",
            "reason": reason,
            "receipt_hash": receipt_hash,
        }),
    }
}

/// Prints `output` and gives the exit status of `verdict`.
fn print_decision(verdict: &Verdict, output: &Value) -> ExitCode {
    println!("{output:#}");
    match verdict {
        Verdict::Permit => ExitCode::SUCCESS,
        Verdict::Deny { .. } => ExitCode::FAILURE,
    }
}

fn emit_trust_config_error(err: &TrustConfigError) {
    let payload = json!({
        "error": "trust_config_failed",
        "code": err.code(),
        "message": err.to_string(),
    });
    eprintln!("{payload}");
}

fn emit_capture_config_error(err: &RecordDirError) {
    let payload = json!({
        "error": "capture_config_failed",
        "code": err.code(),
        "message": err.to_string(),
    });
    eprintln!("{payload}");
}

/// What `check` prints for a ledger error. A write that may be recorded, a refusal that needs a
/// repair and a lost record each have their own line, chosen from the typed error.
pub(crate) fn check_failure_message(ledger: &Path, err: &LedgerError) -> String {
    match err {
        LedgerError::RepairRequired { .. } => repair_required_message(ledger),
        LedgerError::CheckpointUnpublished { state, .. } => {
            let outcome = match state {
                UnpublishedState::Committed => "the write is recorded and charged but its checkpoint was not published; nothing ran",
                UnpublishedState::CommittedWithError => "the commit reported an error but the write is in the ledger; durability is not confirmed; nothing ran",
                UnpublishedState::CommittedUnmarked => "the write is in the ledger but its checkpoint could not be marked or retained; nothing ran",
                UnpublishedState::Unknown => "the commit reported an error and the ledger could not be read; the write may or may not be recorded; nothing ran",
            };
            with_repair_command(outcome, ledger)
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
        | LedgerError::TransitionRefused(_) => format!("ledger evaluation failed: {err}"),
    }
}

pub(crate) fn classify_existing_ledger_open_error(err: &LedgerError) -> &'static str {
    match err {
        LedgerError::NotFound(_) => "missing_ledger",
        LedgerError::Integrity(_)
        | LedgerError::RevocationEvidenceBindingMismatch
        | LedgerError::RevocationAuthentication { .. } => "invalid_ledger",
        LedgerError::Witness(_) => "witness_error",
        LedgerError::TransitionRequired(_) => "ledger_transition_required",
        LedgerError::PreRevocation(_) => "pre_revocation_ledger",
        LedgerError::Storage(_)
        | LedgerError::Json(_)
        | LedgerError::QuotaAccounting(_)
        | LedgerError::RepairRequired { .. }
        | LedgerError::CheckpointUnpublished { .. }
        | LedgerError::PublishedRecordLost { .. }
        | LedgerError::CheckpointNameUnavailable { .. }
        | LedgerError::RepairRefused(_)
        | LedgerError::TransitionRefused(_) => "storage_error",
    }
}

fn emit_existing_ledger_open_error(path: &Path, err: &LedgerError) {
    let payload = json!({
        "error": "ledger_open_failed",
        "code": classify_existing_ledger_open_error(err),
        "message": err.open_message("failed to open ledger", path),
    });
    eprintln!("{payload}");
}

#[cfg(test)]
#[path = "check_tests.rs"]
mod tests;
