//! Opt-in external checkpoint witness CLI plumbing (`--witness none|ots`, `--verify-witness`,
//! and `--expected-checkpoint`).

use std::path::Path;
use std::process::ExitCode;

use clap::ValueEnum;
use handfest_anchors::AnchorRevocationAuthenticator;
use handfest_core::ast::{KeyId, MandateId};
use handfest_core::gate::{
    ActionRequest, RevocationSnapshot, VerifiedFacts, VerifiedMandate, VerifiedRevocation,
};
use handfest_core::receipt::ReceiptV2;
use handfest_core::revocation::RevocationId;
use handfest_core::Verdict;
use handfest_ledger::{
    audit_snapshot_with_checkpoint_path, canonical_checkpoint_sidecar_path,
    verify_audit_snapshot_with_witness, AtomicEvalRequest, AuditSnapshot, CheckpointFilesReport,
    DecisionReadsLedger, LedgerError, SqliteLedger, TrustPolicyLedger, UnpublishedCheckpoint,
    WitnessAuditFailure, WitnessCoverage, WitnessError, WitnessRegistry,
};
use handfest_pep::{Capture, CaptureFailure, PepError, TrustMode};
use serde_json::{json, Value};

#[cfg(feature = "witness-ots")]
use handfest_ledger::{
    AnchoredLedger, OtsWitness, ReceiptLedger, RevocationAuthenticator, WitnessPolicy,
};

use crate::revoke::verify_stored_revocations_signatures;
use crate::transition::{
    coverage_json, external_coverage_json, lost_checkpoints_json, unpublished_json,
};

/// Runtime witness selection for CLI write commands (`--witness none` default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum WitnessMode {
    /// Disabled (default): zero external witness calls, zero sidecar I/O, zero overhead.
    #[default]
    None,
    /// OpenTimestamps (`ots`) witness (requires building with `--features witness-ots`).
    Ots,
}

/// Structured witness audit error emitted on `stderr` as JSON when `handfest audit
/// --verify-witness` fails so callers can distinguish missing sidecars, rollback/digest
/// mismatches, and proof verification failures deterministically without scraping prose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WitnessAuditError {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    /// What the log covers, where the refusal leaves that known.
    pub(crate) external_coverage: Option<WitnessCoverage>,
    pub(crate) unpublished: Option<UnpublishedCheckpoint>,
    /// The faulty retained copies as they are reported, where they are the refusal.
    pub(crate) lost_checkpoints: Option<Value>,
}

impl WitnessAuditError {
    pub(crate) const fn new(code: &'static str, message: String) -> Self {
        Self {
            code,
            message,
            external_coverage: None,
            unpublished: None,
            lost_checkpoints: None,
        }
    }

    fn from_failure(failure: &WitnessAuditFailure) -> Self {
        let error = &failure.error;
        let lost_checkpoints = if let LedgerError::PublishedRecordLost { records } = error {
            Some(lost_checkpoints_json(records))
        } else {
            None
        };
        Self {
            code: classify_witness_audit_error(error),
            message: format!("audit witness checkpoint verification failed: {error}"),
            external_coverage: failure.coverage,
            unpublished: failure.unpublished,
            lost_checkpoints,
        }
    }

    pub(crate) fn to_json_value(&self) -> Value {
        let mut value = json!({
            "error": "witness_verification_failed",
            "code": self.code,
            "message": self.message,
        });
        if let Some(coverage) = &self.external_coverage {
            value["external_coverage"] = external_coverage_json(coverage);
        }
        if let Some(unpublished) = &self.unpublished {
            value["unpublished_checkpoint"] = unpublished_json(unpublished);
        }
        if let Some(lost) = &self.lost_checkpoints {
            value["lost_checkpoints"] = lost.clone();
        }
        value
    }

    pub(crate) fn emit_stderr(&self) {
        eprintln!("{}", self.to_json_value());
    }
}

pub(crate) fn classify_witness_audit_error(err: &LedgerError) -> &'static str {
    match err {
        LedgerError::NotFound(_) => "missing_sidecar",
        LedgerError::Integrity(_)
        | LedgerError::RevocationEvidenceBindingMismatch
        | LedgerError::RevocationAuthentication { .. }
        | LedgerError::PreRevocation(_) => "integrity_or_rollback_mismatch",
        LedgerError::Witness(w_err) => classify_witness_error(w_err),
        LedgerError::RepairRequired { .. } => "unpublished_checkpoint",
        LedgerError::PublishedRecordLost { .. } => "published_record_lost",
        LedgerError::Storage(_)
        | LedgerError::Json(_)
        | LedgerError::QuotaAccounting(_)
        | LedgerError::TransitionRequired(_)
        | LedgerError::CheckpointUnpublished { .. }
        | LedgerError::CheckpointNameUnavailable { .. }
        | LedgerError::RepairRefused(_)
        | LedgerError::TransitionRefused(_) => "storage_error",
    }
}

pub(crate) fn classify_ledger_open_audit_error(err: &LedgerError) -> &'static str {
    match err {
        LedgerError::NotFound(_) => "missing_ledger",
        LedgerError::Integrity(_)
        | LedgerError::RevocationEvidenceBindingMismatch
        | LedgerError::RevocationAuthentication { .. }
        | LedgerError::PreRevocation(_) => "invalid_or_corrupt_ledger",
        LedgerError::Witness(w_err) => classify_witness_error(w_err),
        LedgerError::Storage(_)
        | LedgerError::Json(_)
        | LedgerError::QuotaAccounting(_)
        | LedgerError::TransitionRequired(_)
        | LedgerError::RepairRequired { .. }
        | LedgerError::CheckpointUnpublished { .. }
        | LedgerError::PublishedRecordLost { .. }
        | LedgerError::CheckpointNameUnavailable { .. }
        | LedgerError::RepairRefused(_)
        | LedgerError::TransitionRefused(_) => "storage_error",
    }
}

fn fail_audit(
    verify_witness: bool,
    code: &'static str,
    message: String,
) -> Result<Result<Value, WitnessAuditError>, String> {
    if verify_witness {
        Ok(Err(WitnessAuditError::new(code, message)))
    } else {
        Err(message)
    }
}

fn classify_witness_error(err: &WitnessError) -> &'static str {
    match err {
        WitnessError::DigestMismatch { .. } => "digest_mismatch",
        WitnessError::UnsupportedWitnessKind(_) => "unsupported_witness_kind",
        WitnessError::VerificationFailed(_)
        | WitnessError::CommandFailed { .. }
        | WitnessError::CommandIo { .. }
        | WitnessError::Backend(_)
        | WitnessError::TempFileIo(_) => "proof_verification_failed",
        WitnessError::InvalidCheckpoint(_)
        | WitnessError::InvalidProof(_)
        | WitnessError::InvalidConfig(_)
        | WitnessError::KindMismatch { .. } => "invalid_checkpoint_or_proof",
    }
}

/// Validates that the requested [`WitnessMode`] is compiled into this binary before signing,
/// opening/creating SQLite ledgers, or writing `--out` files.
pub(crate) fn validate_witness_mode(mode: WitnessMode) -> Result<(), String> {
    match mode {
        WitnessMode::None => Ok(()),
        WitnessMode::Ots => {
            #[cfg(feature = "witness-ots")]
            {
                Ok(())
            }
            #[cfg(not(feature = "witness-ots"))]
            {
                Err(
                    "--witness ots requires building handfest-cli with '--features witness-ots'"
                        .to_string(),
                )
            }
        }
    }
}

/// A failed CLI write: what kept it from starting, the record that is missing, or the typed ledger
/// error, from which the caller chooses its line.
#[derive(Debug)]
pub(crate) enum WitnessedWriteError {
    Setup(String),
    /// A permit that is recorded and withheld, since it has no record.
    Capture(CaptureFailure),
    Ledger(LedgerError),
}

impl WitnessedWriteError {
    pub(crate) fn into_message(
        self,
        ledger_message: impl FnOnce(&LedgerError) -> String,
    ) -> String {
        match self {
            Self::Setup(message) => message,
            Self::Capture(failure) => failure.to_string(),
            Self::Ledger(err) => ledger_message(&err),
        }
    }
}

/// Bundled evaluation inputs for [`evaluate_with_witness`].
pub(crate) struct WitnessedEvalContext<'a> {
    pub(crate) ledger_path: &'a Path,
    pub(crate) witness_mode: WitnessMode,
    pub(crate) verified: &'a [VerifiedMandate],
    pub(crate) request: &'a ActionRequest,
    pub(crate) facts: &'a VerifiedFacts,
    pub(crate) extra_revocations: &'a RevocationSnapshot,
    pub(crate) now: i64,
    pub(crate) trust: &'a TrustMode,
    /// Receives a record of the decision, which then goes through the reading entry point.
    pub(crate) capture: Option<&'a Capture>,
}

/// Evaluates `ctx.request` against `ctx.verified` and records the receipt, optionally anchoring
/// `Permit` checkpoints via `ctx.witness_mode`.
///
/// `ledger` carries the adapter that authenticates its stored revocations, so the decision and an
/// enclosing witness ledger both refuse a record that fails.
pub(crate) fn evaluate_with_witness(
    mut ledger: SqliteLedger<AnchorRevocationAuthenticator>,
    ctx: &WitnessedEvalContext<'_>,
) -> Result<(Verdict, ReceiptV2), WitnessedWriteError> {
    match ctx.witness_mode {
        WitnessMode::None => evaluate(&mut ledger, ctx),
        WitnessMode::Ots => {
            #[cfg(feature = "witness-ots")]
            {
                evaluate(&mut anchor_with_ots(ledger, ctx.ledger_path)?, ctx)
            }
            #[cfg(not(feature = "witness-ots"))]
            {
                let _ = (&mut ledger, ctx.ledger_path);
                validate_witness_mode(WitnessMode::Ots).map_err(WitnessedWriteError::Setup)?;
                unreachable!("validate_witness_mode(Ots) always fails without witness-ots feature")
            }
        }
    }
}

/// Puts the OTS witness and the canonical checkpoint log in front of `ledger`.
#[cfg(feature = "witness-ots")]
pub(crate) fn anchor_with_ots<A: RevocationAuthenticator>(
    ledger: SqliteLedger<A>,
    ledger_path: &Path,
) -> Result<AnchoredLedger<SqliteLedger<A>, OtsWitness>, WitnessedWriteError> {
    let setup =
        |what: &str, err: &LedgerError| WitnessedWriteError::Setup(format!("{what}: {err}"));
    let sidecar = canonical_checkpoint_sidecar_path(ledger_path)
        .map_err(|err| setup("failed to resolve checkpoint sidecar path", &err))?;
    let witness = OtsWitness::new();
    AnchoredLedger::with_checkpoint_file(ledger, witness, WitnessPolicy::SyncStrict, sidecar)
        .map_err(|err| setup("failed to initialize OTS witness ledger", &err))
}

/// Rules on `ctx.request` with a record of the decision where one is asked for.
fn evaluate<L: TrustPolicyLedger + DecisionReadsLedger>(
    ledger: &mut L,
    ctx: &WitnessedEvalContext<'_>,
) -> Result<(Verdict, ReceiptV2), WitnessedWriteError> {
    let Some(capture) = ctx.capture else {
        return evaluate_under_trust(ledger, ctx);
    };
    let binding = match ctx.trust {
        TrustMode::Unpinned => None,
        TrustMode::Pinned(binding) => Some(binding),
    };
    let request = AtomicEvalRequest {
        chain: ctx.verified,
        request: ctx.request,
        facts: ctx.facts,
        extra_revocations: ctx.extra_revocations,
        now: ctx.now,
    };
    match capture.evaluate(ledger, request, binding) {
        Ok(ruling) => Ok((ruling.verdict, ruling.receipt)),
        Err(PepError::Ledger(err)) => Err(WitnessedWriteError::Ledger(err)),
        Err(PepError::Capture(failure)) => Err(WitnessedWriteError::Capture(failure)),
        Err(
            err @ (PepError::Anchor(_)
            | PepError::ChainStructure(_)
            | PepError::InvalidChain(_)
            | PepError::Secret(_)
            | PepError::Io(_)),
        ) => Err(WitnessedWriteError::Setup(err.to_string())),
    }
}

/// Rules on `ctx.request` under the operator's trust choice, on the ledger that the witness mode
/// selected.
fn evaluate_under_trust<L: TrustPolicyLedger>(
    ledger: &mut L,
    ctx: &WitnessedEvalContext<'_>,
) -> Result<(Verdict, ReceiptV2), WitnessedWriteError> {
    match ctx.trust {
        TrustMode::Unpinned => ledger.evaluate_and_record_with_revocations(
            ctx.verified,
            ctx.request,
            ctx.facts,
            ctx.extra_revocations,
            ctx.now,
        ),
        TrustMode::Pinned(binding) => ledger
            .evaluate_and_record_with_trust(
                AtomicEvalRequest {
                    chain: ctx.verified,
                    request: ctx.request,
                    facts: ctx.facts,
                    extra_revocations: ctx.extra_revocations,
                    now: ctx.now,
                },
                binding,
            )
            .map(|ruling| (ruling.verdict, ruling.receipt)),
    }
    .map_err(WitnessedWriteError::Ledger)
}

/// Records `verified` revocation in `ledger`, optionally anchoring the updated checkpoint via the
/// selected [`WitnessMode`].
pub(crate) fn record_revocation_with_witness(
    mut ledger: SqliteLedger,
    ledger_path: &Path,
    witness_mode: WitnessMode,
    verified: &VerifiedRevocation,
    signature_hex: &str,
) -> Result<RevocationId, WitnessedWriteError> {
    match witness_mode {
        WitnessMode::None => ledger
            .record_revocation(verified, signature_hex)
            .map_err(WitnessedWriteError::Ledger),
        WitnessMode::Ots => {
            #[cfg(feature = "witness-ots")]
            {
                anchor_with_ots(ledger, ledger_path)?
                    .record_revocation(verified, signature_hex)
                    .map_err(WitnessedWriteError::Ledger)
            }
            #[cfg(not(feature = "witness-ots"))]
            {
                let _ = (&mut ledger, ledger_path, verified, signature_hex);
                validate_witness_mode(WitnessMode::Ots).map_err(WitnessedWriteError::Setup)?;
                unreachable!("validate_witness_mode(Ots) always fails without witness-ots feature")
            }
        }
    }
}

/// Atomically captures a single consistent [`AuditSnapshot`] from `ledger` and verifies all
/// persisted witness checkpoints in `<canonical_ledger_path>.checkpoints.jsonl` against that
/// exact snapshot, `registry`, and optional operator-pinned `expected_checkpoint_head`.
pub(crate) fn audit_snapshot_with_witness(
    ledger: &SqliteLedger,
    ledger_path: &Path,
    actor_key: Option<&KeyId>,
    registry: &WitnessRegistry,
    expected_checkpoint_head: Option<&MandateId>,
) -> Result<(AuditSnapshot, WitnessCoverage), WitnessAuditError> {
    let sidecar = canonical_checkpoint_sidecar_path(ledger_path).map_err(|err| {
        WitnessAuditError::new(
            classify_witness_audit_error(&err),
            format!("audit witness sidecar path resolution failed: {err}"),
        )
    })?;
    verify_audit_snapshot_with_witness(
        ledger,
        actor_key,
        &sidecar,
        registry,
        true,
        expected_checkpoint_head,
    )
    .map_err(|failure| WitnessAuditError::from_failure(&failure))
}

pub(crate) fn cmd_audit(
    ledger_path: &Path,
    actor_key_raw: Option<&str>,
    verify_witness: bool,
    expected_checkpoint_raw: Option<&str>,
) -> Result<ExitCode, String> {
    let registry = WitnessRegistry::with_defaults();
    cmd_audit_with_registry(
        ledger_path,
        actor_key_raw,
        verify_witness,
        expected_checkpoint_raw,
        &registry,
    )
}

pub(crate) fn execute_audit_with_registry(
    ledger_path: &Path,
    actor_key_raw: Option<&str>,
    verify_witness: bool,
    expected_checkpoint_raw: Option<&str>,
    registry: &WitnessRegistry,
) -> Result<Result<Value, WitnessAuditError>, String> {
    if expected_checkpoint_raw.is_some() && !verify_witness {
        return Err("--expected-checkpoint requires --verify-witness".to_string());
    }
    let actor_key = match actor_key_raw {
        Some(raw) => match KeyId::parse(raw) {
            Ok(key) => Some(key),
            Err(err) => {
                return fail_audit(
                    verify_witness,
                    "invalid_actor_key",
                    format!("invalid --actor-key '{raw}': {err}"),
                );
            }
        },
        None => None,
    };
    let expected_checkpoint = match expected_checkpoint_raw {
        Some(raw) => match MandateId::parse(raw) {
            Ok(id) => Some(id),
            Err(err) => {
                return fail_audit(
                    verify_witness,
                    "invalid_expected_checkpoint",
                    format!("invalid --expected-checkpoint '{raw}': {err}"),
                );
            }
        },
        None => None,
    };

    let ledger = match SqliteLedger::open_read_only(ledger_path) {
        Ok(ledger) => ledger,
        Err(err) => {
            return fail_audit(
                verify_witness,
                classify_ledger_open_audit_error(&err),
                format!("failed to open ledger '{}': {err}", ledger_path.display()),
            );
        }
    };
    let (snapshot, witnessed, files) = if verify_witness {
        match audit_snapshot_with_witness(
            &ledger,
            ledger_path,
            actor_key.as_ref(),
            registry,
            expected_checkpoint.as_ref(),
        ) {
            // A witnessed audit passes only where no file beside the log has a finding.
            Ok((snapshot, coverage)) => {
                let files = CheckpointFilesReport {
                    unpublished: None,
                    lost: Some(Vec::new()),
                };
                (snapshot, Some(coverage), files)
            }
            Err(err) => return Ok(Err(err)),
        }
    } else {
        let (snapshot, files) = canonical_checkpoint_sidecar_path(ledger_path)
            .and_then(|log| audit_snapshot_with_checkpoint_path(&ledger, actor_key.as_ref(), &log))
            .map_err(|err| format!("audit integrity check failed: {err}"))?;
        (snapshot, None, files)
    };
    if let Err(err) = verify_stored_revocations_signatures(&snapshot.stored_revocations) {
        return fail_audit(
            verify_witness,
            "invalid_revocation_signature",
            format!("audit revocation signature check failed: {err}"),
        );
    }
    let mut output = json!({
        "status": "ok",
        "verified_receipts": snapshot.verified_receipts,
        "coverage": coverage_json(&snapshot.coverage),
        "external_coverage": external_coverage_json(&witnessed.unwrap_or_default()),
        "unpublished_checkpoint": files.unpublished.as_ref().map(unpublished_json),
        "lost_checkpoints": files.lost.as_deref().map(lost_checkpoints_json),
    });
    if snapshot.identified_operations > 0 {
        output["identified_operations"] = json!(snapshot.identified_operations);
    }
    if let Some(coverage) = witnessed {
        output["verified_checkpoints"] = json!(coverage.checkpoints);
    }
    if let Some(record) = snapshot.track_record {
        output["track_record"] = json!(record);
    }
    Ok(Ok(output))
}

pub(crate) fn cmd_audit_with_registry(
    ledger_path: &Path,
    actor_key_raw: Option<&str>,
    verify_witness: bool,
    expected_checkpoint_raw: Option<&str>,
    registry: &WitnessRegistry,
) -> Result<ExitCode, String> {
    match execute_audit_with_registry(
        ledger_path,
        actor_key_raw,
        verify_witness,
        expected_checkpoint_raw,
        registry,
    )? {
        Ok(output) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&output).map_err(|err| err.to_string())?
            );
            Ok(ExitCode::SUCCESS)
        }
        Err(err) => {
            err.emit_stderr();
            Ok(ExitCode::FAILURE)
        }
    }
}

#[cfg(test)]
#[path = "hf903_classifier_tests.rs"]
mod hf903_classifier_tests;
