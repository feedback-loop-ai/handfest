//! `handfest verify`: signatures, chain structure, pinned vocabulary, then revocations.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use handfest_anchors::verify_chain;
use handfest_core::gate::{verify_chain_structure, RevocationSnapshot};
use handfest_core::profile::resolve_profiled_chain;
use handfest_ledger::SqliteLedger;
use serde_json::json;

use crate::domain_profiles::{load_registry, parse_profile_operands, CommandError, Environment};
use crate::revoke::{
    admit_revocation_files, utc_unix_seconds, verify_stored_revocations_signatures, RevocationError,
};
use crate::{load_signed_mandates, parse_timestamp};

#[derive(Debug, clap::Args)]
pub(crate) struct VerifyArgs {
    /// Ordered signed mandate JSON files (root first, leaf last).
    #[arg(required = true)]
    pub(crate) signed: Vec<PathBuf>,
    /// Optional signed revocation JSON files to check against the chain (repeatable).
    #[arg(long = "revocation")]
    pub(crate) revocations: Vec<PathBuf>,
    /// Optional SQLite ledger database path whose persisted revocations are also checked.
    #[arg(long)]
    pub(crate) ledger: Option<PathBuf>,
    /// Optional evaluation UTC timestamp for checking revocation EFFECTIVE times (defaults to now).
    #[arg(long)]
    pub(crate) now: Option<String>,
    /// Trusted local profile definition `<id>@sha256:<digest>=<path>` (repeatable).
    #[arg(long = "profile", value_name = "PROFILE")]
    pub(crate) profiles: Vec<String>,
}

pub(crate) fn cmd_verify(args: &VerifyArgs, env: &Environment) -> Result<ExitCode, CommandError> {
    verify_with_clock(args, env, SystemTime::now)
}

/// Verifies a chain, reading `clock` only when revocations must be judged and `--now` is absent.
pub(crate) fn verify_with_clock(
    args: &VerifyArgs,
    env: &Environment,
    clock: fn() -> SystemTime,
) -> Result<ExitCode, CommandError> {
    let operands = parse_profile_operands(&args.profiles)?;
    let signed = load_signed_mandates(&args.signed).map_err(CommandError::Grant)?;
    let verified = verify_chain(&signed).map_err(CommandError::Signature)?;
    let chain_ids = verify_chain_structure(&verified).map_err(CommandError::Structure)?;

    // Every hop pins the same profile, or none does: the structure check compares each link.
    let profile = verified[0].ast.profile();
    if profile.is_some() {
        let registry = load_registry(&operands, env)?;
        resolve_profiled_chain(&verified, &registry).map_err(CommandError::ProfileChain)?;
    }

    let revocations = collect_revocations(&args.revocations, args.ledger.as_deref())
        .map_err(CommandError::Revocation)?;
    if !revocations.is_empty() || args.now.is_some() {
        let now = match args.now.as_deref() {
            Some(raw) => parse_timestamp("now", raw).map_err(CommandError::Timestamp)?,
            None => utc_unix_seconds(clock())?,
        };
        (env.scan_revocations)(&verified, &revocations, now).map_err(CommandError::Revoked)?;
    }

    let mut output = json!({
        "status": "verified",
        "hops": verified.len(),
        "chain_ids": chain_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
    });
    if let Some(profile) = profile {
        output["profile"] = json!({
            "id": profile.id(),
            "digest": profile.digest().to_string(),
        });
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|err| err.to_string())?
    );
    Ok(ExitCode::SUCCESS)
}

/// Collects the exact snapshot the revocation scan consumes: every file in argument order, then
/// every stored record in ledger order. Stored records are admitted as freshly verified from their
/// signatures. Any failed occurrence discards the whole result.
pub(crate) fn collect_revocations(
    files: &[PathBuf],
    ledger: Option<&Path>,
) -> Result<RevocationSnapshot, RevocationError> {
    let mut snapshot = admit_revocation_files(files)?;
    let Some(path) = ledger else {
        return Ok(snapshot);
    };
    let ledger =
        SqliteLedger::open_read_only(path).map_err(|source| RevocationError::LedgerOpen {
            path: path.to_path_buf(),
            source,
        })?;
    let stored = ledger
        .list_stored_revocations()
        .map_err(RevocationError::LedgerRead)?;
    for (id, verified) in verify_stored_revocations_signatures(&stored)? {
        snapshot
            .insert(verified)
            .map_err(|source| RevocationError::StoredProof {
                id,
                source: Box::new(source),
            })?;
    }
    Ok(snapshot)
}
