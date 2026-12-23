//! `handfest revoke` subcommand and CLI revocation loading/verification helpers.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use handfest_anchors::{
    parse_actor_kind, sign_revocation_with, verify_chain, verify_revocation, AnchorError,
    AnchorRevocationAuthenticator, SignedMandate, SignedRevocation,
};
use handfest_core::ast::{is_valid_timestamp, ActorDecl, KeyId, MandateId, MAX_RFC3339_TIMESTAMP};
use handfest_core::gate::{RevocationProofError, RevocationSnapshot, VerifiedRevocation};
use handfest_core::revocation::{
    try_render_canonical_revocation, RevocationAst, RevocationId, RevocationTarget,
};
use handfest_core::ActorKind;
use handfest_ledger::{
    checkpoint_staged_paths, open_no_follow_write_no_trunc, LedgerError, SqliteLedger,
    StoredRevocation,
};
use serde_json::json;

use crate::parse_timestamp_arg;
use crate::repair::revoke_failure_message;
use crate::sign::{resolve_signer, SignerConfig};
use crate::witness::{record_revocation_with_witness, validate_witness_mode, WitnessMode};

pub(crate) enum RevokeTargetArg {
    MandateFile(PathBuf),
    MandateId(String),
    KeyId(String),
}

pub(crate) struct RevokeArgs {
    pub(crate) target: RevokeTargetArg,
    pub(crate) effective: String,
    pub(crate) reason: Option<String>,
    pub(crate) by_kind: Option<String>,
    pub(crate) by_name: Option<String>,
    pub(crate) signer: SignerConfig,
    pub(crate) anchor_id: String,
    pub(crate) valid_from: Option<String>,
    pub(crate) valid_until: Option<String>,
    pub(crate) ledger: Option<PathBuf>,
    pub(crate) out: Option<PathBuf>,
    pub(crate) witness: WitnessMode,
}

pub(crate) fn cmd_revoke(args: &RevokeArgs) -> Result<ExitCode, String> {
    if args.witness != WitnessMode::None && args.ledger.is_none() {
        return Err("--witness requires --ledger to anchor recorded revocations".to_string());
    }
    validate_witness_mode(args.witness)?;
    if let (Some(ledger_path), Some(out_path)) = (args.ledger.as_deref(), args.out.as_deref()) {
        reject_ledger_or_sidecar_out_path(ledger_path, out_path)?;
    }
    // A ledger that cannot be written stops the command before a signing key or device is used.
    let existing_ledger = args.ledger.as_deref().map(open_present_ledger);
    let existing_ledger = existing_ledger.transpose()?.flatten();

    let signer = resolve_signer(&args.signer)?;
    let signer_key = signer.key_id();

    let (target, inferred_actor) = resolve_target_and_actor(&args.target, &signer_key)?;

    let by_kind = match args.by_kind.as_deref() {
        Some(raw) => parse_actor_kind(raw).map_err(|err| format!("invalid --by-kind: {err}"))?,
        None => inferred_actor
            .as_ref()
            .map_or(ActorKind::Human, |(kind, _)| *kind),
    };
    let by_name = match args.by_name.as_deref() {
        Some(name) => name.to_string(),
        None => inferred_actor
            .map(|(_, name)| name)
            .unwrap_or_else(|| signer_key.to_string()),
    };

    let effective_at = parse_effective_arg(&args.effective)?;

    let valid_from = match args.valid_from.as_deref() {
        Some(raw) => parse_timestamp_arg("valid-from", raw)?,
        None => effective_at,
    };
    let valid_until = match args.valid_until.as_deref() {
        Some(raw) => parse_timestamp_arg("valid-until", raw)?,
        None => MAX_RFC3339_TIMESTAMP,
    };
    if valid_from >= valid_until {
        return Err(format!(
            "invalid revocation validity window [{valid_from}..{valid_until}): valid_from must be strictly less than valid_until"
        ));
    }

    let by = ActorDecl::new(by_kind, by_name, signer_key, BTreeMap::new())
        .map_err(|err| format!("invalid BY actor declaration: {err}"))?;
    let ast = RevocationAst::new(by, target, effective_at, args.reason.clone())
        .map_err(|err| format!("invalid revocation: {err}"))?;
    let canonical =
        try_render_canonical_revocation(&ast).map_err(|err| format!("render error: {err}"))?;

    let signed = sign_revocation_with(
        signer.as_ref(),
        &canonical,
        &args.anchor_id,
        valid_from,
        valid_until,
    )
    .map_err(|err| format!("failed to sign revocation: {err}"))?;

    let revocation_id = ast
        .try_revocation_id()
        .map_err(|err| format!("failed to hash revocation: {err}"))?;

    let json_text =
        serde_json::to_string_pretty(&signed).map_err(|err| format!("serialize error: {err}"))?;

    // Write --out before committing to --ledger so a failed file write never wedges retries.
    if let Some(path) = args.out.as_deref() {
        write_revocation_out_file(path, args.ledger.as_deref(), &format!("{json_text}\n"))?;
    }

    let recorded_in_ledger = if let Some(ledger_path) = args.ledger.as_deref() {
        let verified = verify_revocation(&signed)
            .map_err(|err| format!("signed revocation failed self-verification: {err}"))?;
        let ledger = match existing_ledger {
            Some(ledger) => ledger,
            None => open_ledger(ledger_path)?,
        };
        record_revocation_with_witness(
            ledger,
            ledger_path,
            args.witness,
            &verified,
            &signed.signature_hex,
        )
        .map_err(|err| {
            let applies_from = effective_at.max(valid_from);
            err.into_message(|err| {
                revoke_failure_message(ledger_path, revocation_id, applies_from, err)
            })
        })?;
        true
    } else {
        false
    };

    if args.out.is_some() {
        let summary = json!({
            "status": "revoked",
            "revocation_id": revocation_id.to_string(),
            "recorded_in_ledger": recorded_in_ledger,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).map_err(|err| err.to_string())?
        );
    } else {
        println!("{json_text}");
    }

    Ok(ExitCode::SUCCESS)
}

fn open_ledger(path: &Path) -> Result<SqliteLedger, String> {
    SqliteLedger::open(path).map_err(|err| err.open_message("failed to open ledger", path))
}

/// Opens the ledger unless nothing is at its path. A missing one is created only after signing.
fn open_present_ledger(path: &Path) -> Result<Option<SqliteLedger>, String> {
    match fs::metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Ok(_) | Err(_) => open_ledger(path).map(Some),
    }
}

fn resolve_target_and_actor(
    target: &RevokeTargetArg,
    signer_key: &KeyId,
) -> Result<(RevocationTarget, Option<(ActorKind, String)>), String> {
    match target {
        RevokeTargetArg::MandateFile(path) => {
            let signed: SignedMandate =
                load_envelope(path, "SignedMandate").map_err(|err| err.to_string())?;
            let verified_list = verify_chain(&[signed]).map_err(|err| {
                format!(
                    "mandate signature verification failed for '{}': {err}",
                    path.display()
                )
            })?;
            let ast = &verified_list[0].ast;
            let mandate_id = ast
                .try_mandate_id()
                .map_err(|err| format!("failed to hash mandate '{}': {err}", path.display()))?;
            let inferred = if ast.from().key() == signer_key {
                Some((ast.from().kind(), ast.from().name().to_string()))
            } else if ast.to().key() == signer_key {
                Some((ast.to().kind(), ast.to().name().to_string()))
            } else {
                None
            };
            Ok((RevocationTarget::Mandate(mandate_id), inferred))
        }
        RevokeTargetArg::MandateId(raw) => {
            let id = MandateId::parse(raw)
                .map_err(|err| format!("invalid --target-mandate '{raw}': {err}"))?;
            Ok((RevocationTarget::Mandate(id), None))
        }
        RevokeTargetArg::KeyId(raw) => {
            let key =
                KeyId::parse(raw).map_err(|err| format!("invalid --target-key '{raw}': {err}"))?;
            Ok((RevocationTarget::Key(key), None))
        }
    }
}

fn parse_effective_arg(raw: &str) -> Result<i64, String> {
    if raw == "now" {
        return utc_unix_seconds(SystemTime::now());
    }
    parse_timestamp_arg("effective", raw)
}

/// Converts a host clock reading to Unix seconds, refusing readings no canonical timestamp can hold.
pub(crate) fn utc_unix_seconds(clock: SystemTime) -> Result<i64, String> {
    let dur = clock
        .duration_since(UNIX_EPOCH)
        .map_err(|err| format!("system clock before Unix epoch: {err}"))?;
    let ts = i64::try_from(dur.as_secs())
        .map_err(|_| "system clock timestamp exceeds i64 range".to_string())?;
    if !is_valid_timestamp(ts) {
        return Err(format!(
            "system clock timestamp {ts} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
        ));
    }
    Ok(ts)
}

/// Failure to read or decode one signed JSON envelope file.
#[derive(Debug)]
pub(crate) enum EnvelopeError {
    Read {
        path: PathBuf,
        source: io::Error,
    },
    Json {
        path: PathBuf,
        kind: &'static str,
        source: serde_json::Error,
    },
}

impl EnvelopeError {
    pub(crate) fn read(path: &Path, source: io::Error) -> Self {
        Self::Read {
            path: path.to_path_buf(),
            source,
        }
    }
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => {
                write!(f, "failed to read '{}': {source}", path.display())
            }
            Self::Json { path, kind, source } => {
                write!(f, "invalid {kind} JSON in '{}': {source}", path.display())
            }
        }
    }
}

/// Reads one signed envelope file. `kind` names the envelope type in diagnostics.
pub(crate) fn load_envelope<T: serde::de::DeserializeOwned>(
    path: &Path,
    kind: &'static str,
) -> Result<T, EnvelopeError> {
    let raw = fs::read_to_string(path).map_err(|source| EnvelopeError::read(path, source))?;
    serde_json::from_str(&raw).map_err(|source| EnvelopeError::Json {
        path: path.to_path_buf(),
        kind,
        source,
    })
}

/// Failure to load, authenticate or admit revocation evidence.
#[derive(Debug)]
pub(crate) enum RevocationError {
    Envelope(EnvelopeError),
    Signature {
        path: PathBuf,
        source: Box<AnchorError>,
    },
    Proof {
        path: PathBuf,
        source: Box<RevocationProofError>,
    },
    StoredSignature {
        id: RevocationId,
        source: Box<AnchorError>,
    },
    StoredProof {
        id: RevocationId,
        source: Box<RevocationProofError>,
    },
    LedgerOpen {
        path: PathBuf,
        source: LedgerError,
    },
    LedgerRead(LedgerError),
}

impl RevocationError {
    /// Diagnostic category of this failure.
    pub(crate) const fn code(&self) -> &'static str {
        match self {
            Self::Envelope(_) => "input_read_failed",
            Self::Signature { .. }
            | Self::Proof { .. }
            | Self::StoredSignature { .. }
            | Self::StoredProof { .. } => "revocation_verification_failed",
            Self::LedgerOpen { .. } | Self::LedgerRead(_) => "ledger_read_failed",
        }
    }
}

impl fmt::Display for RevocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Envelope(source) => write!(f, "{source}"),
            Self::Signature { path, source } => write!(
                f,
                "revocation signature verification failed for '{}': {source}",
                path.display()
            ),
            Self::Proof { path, source } => write!(
                f,
                "invalid revocation proof in '{}': {source}",
                path.display()
            ),
            Self::StoredSignature { id, source } => write!(
                f,
                "stored revocation {id} failed cryptographic verification: {source}"
            ),
            Self::StoredProof { id, source } => {
                write!(f, "invalid stored revocation {id}: {source}")
            }
            Self::LedgerOpen { path, source } => {
                write!(f, "failed to open ledger '{}': {source}", path.display())
            }
            Self::LedgerRead(source) => write!(f, "failed to load ledger revocations: {source}"),
        }
    }
}

/// Authenticates every revocation file and admits each in argument order.
pub(crate) fn admit_revocation_files(
    paths: &[PathBuf],
) -> Result<RevocationSnapshot, RevocationError> {
    admit_and_hold_revocation_files(paths).map(|(admitted, _)| admitted)
}

/// [`admit_revocation_files`] with the envelopes. Each file is read once, because it can be a pipe
/// and because a record must hold what was verified.
pub(crate) fn admit_and_hold_revocation_files(
    paths: &[PathBuf],
) -> Result<(RevocationSnapshot, Vec<SignedRevocation>), RevocationError> {
    let mut snapshot = RevocationSnapshot::new();
    let mut held = Vec::with_capacity(paths.len());
    for path in paths {
        let signed: SignedRevocation =
            load_envelope(path, "SignedRevocation").map_err(RevocationError::Envelope)?;
        let verified = verify_revocation(&signed).map_err(|source| RevocationError::Signature {
            path: path.clone(),
            source: Box::new(source),
        })?;
        snapshot
            .insert(verified)
            .map_err(|source| RevocationError::Proof {
                path: path.clone(),
                source: Box::new(source),
            })?;
        held.push(signed);
    }
    Ok((snapshot, held))
}

/// String adapter of [`admit_revocation_files`] for commands without typed diagnostics.
pub(crate) fn load_and_verify_revocations(paths: &[PathBuf]) -> Result<RevocationSnapshot, String> {
    admit_revocation_files(paths).map_err(|err| err.to_string())
}

/// Verifies the signature of every record of a structural read with the same adapter and default
/// registry that enforcing operations use, naming the first record that fails.
pub(crate) fn verify_stored_revocations_signatures(
    stored: &[StoredRevocation],
) -> Result<Vec<(RevocationId, VerifiedRevocation)>, RevocationError> {
    let authenticator = AnchorRevocationAuthenticator::default_registry();
    stored
        .iter()
        .map(|record| {
            record
                .with_envelope_fields(|fields, signature_hex| {
                    authenticator.verify_fields(fields, signature_hex)
                })
                .map(|verified| (record.revocation_id, verified))
                .map_err(|source| RevocationError::StoredSignature {
                    id: record.revocation_id,
                    source: Box::new(source),
                })
        })
        .collect()
}

#[derive(Debug, clap::Args)]
pub(crate) struct RevokeCliArgs {
    /// Path to a SignedMandate JSON file whose canonical MandateId will be revoked.
    #[arg(
        long,
        required_unless_present_any = ["target_mandate", "target_key"],
        conflicts_with_all = ["target_mandate", "target_key"]
    )]
    pub(crate) mandate: Option<PathBuf>,
    /// Target mandate digest to revoke (`sha256:<64-lowercase-hex>`).
    #[arg(
        long,
        required_unless_present_any = ["mandate", "target_key"],
        conflicts_with_all = ["mandate", "target_key"]
    )]
    pub(crate) target_mandate: Option<String>,
    /// Target actor KeyId to revoke (`<scheme>:<value>`).
    #[arg(
        long,
        required_unless_present_any = ["mandate", "target_mandate"],
        conflicts_with_all = ["mandate", "target_mandate"]
    )]
    pub(crate) target_key: Option<String>,
    /// Effective UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, Unix seconds, or `now`).
    #[arg(long)]
    pub(crate) effective: String,
    /// Optional human-readable revocation reason.
    #[arg(long)]
    pub(crate) reason: Option<String>,
    /// Optional revoking actor kind (`human`, `org`, `agent`, `service`).
    #[arg(long)]
    pub(crate) by_kind: Option<String>,
    /// Optional revoking actor display name.
    #[arg(long)]
    pub(crate) by_name: Option<String>,
    /// Path to the Ed25519 secret key JSON file created by `handfest keygen`.
    #[arg(
        long,
        required_unless_present_any = ["ssh_key", "fido2_cred", "gpg_key", "piv_pubkey", "webauthn_p256"],
        conflicts_with_all = ["ssh_key", "fido2_cred", "fido2_device", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
    )]
    pub(crate) key: Option<PathBuf>,
    /// Path to an OpenSSH FIDO2 key handle or `.pub` file (`sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`).
    #[arg(
        long,
        required_unless_present_any = ["key", "fido2_cred", "gpg_key", "piv_pubkey", "webauthn_p256"],
        conflicts_with_all = ["key", "fido2_cred", "fido2_device", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
    )]
    pub(crate) ssh_key: Option<PathBuf>,
    /// Path to a FIDO2 Ed25519 credential metadata JSON file.
    #[arg(
        long,
        required_unless_present_any = ["key", "ssh_key", "gpg_key", "piv_pubkey", "webauthn_p256"],
        conflicts_with_all = ["key", "ssh_key", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
    )]
    pub(crate) fido2_cred: Option<PathBuf>,
    /// Optional FIDO2 HID device path (used with --fido2-cred).
    #[arg(
        long,
        requires = "fido2_cred",
        conflicts_with_all = ["key", "ssh_key", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
    )]
    pub(crate) fido2_device: Option<String>,
    /// OpenPGP / GPG smartcard Ed25519 key fingerprint (40-hex or 64-hex).
    #[arg(
        long,
        required_unless_present_any = ["key", "ssh_key", "fido2_cred", "piv_pubkey", "webauthn_p256"],
        conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
    )]
    pub(crate) gpg_key: Option<String>,
    /// Path to a PEM-encoded RFC 8410 Ed25519 SubjectPublicKeyInfo file for a PIV slot.
    #[arg(
        long,
        required_unless_present_any = ["key", "ssh_key", "fido2_cred", "gpg_key", "webauthn_p256"],
        conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "gpg_key", "webauthn_p256"]
    )]
    pub(crate) piv_pubkey: Option<PathBuf>,
    /// Path to the PKCS#11 shared library (used with --piv-pubkey).
    #[arg(
        long,
        requires = "piv_pubkey",
        conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "gpg_key", "webauthn_p256"]
    )]
    pub(crate) piv_module: Option<String>,
    /// PKCS#11 hex key ID for the PIV slot (default: "02" for slot 9c).
    #[arg(
        long,
        requires = "piv_pubkey",
        conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "gpg_key", "webauthn_p256"]
    )]
    pub(crate) piv_id: Option<String>,
    /// Path to a WebAuthn P-256 biometric credential JSON file (`bridge`, `rp_id`,
    /// `credential_id_b64`, `key_id`, optional `helper`) for Touch ID or Windows Hello.
    #[arg(
        long,
        visible_alias = "biometric-key",
        required_unless_present_any = ["key", "ssh_key", "fido2_cred", "gpg_key", "piv_pubkey"],
        conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "gpg_key", "piv_pubkey", "piv_module", "piv_id"]
    )]
    pub(crate) webauthn_p256: Option<PathBuf>,
    /// Optional anchor validity start timestamp (defaults to --effective).
    #[arg(long)]
    pub(crate) valid_from: Option<String>,
    /// Optional anchor validity end timestamp (defaults to 9999-12-31T23:59:59Z).
    #[arg(long)]
    pub(crate) valid_until: Option<String>,
    /// Trust anchor identifier recorded in the SignedRevocation envelope.
    #[arg(long)]
    pub(crate) anchor_id: Option<String>,
    /// Optional SQLite ledger database path to immediately record the revocation.
    #[arg(long)]
    pub(crate) ledger: Option<PathBuf>,
    /// Optional path to write the SignedRevocation JSON (prints JSON to stdout if omitted).
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    /// Optional external checkpoint witness backend (`none` default, or `ots` with feature `witness-ots`).
    #[arg(long, value_enum, default_value_t = WitnessMode::None)]
    pub(crate) witness: WitnessMode,
}

pub(crate) fn run_revoke_cli(cli: RevokeCliArgs) -> Result<ExitCode, String> {
    let target = match (cli.mandate, cli.target_mandate, cli.target_key) {
        (Some(path), None, None) => RevokeTargetArg::MandateFile(path),
        (None, Some(id), None) => RevokeTargetArg::MandateId(id),
        (None, None, Some(key_id)) => RevokeTargetArg::KeyId(key_id),
        _ => {
            return Err(
                "exactly one of --mandate, --target-mandate, or --target-key must be supplied"
                    .to_string(),
            );
        }
    };
    let signer = crate::build_signer_config(
        cli.key,
        cli.ssh_key,
        cli.fido2_cred,
        cli.fido2_device,
        cli.gpg_key,
        cli.piv_pubkey,
        cli.piv_module,
        cli.piv_id,
        cli.webauthn_p256,
    )?;
    let anchor_id = cli
        .anchor_id
        .unwrap_or_else(|| signer.default_anchor_id().to_string());
    cmd_revoke(&RevokeArgs {
        target,
        effective: cli.effective,
        reason: cli.reason,
        by_kind: cli.by_kind,
        by_name: cli.by_name,
        signer,
        anchor_id,
        valid_from: cli.valid_from,
        valid_until: cli.valid_until,
        ledger: cli.ledger,
        out: cli.out,
        witness: cli.witness,
    })
}

const FORBIDDEN_LEDGER_OUT_SUFFIXES: &[&str] =
    &["", CHECKPOINT_LOG_SUFFIX, "-wal", "-shm", "-journal"];
const CHECKPOINT_LOG_SUFFIX: &str = ".checkpoints.jsonl";
const MAX_SYMLINK_HOPS: usize = 40;

fn append_path_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn resolve_path_without_leaf(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    Some(fs::canonicalize(parent).ok()?.join(file_name))
}

fn resolve_path_following_symlinks(path: &Path) -> Result<PathBuf, String> {
    let mut current = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        if let Some(normalized) = resolve_path_without_leaf(&current) {
            current = normalized;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = fs::read_link(&current).map_err(|err| {
                    format!("failed to read symlink '{}': {err}", current.display())
                })?;
                current = if target.is_absolute() {
                    target
                } else {
                    let parent = match current.parent() {
                        Some(dir) if !dir.as_os_str().is_empty() => dir,
                        _ => Path::new("."),
                    };
                    parent.join(target)
                };
            }
            Ok(_) => {
                return Ok(fs::canonicalize(&current).unwrap_or(current));
            }
            Err(_) => {
                return Ok(current);
            }
        }
    }
    Err(format!(
        "path '{}' exceeds maximum symlink depth ({MAX_SYMLINK_HOPS}) or contains a symlink cycle",
        path.display()
    ))
}

fn collect_path_forms(path: &Path) -> Result<Vec<PathBuf>, String> {
    let mut forms = vec![path.to_path_buf()];
    let resolved = resolve_path_following_symlinks(path)?;
    if !forms.contains(&resolved) {
        forms.push(resolved);
    }
    if let Some(no_leaf) = resolve_path_without_leaf(path) {
        if !forms.contains(&no_leaf) {
            forms.push(no_leaf);
        }
    }
    Ok(forms)
}

#[cfg(unix)]
fn file_inode_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(unix)]
fn open_file_inode_identity(file: &fs::File) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().ok().map(|m| (m.dev(), m.ino()))
}

/// Everything that `--out` must leave alone beside a ledger.
#[derive(Default)]
struct ForbiddenOutPaths {
    paths: Vec<PathBuf>,
    /// The names of retained and set-aside records start with one of these.
    prefixes: Vec<PathBuf>,
}

impl ForbiddenOutPaths {
    fn add(&mut self, candidate: PathBuf) {
        let resolved = resolve_path_following_symlinks(&candidate).ok();
        for path in [Some(candidate), resolved].into_iter().flatten() {
            if !self.paths.contains(&path) {
                self.paths.push(path);
            }
        }
    }

    /// Adds the files beside the checkpoint log. Those that exist are listed, so that a hard link to
    /// one is recognised too.
    fn add_checkpoint_files(&mut self, log: &Path) -> Result<(), String> {
        let staged = checkpoint_staged_paths(log);
        for path in [staged.pending, staged.committed, staged.copying] {
            self.add(path);
        }
        let directory = match log.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            Some(_) | None => Path::new("."),
        };
        let unlistable = |err: io::Error| {
            format!(
                "failed to list checkpoint files in '{}': {err}",
                directory.display()
            )
        };
        let prefixes = [staged.published_prefix, staged.set_aside_prefix];
        for entry in fs::read_dir(directory).map_err(unlistable)? {
            let path = log.with_file_name(entry.map_err(unlistable)?.file_name());
            if prefixes
                .iter()
                .any(|prefix| starts_with_name(&path, prefix))
            {
                self.add(path);
            }
        }
        self.prefixes.extend(prefixes);
        Ok(())
    }

    fn contains_form(&self, form: &PathBuf) -> bool {
        self.paths.contains(form)
            || self
                .prefixes
                .iter()
                .any(|prefix| starts_with_name(form, prefix))
    }
}

/// Whether `path` continues the file name that `prefix` ends in.
fn starts_with_name(path: &Path, prefix: &Path) -> bool {
    let (path, prefix) = (path.as_os_str(), prefix.as_os_str());
    path.as_encoded_bytes()
        .starts_with(prefix.as_encoded_bytes())
}

fn collect_forbidden_ledger_paths(ledger_path: &Path) -> Result<ForbiddenOutPaths, String> {
    let mut forbidden = ForbiddenOutPaths::default();
    for base in &collect_path_forms(ledger_path)? {
        for suffix in FORBIDDEN_LEDGER_OUT_SUFFIXES {
            forbidden.add(append_path_suffix(base, suffix));
        }
        forbidden.add_checkpoint_files(&append_path_suffix(base, CHECKPOINT_LOG_SUFFIX))?;
    }
    Ok(forbidden)
}

fn reject_ledger_or_sidecar_out_path(ledger_path: &Path, out_path: &Path) -> Result<(), String> {
    let out_forms = collect_path_forms(out_path)?;
    let forbidden = collect_forbidden_ledger_paths(ledger_path)?;
    if out_forms.iter().any(|form| forbidden.contains_form(form)) {
        return Err(format!(
            "--out '{}' must not point to --ledger '{}' or its sidecar files",
            out_path.display(),
            ledger_path.display()
        ));
    }
    #[cfg(unix)]
    if let Some(out_id) = file_inode_identity(out_path) {
        reject_hard_link(out_id, &forbidden, ledger_path, out_path)?;
    }
    Ok(())
}

#[cfg(unix)]
fn reject_hard_link(
    out_id: (u64, u64),
    forbidden: &ForbiddenOutPaths,
    ledger_path: &Path,
    out_path: &Path,
) -> Result<(), String> {
    let mut identities = forbidden
        .paths
        .iter()
        .filter_map(|path| file_inode_identity(path));
    if identities.any(|identity| identity == out_id) {
        return Err(format!(
            "--out '{}' must not point to --ledger '{}' or its sidecar files (hardlink alias)",
            out_path.display(),
            ledger_path.display()
        ));
    }
    Ok(())
}

fn write_revocation_out_file(
    out_path: &Path,
    ledger_path: Option<&Path>,
    content: &str,
) -> Result<(), String> {
    let mut file = open_no_follow_write_no_trunc(out_path).map_err(|err| {
        if fs::symlink_metadata(out_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false)
        {
            format!(
                "refusing to write --out '{}' through symlink: {err}",
                out_path.display()
            )
        } else {
            format!("failed to open '{}' for writing: {err}", out_path.display())
        }
    })?;

    let meta = file
        .metadata()
        .map_err(|err| format!("failed to fstat '{}': {err}", out_path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "--out '{}' must be a regular file",
            out_path.display()
        ));
    }

    #[cfg(unix)]
    if let Some(lp) = ledger_path {
        if let Some(open_id) = open_file_inode_identity(&file) {
            reject_hard_link(open_id, &collect_forbidden_ledger_paths(lp)?, lp, out_path)?;
        }
    }
    #[cfg(not(unix))]
    let _ = ledger_path;

    file.set_len(0)
        .map_err(|err| format!("failed to truncate '{}': {err}", out_path.display()))?;
    file.write_all(content.as_bytes())
        .map_err(|err| format!("failed to write '{}': {err}", out_path.display()))?;
    file.flush()
        .map_err(|err| format!("failed to flush '{}': {err}", out_path.display()))?;
    Ok(())
}
