//! Reference CLI for formatting, signing, verifying, checking, and auditing `handfest` mandates.

mod check;
mod domain_profiles;
mod facts;
mod init;
mod keyid;
mod policy_check;
mod repair;
mod replay;
mod request;
mod revoke;
mod sign;
mod transition;
mod verify;
mod witness;

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use handfest_anchors::{Ed25519Keypair, SignedMandate};
use handfest_core::ast::{is_valid_timestamp, parse_rfc3339_utc};

use crate::check::{run_check_cli, CheckCliArgs};
use crate::domain_profiles::{
    cmd_profile_preflight, load_draft, parse_profile_operands, require_reviewable_profiled,
    CommandError, Environment,
};
use crate::init::{run_init_cli, InitCliArgs};
use crate::keyid::{run_keyid_cli, PrincipalKeyArgs};
use crate::repair::{run_repair_cli, RepairCheckpointCliArgs};
use crate::replay::{run_replay_cli, ReplayCliArgs};
use crate::request::{run_request_cli, RequestCliArgs};
use crate::revoke::{load_envelope, run_revoke_cli, EnvelopeError, RevokeCliArgs};
use crate::sign::{build_piv_signer_config, cmd_sign, SignArgs, SignerConfig};
use crate::transition::{run_transition_cli, TransitionLedgerCliArgs};
use crate::verify::{cmd_verify, VerifyArgs};
use crate::witness::cmd_audit;

#[derive(Debug, Parser)]
#[command(
    name = "handfest",
    version,
    about = "Executable Ricardian mandates CLI (HANDFEST v1)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Parses a HANDFEST v1 file and prints canonical text.
    Fmt {
        /// Path to a HANDFEST v1 mandate file.
        file: PathBuf,
    },
    /// Generates an Ed25519 keypair and prints its ed25519:<hex> public KeyId.
    Keygen {
        /// Optional path to write the secret key JSON file (prints JSON to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Derives and prints the canonical HANDFEST KeyId for an existing key or YubiKey interface.
    Keyid(PrincipalKeyArgs),
    /// Bootstraps an outside-workspace Handfest config directory, SQLite ledger, agent key, and public-only profile.json.
    Init(InitCliArgs),
    /// Canonicalizes and signs a HANDFEST v1 mandate into a SignedMandate JSON envelope.
    Sign {
        /// Path to the HANDFEST v1 mandate text file.
        #[arg(long)]
        mandate: PathBuf,
        /// Path to the Ed25519 secret key JSON file created by `handfest keygen`.
        #[arg(
            long,
            required_unless_present_any = ["ssh_key", "fido2_cred", "gpg_key", "piv_pubkey", "webauthn_p256"],
            conflicts_with_all = ["ssh_key", "fido2_cred", "fido2_device", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
        )]
        key: Option<PathBuf>,
        /// Path to an OpenSSH FIDO2 key handle or `.pub` file (`sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`).
        #[arg(
            long,
            required_unless_present_any = ["key", "fido2_cred", "gpg_key", "piv_pubkey", "webauthn_p256"],
            conflicts_with_all = ["key", "fido2_cred", "fido2_device", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
        )]
        ssh_key: Option<PathBuf>,
        /// Path to a FIDO2 Ed25519 credential metadata JSON file
        /// (`rp_id`, `credential_id_b64`, `key_id`).
        #[arg(
            long,
            required_unless_present_any = ["key", "ssh_key", "gpg_key", "piv_pubkey", "webauthn_p256"],
            conflicts_with_all = ["key", "ssh_key", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
        )]
        fido2_cred: Option<PathBuf>,
        /// Optional FIDO2 HID device path (e.g. `/dev/hidraw0`); auto-discovered via
        /// `fido2-token -L` when omitted.
        #[arg(
            long,
            requires = "fido2_cred",
            conflicts_with_all = ["key", "ssh_key", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
        )]
        fido2_device: Option<String>,
        /// OpenPGP / GPG smartcard Ed25519 key fingerprint (40-hex or 64-hex).
        #[arg(
            long,
            required_unless_present_any = ["key", "ssh_key", "fido2_cred", "piv_pubkey", "webauthn_p256"],
            conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
        )]
        gpg_key: Option<String>,
        /// Path to a PEM-encoded RFC 8410 Ed25519 SubjectPublicKeyInfo file exported from a
        /// YubiKey PIV slot (e.g. slot 9c).
        #[arg(
            long,
            required_unless_present_any = ["key", "ssh_key", "fido2_cred", "gpg_key", "webauthn_p256"],
            conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "gpg_key", "webauthn_p256"]
        )]
        piv_pubkey: Option<PathBuf>,
        /// Path to the PKCS#11 shared library (used with --piv-pubkey).
        #[arg(
            long,
            requires = "piv_pubkey",
            conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "gpg_key", "webauthn_p256"]
        )]
        piv_module: Option<String>,
        /// PKCS#11 hex key ID for the PIV slot (default: "02" for slot 9c).
        #[arg(
            long,
            requires = "piv_pubkey",
            conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "gpg_key", "webauthn_p256"]
        )]
        piv_id: Option<String>,
        /// Path to a WebAuthn P-256 biometric credential JSON file (`bridge`, `rp_id`,
        /// `credential_id_b64`, `key_id`, optional `helper`) for Touch ID or Windows Hello.
        #[arg(
            long,
            visible_alias = "biometric-key",
            required_unless_present_any = ["key", "ssh_key", "fido2_cred", "gpg_key", "piv_pubkey"],
            conflicts_with_all = ["key", "ssh_key", "fido2_cred", "fido2_device", "gpg_key", "piv_pubkey", "piv_module", "piv_id"]
        )]
        webauthn_p256: Option<PathBuf>,
        /// Anchor validity start timestamp (RFC 3339 UTC or Unix seconds).
        #[arg(long)]
        valid_from: String,
        /// Anchor validity end timestamp (RFC 3339 UTC or Unix seconds).
        #[arg(long)]
        valid_until: String,
        /// Trust anchor identifier recorded in the SignedMandate envelope
        /// (defaults to `local-ed25519`, `yubikey-ssh-sk`, `yubikey-fido2`, `yubikey-openpgp`,
        /// `yubikey-piv`, or `biometric-webauthn`).
        #[arg(long)]
        anchor_id: Option<String>,
        /// Optional path to write the SignedMandate JSON (prints JSON to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Trusted local profile definition `<id>@sha256:<digest>=<path>` (repeatable).
        #[arg(long = "profile", value_name = "PROFILE")]
        profiles: Vec<String>,
    },
    /// Requests an out-of-band WYSIWYS signature from a running `handfest-approver` daemon.
    Request(RequestCliArgs),
    /// Signs a canonical HANDFEST REVOKE v1 statement and optionally records it in a ledger.
    Revoke(RevokeCliArgs),
    /// Verifies 1+ signed mandates as a delegation chain (signatures + lattice narrowing + revocations).
    Verify(VerifyArgs),
    /// Checks an unsigned canonical draft chain against its pinned profile and prints the draft IDs.
    ProfilePreflight {
        /// Trusted local profile definition `<id>@sha256:<digest>=<path>` (repeatable).
        #[arg(long = "profile", value_name = "PROFILE")]
        profiles: Vec<String>,
        /// Ordered canonical HANDFEST v1 draft files (root first, leaf last).
        #[arg(required = true)]
        drafts: Vec<PathBuf>,
    },
    /// Evaluates a request against a mandate chain, records receipt & quotas in SQLite,
    /// and exits 0 on Permit or non-zero on Deny.
    Check(CheckCliArgs),
    /// Verifies ledger hash-chain integrity and optionally prints an actor's TrackRecord.
    Audit {
        /// Path to the SQLite ledger database file.
        #[arg(long)]
        ledger: PathBuf,
        /// Optional actor KeyId to compute a TrackRecord projection for.
        #[arg(long)]
        actor_key: Option<String>,
        /// Verify all persisted external witness proofs against the local hash chain (fails closed on rollback/truncation).
        #[arg(long, default_value_t = false)]
        verify_witness: bool,
        /// Optional operator-pinned expected checkpoint head (`sha256:<64-lowercase-hex>`, matching latest record_hash or checkpoint_digest; requires --verify-witness).
        #[arg(long, requires = "verify_witness")]
        expected_checkpoint: Option<String>,
    },
    /// Moves a v1 ledger to the v2 format, which every write needs. There is no way back.
    TransitionLedger(TransitionLedgerCliArgs),
    /// Publishes or sets aside the checkpoint that an interrupted witnessed write left behind.
    RepairCheckpoint(RepairCheckpointCliArgs),
    /// Replays recorded decisions offline against a ledger and reports what each one reproduces.
    Replay(ReplayCliArgs),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{}", err.render());
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, CommandError> {
    run_with(cli, &Environment::default())
}

/// Dispatches one parsed command. Profile-aware commands reach their side effects through `env`.
fn run_with(cli: Cli, env: &Environment) -> Result<ExitCode, CommandError> {
    match cli.command {
        Commands::Fmt { file } => cmd_fmt(&file),
        Commands::Keygen { out } => Ok(cmd_keygen(out.as_deref())?),
        Commands::Keyid(args) => Ok(run_keyid_cli(args)?),
        Commands::Init(args) => Ok(run_init_cli(args)?),
        Commands::Sign {
            mandate,
            key,
            ssh_key,
            fido2_cred,
            fido2_device,
            gpg_key,
            piv_pubkey,
            piv_module,
            piv_id,
            webauthn_p256,
            valid_from,
            valid_until,
            anchor_id,
            out,
            profiles,
        } => {
            let profiles = parse_profile_operands(&profiles)?;
            let signer = build_signer_config(
                key,
                ssh_key,
                fido2_cred,
                fido2_device,
                gpg_key,
                piv_pubkey,
                piv_module,
                piv_id,
                webauthn_p256,
            )?;
            let anchor_id = anchor_id.unwrap_or_else(|| signer.default_anchor_id().to_string());
            let args = SignArgs {
                mandate_path: mandate,
                signer,
                valid_from,
                valid_until,
                anchor_id,
                out,
                profiles,
            };
            cmd_sign(&args, env)
        }
        Commands::Request(args) => Ok(run_request_cli(args)?),
        Commands::Revoke(args) => Ok(run_revoke_cli(args)?),
        Commands::Verify(args) => cmd_verify(&args, env),
        Commands::ProfilePreflight { profiles, drafts } => {
            cmd_profile_preflight(&profiles, &drafts, env)
        }
        Commands::Check(args) => Ok(run_check_cli(args)?),
        Commands::Audit {
            ledger,
            actor_key,
            verify_witness,
            expected_checkpoint,
        } => Ok(cmd_audit(
            &ledger,
            actor_key.as_deref(),
            verify_witness,
            expected_checkpoint.as_deref(),
        )?),
        Commands::TransitionLedger(args) => Ok(run_transition_cli(&args)),
        Commands::RepairCheckpoint(args) => Ok(run_repair_cli(&args)),
        Commands::Replay(args) => Ok(run_replay_cli(&args)),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "maps clap signer CLI flags directly into SignerConfig"
)]
pub(crate) fn build_signer_config(
    key: Option<PathBuf>,
    ssh_key: Option<PathBuf>,
    fido2_cred: Option<PathBuf>,
    fido2_device: Option<String>,
    gpg_key: Option<String>,
    piv_pubkey: Option<PathBuf>,
    piv_module: Option<String>,
    piv_id: Option<String>,
    webauthn_p256: Option<PathBuf>,
) -> Result<SignerConfig, String> {
    match (key, ssh_key, fido2_cred, gpg_key, piv_pubkey, webauthn_p256) {
        (Some(key_path), None, None, None, None, None) => {
            Ok(SignerConfig::LocalEd25519 { key_path })
        }
        (None, Some(key_path), None, None, None, None) => Ok(SignerConfig::SshSk { key_path }),
        (None, None, Some(cred_path), None, None, None) => Ok(SignerConfig::Fido2Ed25519 {
            cred_path,
            device_path: fido2_device,
        }),
        (None, None, None, Some(fingerprint), None, None) => {
            Ok(SignerConfig::OpenPgpEd25519 { fingerprint })
        }
        (None, None, None, None, Some(pubkey_path), None) => Ok(SignerConfig::PivEd25519 {
            pubkey_path,
            config: build_piv_signer_config(piv_module, piv_id)?,
        }),
        (None, None, None, None, None, Some(cred_path)) => {
            Ok(SignerConfig::WebauthnP256 { cred_path })
        }
        _ => Err(
            "exactly one of --key, --ssh-key, --fido2-cred, --gpg-key, --piv-pubkey, or --webauthn-p256 must be supplied"
                .to_string(),
        ),
    }
}

fn cmd_fmt(file: &Path) -> Result<ExitCode, CommandError> {
    let draft = load_draft(file, "parse error", None)?;
    require_reviewable_profiled(&draft)?;
    print!("{}", draft.canonical);
    Ok(ExitCode::SUCCESS)
}

fn cmd_keygen(out: Option<&Path>) -> Result<ExitCode, String> {
    let keypair = Ed25519Keypair::generate();
    let key_file = keypair.to_key_file();
    let json_text =
        serde_json::to_string_pretty(&key_file).map_err(|err| format!("serialize error: {err}"))?;

    if let Some(path) = out {
        write_secret_file(path, &format!("{json_text}\n"))?;
        println!("{}", key_file.key_id);
    } else {
        println!("{json_text}");
    }
    Ok(ExitCode::SUCCESS)
}

fn load_signed_mandates(paths: &[PathBuf]) -> Result<Vec<SignedMandate>, EnvelopeError> {
    paths
        .iter()
        .map(|path| load_envelope(path, "SignedMandate"))
        .collect()
}

/// Rejected UTC timestamp operand of `--{flag}`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TimestampError {
    Malformed { flag: &'static str, raw: String },
    OutOfRange { flag: &'static str, timestamp: i64 },
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { flag, raw } => write!(
                f,
                "invalid --{flag} '{raw}': expected RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ) or Unix seconds"
            ),
            Self::OutOfRange { flag, timestamp } => write!(
                f,
                "--{flag} timestamp {timestamp} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
            ),
        }
    }
}

pub(crate) fn parse_timestamp(flag: &'static str, raw: &str) -> Result<i64, TimestampError> {
    if let Ok(timestamp) = parse_rfc3339_utc(raw) {
        return Ok(timestamp);
    }
    let Ok(timestamp) = raw.parse::<i64>() else {
        return Err(TimestampError::Malformed {
            flag,
            raw: raw.to_string(),
        });
    };
    if !is_valid_timestamp(timestamp) {
        return Err(TimestampError::OutOfRange { flag, timestamp });
    }
    Ok(timestamp)
}

/// String adapter of [`parse_timestamp`] for commands without typed diagnostics.
pub(crate) fn parse_timestamp_arg(flag: &'static str, raw: &str) -> Result<i64, String> {
    parse_timestamp(flag, raw).map_err(|err| err.to_string())
}

#[cfg(unix)]
fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;

    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let pid = std::process::id();

    let (tmp_path, mut file) = create_unique_secret_temp(parent, pid)?;
    let write_res = (|| -> std::io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to write '{}': {err}", path.display()));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("failed to install '{}': {err}", path.display()));
    }
    Ok(())
}

#[cfg(unix)]
fn create_unique_secret_temp(parent: &Path, pid: u32) -> Result<(PathBuf, fs::File), String> {
    use std::os::unix::fs::OpenOptionsExt;

    for attempt in 0u32..64 {
        let tmp_path = parent.join(format!(".handfest-secret-{pid}-{attempt}.tmp"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((tmp_path, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(format!(
                    "failed to create temporary secret file in '{}': {err}",
                    parent.display()
                ));
            }
        }
    }
    Err(format!(
        "failed to allocate unique temporary secret file in '{}'",
        parent.display()
    ))
}

#[cfg(not(unix))]
fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|err| format!("failed to create '{}': {err}", path.display()))?;
    file.write_all(content.as_bytes())
        .map_err(|err| format!("failed to write '{}': {err}", path.display()))
}

#[cfg(test)]
use crate::sign::{resolve_signer, sign_canonical_with_signer};
#[cfg(test)]
use handfest_anchors::MandateSigner;

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
