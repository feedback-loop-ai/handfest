//! Reference CLI for formatting, signing, verifying, checking, and auditing `handfest` mandates.

mod check;
mod facts;
mod init;
mod keyid;
mod policy_check;
mod repair;
mod request;
mod revoke;
mod sign;
mod transition;
mod witness;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use clap::{Parser, Subcommand};
use handfest_anchors::{verify_chain, Ed25519Keypair, SignedMandate};
use handfest_core::ast::{is_valid_timestamp, parse_rfc3339_utc};
use handfest_core::cnl::{parse_mandate, try_render_canonical};
use handfest_core::gate::{check_chain_revocations, RevocationSnapshot};
use handfest_core::lattice::subsumes;
use handfest_ledger::SqliteLedger;
use serde_json::json;

use crate::check::{run_check_cli, CheckCliArgs};
use crate::init::{run_init_cli, InitCliArgs};
use crate::keyid::{run_keyid_cli, PrincipalKeyArgs};
use crate::repair::{run_repair_cli, RepairCheckpointCliArgs};
use crate::request::{run_request_cli, RequestCliArgs};
use crate::revoke::{
    load_and_verify_revocations, run_revoke_cli, utc_unix_seconds,
    verify_stored_revocations_signatures, RevokeCliArgs,
};
use crate::sign::{build_piv_signer_config, cmd_sign, SignArgs, SignerConfig};
use crate::transition::{run_transition_cli, TransitionLedgerCliArgs};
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
    },
    /// Requests an out-of-band WYSIWYS signature from a running `handfest-approver` daemon.
    Request(RequestCliArgs),
    /// Signs a canonical HANDFEST REVOKE v1 statement and optionally records it in a ledger.
    Revoke(RevokeCliArgs),
    /// Verifies 1+ signed mandates as a delegation chain (signatures + lattice narrowing + revocations).
    Verify {
        /// Ordered signed mandate JSON files (root first, leaf last).
        #[arg(required = true)]
        signed: Vec<PathBuf>,
        /// Optional signed revocation JSON files to check against the chain (repeatable).
        #[arg(long = "revocation")]
        revocations: Vec<PathBuf>,
        /// Optional SQLite ledger database path whose persisted revocations are also checked.
        #[arg(long)]
        ledger: Option<PathBuf>,
        /// Optional evaluation UTC timestamp for checking revocation EFFECTIVE times (defaults to now).
        #[arg(long)]
        now: Option<String>,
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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Commands::Fmt { file } => cmd_fmt(&file),
        Commands::Keygen { out } => cmd_keygen(out.as_deref()),
        Commands::Keyid(args) => run_keyid_cli(args),
        Commands::Init(args) => run_init_cli(args),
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
        } => {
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
            cmd_sign(&SignArgs {
                mandate_path: mandate,
                signer,
                valid_from,
                valid_until,
                anchor_id,
                out,
            })
        }
        Commands::Request(args) => run_request_cli(args),
        Commands::Revoke(args) => run_revoke_cli(args),
        Commands::Verify {
            signed,
            revocations,
            ledger,
            now,
        } => cmd_verify(&signed, &revocations, ledger.as_deref(), now.as_deref()),
        Commands::Check(args) => run_check_cli(args),
        Commands::Audit {
            ledger,
            actor_key,
            verify_witness,
            expected_checkpoint,
        } => cmd_audit(
            &ledger,
            actor_key.as_deref(),
            verify_witness,
            expected_checkpoint.as_deref(),
        ),
        Commands::TransitionLedger(args) => Ok(run_transition_cli(&args)),
        Commands::RepairCheckpoint(args) => Ok(run_repair_cli(&args)),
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

fn cmd_fmt(file: &Path) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(file)
        .map_err(|err| format!("failed to read '{}': {err}", file.display()))?;
    let ast = parse_mandate(&raw).map_err(|err| format!("parse error: {err}"))?;
    let canonical = try_render_canonical(&ast).map_err(|err| format!("render error: {err}"))?;
    print!("{canonical}");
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

fn cmd_verify(
    paths: &[PathBuf],
    revocation_paths: &[PathBuf],
    ledger_path: Option<&Path>,
    now_raw: Option<&str>,
) -> Result<ExitCode, String> {
    verify_with_clock(
        paths,
        revocation_paths,
        ledger_path,
        now_raw,
        SystemTime::now,
    )
}

/// Verifies a chain, reading `clock` only when revocations must be judged and `--now` is absent.
fn verify_with_clock(
    paths: &[PathBuf],
    revocation_paths: &[PathBuf],
    ledger_path: Option<&Path>,
    now_raw: Option<&str>,
    clock: fn() -> SystemTime,
) -> Result<ExitCode, String> {
    let signed = load_signed_mandates(paths)?;
    let verified =
        verify_chain(&signed).map_err(|err| format!("signature verification failed: {err}"))?;

    if verified[0].ast.parent().is_some() {
        return Err("root mandate must not declare a PARENT digest".to_string());
    }
    for (hop, pair) in verified.windows(2).enumerate() {
        subsumes(&pair[0].ast, &pair[1].ast).map_err(|err| {
            format!(
                "attenuation check failed at hop {hop} -> {}: {err}",
                hop + 1
            )
        })?;
    }

    let mut chain_id_strings = Vec::with_capacity(verified.len());
    for vm in &verified {
        let mid = vm
            .ast
            .try_mandate_id()
            .map_err(|err| format!("failed to hash mandate: {err}"))?;
        chain_id_strings.push(mid.to_string());
    }

    let revocations = load_verify_revocations(revocation_paths, ledger_path)?;

    if !revocations.is_empty() || now_raw.is_some() {
        let now = match now_raw {
            Some(raw) => parse_timestamp_arg("now", raw)?,
            None => utc_unix_seconds(clock())?,
        };
        if let Err(deny) = check_chain_revocations(&verified, &revocations, now) {
            return Err(format!("mandate chain revoked: {deny}"));
        }
    }

    let output = json!({
        "status": "verified",
        "hops": verified.len(),
        "chain_ids": chain_id_strings,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&output).map_err(|err| err.to_string())?
    );
    Ok(ExitCode::SUCCESS)
}

fn load_verify_revocations(
    revocation_paths: &[PathBuf],
    ledger_path: Option<&Path>,
) -> Result<RevocationSnapshot, String> {
    let mut revocations =
        load_and_verify_revocations(revocation_paths).map_err(|err| err.to_string())?;
    if let Some(lp) = ledger_path {
        let ledger = SqliteLedger::open_read_only(lp)
            .map_err(|err| format!("failed to open ledger '{}': {err}", lp.display()))?;
        let stored = ledger
            .list_stored_revocations()
            .map_err(|err| format!("failed to load ledger revocations: {err}"))?;
        let freshly_verified =
            verify_stored_revocations_signatures(&stored).map_err(|err| err.to_string())?;
        for (revocation_id, verified) in freshly_verified {
            revocations
                .insert(verified)
                .map_err(|err| format!("invalid stored revocation {revocation_id}: {err}"))?;
        }
    }
    Ok(revocations)
}

fn load_signed_mandates(paths: &[PathBuf]) -> Result<Vec<SignedMandate>, String> {
    let mut mandates = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = fs::read_to_string(path)
            .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
        let signed: SignedMandate = serde_json::from_str(&raw)
            .map_err(|err| format!("invalid SignedMandate JSON in '{}': {err}", path.display()))?;
        mandates.push(signed);
    }
    Ok(mandates)
}

pub(crate) fn parse_timestamp_arg(flag: &str, raw: &str) -> Result<i64, String> {
    if let Ok(ts) = parse_rfc3339_utc(raw) {
        return Ok(ts);
    }
    if let Ok(ts) = raw.parse::<i64>() {
        if is_valid_timestamp(ts) {
            return Ok(ts);
        }
        return Err(format!(
            "--{flag} timestamp {ts} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
        ));
    }
    Err(format!(
        "invalid --{flag} '{raw}': expected RFC 3339 UTC (YYYY-MM-DDTHH:MM:SSZ) or Unix seconds"
    ))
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
use crate::check::{classify_existing_ledger_open_error, cmd_check, CheckArgs, CheckSource};
#[cfg(test)]
use crate::sign::{resolve_signer, sign_canonical_with_signer};
#[cfg(test)]
use handfest_anchors::MandateSigner;
#[cfg(test)]
use handfest_core::{ast::KeyId, gate::ActionRequest, Verdict};
#[cfg(test)]
use handfest_ledger::LedgerError;

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
