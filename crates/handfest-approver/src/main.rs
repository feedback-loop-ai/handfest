//! Out-of-band WYSIWYS signing daemon CLI (`handfest-approver`).

#[cfg(unix)]
use std::path::PathBuf;
use std::process::ExitCode;
#[cfg(unix)]
use std::time::Duration;

#[cfg(unix)]
use clap::{Args, Parser, ValueEnum};
#[cfg(unix)]
use handfest_anchors::MandateSigner;
#[cfg(unix)]
use handfest_approver::daemon::{ApproverDaemon, BoundSocket, SocketMode, DEFAULT_TIMEOUT_SECS};
#[cfg(unix)]
use handfest_approver::prompt::{
    run_internal_popup_prompt, ApprovalOutcome, ApprovalPrompt, AutoPrompt, DesktopPrompt,
    InternalPopupOutcome, PromptError, TmuxPrompt, TtyPrompt, WysiwysPromptView,
};
#[cfg(unix)]
use handfest_approver::signer::{build_piv_signer_config, resolve_signer, SignerConfig};

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PromptMode {
    Auto,
    Tty,
    Desktop,
    Tmux,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum SocketModeArg {
    #[value(name = "0600")]
    OwnerOnly,
    #[value(name = "0660")]
    GroupControlled,
}

#[cfg(unix)]
impl From<SocketModeArg> for SocketMode {
    fn from(arg: SocketModeArg) -> Self {
        match arg {
            SocketModeArg::OwnerOnly => Self::OwnerOnly,
            SocketModeArg::GroupControlled => Self::GroupControlled,
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Args)]
struct SignerFlags {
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
    /// Path to a FIDO2 Ed25519 credential metadata JSON file (`rp_id`, `credential_id_b64`, `key_id`).
    #[arg(
        long,
        required_unless_present_any = ["key", "ssh_key", "gpg_key", "piv_pubkey", "webauthn_p256"],
        conflicts_with_all = ["key", "ssh_key", "gpg_key", "piv_pubkey", "piv_module", "piv_id", "webauthn_p256"]
    )]
    fido2_cred: Option<PathBuf>,
    /// Optional FIDO2 HID device path (e.g. `/dev/hidraw0`); auto-discovered when omitted.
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
    /// Path to a PEM-encoded RFC 8410 Ed25519 SubjectPublicKeyInfo file exported from a YubiKey PIV slot.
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
    /// PKCS#11 object ID hex string for the PIV slot (default `02` for slot 9c).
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
}

#[cfg(unix)]
impl SignerFlags {
    fn into_config(self) -> Result<SignerConfig, String> {
        match (
            self.key,
            self.ssh_key,
            self.fido2_cred,
            self.gpg_key,
            self.piv_pubkey,
            self.webauthn_p256,
        ) {
            (Some(key_path), None, None, None, None, None) => {
                Ok(SignerConfig::LocalEd25519 { key_path })
            }
            (None, Some(key_path), None, None, None, None) => Ok(SignerConfig::SshSk { key_path }),
            (None, None, Some(cred_path), None, None, None) => Ok(SignerConfig::Fido2Ed25519 {
                cred_path,
                device_path: self.fido2_device,
            }),
            (None, None, None, Some(fingerprint), None, None) => {
                Ok(SignerConfig::OpenPgpEd25519 { fingerprint })
            }
            (None, None, None, None, Some(pubkey_path), None) => Ok(SignerConfig::PivEd25519 {
                pubkey_path,
                config: build_piv_signer_config(self.piv_module, self.piv_id)
                    .map_err(|err| err.to_string())?,
            }),
            (None, None, None, None, None, Some(cred_path)) => {
                Ok(SignerConfig::WebauthnP256 { cred_path })
            }
            _ => Err(
                "specify exactly one of --key, --ssh-key, --fido2-cred, --gpg-key, --piv-pubkey, or --webauthn-p256"
                    .to_string(),
            ),
        }
    }
}

#[cfg(unix)]
#[derive(Debug, Parser)]
#[command(
    name = "handfest-approver",
    version,
    about = "Out-of-band WYSIWYS signing daemon for HANDFEST v1 mandates"
)]
struct Cli {
    /// Path to the restricted Unix domain socket to listen on.
    #[arg(long)]
    socket: PathBuf,
    #[command(flatten)]
    signer: SignerFlags,
    /// Human approval prompt mode (`auto` selects desktop or tmux per request; `tty`, `desktop`, `tmux`).
    #[arg(long, value_enum, default_value_t = PromptMode::Auto)]
    prompt: PromptMode,
    /// Per-request socket and approval timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_TIMEOUT_SECS)]
    timeout_secs: u64,
    /// Optional default trust anchor identifier (defaults to the signer backend's standard ID).
    #[arg(long)]
    anchor_id: Option<String>,
    /// Unix socket permission mode (`0600` owner-only default, or `0660` group-controlled).
    #[arg(long, value_enum, default_value_t = SocketModeArg::OwnerOnly)]
    socket_mode: SocketModeArg,
}

#[cfg(unix)]
enum RuntimePrompt {
    Auto(AutoPrompt),
    Tty(TtyPrompt<std::io::BufReader<std::fs::File>, std::fs::File>),
    Desktop(DesktopPrompt),
    Tmux(TmuxPrompt),
}

#[cfg(unix)]
impl ApprovalPrompt for RuntimePrompt {
    fn prompt(&mut self, view: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError> {
        match self {
            Self::Auto(prompt) => prompt.prompt(view),
            Self::Tty(prompt) => prompt.prompt(view),
            Self::Desktop(prompt) => prompt.prompt(view),
            Self::Tmux(prompt) => prompt.prompt(view),
        }
    }

    fn prompt_with_timeout(
        &mut self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        match self {
            Self::Auto(prompt) => prompt.prompt_with_timeout(view, timeout),
            Self::Tty(prompt) => prompt.prompt_with_timeout(view, timeout),
            Self::Desktop(prompt) => prompt.prompt_with_timeout(view, timeout),
            Self::Tmux(prompt) => prompt.prompt_with_timeout(view, timeout),
        }
    }
}

#[cfg(unix)]
fn build_prompt(mode: PromptMode, timeout: Duration) -> Result<RuntimePrompt, String> {
    match mode {
        PromptMode::Auto => Ok(RuntimePrompt::Auto(
            AutoPrompt::system().with_timeout(timeout),
        )),
        PromptMode::Tty => TtyPrompt::open_dev_tty()
            .map(RuntimePrompt::Tty)
            .map_err(|err| err.to_string()),
        PromptMode::Desktop => Ok(RuntimePrompt::Desktop(
            DesktopPrompt::system().with_timeout(timeout),
        )),
        PromptMode::Tmux => Ok(RuntimePrompt::Tmux(
            TmuxPrompt::system().with_timeout(timeout),
        )),
    }
}

#[cfg(unix)]
fn run(cli: Cli) -> Result<ExitCode, String> {
    let timeout = handfest_approver::validate_timeout_secs(cli.timeout_secs)?;
    let signer_config = cli.signer.into_config()?;
    let default_anchor_id = cli
        .anchor_id
        .unwrap_or_else(|| signer_config.default_anchor_id().to_string());
    let signer = resolve_signer(&signer_config).map_err(|err| err.to_string())?;
    let prompt = build_prompt(cli.prompt, timeout)?;

    let mut daemon = ApproverDaemon::new(signer, prompt, default_anchor_id, timeout)
        .map_err(|err| err.to_string())?;

    let bound =
        BoundSocket::bind(&cli.socket, cli.socket_mode.into()).map_err(|err| err.to_string())?;
    eprintln!(
        "handfest-approver listening on {} (signer: {}, prompt: {:?}, timeout: {}s)",
        bound.path().display(),
        daemon.signer().key_id(),
        cli.prompt,
        cli.timeout_secs
    );
    daemon
        .serve_forever(bound.listener())
        .map_err(|err| err.to_string())?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(unix)]
#[derive(Debug, Parser)]
#[command(name = "handfest-approver", hide = true)]
struct InternalPopupCli {
    /// Internal hidden mode invoked by `tmux display-popup` for pure-Rust WYSIWYS confirmation.
    #[arg(long = "internal-popup-prompt", hide = true)]
    internal_popup_prompt: bool,
    /// Path to the private display file rendered by the approver daemon.
    #[arg(long)]
    display_file: PathBuf,
    /// Path to the private result file where approval outcome is recorded.
    #[arg(long)]
    result_file: PathBuf,
    /// Popup approval timeout in milliseconds.
    #[arg(long)]
    timeout_ms: u64,
}

#[cfg(unix)]
#[derive(Debug)]
enum Invocation {
    Daemon(Box<Cli>),
    InternalPopup(InternalPopupCli),
}

#[cfg(unix)]
fn parse_invocation_from<I, T>(args: I) -> Result<Invocation, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let collected: Vec<std::ffi::OsString> = args.into_iter().map(Into::into).collect();
    if collected
        .get(1)
        .is_some_and(|arg| arg == "--internal-popup-prompt")
    {
        InternalPopupCli::try_parse_from(collected).map(Invocation::InternalPopup)
    } else {
        Cli::try_parse_from(collected).map(|cli| Invocation::Daemon(Box::new(cli)))
    }
}

#[cfg(unix)]
fn run_internal_popup(cli: InternalPopupCli) -> Result<ExitCode, String> {
    let timeout = handfest_approver::validate_timeout_ms(cli.timeout_ms)?;
    match run_internal_popup_prompt(&cli.display_file, &cli.result_file, timeout)
        .map_err(|err| err.to_string())?
    {
        InternalPopupOutcome::Approved | InternalPopupOutcome::Denied => Ok(ExitCode::SUCCESS),
        InternalPopupOutcome::TimedOut => Ok(ExitCode::from(143)),
    }
}

#[cfg(unix)]
fn main() -> ExitCode {
    let invocation = match parse_invocation_from(std::env::args_os()) {
        Ok(inv) => inv,
        Err(err) => err.exit(),
    };
    let result = match invocation {
        Invocation::Daemon(cli) => run(*cli),
        Invocation::InternalPopup(popup_cli) => run_internal_popup(popup_cli),
    };
    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("error: handfest-approver requires a Unix platform with Unix domain socket support");
    ExitCode::FAILURE
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_local_ssh_and_fido2_signers() {
        let cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/handfest/approver.sock",
            "--key",
            "/tmp/handfest/root.key.json",
            "--prompt",
            "desktop",
            "--timeout-secs",
            "45",
            "--socket-mode",
            "0660",
        ])
        .expect("parse local key CLI args");
        assert_eq!(cli.prompt, PromptMode::Desktop);
        assert_eq!(cli.timeout_secs, 45);
        assert_eq!(
            SocketMode::from(cli.socket_mode),
            SocketMode::GroupControlled
        );
        assert_eq!(
            cli.signer.into_config().unwrap(),
            SignerConfig::LocalEd25519 {
                key_path: PathBuf::from("/tmp/handfest/root.key.json"),
            }
        );

        let ssh_cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--ssh-key",
            "/tmp/id_ed25519_sk.pub",
        ])
        .expect("parse ssh-key CLI args");
        assert_eq!(ssh_cli.prompt, PromptMode::Auto);

        let tmux_cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--key",
            "/tmp/root.key.json",
            "--prompt",
            "tmux",
        ])
        .expect("parse tmux prompt CLI args");
        assert_eq!(tmux_cli.prompt, PromptMode::Tmux);

        let tty_cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--key",
            "/tmp/root.key.json",
            "--prompt",
            "tty",
        ])
        .expect("parse tty prompt CLI args");
        assert_eq!(tty_cli.prompt, PromptMode::Tty);

        let auto_cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--key",
            "/tmp/root.key.json",
            "--prompt",
            "auto",
        ])
        .expect("parse auto prompt CLI args");
        assert_eq!(auto_cli.prompt, PromptMode::Auto);
        assert_eq!(ssh_cli.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(SocketMode::from(ssh_cli.socket_mode), SocketMode::OwnerOnly);
        assert_eq!(
            ssh_cli.signer.into_config().unwrap(),
            SignerConfig::SshSk {
                key_path: PathBuf::from("/tmp/id_ed25519_sk.pub"),
            }
        );

        let fido2_cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--fido2-cred",
            "/tmp/cred.json",
            "--fido2-device",
            "/dev/hidraw0",
        ])
        .expect("parse fido2 CLI args");
        assert_eq!(
            fido2_cli.signer.into_config().unwrap(),
            SignerConfig::Fido2Ed25519 {
                cred_path: PathBuf::from("/tmp/cred.json"),
                device_path: Some("/dev/hidraw0".to_string()),
            }
        );
    }

    #[test]
    fn cli_parses_gpg_piv_and_rejects_invalid_combinations() {
        let gpg_cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--gpg-key",
            "0123456789ABCDEF0123456789ABCDEF01234567",
        ])
        .expect("parse gpg CLI args");
        assert_eq!(
            gpg_cli.signer.into_config().unwrap(),
            SignerConfig::OpenPgpEd25519 {
                fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".to_string(),
            }
        );

        let piv_cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--piv-pubkey",
            "/tmp/piv.pem",
            "--piv-module",
            "/tmp/libykcs11.so",
            "--piv-id",
            "02",
        ])
        .expect("parse piv CLI args");
        match piv_cli.signer.into_config().unwrap() {
            SignerConfig::PivEd25519 {
                pubkey_path,
                config,
            } => {
                assert_eq!(pubkey_path, PathBuf::from("/tmp/piv.pem"));
                assert_eq!(config.pkcs11_module, "/tmp/libykcs11.so");
                assert_eq!(config.key_id, "02");
            }
            other => panic!("unexpected config: {other:?}"),
        }

        assert!(Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--key",
            "/tmp/a.json",
            "--ssh-key",
            "/tmp/b.pub",
        ])
        .is_err());

        assert!(
            Cli::try_parse_from(["handfest-approver", "--socket", "/tmp/approver.sock"]).is_err()
        );

        let zero_cli = Cli::try_parse_from([
            "handfest-approver",
            "--socket",
            "/tmp/approver.sock",
            "--key",
            "/tmp/a.json",
            "--timeout-secs",
            "0",
        ])
        .unwrap();
        let err = run(zero_cli).unwrap_err();
        assert!(err.contains("--timeout-secs must be greater than 0"));

        for huge in [
            (handfest_approver::MAX_TIMEOUT.as_secs() + 1).to_string(),
            (1u64 << 54).to_string(),
        ] {
            let huge_cli = Cli::try_parse_from([
                "handfest-approver",
                "--socket",
                "/tmp/approver.sock",
                "--key",
                "/tmp/a.json",
                "--timeout-secs",
                &huge,
            ])
            .unwrap();
            let err = run(huge_cli).unwrap_err();
            assert!(err.contains("--timeout-secs must not exceed"));
        }
    }

    #[test]
    fn cli_parses_webauthn_p256_and_its_biometric_key_alias() {
        for flag in ["--webauthn-p256", "--biometric-key"] {
            let cli = Cli::try_parse_from([
                "handfest-approver",
                "--socket",
                "/tmp/approver.sock",
                flag,
                "/tmp/touchid.json",
            ])
            .expect("parse biometric CLI args");
            let config = cli.signer.into_config().unwrap();
            assert_eq!(
                config,
                SignerConfig::WebauthnP256 {
                    cred_path: PathBuf::from("/tmp/touchid.json"),
                }
            );
            assert_eq!(config.default_anchor_id(), "biometric-webauthn");
        }

        for other in [
            ["--key", "/tmp/a.json"],
            ["--fido2-device", "/dev/hidraw0"],
            ["--piv-id", "02"],
            ["--biometric-key", "/tmp/b.json"],
        ] {
            let mut args = vec![
                "handfest-approver",
                "--socket",
                "/tmp/approver.sock",
                "--webauthn-p256",
                "/tmp/touchid.json",
            ];
            args.extend(other);
            assert_eq!(
                Cli::try_parse_from(args).map(|_| ()).unwrap_err().kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{other:?} must conflict"
            );
        }

        // The defensive guard behind clap's own conflict rules names every signer flag.
        let none = SignerFlags {
            key: None,
            ssh_key: None,
            fido2_cred: None,
            fido2_device: None,
            gpg_key: None,
            piv_pubkey: None,
            piv_module: None,
            piv_id: None,
            webauthn_p256: None,
        };
        assert_eq!(
            none.into_config(),
            Err("specify exactly one of --key, --ssh-key, --fido2-cred, --gpg-key, --piv-pubkey, or --webauthn-p256".to_string())
        );
    }

    #[test]
    fn internal_popup_invocation_parses_and_rejects_invalid_timeout_or_missing_display() {
        let inv = parse_invocation_from([
            "handfest-approver",
            "--internal-popup-prompt",
            "--display-file",
            "/tmp/nonexistent-handfest-display-file.txt",
            "--result-file",
            "/tmp/nonexistent-handfest-result-file.txt",
            "--timeout-ms",
            "0",
        ])
        .expect("parse internal popup invocation");
        let Invocation::InternalPopup(popup_cli) = inv else {
            panic!("expected InternalPopup invocation");
        };
        assert!(popup_cli.internal_popup_prompt);
        let zero_err = run_internal_popup(popup_cli).unwrap_err();
        assert!(zero_err.contains("--timeout-ms must be greater than 0"));

        let over_max = (handfest_approver::MAX_TIMEOUT.as_millis() + 1).to_string();
        let inv_over = parse_invocation_from([
            "handfest-approver",
            "--internal-popup-prompt",
            "--display-file",
            "/tmp/nonexistent-handfest-display-file.txt",
            "--result-file",
            "/tmp/nonexistent-handfest-result-file.txt",
            "--timeout-ms",
            &over_max,
        ])
        .unwrap();
        let Invocation::InternalPopup(over_cli) = inv_over else {
            panic!("expected InternalPopup invocation");
        };
        let over_err = run_internal_popup(over_cli).unwrap_err();
        assert!(over_err.contains("--timeout-ms must not exceed"));

        let inv_missing = parse_invocation_from([
            "handfest-approver",
            "--internal-popup-prompt",
            "--display-file",
            "/tmp/nonexistent-handfest-display-file.txt",
            "--result-file",
            "/tmp/nonexistent-handfest-result-file.txt",
            "--timeout-ms",
            "5000",
        ])
        .unwrap();
        let Invocation::InternalPopup(missing_cli) = inv_missing else {
            panic!("expected InternalPopup invocation");
        };
        let missing_err = run_internal_popup(missing_cli).unwrap_err();
        assert!(missing_err.contains("failed to stat tmux display file"));
    }
}
