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
    ApprovalOutcome, ApprovalPrompt, AutoPrompt, DesktopPrompt, PromptError, TmuxPrompt, TtyPrompt,
    WysiwysPromptView,
};
#[cfg(unix)]
use handfest_approver::signer::{build_piv_signer_config, resolve_signer, SignerConfig};

/// Prompt types that the private popup modules share with the library.
#[cfg(unix)]
mod prompt {
    pub(crate) use handfest_approver::prompt::{
        ApprovalOutcome, InternalPopupOutcome, PromptError,
    };
}

/// Private popup implementation of this executable, compiled from the shared sources.
#[cfg(unix)]
#[path = "."]
mod tmux {
    #[path = "tmux_control.rs"]
    pub(crate) mod tmux_control;
    #[path = "tmux_deadline.rs"]
    pub(crate) mod tmux_deadline;
    #[path = "tmux_foreground.rs"]
    pub(crate) mod tmux_foreground;
    #[path = "tmux_input.rs"]
    pub(crate) mod tmux_input;
    #[path = "tmux_lifetime.rs"]
    pub(crate) mod tmux_lifetime;
    #[path = "tmux_managed.rs"]
    pub(crate) mod tmux_managed;
    #[path = "tmux_managed_cleanup.rs"]
    pub(crate) mod tmux_managed_cleanup;
    #[path = "tmux_modes.rs"]
    pub(crate) mod tmux_modes;
    #[path = "tmux_namespace.rs"]
    pub(crate) mod tmux_namespace;
    #[path = "tmux_recovery.rs"]
    pub(crate) mod tmux_recovery;
    #[path = "tmux_reply.rs"]
    pub(crate) mod tmux_reply;
    #[path = "tmux_stage.rs"]
    pub(crate) mod tmux_stage;
    #[path = "tmux_stream_identity.rs"]
    pub(crate) mod tmux_stream_identity;
    #[path = "tmux_stream_owner.rs"]
    pub(crate) mod tmux_stream_owner;
    #[path = "tmux_terminal.rs"]
    pub(crate) mod tmux_terminal;
}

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
    let exit = tmux::tmux_managed::dispatch(&cli.display_file, &cli.result_file, timeout)
        .map_err(|err| err.to_string())?;
    if let Some(diagnostic) = exit.diagnostic {
        eprintln!("error: {diagnostic}");
    }
    Ok(ExitCode::from(exit.status))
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
#[path = "tmux_exec_tests.rs"]
mod tests;
