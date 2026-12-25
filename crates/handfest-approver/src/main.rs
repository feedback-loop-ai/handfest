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
impl RuntimePrompt {
    fn selected(&mut self) -> &mut dyn ApprovalPrompt {
        match self {
            Self::Auto(prompt) => prompt,
            Self::Tty(prompt) => prompt,
            Self::Desktop(prompt) => prompt,
            Self::Tmux(prompt) => prompt,
        }
    }
}

#[cfg(unix)]
impl ApprovalPrompt for RuntimePrompt {
    fn prompt(&mut self, view: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError> {
        self.selected().prompt(view)
    }

    fn prompt_with_timeout(
        &mut self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        self.selected().prompt_with_timeout(view, timeout)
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
    let served = daemon.serve_forever(bound.listener());
    served
        .map(|()| ExitCode::SUCCESS)
        .map_err(|err| err.to_string())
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

#[cfg(all(test, unix))]
#[path = "tmux_expiry_tests.rs"]
mod expiry_tests;

/// Single decisions of the executable at process limits and on faulty private objects.
#[cfg(all(test, unix))]
mod boundary_tests {
    use std::fs;
    use std::io::{self, BufReader};
    use std::os::unix::fs::{symlink, FileExt, PermissionsExt};
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use std::sync::Arc;

    use handfest_core::ast::KeyId;
    use handfest_core::cnl::{parse_mandate, try_render_canonical};
    use rustix::fs::{flock, FlockOperation};
    use rustix::io::Errno;
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

    use super::tests::{Attempt, RefusedLaunch};
    use super::tmux::tmux_control::{connected_pair, Cutoff};
    use super::tmux::tmux_deadline::{Clock, Tick};
    use super::tmux::tmux_input::{InputFailure, InputSource, PopupDecision};
    use super::tmux::tmux_managed::{withheld, Channel, Prelude, Received, RoleFailure};
    use super::tmux::tmux_managed_cleanup::{
        distinct_challenge, open_private, FinalWait, Lease, LeaseProbe, RoleChild, Supervised,
    };
    use super::tmux::tmux_modes::{StreamSnapshot, SystemDescriptors};
    use super::tmux::tmux_stream_identity::FileId;
    use super::tmux::tmux_terminal::{DescriptorSource, HostPolicy};
    use super::*;

    fn sample_view() -> WysiwysPromptView {
        let [signer, agent] = ["1", "2"].map(|key| KeyId::new("ed25519", key.repeat(64)).unwrap());
        let draft = format!(
            "HANDFEST v1\nFROM human \"V\" (key: {signer})\nTO agent \"B\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
        );
        let ast = parse_mandate(&draft).unwrap();
        let (text, id) = (try_render_canonical(&ast), ast.try_mandate_id());
        let anchor = "local-ed25519".to_string();
        WysiwysPromptView::new(text.unwrap(), id.unwrap(), 1, 2, signer, anchor).unwrap()
    }

    /// Runs the exact `test` again in its own process, where `body` may change process limits.
    fn alone(test: &str, body: impl FnOnce()) {
        const VARIABLE: &str = "HF907_LIMITED";
        if std::env::var_os(VARIABLE).is_some() {
            return body();
        }
        let test = format!("boundary_tests::{test}");
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command.args(["--exact", &test, "--test-threads=1"]);
        let output = command.env(VARIABLE, "1").output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}");
        assert!(stdout.contains("test result: ok. 1 passed"), "{stdout}");
    }

    /// Lowers one soft limit of this process while `work` runs.
    fn limited<T>(resource: Resource, current: u64, work: impl FnOnce() -> T) -> T {
        let before = getrlimit(resource);
        let maximum = before.maximum;
        let lowered = Rlimit {
            current: Some(current),
            maximum,
        };
        setrlimit(resource, lowered).unwrap();
        let result = work();
        setrlimit(resource, before).unwrap();
        result
    }

    #[test]
    fn tmux_registration_requires_its_complete_record() {
        alone("tmux_registration_requires_its_complete_record", || {
            let attempt = Attempt::ample();
            let exit = limited(Resource::Fsize, 10, || {
                attempt.refuse_claim(std::process::id())
            });
            let detail = "popup job registration could not be verified".to_string();
            assert_eq!((exit.status, exit.diagnostic), (1, Some(detail)));
            assert_eq!(
                (attempt.registered().len(), attempt.state()),
                (10, "N".into())
            );
        });
    }

    #[test]
    fn tmux_recovery_without_a_worker_restores_and_records() {
        alone(
            "tmux_recovery_without_a_worker_restores_and_records",
            || {
                let before = getrlimit(Resource::Nofile);
                let lower: RefusedLaunch = Box::new(move || {
                    let current = Some(3);
                    setrlimit(Resource::Nofile, Rlimit { current, ..before }).unwrap();
                });
                let (reported, state) = Attempt::recover_without_worker(lower, move || {
                    setrlimit(Resource::Nofile, before).unwrap();
                });
                assert_eq!((reported, state.as_str()), (1, "K"));
            },
        );
    }

    #[test]
    fn popup_failed_readiness_wait_is_an_input_error() {
        alone("popup_failed_readiness_wait_is_an_input_error", || {
            let (input, _writer) = rustix::pipe::pipe().unwrap();
            let (_reader, output) = rustix::pipe::pipe().unwrap();
            let captured = StreamSnapshot::capture(Arc::new(SystemDescriptors), input, output);
            let snapshot = captured.map_err(|refused| refused.cause).unwrap();
            let mut is_cancelled = || false;
            let policy = HostPolicy { is_dedicated: true };
            let mut source = DescriptorSource::new(&snapshot, policy, &mut is_cancelled);
            let clock = Clock::default();
            let limit = clock.now().plus(Duration::from_secs(10)).unwrap();
            // The system refuses to poll more descriptors than the process may have open.
            let waited = limited(Resource::Nofile, 0, || source.wait_readable(&clock, limit));
            let refusal = InputFailure::Failed(Errno::INVAL.to_string());
            assert_eq!(waited, Err(refusal));
            assert_eq!(source.wait_readable(&clock, limit), Ok(()));
        });
    }

    #[test]
    fn popup_private_directory_has_its_exact_name_owner_and_mode() {
        let base = tempfile::TempDir::new().unwrap();
        let base = base.path().canonicalize().unwrap();
        let (private, alias, file) = (base.join("a"), base.join("b"), base.join("c"));
        fs::create_dir(&private).unwrap();
        fs::write(&file, "").unwrap();
        symlink(&private, &alias).unwrap();
        let detail = |path| match open_private(path) {
            Ok(_) => String::new(),
            Err(RoleFailure::Failed(detail)) => detail,
            Err(failure) => panic!("{failure:?}"),
        };
        for (mode, is_open) in [(0o700, true), (0o750, false), (0o701, false)] {
            fs::set_permissions(&private, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(detail(&private).is_empty(), is_open, "{mode:o}");
        }
        assert_eq!(detail(&alias), "private popup path is not resolved");
        assert!(detail(&file).contains("Not a directory"));
        assert!(detail(&base.join("d")).contains("No such file"));
    }

    #[test]
    fn popup_lease_requires_the_complete_original_record() {
        let attempt = Attempt::ample();
        let control = attempt.paths.root().join("control");
        let probe = LeaseProbe::open(&attempt.paths).unwrap();
        assert_eq!(probe.observe(), Lease::Live);
        let original = fs::read(&control).unwrap();
        let mut renamed = original.clone();
        *renamed.last_mut().unwrap() ^= 1;
        let longer = [&original[..], b"x"].concat();
        for changed in [&original[..original.len() - 1], &renamed, &longer, b""] {
            fs::write(&control, changed).unwrap();
            assert_eq!(probe.observe(), Lease::Revoked(None));
        }
        fs::write(&control, original).unwrap();
        assert!(probe.is_live());
        // The held record proves nothing once its tree has another name.
        let (root, moved) = (
            attempt.paths.root(),
            attempt.paths.root().with_extension("x"),
        );
        fs::rename(&root, &moved).unwrap();
        assert_eq!(probe.observe(), Lease::Revoked(None));
        fs::rename(&moved, &root).unwrap();
        assert!(probe.is_live());

        // Only a complete consistent slot behind a released lock names the cutoff.
        let cutoff = Cutoff::at(Tick::from_ns(7));
        for (slot, seen) in [(cutoff.encode(), Some(cutoff)), ([1; 16], None)] {
            flock(&attempt.lease, FlockOperation::NonBlockingLockExclusive).unwrap();
            attempt.lease.write_all_at(&slot, 16).unwrap();
            assert_eq!(probe.observe(), Lease::Revoked(None), "still locked");
            flock(&attempt.lease, FlockOperation::Unlock).unwrap();
            assert_eq!(probe.observe(), Lease::Revoked(seen));
        }
    }

    #[test]
    fn popup_role_failures_keep_their_kind() {
        let failed = |detail: &str| RoleFailure::Failed(detail.to_string());
        let io = "cause".to_string();
        assert_eq!(withheld(&PopupDecision::TimedOut), RoleFailure::Expired);
        assert_eq!(withheld(&PopupDecision::Cancelled), RoleFailure::Cancelled);
        assert_eq!(withheld(&PopupDecision::Io(io.clone())), failed("cause"));
        assert_eq!(
            RoleFailure::from(PromptError::Io(io.clone())),
            failed("cause")
        );
        let command = PromptError::CommandFailed {
            program: "tmux".to_string(),
            detail: io,
        };
        let text = command.to_string();
        assert_eq!(RoleFailure::from(command), failed(&text));
        // The parent of recovery and recovery itself never share a challenge.
        let draw = || Ok([7; 16]);
        assert_eq!(distinct_challenge([8; 16], draw), Ok([7; 16]));
        let twice = failed("popup challenge was drawn twice");
        assert_eq!(distinct_challenge([7; 16], draw), Err(twice));
    }

    #[test]
    fn popup_channel_refuses_partial_records_and_other_descriptors() {
        let (near, far) = connected_pair().unwrap();
        let near = Channel::new(near);
        let partial = near.send(&vec![0; 1 << 24]).unwrap_err();
        assert!(format!("{partial:?}").contains("sent partially"));
        drop(far);
        assert!(matches!(near.send(b"x"), Err(RoleFailure::Failed(_))));
        let directory = Channel::new(fs::File::open("/").unwrap().into());
        assert!(matches!(directory.receive(1), Err(RoleFailure::Failed(_))));
        let closed = Channel::new(fs::File::open("/dev/null").unwrap().into());
        assert_eq!(closed.receive(1), Ok(Received::Closed));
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

    /// Child whose observation itself breaks.
    struct Broken;

    impl RoleChild for Broken {
        fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
            panic!("fixture panic")
        }

        fn terminate(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Child whose first wait fails before its status arrives.
    struct Failing(Option<Errno>, ExitStatus);

    impl RoleChild for Failing {
        fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
            match self.0.take() {
                Some(code) => Err(code.into()),
                None => Ok(Some(self.1)),
            }
        }

        fn terminate(&mut self) -> io::Result<()> {
            panic!("this child must not be terminated")
        }
    }

    #[test]
    fn popup_role_launch_ends_with_known_ownership() {
        let clock = Clock::controlled(1_000, false);
        let limit = Tick::from_ns(2_000_000_000);
        let attempt = Attempt::new(clock.clone(), limit);
        let env = attempt.env(Arc::new(SystemDescriptors));
        let lock = FileId {
            device: 1,
            inode: 1,
        };
        let launch = |spawn| Supervised::launch(&env, Prelude { limit, lock }, spawn, [9; 16]);
        // The slot thread is gone together with its child, so the status is unknown.
        let broken = launch(Box::new(|_| Ok(Box::new(Broken) as _))).unwrap();
        assert_eq!(broken.finish(true), FinalWait::Missing);
        // A wait error other than a missing child keeps the child up to its real status.
        let ended = ExitStatus::from_raw(3 << 8);
        for (code, expected) in [
            (Errno::IO, FinalWait::Exited(ended)),
            (Errno::CHILD, FinalWait::Missing),
        ] {
            let failing = Failing(Some(code), ended);
            let failing = launch(Box::new(move |_| Ok(Box::new(failing) as _))).unwrap();
            assert_eq!(failing.finish(false), expected, "{code:?}");
        }
        clock.set_ns(limit.ns());
        let late = launch(Box::new(|_| panic!("no process at the deadline"))).unwrap();
        assert_eq!(late.finish(false), FinalWait::NeverSpawned);
    }

    #[test]
    fn runtime_prompt_keeps_the_terminal_reply() {
        let directory = tempfile::TempDir::new().unwrap();
        for (reply, approves) in [("yes\n", true), ("no\n", false)] {
            let (answers, shown) = (directory.path().join("in"), directory.path().join("out"));
            fs::write(&answers, reply).unwrap();
            let reader = BufReader::new(fs::File::open(answers).unwrap());
            let writer = fs::File::create(&shown).unwrap();
            let mut prompt = RuntimePrompt::Tty(TtyPrompt::new(reader, writer));
            let outcome = prompt.prompt(&sample_view()).unwrap();
            assert_eq!(outcome == ApprovalOutcome::Approved, approves);
            assert!(fs::read_to_string(shown).unwrap().contains("HANDFEST v1"));
        }
    }
}
