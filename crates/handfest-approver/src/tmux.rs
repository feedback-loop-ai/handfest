//! `tmux` popup approval backend (`TmuxPrompt`), internal pure-Rust popup helper, and
//! per-request auto-selector (`AutoPrompt`).

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use handfest_anchors::SystemCommandRunner;

#[path = "tmux_capture.rs"]
pub(crate) mod tmux_capture;
#[path = "tmux_command.rs"]
pub(crate) mod tmux_command;
#[path = "tmux_deadline.rs"]
pub(crate) mod tmux_deadline;
#[path = "tmux_launch.rs"]
pub(crate) mod tmux_launch;
#[path = "tmux_reply.rs"]
pub(crate) mod tmux_reply;

#[cfg(unix)]
#[path = "tmux_attempt.rs"]
pub(crate) mod tmux_attempt;
#[cfg(unix)]
#[path = "tmux_control.rs"]
pub(crate) mod tmux_control;
#[cfg(unix)]
#[path = "tmux_input.rs"]
pub(crate) mod tmux_input;
#[cfg(unix)]
#[path = "tmux_lifetime.rs"]
pub(crate) mod tmux_lifetime;
#[cfg(unix)]
#[path = "tmux_modes.rs"]
pub(crate) mod tmux_modes;
#[cfg(unix)]
#[path = "tmux_namespace.rs"]
pub(crate) mod tmux_namespace;
#[cfg(unix)]
#[path = "tmux_outcome.rs"]
pub(crate) mod tmux_outcome;
#[cfg(unix)]
#[path = "tmux_popup.rs"]
mod tmux_popup;
#[cfg(unix)]
#[path = "tmux_protocol.rs"]
pub(crate) mod tmux_protocol;
#[cfg(unix)]
#[path = "tmux_reservation.rs"]
pub(crate) mod tmux_reservation;
#[cfg(unix)]
#[path = "tmux_retirement.rs"]
pub(crate) mod tmux_retirement;
#[cfg(unix)]
#[path = "tmux_stage.rs"]
pub(crate) mod tmux_stage;
#[cfg(unix)]
#[path = "tmux_stream_identity.rs"]
pub(crate) mod tmux_stream_identity;
#[cfg(unix)]
#[path = "tmux_stream_owner.rs"]
pub(crate) mod tmux_stream_owner;
#[cfg(unix)]
#[path = "tmux_submission.rs"]
pub(crate) mod tmux_submission;
#[cfg(unix)]
#[path = "tmux_terminal.rs"]
pub(crate) mod tmux_terminal;
#[cfg(unix)]
#[path = "tty_exchange.rs"]
pub(crate) mod tty_exchange;

pub use self::tmux_command::{BoundedCommandOutcome, BoundedCommandRunner};
#[cfg(unix)]
use self::tmux_deadline::{Clock, Tick};
#[cfg(unix)]
pub use self::tmux_popup::run_internal_popup_prompt;
use crate::prompt::{
    run_desktop_prompt, ApprovalOutcome, ApprovalPrompt, DesktopBackend, PromptError,
    WysiwysPromptView, DEFAULT_DESKTOP_TIMEOUT_SECS,
};

/// Default `tmux` popup timeout in seconds when no per-request timeout is supplied.
pub const DEFAULT_TMUX_TIMEOUT_SECS: u64 = DEFAULT_DESKTOP_TIMEOUT_SECS;

/// `tmux list-clients -F` format string capturing control-mode, read-only, activity timestamp,
/// and client name separated by literal tabs.
#[cfg(unix)]
pub(crate) const TMUX_LIST_CLIENTS_FORMAT: &str =
    "#{client_control_mode}\t#{client_readonly}\t#{client_activity}\t#{client_name}";

/// Exit classification returned by [`run_internal_popup_prompt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternalPopupOutcome {
    /// Operator confirmed exact `"yes"` after the mandate display file was rendered.
    Approved,
    /// Operator declined, closed stdin, or supplied any non-`"yes"` input.
    Denied,
    /// Operator did not answer before the popup timeout elapsed.
    TimedOut,
}

/// Refuses the internal popup prompt on hosts without Unix terminals.
#[cfg(not(unix))]
pub fn run_internal_popup_prompt(
    _display_file: &std::path::Path,
    _result_file: &std::path::Path,
    _timeout: Duration,
) -> Result<InternalPopupOutcome, PromptError> {
    Err(unsupported_host())
}

#[cfg(not(unix))]
fn unsupported_host() -> PromptError {
    PromptError::Io("tmux approval prompts require a Unix host".to_string())
}

#[cfg(unix)]
pub(crate) use self::caller::validate_tmux_client_name;
#[cfg(unix)]
use self::caller::{run_tmux_prompt, CallerFlow};

/// Absolute deadline of one prompt, fixed before any detection or discovery.
#[cfg(unix)]
fn deadline_after(clock: &Clock, timeout: Duration) -> Result<Tick, PromptError> {
    clock.now().plus(timeout).ok_or_else(|| {
        PromptError::Io("tmux approval prompt timeout is not representable".to_string())
    })
}

#[cfg(unix)]
mod caller {
    //! Synchronous caller of one managed popup: client selection, preparation, submission and the
    //! final decision, all under one absolute deadline.

    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::time::Duration;

    use super::tmux_attempt::{timed_out, Attempt, Verdict};
    use super::tmux_command::{seal, BoundedCommandOutcome, BoundedCommandRunner, Scope};
    use super::tmux_deadline::{Clock, Tick};
    use super::tmux_lifetime::ServerState;
    use super::tmux_outcome::resolve;
    use super::tmux_protocol::ClientBinding;
    use super::tmux_reservation::{ServerPool, SERVERS};
    use super::tmux_retirement::Dispatch;
    use super::tmux_submission::remaining_ms;
    use super::TMUX_LIST_CLIENTS_FORMAT;
    use crate::prompt::{PromptError, WysiwysPromptView};
    use crate::protocol::is_forbidden_wysiwys_char;

    pub(crate) fn validate_tmux_client_name(raw: &str) -> Result<String, PromptError> {
        if raw.is_empty() || raw.trim().is_empty() {
            return Err(PromptError::CommandFailed {
                program: "tmux".to_string(),
                detail: "no attached tmux client found".to_string(),
            });
        }
        if raw.starts_with('-') {
            return Err(PromptError::CommandFailed {
                program: "tmux".to_string(),
                detail: format!("invalid tmux client name starting with '-': '{raw}'"),
            });
        }
        if let Some(ch) = raw
            .chars()
            .find(|&c| c.is_control() || is_forbidden_wysiwys_char(c))
        {
            return Err(PromptError::CommandFailed {
                program: "tmux".to_string(),
                detail: format!(
                    "invalid tmux client name containing forbidden char U+{:04X}",
                    u32::from(ch)
                ),
            });
        }
        Ok(raw.to_string())
    }

    pub(super) fn parse_tmux_client_list(stdout: &str) -> Result<String, PromptError> {
        if !stdout.is_empty() && !stdout.ends_with('\n') {
            return Err(PromptError::CommandFailed {
                program: "tmux".to_string(),
                detail: "unterminated tmux list-clients output".to_string(),
            });
        }
        let mut best: Option<(u64, String)> = None;
        // Split strictly on `\n` (NOT `.lines()`) so a trailing `\r` in `client_name` is preserved
        // and rejected by `validate_tmux_client_name`.
        for line in stdout.split('\n') {
            if line.is_empty() {
                continue;
            }
            let mut parts = line.splitn(4, '\t');
            let (Some(control_mode), Some(readonly), Some(activity_str), Some(client_name)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                return Err(PromptError::CommandFailed {
                    program: "tmux".to_string(),
                    detail: "malformed tmux list-clients output".to_string(),
                });
            };
            if control_mode != "0" || readonly != "0" {
                continue;
            }
            let activity = activity_str
                .parse::<u64>()
                .map_err(|_| PromptError::CommandFailed {
                    program: "tmux".to_string(),
                    detail: format!("invalid tmux client_activity '{activity_str}'"),
                })?;
            let validated_name = validate_tmux_client_name(client_name)?;
            if best
                .as_ref()
                .is_none_or(|(best_activity, _)| activity > *best_activity)
            {
                best = Some((activity, validated_name));
            }
        }
        best.map(|(_, name)| name)
            .ok_or_else(|| PromptError::CommandFailed {
                program: "tmux".to_string(),
                detail: "no attached tmux client found".to_string(),
            })
    }

    fn find_attached_tmux_client<R: BoundedCommandRunner>(
        runner: &R,
        timeout: Duration,
    ) -> Result<String, PromptError> {
        let output = match runner.run_bounded(
            "tmux",
            &["list-clients", "-F", TMUX_LIST_CLIENTS_FORMAT],
            timeout,
        ) {
            BoundedCommandOutcome::TimedOut => {
                return Err(PromptError::CommandFailed {
                    program: "tmux".to_string(),
                    detail: "tmux list-clients timed out".to_string(),
                });
            }
            BoundedCommandOutcome::Completed(Err(err)) => {
                return Err(PromptError::CommandFailed {
                    program: "tmux".to_string(),
                    detail: err.to_string(),
                });
            }
            BoundedCommandOutcome::Completed(Ok(output)) => output,
        };
        let stdout =
            String::from_utf8(output.stdout).map_err(|err| PromptError::CommandFailed {
                program: "tmux".to_string(),
                detail: format!("tmux list-clients returned non-UTF-8 output: {err}"),
            })?;
        parse_tmux_client_list(&stdout)
    }

    /// Everything one prompt needs before a client is selected.
    pub(super) struct CallerFlow<'a, R: BoundedCommandRunner> {
        pub(super) runner: &'a R,
        pub(super) popup_bin: Option<&'a Path>,
        pub(super) view: &'a WysiwysPromptView,
        pub(super) clock: Clock,
        pub(super) limit: Tick,
        pub(super) storage: PathBuf,
        pub(super) pool: &'static ServerPool,
    }

    impl<'a, R: BoundedCommandRunner> CallerFlow<'a, R> {
        pub(super) fn new(
            runner: &'a R,
            popup_bin: Option<&'a Path>,
            view: &'a WysiwysPromptView,
            clock: Clock,
            limit: Tick,
        ) -> Self {
            Self {
                runner,
                popup_bin,
                view,
                clock,
                limit,
                storage: std::env::temp_dir(),
                pool: &SERVERS,
            }
        }
    }

    /// Client that one attempt is bound to. Only native discovery yields process identities.
    struct Route {
        client: String,
        binding: Option<ClientBinding>,
    }

    /// Popup arguments and the attempt that they belong to.
    struct Prepared {
        attempt: Rc<Attempt>,
        route: Route,
        popup_bin: String,
        display: String,
        result: String,
    }

    /// Runs the complete flow. `discovery_error` maps a failed client selection.
    pub(super) fn run_tmux_prompt<R: BoundedCommandRunner>(
        flow: &CallerFlow<'_, R>,
        discovery_error: impl FnOnce(PromptError) -> PromptError,
    ) -> Verdict {
        let route = flow.sample_route().map_err(discovery_error)?;
        if remaining_ms(&flow.clock, flow.limit).is_none() {
            return timed_out();
        }
        let prepared = match flow.prepare(route)? {
            Ok(prepared) => prepared,
            Err(verdict) => return verdict,
        };
        let outcome = flow.launch(&prepared);
        resolve(
            &prepared.attempt,
            outcome.unwrap_or(BoundedCommandOutcome::TimedOut),
        )
    }

    fn utf8_path(path: &Path, label: &str) -> Result<String, PromptError> {
        path.to_str()
            .map(str::to_string)
            .ok_or_else(|| PromptError::Io(format!("tmux {label} path is not valid UTF-8")))
    }

    pub(super) fn resolve_popup_bin(
        configured: Option<&Path>,
        current: impl FnOnce() -> std::io::Result<PathBuf>,
    ) -> Result<PathBuf, PromptError> {
        match configured {
            Some(path) => Ok(path.to_path_buf()),
            None => current().map_err(|err| {
                PromptError::Io(format!(
                    "failed to resolve handfest-approver binary path for tmux popup: {err}"
                ))
            }),
        }
    }

    impl<R: BoundedCommandRunner> CallerFlow<'_, R> {
        fn sample_route(&self) -> Result<Route, PromptError> {
            let scope = Rc::new(Scope::discovery(&self.clock, self.limit));
            let timeout = self.clock.now().until(self.limit);
            let client = scope.enter(|| find_attached_tmux_client(self.runner, timeout))?;
            let binding = scope.take_binding(&client);
            Ok(Route { client, binding })
        }

        /// Creates the private files and charges the reservation. The inner error is a result that
        /// the attempt recorded itself.
        fn prepare(&self, route: Route) -> Result<Result<Prepared, Verdict>, PromptError> {
            let popup_bin = resolve_popup_bin(self.popup_bin, std::env::current_exe)?;
            let popup_bin = utf8_path(&popup_bin, "popup binary")?;
            let attempt = Rc::new(Attempt::begin(&self.clock, self.limit)?);
            // An injected runner is trusted for its attachment, so its job may claim at once.
            let initial = if route.binding.is_some() {
                ServerState::Waiting
            } else {
                ServerState::Admitted
            };
            let display = self.view.format_display();
            let Some(paths) = attempt.prepare(self.storage.clone(), display, initial) else {
                return Ok(Err(attempt.conclude()));
            };
            let ready = paths.and_then(|(display, result)| {
                attempt.reserve(self.pool)?;
                Ok((
                    utf8_path(&display, "display")?,
                    utf8_path(&result, "result")?,
                ))
            });
            match ready {
                Ok((display, result)) => Ok(Ok(Prepared {
                    attempt,
                    route,
                    popup_bin,
                    display,
                    result,
                })),
                Err(err) => {
                    attempt.revoke(Err(err));
                    Ok(Err(attempt.conclude()))
                }
            }
        }

        /// Submits the popup once. `None` means that no budget was left for a launch.
        fn launch(&self, prepared: &Prepared) -> Option<BoundedCommandOutcome> {
            let Prepared {
                attempt,
                route,
                popup_bin,
                display,
                result,
            } = prepared;
            let timeout_ms = remaining_ms(&self.clock, self.limit)?.to_string();
            let args = [
                "display-popup",
                "-c",
                &route.client,
                "-E",
                "-w",
                "85%",
                "-h",
                "70%",
                "-T",
                "Handfest Mandate Approval",
                "--",
                popup_bin,
                "--internal-popup-prompt",
                "--display-file",
                display,
                "--result-file",
                result,
                "--timeout-ms",
                &timeout_ms,
            ];
            if route.binding.is_none() || !self.runner.is_system(seal::Crate) {
                // From here on an injected runner may have created a job, whatever it returns and
                // whichever of its calls it forwards. Only the native sender accounts for its own.
                attempt.record_dispatch(Dispatch::HandedOff);
            }
            let scope = Rc::new(Scope::popup(attempt, route.binding.clone()));
            let timeout = self.clock.now().until(self.limit);
            Some(scope.enter(|| self.runner.run_bounded("tmux", &args, timeout)))
        }
    }
}

/// `tmux display-popup` WYSIWYS approval prompt backed by a pluggable [`BoundedCommandRunner`].
///
/// Discovers the most recently active interactive attached `tmux` client per request, writes the
/// canonical WYSIWYS view to a private `0600` file inside a `0700` temporary directory, and floats
/// a bounded-timeout popup running `handfest-approver --internal-popup-prompt` without ever
/// invoking a shell or interpolating mandate text into argv.
///
/// At most two popups may be open or unaccounted for in one process. A popup whose end leaves no
/// proof that its job is gone keeps its place until the process ends: a custom runner that returns
/// an error or a timeout, a popup that is closed from outside or interrupted from the keyboard while
/// its program still starts, a client that detaches or cannot show the popup, or a stall around the
/// deadline. After two of them every later prompt is refused until the process is restarted, and the
/// error says so.
#[derive(Debug, Clone)]
pub struct TmuxPrompt<R: BoundedCommandRunner = SystemCommandRunner> {
    runner: R,
    timeout: Duration,
    popup_bin: Option<PathBuf>,
}

impl TmuxPrompt<SystemCommandRunner> {
    /// Constructs a `tmux` prompt using [`SystemCommandRunner`].
    #[must_use]
    pub const fn system() -> Self {
        Self::new(SystemCommandRunner)
    }
}

impl<R: BoundedCommandRunner> TmuxPrompt<R> {
    /// Constructs a `tmux` prompt backed by a custom [`BoundedCommandRunner`].
    #[must_use]
    pub const fn new(runner: R) -> Self {
        Self {
            runner,
            timeout: Duration::from_secs(DEFAULT_TMUX_TIMEOUT_SECS),
            popup_bin: None,
        }
    }

    /// Overrides the default popup timeout used by [`ApprovalPrompt::prompt`].
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the `handfest-approver` executable that runs inside `tmux display-popup`.
    ///
    /// The default is `std::env::current_exe()`, which serves the popup only when the current
    /// process is `handfest-approver` itself. Every other program that embeds this prompt has to
    /// set the path, because the popup role is private to that executable.
    #[must_use]
    pub fn with_popup_bin(mut self, popup_bin: PathBuf) -> Self {
        self.popup_bin = Some(popup_bin);
        self
    }

    /// Refuses before any launch on hosts without Unix terminals.
    #[cfg(not(unix))]
    fn run_with_timeout(
        &self,
        _view: &WysiwysPromptView,
        _timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        let _unused = &self.runner;
        Err(unsupported_host())
    }

    #[cfg(unix)]
    fn run_with_timeout(
        &self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        let clock = Clock::default();
        let limit = deadline_after(&clock, timeout)?;
        let popup_bin = self.popup_bin.as_deref();
        run_tmux_prompt(
            &CallerFlow::new(&self.runner, popup_bin, view, clock, limit),
            |err| err,
        )
    }
}

impl<R: BoundedCommandRunner> ApprovalPrompt for TmuxPrompt<R> {
    fn prompt(&mut self, view: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError> {
        self.run_with_timeout(view, self.timeout)
    }

    fn prompt_with_timeout(
        &mut self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        self.run_with_timeout(view, timeout)
    }
}

/// Pluggable seam for detecting whether a local desktop GUI display is available.
pub trait DisplayDetector {
    fn has_desktop_display(&self) -> bool;
}

/// Production [`DisplayDetector`] checking macOS or non-empty `DISPLAY` / `WAYLAND_DISPLAY`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemDisplayDetector;

impl DisplayDetector for SystemDisplayDetector {
    fn has_desktop_display(&self) -> bool {
        has_desktop_display_with(cfg!(target_os = "macos"), |name| std::env::var_os(name))
    }
}

pub(crate) fn has_desktop_display_with<F>(is_macos: bool, mut lookup_env: F) -> bool
where
    F: FnMut(&str) -> Option<OsString>,
{
    if is_macos {
        return true;
    }
    env_var_non_empty(&mut lookup_env, "DISPLAY")
        || env_var_non_empty(&mut lookup_env, "WAYLAND_DISPLAY")
}

fn env_var_non_empty<F>(lookup_env: &mut F, name: &str) -> bool
where
    F: FnMut(&str) -> Option<OsString>,
{
    lookup_env(name).is_some_and(|val| !val.is_empty())
}

/// Per-request automatic approval prompt selecting native desktop dialogs or `tmux` popups.
///
/// Detection runs on every approval request so a long-lived background daemon (e.g. under
/// `systemd --user`) automatically discovers a `tmux` session attached later over SSH:
/// 1. Desktop GUI present (`DisplayDetector::has_desktop_display`) -> native desktop modal.
/// 2. Headless / SSH with an active attached interactive `tmux` client -> `tmux display-popup`.
/// 3. Neither available -> fail closed with an actionable [`PromptError::CommandFailed`].
#[derive(Debug, Clone)]
pub struct AutoPrompt<
    R: BoundedCommandRunner = SystemCommandRunner,
    D: DisplayDetector = SystemDisplayDetector,
> {
    runner: R,
    detector: D,
    desktop_backend: DesktopBackend,
    timeout: Duration,
    popup_bin: Option<PathBuf>,
}

impl AutoPrompt<SystemCommandRunner, SystemDisplayDetector> {
    /// Constructs an [`AutoPrompt`] using the host OS runner, display detector, and desktop backend.
    #[must_use]
    pub const fn system() -> Self {
        Self::with_backend(
            SystemCommandRunner,
            SystemDisplayDetector,
            DesktopBackend::platform_default(),
        )
    }
}

impl<R: BoundedCommandRunner, D: DisplayDetector> AutoPrompt<R, D> {
    /// Constructs an [`AutoPrompt`] with an explicit [`DesktopBackend`].
    #[must_use]
    pub const fn with_backend(runner: R, detector: D, desktop_backend: DesktopBackend) -> Self {
        Self {
            runner,
            detector,
            desktop_backend,
            timeout: Duration::from_secs(DEFAULT_DESKTOP_TIMEOUT_SECS),
            popup_bin: None,
        }
    }

    /// Overrides the default approval timeout used by [`ApprovalPrompt::prompt`].
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the `handfest-approver` executable that runs inside `tmux display-popup`. A program
    /// other than `handfest-approver` has to set it, as for [`TmuxPrompt::with_popup_bin`].
    #[must_use]
    pub fn with_popup_bin(mut self, popup_bin: PathBuf) -> Self {
        self.popup_bin = Some(popup_bin);
        self
    }

    /// Keeps the desktop selection and refuses the popup before any launch.
    #[cfg(not(unix))]
    fn run_with_timeout(
        &self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        if self.detector.has_desktop_display() {
            return run_desktop_prompt(&self.runner, self.desktop_backend, view, timeout);
        }
        Err(unsupported_host())
    }

    #[cfg(unix)]
    fn run_with_timeout(
        &self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        self.run_on(Clock::default(), view, timeout)
    }

    /// One prompt whose detection, discovery and popup share a single deadline on `clock`.
    #[cfg(unix)]
    fn run_on(
        &self,
        clock: Clock,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        let limit = deadline_after(&clock, timeout)?;
        if self.detector.has_desktop_display() {
            return run_desktop_prompt(&self.runner, self.desktop_backend, view, timeout);
        }
        if !clock.now().is_before(limit) {
            return Ok(ApprovalOutcome::Denied {
                reason: "tmux approval prompt timed out".to_string(),
            });
        }
        let popup_bin = self.popup_bin.as_deref();
        run_tmux_prompt(
            &CallerFlow::new(&self.runner, popup_bin, view, clock, limit),
            |_| no_prompt_available(),
        )
    }
}

#[cfg(unix)]
fn no_prompt_available() -> PromptError {
    PromptError::CommandFailed {
        program: "auto".to_string(),
        detail: "no GUI display or attached tmux session detected; re-run with --prompt tty or start inside tmux".to_string(),
    }
}

impl<R: BoundedCommandRunner, D: DisplayDetector> ApprovalPrompt for AutoPrompt<R, D> {
    fn prompt(&mut self, view: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError> {
        self.run_with_timeout(view, self.timeout)
    }

    fn prompt_with_timeout(
        &mut self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        self.run_with_timeout(view, timeout)
    }
}

#[cfg(all(test, unix))]
#[path = "tmux_attempt_tests.rs"]
mod attempt_tests;
#[cfg(all(test, unix))]
#[path = "tmux_command_tests.rs"]
mod command_tests;
#[cfg(all(test, unix))]
#[path = "tmux_input_tests.rs"]
mod input_tests;
#[cfg(all(test, unix))]
#[path = "tmux_outcome_tests.rs"]
mod outcome_tests;
#[cfg(all(test, unix))]
#[path = "tmux_ownership_tests.rs"]
mod ownership_tests;
#[cfg(all(test, unix))]
#[path = "tmux_terminal_tests.rs"]
mod terminal_tests;
#[cfg(all(test, unix))]
#[path = "tmux_tests.rs"]
pub(crate) mod tests;
#[cfg(all(test, unix))]
#[path = "tty_exchange_ending_tests.rs"]
mod tty_exchange_ending_tests;
#[cfg(all(test, unix))]
#[path = "tty_exchange_tests.rs"]
mod tty_exchange_tests;
