//! Pluggable human WYSIWYS approval prompts (`TtyPrompt`, `DesktopPrompt`, `TmuxPrompt`, and `AutoPrompt`).

use std::fmt;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::BufReader;
use std::io::{self, BufRead, Write};
use std::time::Duration;

use handfest_anchors::{AnchorError, CommandRunner, SystemCommandRunner};
use handfest_core::ast::{try_format_rfc3339_utc, KeyId, MandateId};
use handfest_core::cnl::{parse_mandate, try_render_canonical};
use handfest_core::gate::validate_proof_shape;

use crate::protocol::{find_forbidden_mandate_char, validate_single_line_text};
use crate::tmux::tmux_reply::{denied, interrupted, ReplyBuffer};
#[cfg(unix)]
use crate::tmux::tty_exchange::TerminalChannel;
pub use crate::tmux::{
    run_internal_popup_prompt, AutoPrompt, BoundedCommandOutcome, BoundedCommandRunner,
    DisplayDetector, InternalPopupOutcome, SystemDisplayDetector, TmuxPrompt,
    DEFAULT_TMUX_TIMEOUT_SECS,
};

/// Default desktop approval dialog timeout in seconds when no per-request timeout is supplied.
pub const DEFAULT_DESKTOP_TIMEOUT_SECS: u64 = 60;

/// Reason of every refusal of input beside the one reply line.
pub(crate) const AMBIGUOUS_INPUT: &str = "ambiguous multi-line TTY input rejected";

/// Canonical WYSIWYS review bundle computed exclusively by the approver daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WysiwysPromptView {
    canonical_mandate: String,
    mandate_id: MandateId,
    valid_from: i64,
    valid_until: i64,
    valid_from_rfc3339: String,
    valid_until_rfc3339: String,
    signer_key_id: KeyId,
    anchor_id: String,
}

impl WysiwysPromptView {
    /// Constructs a validated [`WysiwysPromptView`] from canonical mandate text and metadata.
    ///
    /// Enforces fail-closed WYSIWYS invariants:
    /// - `anchor_id` is non-empty and free of control, newline, quote, line/paragraph separator,
    ///   and Unicode Bidi override characters;
    /// - `valid_from` and `valid_until` are valid RFC 3339 timestamps with `valid_from <= valid_until`;
    /// - `signer_key_id` passes `KeyId::validate()` and matches the mandate's `FROM` key;
    /// - `canonical_mandate` is free of forbidden control/Bidi characters (other than `\n`),
    ///   parses cleanly as `HANDFEST v1`, equals its canonical rendering, and hashes to `mandate_id`.
    pub fn new(
        canonical_mandate: String,
        mandate_id: MandateId,
        valid_from: i64,
        valid_until: i64,
        signer_key_id: KeyId,
        anchor_id: String,
    ) -> Result<Self, PromptError> {
        validate_single_line_text(&anchor_id, "anchor_id")
            .map_err(|err| PromptError::InvalidView(err.to_string()))?;
        validate_proof_shape(&anchor_id, valid_from, valid_until)
            .map_err(|err| PromptError::InvalidView(err.to_string()))?;
        let valid_from_rfc3339 = try_format_rfc3339_utc(valid_from)
            .map_err(|err| PromptError::InvalidView(err.to_string()))?;
        let valid_until_rfc3339 = try_format_rfc3339_utc(valid_until)
            .map_err(|err| PromptError::InvalidView(err.to_string()))?;
        signer_key_id
            .validate()
            .map_err(|err| PromptError::InvalidView(format!("invalid signer_key_id: {err}")))?;

        validate_canonical_mandate_view(&canonical_mandate, mandate_id, &signer_key_id)?;

        Ok(Self {
            canonical_mandate,
            mandate_id,
            valid_from,
            valid_until,
            valid_from_rfc3339,
            valid_until_rfc3339,
            signer_key_id,
            anchor_id,
        })
    }

    /// Returns the verified canonical `HANDFEST v1` mandate text.
    #[must_use]
    pub fn canonical_mandate(&self) -> &str {
        &self.canonical_mandate
    }

    /// Returns the content-addressed [`MandateId`] matching [`Self::canonical_mandate`].
    #[must_use]
    pub const fn mandate_id(&self) -> MandateId {
        self.mandate_id
    }

    /// Returns the mandate validity start timestamp (Unix seconds).
    #[must_use]
    pub const fn valid_from(&self) -> i64 {
        self.valid_from
    }

    /// Returns the mandate validity end timestamp (Unix seconds).
    #[must_use]
    pub const fn valid_until(&self) -> i64 {
        self.valid_until
    }

    /// Returns the UTC RFC 3339 rendering of [`Self::valid_from`].
    #[must_use]
    pub fn valid_from_rfc3339(&self) -> &str {
        &self.valid_from_rfc3339
    }

    /// Returns the UTC RFC 3339 rendering of [`Self::valid_until`].
    #[must_use]
    pub fn valid_until_rfc3339(&self) -> &str {
        &self.valid_until_rfc3339
    }

    /// Returns the daemon signer's [`KeyId`].
    #[must_use]
    pub const fn signer_key_id(&self) -> &KeyId {
        &self.signer_key_id
    }

    /// Returns the validated trust anchor identifier.
    #[must_use]
    pub fn anchor_id(&self) -> &str {
        &self.anchor_id
    }

    /// Formats the deterministic, human-legible WYSIWYS approval summary.
    #[must_use]
    pub fn format_display(&self) -> String {
        format!(
            "=== HANDFEST MANDATE APPROVAL REQUEST ===\n\
             Mandate ID:  {}\n\
             Signer Key:  {}\n\
             Anchor ID:   {}\n\
             Valid From:  {}\n\
             Valid Until: {}\n\
             -----------------------------------------\n\
             {}\
             -----------------------------------------",
            self.mandate_id,
            self.signer_key_id,
            self.anchor_id,
            self.valid_from_rfc3339,
            self.valid_until_rfc3339,
            self.canonical_mandate,
        )
    }
}

fn validate_canonical_mandate_view(
    canonical_mandate: &str,
    expected_id: MandateId,
    signer_key_id: &KeyId,
) -> Result<(), PromptError> {
    if canonical_mandate.trim().is_empty() {
        return Err(PromptError::InvalidView(
            "canonical_mandate must not be empty".to_string(),
        ));
    }
    if let Some(ch) = find_forbidden_mandate_char(canonical_mandate) {
        return Err(PromptError::InvalidView(format!(
            "canonical_mandate contains forbidden character U+{:04X}",
            u32::from(ch)
        )));
    }
    let ast = parse_mandate(canonical_mandate)
        .map_err(|err| PromptError::InvalidView(format!("invalid canonical mandate: {err}")))?;
    if ast.from().key() != signer_key_id {
        return Err(PromptError::InvalidView(format!(
            "signer_key_id mismatch: mandate FROM key {} does not match signer {}",
            ast.from().key(),
            signer_key_id
        )));
    }
    let rendered = try_render_canonical(&ast)
        .map_err(|err| PromptError::InvalidView(format!("failed to render mandate: {err}")))?;
    if rendered != canonical_mandate {
        return Err(PromptError::InvalidView(
            "canonical_mandate is not in canonical HANDFEST v1 form".to_string(),
        ));
    }
    let computed_id = MandateId::sha256(rendered.as_bytes());
    if computed_id != expected_id {
        return Err(PromptError::InvalidView(format!(
            "mandate_id mismatch: expected {computed_id}, got {expected_id}"
        )));
    }
    Ok(())
}

/// Explicit outcome of a human WYSIWYS approval prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Approved,
    Denied { reason: String },
}

/// Structured error returned when a prompt backend cannot interact with the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptError {
    InvalidView(String),
    Io(String),
    CommandFailed { program: String, detail: String },
}

impl fmt::Display for PromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidView(detail) => write!(f, "invalid prompt view: {detail}"),
            Self::Io(detail) => write!(f, "approval prompt I/O error: {detail}"),
            Self::CommandFailed { program, detail } => {
                write!(f, "approval prompt '{program}' failed: {detail}")
            }
        }
    }
}

impl std::error::Error for PromptError {}

/// Pluggable out-of-band human approval seam.
///
/// Every implementation must fail closed: only explicit human confirmation may return
/// [`ApprovalOutcome::Approved`].
pub trait ApprovalPrompt {
    fn prompt(&mut self, view: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError>;

    /// Prompts the operator with an explicit remaining approval timeout.
    ///
    /// Backends that support native dialog timeouts (such as [`DesktopPrompt`]) enforce
    /// `timeout`; others delegate to [`Self::prompt`].
    fn prompt_with_timeout(
        &mut self,
        view: &WysiwysPromptView,
        _timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        self.prompt(view)
    }
}

/// Interactive prompt on the controlling terminal or on caller-supplied streams.
///
/// Approves only one line that is exactly `yes`, ended by `\n` or `\r\n` and, on the terminal, by
/// `\r` as well. Every other line, further input, end of input, an interrupt and an oversized reply
/// return `Denied`.
///
/// [`Self::open_dev_tty`] asks on the controlling terminal: input that reached it before the last
/// clear of a request never answers that request, one deadline covers the whole exchange and the
/// terminal gets its settings back. [`Self::new`] gives none of these guarantees.
#[derive(Debug)]
pub struct TtyPrompt<R, W> {
    channel: PromptChannel<R, W>,
}

#[derive(Debug)]
enum PromptChannel<R, W> {
    Streams {
        reader: R,
        writer: W,
    },
    #[cfg(unix)]
    Terminal(TerminalChannel),
}

impl<R: BufRead, W: Write> TtyPrompt<R, W> {
    /// Constructs a `TtyPrompt` bound to explicit interactive reader and writer streams.
    ///
    /// This gives no terminal guarantee, even when the streams are a terminal: earlier input is not
    /// discarded, input that arrives after the reply line was read stays unread, the terminal
    /// settings are neither changed nor restored and no timeout ends the read.
    #[must_use]
    pub const fn new(reader: R, writer: W) -> Self {
        Self {
            channel: PromptChannel::Streams { reader, writer },
        }
    }
}

#[cfg(unix)]
impl TtyPrompt<BufReader<File>, File> {
    /// Opens the operator's controlling terminal (`/dev/tty`) for out-of-band approval.
    pub fn open_dev_tty() -> Result<Self, PromptError> {
        use rustix::fs::{Mode, OFlags};
        let open = |direction, purpose| {
            let flags = direction | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
            rustix::fs::open("/dev/tty", flags, Mode::empty()).map_err(|err| {
                PromptError::Io(format!("failed to open /dev/tty for {purpose}: {err}"))
            })
        };
        let (input, output) = (
            open(OFlags::RDONLY, "reading")?,
            open(OFlags::WRONLY, "writing")?,
        );
        Ok(Self::on_terminal(TerminalChannel::new(input, output)))
    }

    pub(crate) const fn on_terminal(channel: TerminalChannel) -> Self {
        Self {
            channel: PromptChannel::Terminal(channel),
        }
    }
}

impl<R: BufRead, W: Write> ApprovalPrompt for TtyPrompt<R, W> {
    fn prompt(&mut self, view: &WysiwysPromptView) -> Result<ApprovalOutcome, PromptError> {
        match &mut self.channel {
            PromptChannel::Streams { reader, writer } => ask_on_streams(reader, writer, view),
            #[cfg(unix)]
            PromptChannel::Terminal(channel) => channel.ask(view, None),
        }
    }

    /// Elsewhere only caller streams exist, and the default ignores the time for them as well.
    #[cfg(unix)]
    fn prompt_with_timeout(
        &mut self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        match &self.channel {
            PromptChannel::Streams { .. } => self.prompt(view),
            PromptChannel::Terminal(channel) => channel.ask(view, Some(timeout)),
        }
    }
}

fn ask_on_streams<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    view: &WysiwysPromptView,
) -> Result<ApprovalOutcome, PromptError> {
    writeln!(writer, "\n{}", view.format_display())
        .map_err(|err| PromptError::Io(err.to_string()))?;
    write!(writer, "Approve and sign this mandate? [yes/N]: ")
        .map_err(|err| PromptError::Io(err.to_string()))?;
    writer
        .flush()
        .map_err(|err| PromptError::Io(err.to_string()))?;

    read_tty_approval_reply(reader)
}

/// Reads and classifies a single bounded interactive TTY reply line, failing closed on EOF,
/// embedded NUL / non-exact text, multi-line input, interrupts, and oversized replies.
fn read_tty_approval_reply<R: BufRead>(reader: &mut R) -> Result<ApprovalOutcome, PromptError> {
    let mut reply = ReplyBuffer::default();
    loop {
        let Some(chunk) = fill_tty(reader)? else {
            return Ok(interrupted());
        };
        if chunk.is_empty() {
            return Ok(reply.closed());
        }
        let length = chunk.len();
        match reply.accept(chunk) {
            None => reader.consume(length),
            Some([]) => {
                reader.consume(length);
                return Ok(reply.classify_line());
            }
            Some(tail) => {
                let unfinished = !tail.ends_with(b"\n");
                reader.consume(length);
                return drain_ambiguous_tail(reader, unfinished);
            }
        }
    }
}

/// Fills the reader once. `None` reports an interrupted read.
fn fill_tty<R: BufRead>(reader: &mut R) -> Result<Option<&[u8]>, PromptError> {
    match reader.fill_buf() {
        Ok(chunk) => Ok(Some(chunk)),
        Err(err) if err.kind() == io::ErrorKind::Interrupted => Ok(None),
        Err(err) => Err(PromptError::Io(err.to_string())),
    }
}

/// Drains an unfinished trailing line through its `\n` (or EOF) so a truncated tail can never be
/// read by a subsequent prompt call on the same reusable terminal.
fn drain_ambiguous_tail<R: BufRead>(
    reader: &mut R,
    mut unfinished: bool,
) -> Result<ApprovalOutcome, PromptError> {
    while unfinished {
        let Some(chunk) = fill_tty(reader)? else {
            return Ok(interrupted());
        };
        let length = chunk.len();
        unfinished = length > 0 && !chunk.ends_with(b"\n");
        reader.consume(length);
    }
    Ok(denied(AMBIGUOUS_INPUT))
}

/// Supported native desktop modal backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopBackend {
    /// Linux GTK modal dialog via `zenity --question --no-markup`.
    Zenity,
    /// macOS AppleScript modal dialog via `osascript` with argv-passed text.
    Osascript,
}

impl DesktopBackend {
    /// Selects the native desktop modal backend for the current OS target.
    #[must_use]
    pub const fn platform_default() -> Self {
        Self::of_host(cfg!(target_os = "macos"))
    }

    const fn of_host(is_macos: bool) -> Self {
        if is_macos {
            Self::Osascript
        } else {
            Self::Zenity
        }
    }
}

/// Desktop modal WYSIWYS approval prompt backed by a pluggable [`CommandRunner`].
#[derive(Debug, Clone)]
pub struct DesktopPrompt<R: CommandRunner = SystemCommandRunner> {
    runner: R,
    backend: DesktopBackend,
    timeout: Duration,
}

impl DesktopPrompt<SystemCommandRunner> {
    /// Constructs a desktop prompt using the host OS backend and [`SystemCommandRunner`].
    #[must_use]
    pub const fn system() -> Self {
        Self::with_backend(SystemCommandRunner, DesktopBackend::platform_default())
    }
}

impl<R: CommandRunner> DesktopPrompt<R> {
    /// Constructs a desktop prompt using the platform default backend and a custom runner.
    #[must_use]
    pub const fn new(runner: R) -> Self {
        Self::with_backend(runner, DesktopBackend::platform_default())
    }

    /// Constructs a desktop prompt with an explicit [`DesktopBackend`] and [`CommandRunner`].
    #[must_use]
    pub const fn with_backend(runner: R, backend: DesktopBackend) -> Self {
        Self {
            runner,
            backend,
            timeout: Duration::from_secs(DEFAULT_DESKTOP_TIMEOUT_SECS),
        }
    }

    /// Overrides the default dialog timeout used by [`ApprovalPrompt::prompt`].
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn run_with_timeout(
        &self,
        view: &WysiwysPromptView,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, PromptError> {
        run_desktop_prompt(&self.runner, self.backend, view, timeout)
    }
}

impl<R: CommandRunner> ApprovalPrompt for DesktopPrompt<R> {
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

pub(crate) fn run_desktop_prompt<R: CommandRunner>(
    runner: &R,
    backend: DesktopBackend,
    view: &WysiwysPromptView,
    timeout: Duration,
) -> Result<ApprovalOutcome, PromptError> {
    let display = view.format_display();
    let timeout_secs = timeout_secs_ceil(timeout);
    match backend {
        DesktopBackend::Zenity => run_zenity_prompt(runner, &display, timeout_secs),
        DesktopBackend::Osascript => run_osascript_prompt(runner, &display, timeout_secs),
    }
}

pub(crate) const fn timeout_secs_ceil(timeout: Duration) -> u64 {
    let secs = timeout.as_secs();
    if timeout.subsec_nanos() > 0 {
        secs.saturating_add(1)
    } else if secs == 0 {
        1
    } else {
        secs
    }
}

fn run_zenity_prompt<R: CommandRunner>(
    runner: &R,
    display: &str,
    timeout_secs: u64,
) -> Result<ApprovalOutcome, PromptError> {
    let timeout_arg = format!("--timeout={timeout_secs}");
    let args = [
        "--question",
        "--no-markup",
        "--no-wrap",
        "--default-cancel",
        timeout_arg.as_str(),
        "--title",
        "Handfest Mandate Approval",
        "--ok-label",
        "Approve & Sign",
        "--cancel-label",
        "Deny",
        "--text",
        display,
    ];
    match runner.run("zenity", &args, &[]) {
        Ok(_) => Ok(ApprovalOutcome::Approved),
        Err(AnchorError::CommandFailed {
            status: Some(1), ..
        }) => Ok(ApprovalOutcome::Denied {
            reason: "operator denied desktop prompt".to_string(),
        }),
        Err(AnchorError::CommandFailed {
            status: Some(5), ..
        }) => Ok(ApprovalOutcome::Denied {
            reason: "desktop prompt timed out".to_string(),
        }),
        Err(err) => Err(PromptError::CommandFailed {
            program: "zenity".to_string(),
            detail: err.to_string(),
        }),
    }
}

fn build_osascript_dialog(timeout_secs: u64) -> String {
    // Only the integer `timeout_secs` is formatted into the script; display text enters strictly
    // via `argv` (`--`, display) and is never interpolated into AppleScript source.
    format!(
        "on run argv\n\
         \x20   set promptText to item 1 of argv\n\
         \x20   set dlg to display dialog promptText with title \"Handfest Mandate Approval\" buttons {{\"Deny\", \"Approve & Sign\"}} default button \"Deny\" cancel button \"Deny\" giving up after {timeout_secs}\n\
         \x20   if gave up of dlg then\n\
         \x20       return \"gave up:true\"\n\
         \x20   end if\n\
         \x20   return \"button returned:\" & (button returned of dlg)\n\
         end run"
    )
}

fn run_osascript_prompt<R: CommandRunner>(
    runner: &R,
    display: &str,
    timeout_secs: u64,
) -> Result<ApprovalOutcome, PromptError> {
    let script = build_osascript_dialog(timeout_secs);
    let args = ["-e", script.as_str(), "--", display];
    match runner.run("osascript", &args, &[]) {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let trimmed = stdout.trim();
            if trimmed == "button returned:Approve & Sign" {
                Ok(ApprovalOutcome::Approved)
            } else if trimmed == "gave up:true" {
                Ok(ApprovalOutcome::Denied {
                    reason: "desktop prompt timed out".to_string(),
                })
            } else {
                Ok(ApprovalOutcome::Denied {
                    reason: "operator did not confirm approval in desktop dialog".to_string(),
                })
            }
        }
        Err(AnchorError::CommandFailed {
            status: Some(1),
            stderr,
            ..
        }) if stderr.contains("-128") || stderr.contains("User canceled") => {
            Ok(ApprovalOutcome::Denied {
                reason: "operator denied desktop prompt".to_string(),
            })
        }
        Err(err) => Err(PromptError::CommandFailed {
            program: "osascript".to_string(),
            detail: err.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn build_view(
        signer_hex_char: &str,
        valid_from: i64,
        valid_until: i64,
        anchor_id: &str,
    ) -> WysiwysPromptView {
        let signer = KeyId::new("ed25519", signer_hex_char.repeat(64)).unwrap();
        let agent = KeyId::new("ed25519", "2".repeat(64)).unwrap();
        let draft = format!(
            "HANDFEST v1\nFROM human \"Valentin\" (key: {signer})\nTO agent \"Bot\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n"
        );
        let ast = parse_mandate(&draft).unwrap();
        let canonical = try_render_canonical(&ast).unwrap();
        let id = ast.try_mandate_id().unwrap();
        WysiwysPromptView::new(
            canonical,
            id,
            valid_from,
            valid_until,
            signer,
            anchor_id.to_string(),
        )
        .unwrap()
    }

    #[test]
    fn tty_prompt_accepts_exact_yes_and_rejects_other_replies() {
        let view = build_view("1", 1_760_000_000, 1_760_003_600, "local-ed25519");

        let mut out_ok = Vec::new();
        let mut p_ok = TtyPrompt::new(Cursor::new(b"yes\n".as_slice()), &mut out_ok);
        assert_eq!(p_ok.prompt(&view), Ok(ApprovalOutcome::Approved));

        for bad in [b"y\n".as_slice(), b"YES\n", b"yes \n", b"no\n", b"\n"] {
            let mut out = Vec::new();
            let mut prompt = TtyPrompt::new(Cursor::new(bad), &mut out);
            assert!(matches!(
                prompt.prompt(&view),
                Ok(ApprovalOutcome::Denied { .. })
            ));
        }
    }

    /// Reader that fails with one kind behind its bytes.
    struct Interrupted<'a>(&'a [u8]);

    impl io::Read for Interrupted<'_> {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("the prompt reads only through the buffer")
        }
    }

    impl BufRead for Interrupted<'_> {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.0.is_empty() {
                Err(io::Error::from(io::ErrorKind::Interrupted))
            } else {
                Ok(self.0)
            }
        }

        fn consume(&mut self, count: usize) {
            self.0 = &self.0[count..];
        }
    }

    #[test]
    fn tty_prompt_never_approves_an_unfinished_read() {
        let view = build_view("1", 1_760_000_000, 1_760_003_600, "local-ed25519");
        let denied = |reason: &str| {
            Ok(ApprovalOutcome::Denied {
                reason: reason.to_string(),
            })
        };
        let interrupted = "operator interrupted prompt";
        for unfinished in [b"".as_slice(), b"yes", b"yes\nyes"] {
            let mut prompt = TtyPrompt::new(Interrupted(unfinished), Vec::new());
            assert_eq!(prompt.prompt(&view), denied(interrupted), "{unfinished:?}");
        }
        // An exceeded reply stays exceeded, however its rest arrives.
        let mut long = vec![b'y'; 3_000];
        long.push(b'\n');
        let reader = io::BufReader::with_capacity(700, Cursor::new(long));
        let mut prompt = TtyPrompt::new(reader, Vec::new());
        let exceeded = "operator input exceeded maximum reply length";
        assert_eq!(prompt.prompt(&view), denied(exceeded));
    }

    #[test]
    fn desktop_prompt_selects_its_backend_and_timeout() {
        assert_eq!(DesktopBackend::of_host(true), DesktopBackend::Osascript);
        assert_eq!(DesktopBackend::of_host(false), DesktopBackend::Zenity);
        let host = DesktopBackend::of_host(cfg!(target_os = "macos"));
        assert_eq!(DesktopPrompt::system().backend, host);
        for (timeout, seconds) in [(0, 1), (1, 1), (1_000, 1), (1_001, 2), (2_000, 2)] {
            let rounded = timeout_secs_ceil(Duration::from_millis(timeout));
            assert_eq!(rounded, seconds, "{timeout} ms");
        }
    }

    /// Dialog program that fails with one status and diagnostic.
    struct FailedDialog(i32, &'static str);

    impl CommandRunner for FailedDialog {
        fn run(
            &self,
            program: &str,
            _: &[&str],
            _: &[u8],
        ) -> Result<handfest_anchors::CommandOutput, AnchorError> {
            Err(AnchorError::CommandFailed {
                program: program.to_string(),
                status: Some(self.0),
                stderr: self.1.to_string(),
            })
        }
    }

    #[test]
    fn osascript_prompt_tells_a_refusal_from_a_failure() {
        let view = build_view("1", 1_760_000_000, 1_760_003_600, "local-ed25519");
        for (status, diagnostic, is_refusal) in [
            (1, "execution error: (-128)", true),
            (1, "execution error: User canceled.", true),
            (1, "execution error: (-1743)", false),
            (2, "execution error: User canceled. (-128)", false),
        ] {
            let runner = FailedDialog(status, diagnostic);
            let outcome = DesktopPrompt::with_backend(runner, DesktopBackend::Osascript)
                .prompt_with_timeout(&view, Duration::from_secs(1));
            if is_refusal {
                let reason = "operator denied desktop prompt".to_string();
                assert_eq!(outcome, Ok(ApprovalOutcome::Denied { reason }));
            } else {
                let is_failure = matches!(outcome, Err(PromptError::CommandFailed { .. }));
                assert!(is_failure, "{diagnostic}: {outcome:?}");
            }
        }
    }
}
