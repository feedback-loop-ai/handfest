//! Both caller routes against a real tmux server on a private socket with synthetic clients.
//!
//! The other native targets include this file for its fixtures, so its cases run there as well.
#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use handfest_anchors::SystemCommandRunner;
use handfest_approver::prompt::{
    ApprovalOutcome, ApprovalPrompt, AutoPrompt, DesktopBackend, DisplayDetector, PromptError,
    TmuxPrompt, WysiwysPromptView,
};
use handfest_core::ast::KeyId;
use handfest_core::cnl::{parse_mandate, try_render_canonical};
use rustix::fs::{fcntl_getfl, fcntl_setfl, Mode, OFlags};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcsetwinsize, Winsize};

pub(crate) type Verdict = Result<ApprovalOutcome, PromptError>;

pub(crate) const PATIENCE: Duration = Duration::from_secs(20);
pub(crate) const AMPLE: Duration = Duration::from_secs(15);
const CASE_VARIABLE: &str = "HF907_CASE";
const FIXTURE_VARIABLE: &str = "HF907_FIXTURE";
const RELEASE_VARIABLE: &str = "HF907_TMUX_RELEASE";
const TMUX_VARIABLE: &str = "HF907_TMUX";

/// Logs each launch and lets a case hold the connected list or the program of a submission. The
/// forwarded bytes have a name of their own, so no writer ever opens a gate.
const SHIM: &str = r#"#!/bin/sh
D=$HF907_FIXTURE
gate() { [ ! -p "$D/$1" ] || { : > "$D/$1.reached"; read -r _ < "$D/$1"; }; }
if [ "$1" = list-clients ]; then
    echo discovery >> "$D/launches"
    exec "$HF907_TMUX" "$@"
fi
echo submission >> "$D/launches"
gate connected
{ head -c 1 > "$D/first"; [ ! -s "$D/first" ] || gate program; cat "$D/first" - | tee "$D/sent"; } |
    "$HF907_TMUX" "$@"
"#;

pub(crate) fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < PATIENCE, "{what} never happened");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Runs `body` with a private server in a fresh process, so its environment and its server
/// reservations belong to one case. `test` is the full name inside the test binary.
pub(crate) fn native_case(test: &str, label: &str, body: impl FnOnce(&Server)) {
    let marker = format!("hf907 case complete: {test}/{label}");
    match std::env::var(CASE_VARIABLE) {
        Ok(selected) if selected == label => {
            let server = Server::start();
            body(&server);
            server.stop();
            println!("{marker}");
        }
        Ok(_) => {}
        Err(_) => {
            let output = start_case(test, label);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success()
                    && stdout.contains(&marker)
                    && stdout.contains("test result: ok. 1 passed"),
                "{marker} is missing, {}:\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

fn start_case(test: &str, label: &str) -> Output {
    let fixture = tempfile::TempDir::new().unwrap();
    fs::set_permissions(fixture.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let directory = fixture.path().canonicalize().unwrap();
    for name in ["bin", "socket", "storage"] {
        fs::create_dir(directory.join(name)).unwrap();
        let private = fs::Permissions::from_mode(0o700);
        fs::set_permissions(directory.join(name), private).unwrap();
    }
    let search = std::env::var_os("PATH").unwrap_or_default();
    let tmux = std::env::split_paths(&search)
        .map(|directory| directory.join("tmux"))
        .find(|path| path.is_file())
        .expect("tmux is installed");
    write_script(&directory.join("bin/tmux"), SHIM);
    let mut path = OsString::from(directory.join("bin"));
    path.push(":");
    path.push(&search);
    Command::new("timeout")
        .args(["-k", "5", "120"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--test-threads=1", "--nocapture"])
        .env(CASE_VARIABLE, label)
        .env(FIXTURE_VARIABLE, &directory)
        .env(TMUX_VARIABLE, tmux)
        .env("PATH", path)
        .env("TMUX_TMPDIR", directory.join("socket"))
        .env("TMPDIR", directory.join("storage"))
        .env("TERM", "xterm-256color")
        .env("SHELL", "/bin/sh")
        .env_remove("TMUX")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .current_dir("/")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

pub(crate) fn write_script(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// Full name of a test of the calling module inside its test binary.
#[macro_export]
macro_rules! test_name {
    ($name:literal) => {{
        let module = module_path!();
        match module.split_once("::") {
            Some((_, inner)) => format!("{inner}::{}", $name),
            None => $name.to_string(),
        }
    }};
}

/// Private tmux server of the running case.
pub(crate) struct Server {
    pub(crate) directory: PathBuf,
    tmux: PathBuf,
}

impl Server {
    fn start() -> Self {
        let variable = |name: &str| PathBuf::from(std::env::var_os(name).unwrap());
        let server = Self {
            directory: variable(FIXTURE_VARIABLE),
            tmux: variable(TMUX_VARIABLE),
        };
        let client = server.tmux(&["-V"]);
        let configuration = server.directory.join("configuration");
        fs::write(&configuration, "set -g escape-time 0\nset -g status off\n").unwrap();
        let configuration = configuration.to_str().unwrap();
        server.tmux(&[
            "-f",
            configuration,
            "new-session",
            "-d",
            "-s",
            "main",
            "-x",
            "100",
            "-y",
            "30",
            "sleep 1000",
        ]);
        let version = server.tmux(&["display-message", "-p", "#{version}"]);
        assert_eq!(client, format!("tmux {version}"));
        if let Ok(release) = std::env::var(RELEASE_VARIABLE) {
            assert_eq!(version, release, "the trial runs the requested release");
        }
        println!("private server runs tmux {version}");
        server
    }

    /// Runs one command of the real client and returns its trimmed output.
    pub(crate) fn tmux(&self, args: &[&str]) -> String {
        let output = Command::new(&self.tmux).args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    /// Ends the server and requires that its process and socket are gone.
    fn stop(&self) {
        let running = Command::new(&self.tmux)
            .args(["display-message", "-p", "#{pid} #{socket_path}"])
            .output()
            .unwrap();
        if running.status.success() {
            let text = String::from_utf8(running.stdout).unwrap();
            let (process, socket) = text.trim().split_once(' ').unwrap();
            self.tmux(&["kill-server"]);
            eventually("server exit", || !is_alive(process));
            eventually("socket removal", || {
                !Path::new(socket).exists()
                    || std::os::unix::net::UnixStream::connect(socket).is_err()
            });
        }
    }

    pub(crate) fn attach(&self) -> Client {
        Client::attach(self, open_terminal(), &["attach-session", "-t", "main"])
    }

    /// Launches of the discovery and submission clients so far.
    pub(crate) fn launches(&self) -> (usize, usize) {
        let log = fs::read_to_string(self.directory.join("launches")).unwrap_or_default();
        let count = |kind| log.lines().filter(|&line| line == kind).count();
        (count("discovery"), count("submission"))
    }

    /// Program bytes of the last submission.
    pub(crate) fn program(&self) -> String {
        fs::read_to_string(self.directory.join("sent")).unwrap_or_default()
    }

    /// Makes the next submissions stop at the named point until [`Self::open`].
    pub(crate) fn close(&self, gate: &str) {
        let path = self.directory.join(gate);
        let made = Command::new("mkfifo").arg(&path).status().unwrap();
        assert!(made.success());
    }

    pub(crate) fn is_reached(&self, gate: &str) -> bool {
        self.directory.join(format!("{gate}.reached")).exists()
    }

    pub(crate) fn open(&self, gate: &str) {
        let path = self.directory.join(gate);
        fs::write(&path, "\n").unwrap();
        fs::remove_file(&path).unwrap();
        fs::remove_file(self.directory.join(format!("{gate}.reached"))).unwrap();
    }

    /// Ownership states of all attempts that still have files.
    pub(crate) fn retained(&self) -> Vec<String> {
        let entries = |path: &Path| {
            let entries = fs::read_dir(path).into_iter().flatten();
            entries
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>()
        };
        let mut states = Vec::new();
        for parent in entries(&self.directory.join("storage")) {
            for child in entries(&parent) {
                if let Ok(state) = fs::read_to_string(child.join("server.state")) {
                    states.push(state);
                }
            }
        }
        states.sort();
        states
    }

    /// Whether every attempt is disposed or closed for good.
    pub(crate) fn is_settled(&self) -> bool {
        self.retained().iter().all(|state| state == "X")
    }

    pub(crate) fn is_clean(&self) -> bool {
        let storage = self.directory.join("storage");
        fs::read_dir(storage).unwrap().next().is_none()
    }

    /// Waits for late disposal and names the states that a missing one leaves charged. Disposal has
    /// no deadline of its own, and a congested disk can hold its removals for many seconds.
    fn await_disposal(&self) {
        let started = Instant::now();
        while !self.is_clean() {
            let states = self.retained();
            assert!(
                started.elapsed() < 3 * PATIENCE,
                "still charged: {states:?}"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

pub(crate) fn is_alive(process: &str) -> bool {
    let mut command = Command::new("kill");
    command.args(["-0", process]).stderr(Stdio::null());
    command.status().unwrap().success()
}

/// Terminal pair whose slave a synthetic client uses.
pub(crate) struct Pty {
    master: OwnedFd,
    slave: OwnedFd,
}

pub(crate) fn open_terminal() -> Pty {
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
    grantpt(&master).unwrap();
    unlockpt(&master).unwrap();
    let name = ptsname(&master, Vec::new()).unwrap();
    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
    let slave = rustix::fs::open(name, flags, Mode::empty()).unwrap();
    let size = Winsize {
        ws_row: 30,
        ws_col: 100,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    tcsetwinsize(&slave, size).unwrap();
    let flags = fcntl_getfl(&master).unwrap();
    fcntl_setfl(&master, flags | OFlags::NONBLOCK).unwrap();
    Pty { master, slave }
}

/// Synthetic client whose terminal is read all the time.
pub(crate) struct Client {
    pub(crate) name: String,
    child: Child,
    terminal: Arc<Pty>,
    shown: Arc<Mutex<Vec<u8>>>,
    ended: Arc<AtomicBool>,
}

impl Client {
    pub(crate) fn attach(server: &Server, terminal: Pty, args: &[&str]) -> Self {
        let child = Command::new(&server.tmux)
            .args(args)
            .stdin(terminal.slave.try_clone().unwrap())
            .stdout(terminal.slave.try_clone().unwrap())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut client = Self {
            name: String::new(),
            child,
            terminal: Arc::new(terminal),
            shown: Arc::default(),
            ended: Arc::default(),
        };
        let (terminal, shown) = (Arc::clone(&client.terminal), Arc::clone(&client.shown));
        let ended = Arc::clone(&client.ended);
        std::thread::spawn(move || {
            let mut chunk = [0; 8192];
            while !ended.load(Ordering::SeqCst) {
                match rustix::io::read(&terminal.master, &mut chunk) {
                    Ok(count @ 1..) => shown.lock().unwrap().extend_from_slice(&chunk[..count]),
                    _ => std::thread::sleep(Duration::from_millis(1)),
                }
            }
        });
        let process = client.child.id().to_string();
        let listed = || {
            let rows = server.tmux(&["list-clients", "-F", "#{client_pid} #{client_name}"]);
            let find = |row: &str| {
                let (listed, name) = row.split_once(' ')?;
                (listed == process).then(|| name.to_string())
            };
            rows.lines().find_map(find)
        };
        eventually("attachment", || listed().is_some());
        client.name = listed().unwrap();
        client
    }

    pub(crate) fn shows(&self, text: &str) -> bool {
        let shown = self.shown.lock().unwrap();
        String::from_utf8_lossy(&shown).contains(text)
    }

    pub(crate) fn type_bytes(&self, bytes: &[u8]) {
        let written = rustix::io::write(&self.terminal.master, bytes);
        assert_eq!(written, Ok(bytes.len()));
    }

    /// Waits for the question below the view of a prompt that has not ended.
    pub(crate) fn await_question(&self) {
        let is_current = |text: &str| {
            let number: String = text.chars().take_while(char::is_ascii_digit).collect();
            let number = number.parse::<usize>().unwrap_or(0);
            number > ENDED.load(Ordering::SeqCst) && text.contains("[yes/N]: ")
        };
        eventually("question", || {
            let shown = self.shown.lock().unwrap();
            let shown = String::from_utf8_lossy(&shown);
            shown.split("org/view-").skip(1).any(is_current)
        });
    }

    /// Types `answer` once the current question is shown.
    pub(crate) fn answer(&self, answer: &[u8]) {
        self.await_question();
        self.type_bytes(answer);
    }

    /// Types until the server counts this client as the most recently active one.
    pub(crate) fn activate(&self, server: &Server) {
        let format = "#{client_activity} #{client_name}";
        eventually("later activity", || {
            self.type_bytes(b" ");
            let rows = server.tmux(&["list-clients", "-F", format]);
            let rows = rows.lines().map(|row| row.split_once(' ').unwrap());
            let (own, others): (Vec<_>, Vec<_>) = rows.partition(|(_, name)| *name == self.name);
            let activity = |row: &(&str, &str)| row.0.parse::<u64>().unwrap();
            let latest = others.iter().map(activity).max().unwrap_or(0);
            own.iter().map(activity).max().unwrap() > latest
        });
    }

    /// Toggles the read-only flag and waits until the server reports the other value.
    pub(crate) fn toggle_readonly(&self, server: &Server) {
        let format = "#{client_readonly} #{client_name}";
        let is_readonly = || {
            let rows = server.tmux(&["list-clients", "-F", format]);
            rows.lines().any(|row| row == format!("1 {}", self.name))
        };
        let before = is_readonly();
        server.tmux(&["switch-client", "-r", "-c", &self.name]);
        eventually("read-only change", || is_readonly() != before);
    }

    /// Ends the client and returns its still open terminal.
    pub(crate) fn detach(mut self, server: &Server) -> Pty {
        server.tmux(&["detach-client", "-t", &self.name]);
        self.child.wait().unwrap();
        self.ended.store(true, Ordering::SeqCst);
        let terminal = Pty {
            master: self.terminal.master.try_clone().unwrap(),
            slave: self.terminal.slave.try_clone().unwrap(),
        };
        drop(self);
        terminal
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::SeqCst);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Explicit `tmux` route or automatic selection without a desktop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Explicit,
    Automatic,
}

pub(crate) const ROUTES: [Route; 2] = [Route::Explicit, Route::Automatic];

struct NoDisplay;

impl DisplayDetector for NoDisplay {
    fn has_desktop_display(&self) -> bool {
        false
    }
}

pub(crate) fn approver_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_handfest-approver"))
}

/// Views issued so far, and the number of the last view whose prompt ended.
static ISSUED: AtomicUsize = AtomicUsize::new(0);
static ENDED: AtomicUsize = AtomicUsize::new(0);

/// View whose last line names its number, so no late redraw of an earlier popup passes for it.
fn numbered_view(number: usize) -> WysiwysPromptView {
    let signer = KeyId::new("ed25519", "1".repeat(64)).unwrap();
    let agent = KeyId::new("ed25519", "2".repeat(64)).unwrap();
    let draft = format!(
        "HANDFEST v1\nFROM human \"Operator\" (key: {signer})\nTO agent \"Bot\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/view-{number}\"\n"
    );
    let ast = parse_mandate(&draft).unwrap();
    let canonical = try_render_canonical(&ast).unwrap();
    let id = ast.try_mandate_id().unwrap();
    let anchor = "local-ed25519".to_string();
    WysiwysPromptView::new(canonical, id, 1_760_000_000, 1_760_003_600, signer, anchor).unwrap()
}

impl Route {
    /// One production prompt whose popup runs `popup_bin`.
    pub(crate) fn prompt_with(self, popup_bin: PathBuf, timeout: Duration) -> Verdict {
        let number = ISSUED.fetch_add(1, Ordering::SeqCst) + 1;
        let view = numbered_view(number);
        let outcome = match self {
            Self::Explicit => TmuxPrompt::system()
                .with_popup_bin(popup_bin)
                .prompt_with_timeout(&view, timeout),
            Self::Automatic => {
                AutoPrompt::with_backend(SystemCommandRunner, NoDisplay, DesktopBackend::Zenity)
                    .with_popup_bin(popup_bin)
                    .prompt_with_timeout(&view, timeout)
            }
        };
        ENDED.fetch_max(number, Ordering::SeqCst);
        outcome
    }

    /// Prompts with the real executable while `act` plays the operator. What it returns, such as a
    /// client, lives until the prompt ended.
    pub(crate) fn prompt<T>(self, timeout: Duration, act: impl FnOnce() -> T) -> Verdict {
        std::thread::scope(|scope| {
            let prompt = scope.spawn(move || self.prompt_with(approver_bin(), timeout));
            let _kept = act();
            prompt.join().unwrap()
        })
    }
}

pub(crate) fn denied(reason: &str) -> Verdict {
    Ok(ApprovalOutcome::Denied {
        reason: reason.to_string(),
    })
}

pub(crate) const OPERATOR: &str = "operator denied tmux prompt";
pub(crate) const TIMED_OUT: &str = "tmux approval prompt timed out";

/// Runs `body` on each route with its own server.
pub(crate) fn on_both_routes(test: &str, label: &str, body: impl Fn(Route, &Server)) {
    for route in ROUTES {
        native_case(test, &format!("{label}_{route:?}"), |server| {
            body(route, server)
        });
    }
}

#[test]
fn tmux_native_popup_returns_each_decision() {
    let test = test_name!("tmux_native_popup_returns_each_decision");
    on_both_routes(&test, "decisions", |route, server| {
        let peer = server.attach();
        let client = server.attach();
        client.activate(server);
        // More prompts than reservations: every one of them gives its slot back.
        for (answer, expected) in [
            (&b"yes\r"[..], Ok(ApprovalOutcome::Approved)),
            (b"no\r", denied(OPERATOR)),
            (b"yes\rno\r", denied(OPERATOR)),
            (b"\x03", denied(OPERATOR)),
            (b"yes\n", Ok(ApprovalOutcome::Approved)),
        ] {
            let outcome = route.prompt(AMPLE, || client.answer(answer));
            assert_eq!(outcome, expected, "{answer:?}");
            assert!(server.is_clean(), "{answer:?}");
        }
        assert_eq!(server.launches(), (5, 5));
        assert!(!peer.shows("[yes/N]"), "one popup on the selected client");
    });
}

#[test]
fn tmux_native_popup_times_out_and_returns_its_slot() {
    let test = test_name!("tmux_native_popup_times_out_and_returns_its_slot");
    on_both_routes(&test, "timeouts", |route, server| {
        let client = server.attach();
        for _ in 0..3 {
            let started = Instant::now();
            // The budget leaves room for a slow start, the bound behind it stays the same.
            let budget = Duration::from_secs(3);
            let outcome = route.prompt(budget, || {});
            assert_eq!(outcome, denied(TIMED_OUT));
            let elapsed = started.elapsed();
            assert!(elapsed < budget + Duration::from_millis(400), "{elapsed:?}");
            server.await_disposal();
        }
        let outcome = route.prompt(AMPLE, || client.answer(b"yes\r"));
        assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
    });
}

#[test]
fn tmux_native_dismissal_denies_and_keeps_its_slot() {
    let test = test_name!("tmux_native_dismissal_denies_and_keeps_its_slot");
    on_both_routes(&test, "dismissed", |route, server| {
        let client = server.attach();
        let cancelled = denied("tmux approval prompt cancelled or exited without approval");
        for charged in 1..=2 {
            let outcome = route.prompt(AMPLE, || {
                client.await_question();
                server.tmux(&["display-popup", "-C", "-c", &client.name]);
            });
            assert_eq!(outcome, cancelled);
            // The terminal is gone, so nothing can prove its restoration.
            assert_eq!(server.retained(), vec!["B"; charged]);
        }
        let exhausted =
            "tmux server reservation capacity exhausted: two popups are open or could not be \
            confirmed closed; if none is open, restart this process"
                .to_string();
        let third = route.prompt(AMPLE, || {});
        assert_eq!(third, Err(PromptError::Io(exhausted)));
        assert_eq!(server.launches(), (3, 2));
    });
}

#[test]
fn tmux_native_server_loss_never_approves() {
    let test = test_name!("tmux_native_server_loss_never_approves");
    on_both_routes(&test, "lost", |route, server| {
        let client = server.attach();
        let outcome = route.prompt(AMPLE, || {
            client.await_question();
            server.tmux(&["kill-server"]);
        });
        let Err(PromptError::CommandFailed { program, .. }) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(program, "tmux");
    });
}

#[test]
fn tmux_native_undispatched_attempts_return_their_slots() {
    let test = test_name!("tmux_native_undispatched_attempts_return_their_slots");
    on_both_routes(&test, "connected", |route, server| {
        let peer = server.attach();
        // Three refusals before any program byte, one more than there are slots.
        for detaches in [true, false, true] {
            let client = server.attach();
            client.activate(server);
            server.close("connected");
            let outcome = route.prompt(AMPLE, || {
                eventually("sample point", || server.is_reached("connected"));
                if detaches {
                    drop(client.detach(server));
                } else {
                    client.toggle_readonly(server);
                }
                server.open("connected");
                eventually("refusal", || server.is_settled());
            });
            assert!(matches!(outcome, Err(PromptError::CommandFailed { .. })));
            assert_eq!(server.program(), "");
            // The owner may finish shortly after the cutoff of the caller.
            eventually("disposal", || server.is_clean());
        }
        let outcome = route.prompt(AMPLE, || peer.answer(b"yes\r"));
        assert_eq!(outcome, Ok(ApprovalOutcome::Approved));
    });
}
