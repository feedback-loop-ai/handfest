//! Unit and integration tests for `TmuxPrompt`, internal popup helper, and `AutoPrompt`.
#![cfg(unix)]

use std::cell::Cell;
use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use handfest_anchors::{AnchorError, CommandOutput, CommandRunner, Ed25519Keypair};
use handfest_approver::prompt::{
    ApprovalOutcome, ApprovalPrompt, AutoPrompt, BoundedCommandOutcome, BoundedCommandRunner,
    DesktopBackend, DisplayDetector, PromptError, TmuxPrompt, WysiwysPromptView,
};
use handfest_core::ast::KeyId;
use handfest_core::cnl::{parse_mandate, try_render_canonical};
use rustix::event::{poll, PollFd, PollFlags};
use rustix::fs::{Mode, OFlags};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{
    tcgetattr, tcsetattr, LocalModes, OptionalActions, SpecialCodeIndex, Termios,
};
use rustix::time::Timespec;

const LIST_CLIENTS_FORMAT: &str =
    "#{client_control_mode}\t#{client_readonly}\t#{client_activity}\t#{client_name}";

/// Selects the one labelled case that a fresh process runs.
const CASE_VARIABLE: &str = "HF907_CASE";
const CASE_LIMIT: Duration = Duration::from_secs(60);

/// Runs `body` in its own process, so no case sees server reservations of another one. The parent
/// starts this test binary again with the exact test name and requires the completion marker.
fn isolated(test: &str, label: &str, body: impl FnOnce()) {
    let marker = format!("hf907 case complete: {test}/{label}");
    match std::env::var(CASE_VARIABLE) {
        Ok(selected) if selected == label => {
            body();
            println!("{marker}");
        }
        Ok(_) => {}
        Err(_) => {
            let child = Command::new(std::env::current_exe().expect("test binary path"))
                .args(["--exact", test, "--test-threads=1", "--nocapture"])
                .env(CASE_VARIABLE, label)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("start isolated case");
            let output = wait_bounded(child, CASE_LIMIT);
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success()
                    && stdout.contains(&marker)
                    && stdout.contains("test result: ok. 1 passed"),
                "case {test}/{label} failed with {}:\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

/// Collects a child and its output. A child that outlives `limit` is killed, reaped and reported.
fn wait_bounded(child: std::process::Child, limit: Duration) -> Output {
    let id = child.id().to_string();
    let (done, finished) = mpsc::channel();
    let collector = std::thread::spawn(move || {
        let output = child.wait_with_output();
        let _ = done.send(());
        output
    });
    let is_late = finished.recv_timeout(limit).is_err();
    if is_late {
        let _ = Command::new("kill").args(["-9", &id]).status();
    }
    let output = collector.join().expect("collector").expect("child output");
    assert!(!is_late, "child {id} exceeded {limit:?}");
    output
}

/// Creates one private file as a managed role does.
fn write_private(path: &Path, bytes: &[u8]) {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).expect("create private file");
    file.write_all(bytes).expect("write private file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("fix mode");
}

/// Process ID that belonged to an already reaped child.
fn finished_process() -> i32 {
    let mut finished = Command::new("true").spawn().expect("start placeholder job");
    let process = i32::try_from(finished.id()).expect("process id");
    finished.wait().expect("reap placeholder job");
    process
}

/// Plays a cooperative foreground that finished with `decision` and exited: records `N -> B -> K
/// -> F`, registers the reaped `process` and writes the evidence of an approval.
fn complete_managed_job(display: &Path, decision: &[u8], process: i32) {
    use rustix::fs::{flock, FlockOperation};
    use std::os::unix::fs::{FileExt, MetadataExt};

    let proposal = display.parent().expect("proposal directory");
    let root = proposal.parent().expect("attempt root");
    let basename = root.file_name().unwrap().to_str().unwrap();
    let ownership = root.with_file_name(format!("{basename}.ownership"));
    let open = |name: &str| {
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true);
        let file = options.open(ownership.join(name)).expect("open record");
        flock(&file, FlockOperation::LockExclusive).expect("lock record");
        file
    };
    let lifetime = open("foreground.lock");
    let (platform, bound) = if cfg!(target_os = "macos") {
        (2, lifetime.metadata().expect("lifetime metadata"))
    } else {
        let namespace = fs::metadata("/proc/self/ns/pid").expect("process namespace");
        (1, namespace)
    };
    let mut registration = vec![platform];
    registration.extend(process.to_be_bytes());
    registration.extend(bound.dev().to_be_bytes());
    registration.extend(bound.ino().to_be_bytes());
    lifetime.write_all_at(&registration, 0).expect("register");
    let state = open("server.state");
    let mut recorded = [0; 1];
    state.read_exact_at(&mut recorded, 0).expect("read state");
    assert_eq!(&recorded, b"N", "an injected runner starts admitted");
    for next in [b"B", b"K", b"F"] {
        state.write_all_at(next, 0).expect("record state");
    }
    write_private(&proposal.join("result.txt"), decision);
    if decision == b"approved\n" {
        let record = format!("handfest-confirm-v1\n{basename}\nsupervisor\napproved\n");
        write_private(&proposal.join("confirmed.v1"), record.as_bytes());
    }
}

fn approver_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_handfest-approver"))
}

fn sample_view(signer: &Ed25519Keypair) -> WysiwysPromptView {
    let agent = KeyId::new("ed25519", "2".repeat(64)).unwrap();
    let draft = format!(
        "HANDFEST v1\nFROM human \"Valentin\" (key: {})\nTO agent \"Bot\" (key: {agent})\nDELEGATION max 0 hops\nALLOW git.pr.merge\nON repo \"org/app\"\n",
        signer.key_id()
    );
    let ast = parse_mandate(&draft).unwrap();
    let canonical = try_render_canonical(&ast).unwrap();
    let id = ast.try_mandate_id().unwrap();
    WysiwysPromptView::new(
        canonical,
        id,
        1_760_000_000,
        1_760_003_600,
        signer.key_id(),
        "local-ed25519".to_string(),
    )
    .expect("valid prompt view")
}

type RunnerHook = Box<dyn FnMut(&str, &[&str]) -> Result<CommandOutput, AnchorError> + Send>;
type RecordedCall = (String, Vec<String>);

#[derive(Clone)]
struct ScriptedRunner {
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    steps: Arc<Mutex<VecDeque<RunnerHook>>>,
}

impl ScriptedRunner {
    fn new(steps: Vec<RunnerHook>) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            steps: Arc::new(Mutex::new(steps.into())),
        }
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        _stdin: &[u8],
    ) -> Result<CommandOutput, AnchorError> {
        self.calls.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|a| (*a).to_string()).collect(),
        ));
        let mut hook = self
            .steps
            .lock()
            .unwrap()
            .pop_front()
            .expect("ScriptedRunner ran out of scripted steps");
        hook(program, args)
    }
}

impl BoundedCommandRunner for ScriptedRunner {
    fn run_bounded(
        &self,
        program: &str,
        args: &[&str],
        timeout: Duration,
    ) -> BoundedCommandOutcome {
        if timeout.is_zero() {
            return BoundedCommandOutcome::TimedOut;
        }
        let runner = self.clone();
        let owned_program = program.to_string();
        let owned_args: Vec<String> = args.iter().map(|a| (*a).to_string()).collect();
        let (tx, rx) = mpsc::channel();
        let _worker = std::thread::spawn(move || {
            let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
            let outcome = runner.run(&owned_program, &arg_refs, &[]);
            let _ = tx.send(outcome);
        });
        match rx.recv_timeout(timeout) {
            Ok(res) => BoundedCommandOutcome::Completed(res),
            Err(mpsc::RecvTimeoutError::Timeout) => BoundedCommandOutcome::TimedOut,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                BoundedCommandOutcome::Completed(Err(AnchorError::CommandIo {
                    program: program.to_string(),
                    detail: "mock bounded worker terminated unexpectedly".to_string(),
                }))
            }
        }
    }
}

fn list_clients_step(stdout: &'static str) -> RunnerHook {
    Box::new(move |program, args| {
        assert_eq!(program, "tmux");
        assert_eq!(args, ["list-clients", "-F", LIST_CLIENTS_FORMAT]);
        Ok(CommandOutput {
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        })
    })
}

/// What the scripted popup leaves behind.
#[derive(Clone, Copy)]
enum JobFiles {
    /// No file at all.
    Missing,
    /// Only the result file, as an executable without the managed protocol leaves it.
    Bare(&'static [u8]),
    /// The complete record of a finished managed job.
    Managed(&'static [u8]),
}

fn popup_step_write_result(
    expected_client: &'static str,
    expected_display: String,
    files: JobFiles,
    exit_result: Result<(), AnchorError>,
    captured_dir: Option<Arc<Mutex<Option<PathBuf>>>>,
) -> RunnerHook {
    // Starting a program is slow under load and is no part of the prompt that a test measures.
    let process = finished_process();
    Box::new(move |program, args| {
        assert_eq!(program, "tmux");
        assert_eq!(args[0], "display-popup");
        assert_eq!(args[1], "-c");
        assert_eq!(args[2], expected_client);
        assert_eq!(args[3], "-E");
        assert!(args.contains(&"-T"));
        assert!(args.contains(&"Handfest Mandate Approval"));
        let sep_pos = args.iter().position(|&a| a == "--").expect("missing --");
        assert_ne!(args[sep_pos + 1], "/bin/sh", "must never invoke /bin/sh");
        assert_eq!(args[sep_pos + 2], "--internal-popup-prompt");
        assert_eq!(args[sep_pos + 3], "--display-file");
        assert_eq!(args[sep_pos + 5], "--result-file");
        assert_eq!(args[sep_pos + 7], "--timeout-ms");
        let parsed_ms: u64 = args[sep_pos + 8]
            .parse()
            .expect("--timeout-ms must be a valid u64");
        assert!(parsed_ms >= 1, "--timeout-ms must be >= 1");
        for arg in args {
            assert!(
                !arg.contains("HANDFEST v1"),
                "raw mandate text leaked into argv: {arg:?}"
            );
            assert!(
                !arg.contains(&expected_display),
                "raw display text leaked into argv: {arg:?}"
            );
        }
        let display_path = Path::new(args[sep_pos + 4]);
        let result_path = Path::new(args[sep_pos + 6]);
        let parent_dir = display_path.parent().expect("display file parent dir");
        assert_eq!(Some(parent_dir), result_path.parent());

        let actual_display = fs::read_to_string(display_path).expect("display file readable");
        assert_eq!(actual_display, expected_display);
        {
            let dir_mode = fs::metadata(parent_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(display_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "temp dir must be 0700");
            assert_eq!(file_mode, 0o600, "display file must be 0600");
        }

        if let Some(ref slot) = captured_dir {
            *slot.lock().unwrap() = Some(parent_dir.to_path_buf());
        }
        match files {
            JobFiles::Missing => {}
            JobFiles::Bare(bytes) => write_private(result_path, bytes),
            JobFiles::Managed(bytes) => complete_managed_job(display_path, bytes, process),
        }
        exit_result.clone().map(|()| CommandOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    })
}

#[test]
fn tmux_prompt_fails_closed_when_no_attached_client_or_invalid_client() {
    let kp = Ed25519Keypair::from_secret_bytes([0x41; 32]);
    let view = sample_view(&kp);

    for empty_stdout in [
        "",
        "\n\n",
        "1\t0\t500\t/dev/pts/1\n",
        "0\t1\t500\t/dev/pts/2\n",
    ] {
        let runner = ScriptedRunner::new(vec![list_clients_step(empty_stdout)]);
        let mut prompt = TmuxPrompt::new(runner);
        let err = prompt.prompt(&view).unwrap_err();
        assert!(matches!(
            err,
            PromptError::CommandFailed { ref program, ref detail }
                if program == "tmux" && detail.contains("no attached tmux client")
        ));
    }

    for bad_client in [
        "0\t0\t100\t-evil\n",
        "0\t0\t100\t/dev/pts/\x1b[2J0\n",
        "0\t0\t100\t/dev/pts/0\u{202E}\n",
        "0\t0\t100\t/dev/pts/9\r\n",
    ] {
        let runner = ScriptedRunner::new(vec![list_clients_step(bad_client)]);
        let mut prompt = TmuxPrompt::new(runner);
        let err = prompt.prompt(&view).unwrap_err();
        assert!(matches!(
            err,
            PromptError::CommandFailed { ref program, .. } if program == "tmux"
        ));
    }

    let io_fail_runner = ScriptedRunner::new(vec![Box::new(|_, _| {
        Err(AnchorError::CommandIo {
            program: "tmux".to_string(),
            detail: "No such file or directory".to_string(),
        })
    })]);
    let mut io_prompt = TmuxPrompt::new(io_fail_runner);
    assert!(matches!(
        io_prompt.prompt(&view),
        Err(PromptError::CommandFailed { ref program, .. }) if program == "tmux"
    ));

    let non_utf8_runner = ScriptedRunner::new(vec![Box::new(|_, _| {
        Ok(CommandOutput {
            stdout: vec![0xff, 0xfe, b'\n'],
            stderr: Vec::new(),
        })
    })]);
    let mut non_utf8_prompt = TmuxPrompt::new(non_utf8_runner);
    assert!(matches!(
        non_utf8_prompt.prompt(&view),
        Err(PromptError::CommandFailed { ref program, ref detail })
            if program == "tmux" && detail.contains("non-UTF-8")
    ));
}

#[test]
fn tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent() {
    let test = "tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent";
    isolated(test, "approved", approve_through_most_recent_client);
}

fn approve_through_most_recent_client() {
    let kp = Ed25519Keypair::from_secret_bytes([0x46; 32]);
    let view = sample_view(&kp);
    let captured_dir = Arc::new(Mutex::new(None));

    let clients = "\
        1\t0\t1760000999\t/dev/pts/1\n\
        0\t1\t1760000888\t/dev/pts/2\n\
        0\t0\t1760000100\t/dev/pts/3\n\
        0\t0\t1760000500\t/dev/pts/4\n\
        0\t0\t1760000200\t/dev/pts/5\n";

    let runner = ScriptedRunner::new(vec![
        list_clients_step(clients),
        popup_step_write_result(
            "/dev/pts/4",
            view.format_display(),
            JobFiles::Managed(b"approved\n"),
            Ok(()),
            Some(Arc::clone(&captured_dir)),
        ),
    ]);
    let mut prompt = TmuxPrompt::new(runner.clone()).with_timeout(Duration::from_secs(30));
    assert_eq!(
        prompt.prompt_with_timeout(&view, Duration::from_millis(250)),
        Ok(ApprovalOutcome::Approved)
    );

    let temp_dir_path = captured_dir
        .lock()
        .unwrap()
        .clone()
        .expect("temp dir captured");
    assert!(
        !temp_dir_path.exists(),
        "attempt must be disposed before the approval returns"
    );
    let private_parent = temp_dir_path.ancestors().nth(2).expect("private parent");
    assert!(!private_parent.exists(), "private parent must be disposed");

    let calls = runner.calls();
    assert_eq!(calls.len(), 2);
    let timeout_ms: u64 = calls[1]
        .1
        .last()
        .expect("timeout-ms argument")
        .parse()
        .expect("timeout-ms must be u64");
    assert!(
        (1..=250).contains(&timeout_ms),
        "expected --timeout-ms within 1..=250, got {timeout_ms}"
    );
}

#[test]
fn tmux_prompt_fails_closed_on_missing_empty_denied_yes_and_nonzero_exit() {
    let test = "tmux_prompt_fails_closed_on_missing_empty_denied_yes_and_nonzero_exit";
    let exited = |status| {
        Err(AnchorError::CommandFailed {
            program: "tmux".to_string(),
            status: Some(status),
            stderr: String::new(),
        })
    };
    let missing = "tmux approval prompt completed without confirmation";
    let unconfirmed = "operator did not confirm approval in tmux popup";
    let invalid = "tmux approval prompt produced invalid confirmation file";
    let cancelled = "tmux approval prompt cancelled or exited without approval";
    let timed_out = "tmux approval prompt timed out";

    type DeniedCase<'a> = (&'a str, JobFiles, Result<(), AnchorError>, &'a str);
    let denied_cases: [DeniedCase<'_>; 10] = [
        ("missing", JobFiles::Missing, Ok(()), missing),
        ("empty", JobFiles::Bare(b""), Ok(()), unconfirmed),
        ("yes", JobFiles::Bare(b"yes\n"), Ok(()), unconfirmed),
        ("crlf", JobFiles::Bare(b"approved\r\n"), Ok(()), unconfirmed),
        (
            "legacy_denied",
            JobFiles::Bare(b"denied\n"),
            Ok(()),
            invalid,
        ),
        (
            "legacy_approved",
            JobFiles::Bare(b"approved\n"),
            Ok(()),
            invalid,
        ),
        (
            "denied",
            JobFiles::Managed(b"denied\n"),
            Ok(()),
            "operator denied tmux prompt",
        ),
        (
            "exit_1_with_approved",
            JobFiles::Managed(b"approved\n"),
            exited(1),
            cancelled,
        ),
        ("exit_1", JobFiles::Missing, exited(1), cancelled),
        ("exit_143", JobFiles::Missing, exited(143), timed_out),
    ];

    for (label, files, exit_res, reason) in denied_cases {
        isolated(test, label, || {
            let kp = Ed25519Keypair::from_secret_bytes([0x43; 32]);
            let view = sample_view(&kp);
            let runner = ScriptedRunner::new(vec![
                list_clients_step("0\t0\t100\t/dev/pts/7\n"),
                popup_step_write_result(
                    "/dev/pts/7",
                    view.format_display(),
                    files,
                    exit_res.clone(),
                    None,
                ),
            ]);
            assert_eq!(
                TmuxPrompt::new(runner).prompt(&view),
                Ok(ApprovalOutcome::Denied {
                    reason: reason.to_string()
                })
            );
        });
    }
}

#[test]
fn tmux_prompt_fails_closed_on_tmux_stderr_oversized_and_non_file_result() {
    let test = "tmux_prompt_fails_closed_on_tmux_stderr_oversized_and_non_file_result";
    let prompt_with = |popup: fn(&WysiwysPromptView) -> RunnerHook| {
        let kp = Ed25519Keypair::from_secret_bytes([0x49; 32]);
        let view = sample_view(&kp);
        let runner = ScriptedRunner::new(vec![
            list_clients_step("0\t0\t100\t/dev/pts/7\n"),
            popup(&view),
        ]);
        TmuxPrompt::new(runner).prompt(&view)
    };
    let invalid = Ok(ApprovalOutcome::Denied {
        reason: "tmux approval prompt produced invalid confirmation file".to_string(),
    });

    isolated(test, "stderr", || {
        let outcome = prompt_with(|view| {
            popup_step_write_result(
                "/dev/pts/7",
                view.format_display(),
                JobFiles::Missing,
                Err(AnchorError::CommandFailed {
                    program: "tmux".to_string(),
                    status: Some(1),
                    stderr: "can't find client: /dev/pts/7".to_string(),
                }),
                None,
            )
        });
        assert_eq!(
            outcome,
            Err(PromptError::CommandFailed {
                program: "tmux".to_string(),
                detail: "'tmux' exited with status 1: can't find client: /dev/pts/7".to_string(),
            })
        );
    });

    isolated(test, "oversized", || {
        let outcome = prompt_with(|view| {
            let oversized = format!("approved\n{}", "x".repeat(100)).into_bytes();
            popup_step_write_result(
                "/dev/pts/7",
                view.format_display(),
                JobFiles::Bare(Box::leak(oversized.into_boxed_slice())),
                Ok(()),
                None,
            )
        });
        assert_eq!(outcome, invalid);
    });

    isolated(test, "directory", || {
        let outcome = prompt_with(|_| {
            Box::new(|_, args| {
                let sep = args.iter().position(|&a| a == "--").unwrap();
                fs::create_dir(args[sep + 6]).unwrap();
                Ok(CommandOutput {
                    stdout: Vec::new(),
                    stderr: Vec::new(),
                })
            })
        });
        assert_eq!(outcome, invalid);
    });
}

/// Runs the popup job of `args` with preloaded input and reports it like `display-popup -E`.
fn run_popup_job(args: &[&str], stdin: impl Into<Stdio>) -> (Output, RunnerResult) {
    let separator = args.iter().position(|&a| a == "--").unwrap();
    let child = Command::new(args[separator + 1])
        .args(&args[separator + 2..])
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn handfest-approver --internal-popup-prompt");
    let output = wait_bounded(child, CASE_LIMIT);
    let result = if output.status.success() {
        Ok(CommandOutput {
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    } else {
        Err(AnchorError::CommandFailed {
            program: "tmux".to_string(),
            status: output.status.code(),
            stderr: String::new(),
        })
    };
    (output, result)
}

type RunnerResult = Result<CommandOutput, AnchorError>;

/// Pipe that already holds every one of `writes`, each written separately.
fn preloaded(writes: &[&[u8]]) -> (OwnedFd, OwnedFd) {
    let (reader, writer) = rustix::pipe::pipe().expect("pipe");
    for bytes in writes {
        assert_eq!(rustix::io::write(&writer, bytes), Ok(bytes.len()));
    }
    (reader, writer)
}

/// Runs the real executable as the managed job of an injected runner.
fn prompt_through_binary(
    timeout: Duration,
    popup: impl FnMut(&str, &[&str]) -> RunnerResult + Send + 'static,
) -> Result<ApprovalOutcome, PromptError> {
    let kp = Ed25519Keypair::from_secret_bytes([0x44; 32]);
    let runner = ScriptedRunner::new(vec![
        list_clients_step("0\t0\t500\t/dev/pts/9\n"),
        Box::new(popup),
    ]);
    TmuxPrompt::new(runner)
        .with_popup_bin(approver_bin())
        .prompt_with_timeout(&sample_view(&kp), timeout)
}

fn denial(reason: &str) -> Result<ApprovalOutcome, PromptError> {
    Ok(ApprovalOutcome::Denied {
        reason: reason.to_string(),
    })
}

#[test]
fn tmux_internal_popup_binary_rejects_nul_and_missing_display() {
    let test = "tmux_internal_popup_binary_rejects_nul_and_missing_display";
    let run_real_popup = |stdin_bytes: &'static [u8]| {
        prompt_through_binary(Duration::from_secs(5), move |_, args| {
            let (reader, writer) = preloaded(&[stdin_bytes]);
            drop(writer);
            let (output, result) = run_popup_job(args, reader);
            assert!(String::from_utf8_lossy(&output.stdout).contains("HANDFEST v1"));
            assert_eq!(output.status.code(), Some(0));
            result
        })
    };
    for (label, input) in [("lf", b"yes\n".as_slice()), ("crlf", b"yes\r\n")] {
        isolated(test, label, || {
            assert_eq!(run_real_popup(input), Ok(ApprovalOutcome::Approved));
        });
    }
    let bad_inputs = [
        ("nul_inside", b"y\x00es\n".as_slice()),
        ("nul_behind", b"yes\x00\n"),
        ("no", b"no\n"),
        ("upper", b"YES\n"),
        ("unterminated", b"yes"),
        ("eof", b""),
        ("blank", b"\n"),
        ("two_lines", b"yes\nno\n"),
        ("two_returns", b"yes\r\r\n"),
        ("bare_return", b"yes\r"),
    ];
    for (label, input) in bad_inputs {
        isolated(test, label, || {
            assert_eq!(
                run_real_popup(input),
                denial("operator denied tmux prompt"),
                "stdin {input:?} must deny"
            );
        });
    }

    // A missing display file MUST fail closed even if stdin supplies "yes\n".
    isolated(test, "missing_display", || {
        let outcome = prompt_through_binary(Duration::from_secs(5), |_, args| {
            let separator = args.iter().position(|&a| a == "--").unwrap();
            fs::remove_file(args[separator + 4]).expect("remove display file");
            let (reader, _writer) = preloaded(&[b"yes\n"]);
            let (output, result) = run_popup_job(args, reader);
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty(), "nothing may be displayed");
            assert!(!output.stderr.is_empty(), "the refusal is explained");
            assert!(!Path::new(args[separator + 6]).exists(), "no result file");
            result
        });
        assert_eq!(
            outcome,
            denial("tmux approval prompt cancelled or exited without approval")
        );
    });
}

#[test]
fn tmux_internal_popup_binary_enforces_timeout() {
    let test = "tmux_internal_popup_binary_enforces_timeout";
    isolated(test, "open_input", || {
        let outcome = prompt_through_binary(Duration::from_secs(1), |_, args| {
            let (reader, _held_writer) = preloaded(&[]);
            let (output, result) = run_popup_job(args, reader);
            assert_eq!(output.status.code(), Some(143));
            assert!(output.stderr.is_empty(), "a timeout has no diagnostic");
            result
        });
        assert_eq!(outcome, denial("tmux approval prompt timed out"));
    });
}

#[test]
fn tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup() {
    let test = "tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup";
    isolated(test, "list_clients", hung_list_clients_times_out);
    isolated(test, "popup", hung_popup_times_out);
}

fn hung_list_clients_times_out() {
    let kp = Ed25519Keypair::from_secret_bytes([0x47; 32]);
    let view = sample_view(&kp);
    let (release_list_tx, release_list_rx) = mpsc::channel::<()>();
    let hung_list_runner = ScriptedRunner::new(vec![Box::new(move |_, _| {
        let _ = release_list_rx.recv_timeout(Duration::from_secs(5));
        Ok(CommandOutput {
            stdout: b"0\t0\t100\t/dev/pts/1\n".to_vec(),
            stderr: Vec::new(),
        })
    })]);
    let mut hung_list_prompt = TmuxPrompt::new(hung_list_runner);
    let started = Instant::now();
    let err = hung_list_prompt
        .prompt_with_timeout(&view, Duration::from_millis(120))
        .unwrap_err();
    let elapsed = started.elapsed();
    let _ = release_list_tx.send(());
    assert!(matches!(
        err,
        PromptError::CommandFailed { ref program, ref detail }
            if program == "tmux" && detail.contains("timed out")
    ));
    assert!(
        elapsed < Duration::from_millis(800),
        "hung list-clients exceeded caller deadline: {elapsed:?}"
    );
}

fn hung_popup_times_out() {
    let kp = Ed25519Keypair::from_secret_bytes([0x47; 32]);
    let view = sample_view(&kp);
    let (release_popup_tx, release_popup_rx) = mpsc::channel::<()>();
    let hung_popup_runner = ScriptedRunner::new(vec![
        list_clients_step("0\t0\t100\t/dev/pts/1\n"),
        Box::new(move |_, _| {
            let _ = release_popup_rx.recv_timeout(Duration::from_secs(5));
            Ok(CommandOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }),
    ]);
    let recorded_runner = hung_popup_runner.clone();
    let mut hung_popup_prompt = TmuxPrompt::new(hung_popup_runner);
    let started = Instant::now();
    let outcome = hung_popup_prompt.prompt_with_timeout(&view, Duration::from_millis(120));
    let elapsed = started.elapsed();
    let _ = release_popup_tx.send(());
    assert_eq!(outcome, denial("tmux approval prompt timed out"));
    assert!(
        elapsed < Duration::from_millis(800),
        "hung display-popup exceeded caller deadline: {elapsed:?}"
    );
    let calls = recorded_runner.calls();
    assert_eq!(
        calls.len(),
        2,
        "expected list-clients and popup, without a client-wide dismissal"
    );
}

struct ToggleDisplayDetector {
    has_display: Cell<bool>,
}

impl DisplayDetector for &ToggleDisplayDetector {
    fn has_desktop_display(&self) -> bool {
        self.has_display.get()
    }
}

#[test]
fn auto_prompt_covers_all_three_branches_and_re_evaluates_per_request() {
    let test = "auto_prompt_covers_all_three_branches_and_re_evaluates_per_request";
    isolated(test, "sequence", auto_prompt_sequence);
}

fn auto_prompt_sequence() {
    let kp = Ed25519Keypair::from_secret_bytes([0x45; 32]);
    let view = sample_view(&kp);
    let detector = ToggleDisplayDetector {
        has_display: Cell::new(false),
    };

    let runner = ScriptedRunner::new(vec![
        Box::new(|program, args| {
            assert_eq!(program, "tmux");
            assert_eq!(args, ["list-clients", "-F", LIST_CLIENTS_FORMAT]);
            Err(AnchorError::CommandFailed {
                program: "tmux".to_string(),
                status: Some(1),
                stderr: "no server running".to_string(),
            })
        }),
        list_clients_step("0\t0\t100\t/dev/pts/1\n"),
        popup_step_write_result(
            "/dev/pts/1",
            view.format_display(),
            JobFiles::Managed(b"approved\n"),
            Ok(()),
            None,
        ),
        Box::new(|program, args| {
            assert_eq!(program, "zenity");
            assert!(args.contains(&"--question"));
            assert!(args.contains(&"--timeout=20"));
            Ok(CommandOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }),
    ]);

    let mut auto = AutoPrompt::with_backend(runner.clone(), &detector, DesktopBackend::Zenity)
        .with_timeout(Duration::from_secs(20))
        .with_popup_bin(approver_bin());

    let err = auto.prompt(&view).unwrap_err();
    assert!(matches!(
        err,
        PromptError::CommandFailed { ref program, ref detail }
            if program == "auto"
                && detail.contains("no GUI display or attached tmux session detected")
                && detail.contains("--prompt tty")
    ));

    assert_eq!(
        auto.prompt_with_timeout(&view, Duration::from_secs(12)),
        Ok(ApprovalOutcome::Approved)
    );

    detector.has_display.set(true);
    assert_eq!(auto.prompt(&view), Ok(ApprovalOutcome::Approved));

    let calls = runner.calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].0, "tmux");
    assert_eq!(calls[1].0, "tmux");
    assert_eq!(calls[2].0, "tmux");
    assert_eq!(calls[3].0, "zenity");
}

#[test]
fn tmux_prompt_passes_millisecond_timeout_never_exceeding_remaining_budget() {
    let test = "tmux_prompt_passes_millisecond_timeout_never_exceeding_remaining_budget";
    isolated(test, "budget", pass_remaining_budget);
}

fn pass_remaining_budget() {
    let kp = Ed25519Keypair::from_secret_bytes([0x49; 32]);
    let view = sample_view(&kp);
    let observed_ms = Arc::new(Mutex::new(None::<u64>));
    let observed_clone = Arc::clone(&observed_ms);

    let runner = ScriptedRunner::new(vec![
        Box::new(|program, args| {
            assert_eq!(program, "tmux");
            assert_eq!(args, ["list-clients", "-F", LIST_CLIENTS_FORMAT]);
            // Burn ~60ms in list-clients so remaining budget is strictly < 1500ms.
            std::thread::sleep(Duration::from_millis(60));
            Ok(CommandOutput {
                stdout: b"0\t0\t500\t/dev/pts/3\n".to_vec(),
                stderr: Vec::new(),
            })
        }),
        Box::new(move |program, args| {
            assert_eq!(program, "tmux");
            let sep = args.iter().position(|&a| a == "--").unwrap();
            assert_eq!(args[sep + 7], "--timeout-ms");
            let ms: u64 = args[sep + 8].parse().expect("u64 timeout-ms");
            *observed_clone.lock().unwrap() = Some(ms);
            complete_managed_job(Path::new(args[sep + 4]), b"approved\n", finished_process());
            Ok(CommandOutput {
                stdout: Vec::new(),
                stderr: Vec::new(),
            })
        }),
    ]);

    let mut prompt = TmuxPrompt::new(runner).with_popup_bin(approver_bin());
    assert_eq!(
        prompt.prompt_with_timeout(&view, Duration::from_millis(1500)),
        Ok(ApprovalOutcome::Approved)
    );
    let ms = observed_ms.lock().unwrap().expect("captured timeout-ms");
    assert!(
        (1..=1450).contains(&ms),
        "expected --timeout-ms <= remaining (~1440ms), never rounded up to 2000ms, got {ms}"
    );
}

#[test]
fn tmux_internal_popup_binary_rejects_two_separate_stdin_writes_yes_then_no() {
    let test = "tmux_internal_popup_binary_rejects_two_separate_stdin_writes_yes_then_no";
    isolated(test, "preloaded", || {
        let outcome = prompt_through_binary(Duration::from_secs(5), |_, args| {
            let sep = args.iter().position(|&a| a == "--").unwrap();
            // Both writes complete before the child exists, so it finds them buffered.
            let (reader, _open_writer) = preloaded(&[b"yes\n", b"no\n"]);
            let (output, result) = run_popup_job(args, reader);
            assert!(output.status.success(), "denied popup exits 0");
            assert_eq!(
                fs::read_to_string(args[sep + 6]).expect("result file"),
                "denied\n"
            );
            result
        });
        assert_eq!(outcome, denial("operator denied tmux prompt"));
    });
}

/// Ordinary paths of one direct child, outside every managed attempt.
struct DirectFiles {
    directory: tempfile::TempDir,
}

impl DirectFiles {
    fn new() -> Self {
        let directory = tempfile::TempDir::new().expect("tempdir");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).expect("mode");
        fs::write(directory.path().join("display.txt"), "HANDFEST v1\n...\n").expect("display");
        Self { directory }
    }

    fn result(&self) -> PathBuf {
        self.directory.path().join("result.txt")
    }

    /// The real executable on these paths, started below `umask`.
    fn command(&self, umask: &str, timeout_ms: u64) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", &format!("umask {umask}; exec \"$@\""), "sh"])
            .arg(approver_bin())
            .args(["--internal-popup-prompt", "--display-file"])
            .arg(self.directory.path().join("display.txt"))
            .arg("--result-file")
            .arg(self.result())
            .args(["--timeout-ms", &timeout_ms.to_string()])
            .stderr(Stdio::piped());
        command
    }
}

#[test]
fn tmux_internal_popup_binary_times_out_when_yes_arrives_with_less_than_25ms_remaining() {
    let files = DirectFiles::new();
    let (reader, writer) = preloaded(&[b"yes\n"]);
    let retained = reader.try_clone().expect("retain the read end");
    assert_eq!(
        rustix::io::ioctl_fionread(&retained),
        Ok(4),
        "the affirmative line must wait for the child"
    );
    let child = files
        .command("022", 15)
        .stdin(reader)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn handfest-approver --internal-popup-prompt");
    let out = wait_bounded(child, CASE_LIMIT);
    drop(writer);
    assert_eq!(
        out.status.code(),
        Some(143),
        "popup with <25ms remaining must exit 143 (TimedOut), stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    assert!(
        !files.result().exists(),
        "timed-out popup must NEVER write result file"
    );
    assert_eq!(
        rustix::io::ioctl_fionread(&retained),
        Ok(0),
        "the child must have consumed the affirmative line before it timed out"
    );
}

/// Disposable terminal pair with its retained slave.
struct Terminal {
    master: OwnedFd,
    slave: OwnedFd,
}

impl Terminal {
    fn open(change: impl FnOnce(&mut Termios)) -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).expect("openpt");
        grantpt(&master).expect("grantpt");
        unlockpt(&master).expect("unlockpt");
        let name = ptsname(&master, Vec::new()).expect("ptsname");
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let slave = rustix::fs::open(name, flags, Mode::empty()).expect("open slave");
        let mut settings = tcgetattr(&slave).expect("tcgetattr");
        change(&mut settings);
        tcsetattr(&slave, OptionalActions::Now, &settings).expect("tcsetattr");
        Self { master, slave }
    }

    fn settings(&self) -> String {
        let status = rustix::fs::fcntl_getfl(&self.slave).expect("status flags");
        format!(
            "{:?} {status:?}",
            tcgetattr(&self.slave).expect("tcgetattr")
        )
    }

    fn stdio(&self) -> Stdio {
        self.slave.try_clone().expect("duplicate slave").into()
    }

    /// Reads the display until `text` arrived. The question is written after the input flush.
    fn read_until(&self, text: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut shown = Vec::new();
        while !String::from_utf8_lossy(&shown).contains(text) {
            assert!(Instant::now() < deadline, "no {text:?} in {shown:?}");
            let mut ready = [PollFd::new(&self.master, PollFlags::IN)];
            let step = Timespec::try_from(Duration::from_millis(20)).unwrap();
            if poll(&mut ready, Some(&step)).expect("poll") == 1 {
                let mut chunk = [0; 4096];
                let count = rustix::io::read(&self.master, &mut chunk).expect("read master");
                shown.extend_from_slice(&chunk[..count]);
            }
        }
        String::from_utf8_lossy(&shown).into_owned()
    }

    fn type_bytes(&self, bytes: &[u8]) {
        assert_eq!(rustix::io::write(&self.master, bytes), Ok(bytes.len()));
    }
}

const QUESTION: &str = "Approve and sign this mandate? [yes/N]: ";

/// Answers one direct child on `terminal` and returns its exact result bytes.
fn answer_on_terminal(terminal: &Terminal, umask: &str, answer: &[u8]) -> Vec<u8> {
    let files = DirectFiles::new();
    // Typeahead from before the question never answers it.
    terminal.type_bytes(b"yes\n");
    let before = terminal.settings();
    let child = files
        .command(umask, 5_000)
        .stdin(terminal.stdio())
        .stdout(terminal.stdio())
        .spawn()
        .expect("spawn direct child");
    let shown = terminal.read_until(QUESTION);
    assert!(shown.contains("HANDFEST v1\r\n...") || shown.contains("HANDFEST v1\n..."));
    assert!(!files.result().exists(), "no result before the answer");
    terminal.type_bytes(answer);
    let output = wait_bounded(child, CASE_LIMIT);
    let diagnostic = String::from_utf8_lossy(&output.stderr);
    assert_eq!((output.status.code(), &*diagnostic), (Some(0), ""));
    assert_eq!(terminal.settings(), before, "terminal must be restored");
    let mode = fs::metadata(files.result()).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
    fs::read(files.result()).expect("result file")
}

#[test]
fn tmux_internal_popup_binary_approves_clean_eof_and_open_pty() {
    let files = DirectFiles::new();
    let (reader, writer) = preloaded(&[b"yes\n"]);
    drop(writer);
    let started = Instant::now();
    let child = files
        .command("022", 5_000)
        .stdin(reader)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn direct child");
    let output = wait_bounded(child, CASE_LIMIT);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        started.elapsed() >= Duration::from_millis(25),
        "a closed pipe still needs the complete quiet window"
    );
    assert_eq!(fs::read(files.result()).unwrap(), b"approved\n");

    for umask in ["022", "0277"] {
        for answer in [b"yes\r".as_slice(), b"yes\n", b"yes\r\n"] {
            let terminal = Terminal::open(|_| {});
            assert_eq!(
                answer_on_terminal(&terminal, umask, answer),
                b"approved\n",
                "{answer:?} below umask {umask}"
            );
        }
    }
}

#[test]
fn tmux_internal_popup_binary_denies_every_other_terminal_reply() {
    for answer in [
        b"no\r".as_slice(),
        b"yes\rno\r",
        b"yes\nno\n",
        b"yes\r\r",
        b"\r",
        b"y\r",
        b"YES\r",
        b"yes\x11\r",
    ] {
        let terminal = Terminal::open(|_| {});
        assert_eq!(
            answer_on_terminal(&terminal, "022", answer),
            b"denied\n",
            "{answer:?}"
        );
    }
}

#[test]
fn tmux_internal_popup_binary_reads_bytes_as_typed() {
    // Uppercase input would become "yes" if the terminal still translated it. Only Linux can.
    #[cfg(target_os = "linux")]
    {
        let terminal = Terminal::open(|settings| {
            settings.input_modes |= rustix::termios::InputModes::IUCLC;
            settings.local_modes |= LocalModes::IEXTEN;
        });
        assert_eq!(answer_on_terminal(&terminal, "022", b"YES\r"), b"denied\n");
    }

    // The Linux value of a disabled control character. Other hosts use 255.
    let disabled = if cfg!(target_os = "linux") { 0 } else { 0xff };
    for signals in [true, false] {
        for interrupt in [Some(0xff - disabled), Some(0x03), None] {
            let terminal = Terminal::open(|settings| {
                settings.local_modes.set(LocalModes::ISIG, signals);
                settings.special_codes[SpecialCodeIndex::VINTR] = interrupt.unwrap_or(disabled);
            });
            let mut answer = b"yes".to_vec();
            answer.push(interrupt.unwrap_or(0x03));
            answer.push(b'\r');
            assert_eq!(
                answer_on_terminal(&terminal, "022", &answer),
                b"denied\n",
                "interrupt {interrupt:?} with signals {signals}"
            );
        }
    }
}
