//! Unit suite of the executable target.

use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::fs::{fcntl_getfl, fcntl_setfl, flock, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, LocalModes, Termios};

use super::tmux::tmux_control::{connected_pair, encode_control};
use super::tmux::tmux_deadline::{AttemptPaths, Clock, Role, Tick};
use super::tmux::tmux_foreground::{serve_foreground, ForegroundIo};
use super::tmux::tmux_managed::{
    serve_worker, Channel, Received, Record, RecordReader, RoleEnv, RoleExit, RoleFailure,
    TailProof, WorkerIo,
};
use super::tmux::tmux_managed_cleanup::{Dismissal, RoleChild, SpawnRole};
use super::tmux::tmux_modes::{DescriptorAdapter, Restoration, StreamSnapshot, SystemDescriptors};
use super::tmux::tmux_recovery::{serve_recovery, RecoveryIo};
use super::tmux::tmux_stream_owner::{OpenStreams, StreamSlot};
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

    assert!(Cli::try_parse_from(["handfest-approver", "--socket", "/tmp/approver.sock"]).is_err());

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

const PATIENCE: Duration = Duration::from_secs(20);

fn eventually(what: &str, condition: impl Fn() -> bool) {
    let started = Instant::now();
    while !condition() {
        assert!(started.elapsed() < PATIENCE, "{what} never happened");
        std::thread::sleep(Duration::from_micros(200));
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> File {
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create_new(true).mode(0o600);
    let file = options.open(path).unwrap();
    file.write_all_at(bytes, 0).unwrap();
    file
}

fn private_directory(path: &Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

/// Caller side files of one admitted attempt with their held lease.
struct Attempt {
    _base: tempfile::TempDir,
    paths: AttemptPaths,
    clock: Clock,
    limit: Tick,
    lease: File,
}

impl Attempt {
    fn new(clock: Clock, limit: Tick) -> Self {
        let base = tempfile::TempDir::new().unwrap();
        let parent = base.path().canonicalize().unwrap();
        let parent = parent.join("handfest-private-fixture");
        private_directory(&parent);
        let basename = format!("handfest-tmux-v1-{}-{}-0", limit.ns(), std::process::id());
        let paths = AttemptPaths::decode(&parent, &basename).unwrap();
        private_directory(&paths.root());
        let proposal = paths.role(Role::Foreground);
        private_directory(&proposal);
        write_private(&proposal.join("display.txt"), b"HANDFEST v1\nview\n");
        let control = encode_control(&basename, limit);
        let lease = write_private(&paths.root().join("control"), &control);
        flock(&lease, FlockOperation::NonBlockingLockExclusive).unwrap();
        let ownership = parent.join(paths.ownership_name());
        private_directory(&ownership);
        write_private(&ownership.join("server.state"), b"N");
        write_private(&ownership.join("foreground.lock"), b"");
        Self {
            _base: base,
            paths,
            clock,
            limit,
            lease,
        }
    }

    /// Attempt with ample real time.
    fn ample() -> Self {
        let clock = Clock::default();
        let limit = clock.now().plus(PATIENCE).unwrap();
        Self::new(clock, limit)
    }

    fn env(&self, adapter: Arc<dyn DescriptorAdapter>) -> RoleEnv {
        RoleEnv {
            clock: self.clock.clone(),
            limit: self.limit,
            paths: self.paths.clone(),
            adapter,
        }
    }

    fn ownership(&self) -> PathBuf {
        let root = self.paths.root();
        root.with_file_name(self.paths.ownership_name())
    }

    fn state(&self) -> String {
        fs::read_to_string(self.ownership().join("server.state")).unwrap()
    }

    /// Names below the proposal directory with the content of the result.
    fn proposal(&self) -> (Vec<String>, String) {
        let proposal = self.paths.role(Role::Foreground);
        let entries = fs::read_dir(&proposal).unwrap();
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        let result = fs::read_to_string(proposal.join("result.txt")).unwrap_or_default();
        (names, result)
    }

    fn require_no_proposal(&self) {
        let (names, _) = self.proposal();
        assert_eq!(names, ["display.txt"], "no proposal and no role entry");
    }
}

/// Disposable terminal whose slave serves every role.
struct Terminal {
    master: OwnedFd,
    slave: OwnedFd,
}

impl Terminal {
    fn open() -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let slave = rustix::fs::open(name, flags, Mode::empty()).unwrap();
        let flags = fcntl_getfl(&master).unwrap();
        fcntl_setfl(&master, flags | OFlags::NONBLOCK).unwrap();
        Self { master, slave }
    }

    fn streams(&self) -> OpenStreams {
        let (input, output) = (self.slave.try_clone(), self.slave.try_clone());
        Box::new(move || Ok((input?, output?)))
    }

    fn flags(&self) -> OFlags {
        fcntl_getfl(&self.slave).unwrap()
    }

    fn settings(&self) -> String {
        format!("{:?} {:?}", tcgetattr(&self.slave).unwrap(), self.flags())
    }

    /// Waits for the question, then runs `react` with the controlling end.
    fn at_question(&self, react: impl FnOnce(&OwnedFd) + Send + 'static) -> JoinHandle<()> {
        let master = self.master.try_clone().unwrap();
        std::thread::spawn(move || {
            let shown = Mutex::new(Vec::new());
            eventually("question", || {
                let mut chunk = [0; 4096];
                let count = rustix::io::read(&master, &mut chunk).unwrap_or(0);
                let mut shown = shown.lock().unwrap();
                shown.extend_from_slice(&chunk[..count]);
                String::from_utf8_lossy(&shown).contains("[yes/N]: ")
            });
            react(&master);
        })
    }

    /// Types `answer` in one packet after the question.
    fn answer(&self, answer: &'static [u8]) -> JoinHandle<()> {
        self.at_question(move |master| {
            assert_eq!(rustix::io::write(master, answer), Ok(answer.len()));
        })
    }
}

/// Terminal operations of one role with injected faults.
struct Faulty {
    /// Shared by all roles: once the terminal is lost it stays lost.
    lost: Arc<AtomicBool>,
    errno: Errno,
    /// Numbered attribute call of this role, counted from one, that finds the terminal gone.
    loses_at: Option<usize>,
    /// Refuses every flag change after this many of them.
    refuses_flags_after: Option<usize>,
    /// Numbered attribute call from which on the readback differs.
    distorts_at: Option<usize>,
    attribute_calls: AtomicUsize,
    flag_changes: AtomicUsize,
    /// Numbered attribute call that panics.
    panics_at: Option<usize>,
    /// Blocks every attribute call while it is set.
    stalled: Option<Arc<AtomicBool>>,
    /// Counts the attribute calls for the test as well.
    counts_in: Option<Arc<AtomicUsize>>,
}

impl Faulty {
    fn new(lost: &Arc<AtomicBool>, errno: Errno) -> Self {
        Self {
            lost: Arc::clone(lost),
            errno,
            loses_at: None,
            refuses_flags_after: None,
            distorts_at: None,
            panics_at: None,
            stalled: None,
            attribute_calls: AtomicUsize::new(0),
            flag_changes: AtomicUsize::new(0),
            counts_in: None,
        }
    }

    /// Counts one attribute call and returns its number.
    fn enter(&self) -> Result<usize, Errno> {
        let call = self.attribute_calls.fetch_add(1, Ordering::SeqCst) + 1;
        if let Some(counter) = &self.counts_in {
            counter.store(call, Ordering::SeqCst);
        }
        if let Some(stalled) = &self.stalled {
            eventually("end of the stall", || !stalled.load(Ordering::SeqCst));
        }
        assert_ne!(self.panics_at, Some(call), "injected panic");
        if self.loses_at.is_some_and(|at| call >= at) {
            self.lost.store(true, Ordering::SeqCst);
        }
        if self.lost.load(Ordering::SeqCst) {
            Err(self.errno)
        } else {
            Ok(call)
        }
    }
}

impl DescriptorAdapter for Faulty {
    fn attributes(&self, fd: &OwnedFd) -> Result<Termios, Errno> {
        let call = self.enter()?;
        let mut attributes = SystemDescriptors.attributes(fd)?;
        if self.distorts_at.is_some_and(|at| call >= at) {
            attributes.local_modes.toggle(LocalModes::TOSTOP);
        }
        Ok(attributes)
    }

    fn set_attributes(&self, fd: &OwnedFd, attributes: &Termios) -> Result<(), Errno> {
        self.enter()?;
        SystemDescriptors.set_attributes(fd, attributes)
    }

    fn set_flags(&self, fd: &OwnedFd, flags: OFlags) -> Result<(), Errno> {
        let change = self.flag_changes.fetch_add(1, Ordering::SeqCst) + 1;
        if self.refuses_flags_after.is_some_and(|after| change > after) {
            return Err(Errno::PERM);
        }
        SystemDescriptors.set_flags(fd, flags)
    }
}

/// Production role on a thread of this process, seen by its parent as a child process.
struct ThreadRole {
    running: Option<JoinHandle<u8>>,
    status: Option<ExitStatus>,
}

fn thread_role(serve: impl FnOnce() -> u8 + Send + 'static) -> Box<dyn RoleChild> {
    Box::new(ThreadRole {
        running: Some(std::thread::spawn(serve)),
        status: None,
    })
}

impl RoleChild for ThreadRole {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.running.as_ref().is_some_and(JoinHandle::is_finished) {
            let status = self.running.take().unwrap().join().unwrap();
            self.status = Some(ExitStatus::from_raw(i32::from(status) << 8));
        }
        Ok(self.status)
    }

    /// The closed channel already ends the role.
    fn terminate(&mut self) -> io::Result<()> {
        Ok(())
    }
}

type Transcript = Arc<Mutex<Vec<Record>>>;

/// Forwards both directions between a parent and its role and records what the role reported.
fn tapped(parent: OwnedFd, records: Transcript) -> OwnedFd {
    let nonblocking = |fd: &OwnedFd| {
        fcntl_setfl(fd, fcntl_getfl(fd).unwrap() | OFlags::NONBLOCK).unwrap();
    };
    let (near, far) = connected_pair().unwrap();
    nonblocking(&parent);
    nonblocking(&far);
    std::thread::spawn(move || {
        let (up, down) = (Channel::new(parent), Channel::new(near));
        let mut reader = RecordReader::default();
        loop {
            match down.receive(64) {
                Ok(Received::Bytes(bytes)) => {
                    let reported = reader.accept(&bytes).unwrap();
                    records.lock().unwrap().extend(reported);
                    let _ = up.send(&bytes);
                    continue;
                }
                Ok(Received::Nothing) => {}
                _ => return,
            }
            match up.receive(64) {
                Ok(Received::Bytes(bytes)) => drop(down.send(&bytes)),
                Ok(Received::Nothing) => std::thread::sleep(Duration::from_micros(200)),
                _ => return,
            }
        }
    });
    far
}

/// All three production stages over private sockets on one disposable terminal.
struct Family {
    attempt: Attempt,
    terminal: Terminal,
    dismissal: Dismissal,
    worker: Transcript,
    recovery: Transcript,
}

impl Family {
    fn new(attempt: Attempt) -> Self {
        Self {
            attempt,
            terminal: Terminal::open(),
            dismissal: Dismissal::default(),
            worker: Transcript::default(),
            recovery: Transcript::default(),
        }
    }

    /// Runs the job with one adapter for the foreground, recovery and worker.
    fn run(&self, adapters: [Faulty; 3]) -> RoleExit {
        let [foreground, recovery, worker] = adapters.map(Arc::new);
        let (recovery_env, worker_env) = (self.attempt.env(recovery), self.attempt.env(worker));
        let (recovery_streams, worker_streams) = (self.terminal.streams(), self.terminal.streams());
        let (worker_log, recovery_log) = (Arc::clone(&self.worker), Arc::clone(&self.recovery));
        let spawn_worker = move |_: &RoleEnv| -> SpawnRole {
            Box::new(move |channel| {
                let io = WorkerIo {
                    channel: Channel::new(tapped(channel, worker_log)),
                    streams: worker_streams,
                    slot: Box::leak(Box::new(StreamSlot::new())),
                };
                Ok(thread_role(move || serve_worker(worker_env, io)))
            })
        };
        let spawn_recovery = move |_: &RoleEnv| -> SpawnRole {
            Box::new(move |channel| {
                let channel = Channel::new(tapped(channel, recovery_log));
                Ok(thread_role(move || {
                    let io = RecoveryIo {
                        channel,
                        streams: recovery_streams,
                        spawn_worker: Box::new(spawn_worker),
                    };
                    serve_recovery(recovery_env, io, &Dismissal::default())
                }))
            })
        };
        let io = ForegroundIo {
            streams: self.terminal.streams(),
            spawn_recovery: Box::new(spawn_recovery),
            process: std::process::id(),
        };
        let env = self.attempt.env(foreground);
        serve_foreground(env, io, Ok(self.dismissal.clone()))
    }

    fn completion(records: &Transcript) -> Option<Record> {
        records.lock().unwrap().last().copied()
    }
}

/// Three adapters without a fault, in the order of [`Family::run`].
fn faultless() -> [Faulty; 3] {
    let lost = Arc::new(AtomicBool::new(false));
    [Errno::IO; 3].map(|errno| Faulty::new(&lost, errno))
}

const SUCCESS: RoleExit = RoleExit {
    status: 0,
    diagnostic: None,
};

/// Role that finds the terminal gone first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum First {
    Worker,
    Recovery,
    Foreground,
    Nobody,
}

impl First {
    /// Adapters in the order of [`Family::run`]. Foreground and recovery capture the streams with
    /// two attribute calls. The third one belongs to the restoration.
    fn adapters(self, errno: Errno) -> [Faulty; 3] {
        let lost = Arc::new(AtomicBool::new(false));
        let role = |this: Self, at: usize| Faulty {
            loses_at: (this == self).then_some(at),
            ..Faulty::new(&lost, errno)
        };
        [
            role(Self::Foreground, 3),
            role(Self::Recovery, 3),
            role(Self::Worker, worker_restore_call()),
        ]
    }
}

/// Number of the first attribute call with which the worker restores, measured without a loss.
fn worker_restore_call() -> usize {
    static CALL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CALL.get_or_init(|| {
        let family = Family::new(Attempt::ample());
        let typing = family.terminal.answer(b"no\r");
        let mut adapters = faultless();
        let calls = Arc::new(AtomicUsize::new(0));
        adapters[2].counts_in = Some(Arc::clone(&calls));
        assert_eq!(family.run(adapters), SUCCESS);
        typing.join().unwrap();
        // The last four calls set and read back the attributes of both descriptors.
        calls.load(Ordering::SeqCst) - 3
    })
}

#[test]
fn tmux_managed_lost_terminal_tail_denies_without_release() {
    let (restored, lost) = (TailProof::Restored, TailProof::TerminalLost);
    for errno in [Errno::IO, Errno::NXIO, Errno::BADF] {
        for (first, worker, recovery, state) in [
            (First::Worker, lost, lost, "B"),
            (First::Recovery, restored, lost, "B"),
            (First::Foreground, restored, restored, "K"),
            (First::Nobody, restored, restored, "F"),
        ] {
            let family = Family::new(Attempt::ample());
            let before = family.terminal.flags();
            let typing = family.terminal.answer(b"yes\rno\r");
            let exit = family.run(first.adapters(errno));
            typing.join().unwrap();
            assert_eq!(exit, SUCCESS, "{errno} {first:?}");
            let (names, result) = family.attempt.proposal();
            assert_eq!(names, ["display.txt", "result.txt"], "no confirmation");
            assert_eq!(result, "denied\n");
            let reported = [&family.worker, &family.recovery].map(Family::completion);
            let expected = [worker, recovery].map(|proof| Some(Record::Tail(proof)));
            assert_eq!(reported, expected, "{errno} {first:?}");
            assert_eq!(family.attempt.state(), state, "{errno} {first:?}");
            assert_eq!(family.terminal.flags(), before, "status flags came back");
        }
    }
}

#[test]
fn tmux_managed_terminal_loss_alone_never_denies() {
    // A complete reply never becomes a denial because of the loss.
    for answer in [&b"yes\r"[..], b"no\r"] {
        for first in [First::Worker, First::Recovery, First::Foreground] {
            let family = Family::new(Attempt::ample());
            let typing = family.terminal.answer(answer);
            let exit = family.run(first.adapters(Errno::IO));
            typing.join().unwrap();
            assert_eq!(exit.status, 1, "{answer:?} {first:?}");
            family.attempt.require_no_proposal();
            assert_ne!(family.attempt.state(), "F", "{answer:?} {first:?}");
        }
    }
    // Neither does a tail when a second setting is not proven.
    type Second = fn(&mut Faulty);
    let seconds: [Second; 2] = [
        |adapter| adapter.refuses_flags_after = Some(0),
        |adapter| adapter.distorts_at = Some(3),
    ];
    for second in seconds {
        let family = Family::new(Attempt::ample());
        let typing = family.terminal.answer(b"yes\rno\r");
        let mut adapters = faultless();
        second(&mut adapters[1]);
        let exit = family.run(adapters);
        typing.join().unwrap();
        assert_eq!(exit.status, 1);
        family.attempt.require_no_proposal();
        assert_eq!(family.attempt.state(), "B", "no cleanup was verified");
    }
}

#[test]
fn tmux_managed_stages_record_each_decision() {
    for (answer, result, names) in [
        (
            &b"yes\r"[..],
            "approved\n",
            &["confirmed.v1", "display.txt", "result.txt"][..],
        ),
        (b"no\r", "denied\n", &["display.txt", "result.txt"]),
        (b"\x03", "denied\n", &["display.txt", "result.txt"]),
    ] {
        let family = Family::new(Attempt::ample());
        let before = family.terminal.settings();
        let typing = family.terminal.answer(answer);
        assert_eq!(family.run(faultless()), SUCCESS, "{answer:?}");
        typing.join().unwrap();
        let (staged, decision) = family.attempt.proposal();
        assert_eq!(staged, names);
        assert_eq!(decision, result);
        let reported = [&family.worker, &family.recovery].map(Family::completion);
        assert_eq!(reported, [Some(Record::Finished); 2]);
        assert_eq!(family.attempt.state(), "F");
        assert_eq!(family.terminal.settings(), before);
        let registered = fs::read(family.attempt.ownership().join("foreground.lock")).unwrap();
        assert_eq!(registered.len(), 21);
        assert_eq!(registered[1..5], std::process::id().to_be_bytes());
    }
}

#[test]
fn tmux_timely_cancellation_is_not_expiry() {
    let cancelled = RoleExit {
        status: 1,
        diagnostic: Some("handfest popup cancelled".to_string()),
    };
    type Cancel = fn(&Family) -> Box<dyn FnOnce() + Send>;
    let dismiss: Cancel = |family| {
        let flag = Arc::clone(&family.dismissal.cancelled);
        Box::new(move || flag.store(true, Ordering::SeqCst))
    };
    let end_lease: Cancel = |family| {
        let lease = family.attempt.lease.try_clone().unwrap();
        Box::new(move || flock(&lease, FlockOperation::Unlock).unwrap())
    };
    for cancel in [dismiss, end_lease] {
        let family = Family::new(Attempt::ample());
        let before = family.terminal.settings();
        let act = cancel(&family);
        let acting = family.terminal.at_question(move |_| act());
        assert_eq!(family.run(faultless()), cancelled);
        acting.join().unwrap();
        family.attempt.require_no_proposal();
        assert_eq!(family.attempt.state(), "Z", "cleanup was verified");
        assert_eq!(family.terminal.settings(), before);
        for records in [&family.worker, &family.recovery] {
            let completion = Family::completion(records);
            assert_ne!(completion, Some(Record::Failed(143)), "not an expiry");
        }
    }
    // The same family without a cancellation reaches its deadline.
    let clock = Clock::controlled(1_000, false);
    let limit = Tick::from_ns(2_000_000_000);
    let family = Family::new(Attempt::new(clock.clone(), limit));
    let expiring = family
        .terminal
        .at_question(move |_| clock.set_ns(limit.ns()));
    let expired = RoleExit {
        status: 143,
        diagnostic: None,
    };
    assert_eq!(family.run(faultless()), expired);
    expiring.join().unwrap();
    family.attempt.require_no_proposal();
    assert_eq!(family.attempt.state(), "Z");
}

#[test]
fn tmux_recovery_monitor_outlives_stream_operations() {
    // The capture of recovery never returns. Its monitor still observes the lost foreground.
    let family = Family::new(Attempt::ample());
    let (calls, stalled) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicBool::new(true)),
    );
    let mut adapters = faultless();
    adapters[1].counts_in = Some(Arc::clone(&calls));
    adapters[1].stalled = Some(Arc::clone(&stalled));
    let cancelled = Arc::clone(&family.dismissal.cancelled);
    let cancelling = std::thread::spawn(move || {
        eventually("capture", || calls.load(Ordering::SeqCst) == 1);
        cancelled.store(true, Ordering::SeqCst);
    });
    let exit = family.run(adapters);
    assert!(stalled.swap(false, Ordering::SeqCst), "returned first");
    cancelling.join().unwrap();
    assert_eq!(exit.status, 1);
    assert!(family.worker.lock().unwrap().is_empty(), "no worker ran");
    family.attempt.require_no_proposal();

    // A panic during the restoration is a failed restoration.
    let family = Family::new(Attempt::ample());
    let typing = family.terminal.answer(b"yes\r");
    let mut adapters = faultless();
    adapters[1].panics_at = Some(3);
    let exit = family.run(adapters);
    typing.join().unwrap();
    assert_eq!(exit.status, 1);
    family.attempt.require_no_proposal();
    assert_eq!(family.attempt.state(), "B", "no cleanup was verified");
}

#[test]
fn tmux_activation_expiry_returns_timeout() {
    // A role that waits for its activation ends at its own deadline, not one tick earlier.
    let clock = Clock::controlled(1_000, false);
    let limit = Tick::from_ns(2_000_000_000);
    let attempt = Attempt::new(clock.clone(), limit);
    let env = attempt.env(Arc::new(SystemDescriptors));
    let (near, far) = connected_pair().unwrap();
    fcntl_setfl(&far, fcntl_getfl(&far).unwrap() | OFlags::NONBLOCK).unwrap();
    let waiting =
        std::thread::spawn(move || Channel::new(far).await_activation(&env, &mut || Ok(())));
    clock.set_ns(limit.ns() - 1);
    let seen = clock.samples();
    eventually("further samples", || clock.samples() > seen + 20);
    assert!(!waiting.is_finished());
    clock.set_ns(limit.ns());
    assert_eq!(waiting.join().unwrap(), Err(RoleFailure::Expired));
    drop(near);

    // The foreground maps the expiry of a recovery that never binds to the timeout status.
    let (terminal, spawned) = (Terminal::open(), Arc::new(AtomicBool::new(false)));
    let clock = Clock::controlled(1_000, false);
    let attempt = Attempt::new(clock.clone(), limit);
    let env = attempt.env(Arc::new(SystemDescriptors));
    let started = Arc::clone(&spawned);
    let io = ForegroundIo {
        streams: terminal.streams(),
        spawn_recovery: Box::new(move |_| {
            Box::new(move |channel| {
                started.store(true, Ordering::SeqCst);
                Ok(thread_role(move || until_hangup(channel)))
            })
        }),
        process: std::process::id(),
    };
    let expiring = std::thread::spawn(move || {
        eventually("recovery start", || spawned.load(Ordering::SeqCst));
        clock.set_ns(limit.ns());
    });
    let exit = serve_foreground(env, io, Ok(Dismissal::default()));
    expiring.join().unwrap();
    assert_eq!(
        exit,
        RoleExit {
            status: 143,
            diagnostic: None
        }
    );
    attempt.require_no_proposal();
    assert_eq!(attempt.state(), "Z", "nothing was activated");
}

/// Keeps a role alive until its parent closed the channel.
fn until_hangup(channel: OwnedFd) -> u8 {
    let mut buffer = [0; 64];
    while !matches!(
        rustix::io::read(&channel, &mut buffer),
        Ok(0) | Err(Errno::CONNRESET)
    ) {}
    1
}

#[test]
fn tmux_failed_recovery_closes_before_wait() {
    // The failed role ends only when it observes the hangup, so an earlier wait would never end.
    let (done, finished) = mpsc::channel();
    std::thread::spawn(move || {
        let (attempt, terminal) = (Attempt::ample(), Terminal::open());
        let env = attempt.env(Arc::new(SystemDescriptors));
        let io = ForegroundIo {
            streams: terminal.streams(),
            spawn_recovery: Box::new(|_| {
                Box::new(|channel| {
                    Ok(thread_role(move || {
                        assert_eq!(rustix::io::write(&channel, b"E\x01"), Ok(2));
                        until_hangup(channel)
                    }))
                })
            }),
            process: std::process::id(),
        };
        let exit = serve_foreground(env, io, Ok(Dismissal::default()));
        done.send((exit, attempt.state())).unwrap();
        attempt.require_no_proposal();
    });
    let (exit, state) = finished.recv_timeout(PATIENCE).expect("closed first");
    let detail = "popup role failed".to_string();
    assert_eq!((exit.status, exit.diagnostic), (1, Some(detail)));
    assert_eq!(state, "Z");
}

#[test]
fn tmux_failed_termios_still_restores_flags() {
    let terminal = Terminal::open();
    let before = terminal.flags();
    let lost = Arc::new(AtomicBool::new(false));
    let adapter = Arc::new(Faulty::new(&lost, Errno::PERM));
    let (input, output) = (terminal.streams())().unwrap();
    let snapshot = StreamSnapshot::capture(Arc::clone(&adapter) as _, input, output).unwrap();
    snapshot.configure().unwrap();
    assert_ne!(terminal.flags(), before);
    lost.store(true, Ordering::SeqCst);
    let faults = snapshot.put_back();
    assert_eq!(terminal.flags(), before, "flags came back without termios");
    lost.store(false, Ordering::SeqCst);
    let Restoration::Failed(detail) = snapshot.verify(faults) else {
        panic!("a failed termios restore is never verified");
    };
    assert!(detail.contains(&Errno::PERM.to_string()), "{detail}");
    assert!(matches!(
        snapshot.verify(snapshot.put_back()),
        Restoration::Verified(_)
    ));
}
