//! Unit suite of the executable target.

use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustix::fs::{fcntl_getfl, fcntl_setfl, flock, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::net::{shutdown, Shutdown};
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{tcgetattr, LocalModes, Termios};

use super::tmux::tmux_control::{connected_pair, encode_control, fresh_token, send_protected};
use super::tmux::tmux_deadline::{AttemptPaths, Clock, Role, Tick};
use super::tmux::tmux_foreground::{serve_foreground, ForegroundIo};
use super::tmux::tmux_managed::{
    serve_worker, Channel, Received, Record, RecordReader, RoleEnv, RoleExit, RoleFailure,
    TailProof, WorkerIo,
};
use super::tmux::tmux_managed_cleanup::{Dismissal, RoleChild, SpawnRole};
use super::tmux::tmux_modes::{DescriptorAdapter, Restoration, StreamSnapshot, SystemDescriptors};
use super::tmux::tmux_namespace::Fault;
use super::tmux::tmux_recovery::{serve_recovery, RecoveryIo, RoleFactory};
use super::tmux::tmux_stage::Rollback;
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

const PATIENCE: Duration = Duration::from_secs(20);

pub(super) fn eventually(what: &str, condition: impl Fn() -> bool) {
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
pub(super) struct Attempt {
    _base: tempfile::TempDir,
    pub(super) paths: AttemptPaths,
    pub(super) clock: Clock,
    pub(super) limit: Tick,
    pub(super) lease: File,
}

impl Attempt {
    pub(super) fn new(clock: Clock, limit: Tick) -> Self {
        let base = tempfile::TempDir::new().unwrap();
        fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700)).unwrap();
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
    pub(super) fn ample() -> Self {
        let clock = Clock::default();
        let limit = clock.now().plus(PATIENCE).unwrap();
        Self::new(clock, limit)
    }

    pub(super) fn env(&self, adapter: Arc<dyn DescriptorAdapter>) -> RoleEnv {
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

    /// Leaves the record of a claimed job.
    pub(super) fn claim(&self) {
        fs::write(self.ownership().join("server.state"), b"B").unwrap();
    }

    pub(super) fn state(&self) -> String {
        fs::read_to_string(self.ownership().join("server.state")).unwrap()
    }

    pub(super) fn registered(&self) -> Vec<u8> {
        fs::read(self.ownership().join("foreground.lock")).unwrap()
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

    pub(super) fn require_no_proposal(&self) {
        let (names, _) = self.proposal();
        assert_eq!(names, ["display.txt"], "no proposal and no role entry");
    }
}

/// Disposable terminal whose slave serves every role.
pub(super) struct Terminal {
    master: OwnedFd,
    slave: OwnedFd,
}

impl Terminal {
    pub(super) fn open() -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
        let slave = rustix::fs::open(name, flags, Mode::empty()).unwrap();
        let flags = fcntl_getfl(&master).unwrap();
        fcntl_setfl(&master, flags | OFlags::NONBLOCK).unwrap();
        Self { master, slave }
    }

    pub(super) fn streams(&self) -> OpenStreams {
        let (input, output) = (self.slave.try_clone(), self.slave.try_clone());
        Box::new(move || Ok((input?, output?)))
    }

    fn flags(&self) -> OFlags {
        fcntl_getfl(&self.slave).unwrap()
    }

    pub(super) fn settings(&self) -> String {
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
pub(super) struct Faulty {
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
    flag_reads: AtomicUsize,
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
            flag_reads: AtomicUsize::new(0),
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

    fn flags(&self, fd: &OwnedFd) -> Result<OFlags, Errno> {
        self.flag_reads.fetch_add(1, Ordering::SeqCst);
        SystemDescriptors.flags(fd)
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
pub(super) struct Family {
    pub(super) attempt: Attempt,
    pub(super) terminal: Terminal,
    dismissal: Dismissal,
    worker: Transcript,
    recovery: Transcript,
    /// A file was installed after its event. See [`watched_family`].
    was_installed_late: Arc<AtomicBool>,
}

impl Family {
    fn new(attempt: Attempt) -> Self {
        Self {
            attempt,
            terminal: Terminal::open(),
            dismissal: Dismissal::default(),
            worker: Transcript::default(),
            recovery: Transcript::default(),
            was_installed_late: Arc::default(),
        }
    }

    /// Runs the job with one adapter for the foreground, recovery and worker.
    pub(super) fn run(&self, adapters: [Faulty; 3]) -> RoleExit {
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
                        draw: fresh_token,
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
        let exit = serve_foreground(env, io, Ok(self.dismissal.clone()));
        let was_late = self.was_installed_late.load(Ordering::SeqCst);
        assert!(!was_late, "a file was installed after its event");
        exit
    }

    fn completion(records: &Transcript) -> Option<Record> {
        records.lock().unwrap().last().copied()
    }
}

/// Three adapters without a fault, in the order of [`Family::run`].
pub(super) fn faultless() -> [Faulty; 3] {
    let lost = Arc::new(AtomicBool::new(false));
    [Errno::IO; 3].map(|errno| Faulty::new(&lost, errno))
}

const SUCCESS: RoleExit = RoleExit::silent(0);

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
    let cancelled = failed(CANCELLED);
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
    assert_eq!(family.run(faultless()), EXPIRED);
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
    let play = Box::new(move |peer: &Peer| {
        started.store(true, Ordering::SeqCst);
        peer.await_hangup()
    });
    let io = foreground_of(&terminal, played(&attempt, false, play));
    let expiring = std::thread::spawn(move || {
        eventually("recovery start", || spawned.load(Ordering::SeqCst));
        clock.set_ns(limit.ns());
    });
    let exit = serve_foreground(env, io, Ok(Dismissal::default()));
    expiring.join().unwrap();
    assert_eq!(exit, EXPIRED);
    attempt.require_no_proposal();
    assert_eq!(attempt.state(), "Z", "nothing was activated");
}

/// Failed role that notes at each wait whether its parent already closed the channel.
struct Awaited {
    channel: Channel,
    was_closed: Arc<Mutex<Vec<bool>>>,
}

impl RoleChild for Awaited {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
        let mut seen = self.channel.receive(64);
        while matches!(seen, Ok(Received::Bytes(_))) {
            seen = self.channel.receive(64);
        }
        let is_closed = seen == Ok(Received::Closed);
        self.was_closed.lock().unwrap().push(is_closed);
        Ok(Some(ExitStatus::from_raw(1 << 8)))
    }

    fn terminate(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn tmux_failed_recovery_closes_before_wait() {
    let (attempt, terminal) = (Attempt::ample(), Terminal::open());
    let was_closed = Arc::new(Mutex::new(Vec::new()));
    let noted = Arc::clone(&was_closed);
    let failing: RoleFactory = Box::new(|_| {
        Box::new(move |channel| {
            assert_eq!(rustix::io::write(&channel, b"E\x01"), Ok(2));
            fcntl_setfl(&channel, OFlags::RDWR | OFlags::NONBLOCK).unwrap();
            Ok(Box::new(Awaited {
                channel: Channel::new(channel),
                was_closed: noted,
            }))
        })
    });
    let io = foreground_of(&terminal, failing);
    let env = attempt.env(Arc::new(SystemDescriptors));
    let exit = serve_foreground(env, io, Ok(Dismissal::default()));
    assert_eq!(*was_closed.lock().unwrap(), [true], "closed at wait entry");
    assert_eq!(exit, failed("popup role failed"));
    assert_eq!(attempt.state(), "Z");
    attempt.require_no_proposal();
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
    let earlier = adapter.flag_reads.load(Ordering::SeqCst);
    let Restoration::Failed(detail) = snapshot.verify(faults) else {
        panic!("a failed termios restore is never verified");
    };
    let reads = adapter.flag_reads.load(Ordering::SeqCst) - earlier;
    assert_eq!(reads, 2, "both flags are read back after the failure");
    assert!(detail.contains(&Errno::PERM.to_string()), "{detail}");
    assert!(matches!(
        snapshot.verify(snapshot.put_back()),
        Restoration::Verified(_)
    ));
}

/// Test side of one private channel. It plays a role that departs from the protocol.
pub(super) struct Peer {
    channel: OwnedFd,
    pub(super) paths: AttemptPaths,
}

impl Peer {
    pub(super) fn send(&self, bytes: &[u8]) {
        // A production role that already refused the peer may have closed the channel.
        let _ = send_protected(&self.channel, bytes);
    }

    /// Reads exactly `length` bytes, or less at a hangup.
    pub(super) fn receive(&self, length: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        while bytes.len() < length {
            let mut chunk = vec![0; length - bytes.len()];
            match rustix::io::read(&self.channel, &mut chunk) {
                Ok(count @ 1..) => bytes.extend_from_slice(&chunk[..count]),
                Err(Errno::AGAIN) => std::thread::sleep(Duration::from_micros(200)),
                _ => break,
            }
        }
        bytes
    }

    /// Keeps the channel open until the parent gave it up, then fails.
    fn await_hangup(&self) -> u8 {
        self.receive(usize::from(u8::MAX));
        1
    }

    fn record(&self, name: &str) -> PathBuf {
        let root = self.paths.root();
        root.with_file_name(self.paths.ownership_name()).join(name)
    }

    fn set_state(&self, state: &[u8]) {
        fs::write(self.record("server.state"), state).unwrap();
    }

    /// Binding record of the claimed state.
    fn state_record(&self) -> Vec<u8> {
        identified(b'S', &self.record("server.state"))
    }

    /// Follows the protocol of recovery up to its ready record.
    fn reach_ready(&self) {
        assert_eq!(self.receive(24).len(), 24, "prelude");
        self.send(&self.state_record());
        let activation = self.receive(17);
        assert_eq!(activation.first(), Some(&b'A'));
        self.send(&[b"R", &activation[1..]].concat());
    }

    /// Leaves the files of a worker with `decision` and `confirmation`.
    fn leave_worker_files(&self, decision: &[u8], confirmation: Option<&str>) {
        let worker = self.paths.role(Role::Worker);
        write_private(&worker.join("result.txt"), decision);
        if let Some(confirmation) = confirmation {
            write_private(&worker.join("confirmed.v1"), confirmation.as_bytes());
        }
    }

    fn worker_confirmation(&self) -> String {
        let basename = self.paths.basename();
        format!("handfest-confirm-v1\n{basename}\nworker\napproved\n")
    }

    /// Completes a cooperative denial up to the completion record.
    fn deny(&self) {
        self.reach_ready();
        self.leave_worker_files(b"denied\n", None);
        self.set_state(b"K");
    }
}

/// Record `tag` with the identity of the file at `path`.
fn identified(tag: u8, path: &Path) -> Vec<u8> {
    let metadata = fs::metadata(path).unwrap();
    let mut record = vec![tag];
    record.extend(metadata.dev().to_be_bytes());
    record.extend(metadata.ino().to_be_bytes());
    record
}

/// Child whose status the operating system lost.
struct Vanished(ThreadRole);

impl RoleChild for Vanished {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
        match self.0.poll_status()? {
            Some(_) => Err(Errno::CHILD.into()),
            None => Ok(None),
        }
    }

    fn terminate(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) type Play = Box<dyn FnOnce(&Peer) -> u8 + Send>;

/// Role process that is played by `play`.
pub(super) fn spawned(attempt: &Attempt, vanishes: bool, play: Play) -> SpawnRole {
    let paths = attempt.paths.clone();
    Box::new(move |channel| {
        let peer = Peer { channel, paths };
        let role = ThreadRole {
            running: Some(std::thread::spawn(move || play(&peer))),
            status: None,
        };
        Ok(if vanishes {
            Box::new(Vanished(role))
        } else {
            Box::new(role)
        })
    })
}

fn played(attempt: &Attempt, vanishes: bool, play: Play) -> RoleFactory {
    let role = spawned(attempt, vanishes, play);
    Box::new(move |_| role)
}

fn foreground_of(terminal: &Terminal, spawn_recovery: RoleFactory) -> ForegroundIo {
    ForegroundIo {
        streams: terminal.streams(),
        spawn_recovery,
        process: std::process::id(),
    }
}

/// Runs the foreground against a played recovery on a terminal that has to come back unchanged.
fn against_recovery(attempt: &Attempt, vanishes: bool, play: Play) -> RoleExit {
    let terminal = Terminal::open();
    let before = terminal.settings();
    let io = foreground_of(&terminal, played(attempt, vanishes, play));
    let env = attempt.env(Arc::new(SystemDescriptors));
    let exit = serve_foreground(env, io, Ok(Dismissal::default()));
    assert_eq!(terminal.settings(), before);
    exit
}

pub(super) fn failed(detail: &str) -> RoleExit {
    RoleExit {
        diagnostic: Some(detail.to_string()),
        ..RoleExit::silent(1)
    }
}

/// Exit of a role with `cause` that had to leave a private entry in place.
pub(super) fn failed_with_residue(cause: &str, fault: Fault) -> RoleExit {
    RoleExit {
        cleanup: Rollback::Incomplete(fault),
        ..failed(&format!("{cause}; private cleanup incomplete: {fault:?}"))
    }
}

pub(super) const EXPIRED: RoleExit = RoleExit::silent(143);
const OUT_OF_ORDER: &str = "popup role reported out of order";
pub(super) const CANCELLED: &str = "handfest popup cancelled";

/// Runs `play` as recovery and requires a refusal without any proposal.
fn require_refusal(label: &str, play: Play, expected: &RoleExit, state: &str) {
    let attempt = Attempt::ample();
    let exit = against_recovery(&attempt, false, play);
    assert_eq!(exit, *expected, "{label}");
    assert_eq!(attempt.state(), state, "{label}");
    let proposal = attempt.paths.role(Role::Foreground);
    for name in ["result.txt", "confirmed.v1"] {
        assert!(!proposal.join(name).exists(), "{label}: {name}");
    }
}

#[test]
fn tmux_foreground_accepts_only_the_exact_recovery_transcript() {
    let disordered = failed(OUT_OF_ORDER);
    let unread = |detail: &str| failed(&format!("popup control channel failed: {detail}"));
    // What the peer sends in place of, or behind, its binding record. It stays connected.
    for (label, is_bound, bytes, expected) in [
        ("record behind", true, &b"F\0\x01"[..], &disordered),
        ("started record behind", true, b"F", &disordered),
        ("other first record", false, b"F\0\x01", &disordered),
        ("reported expiry", false, b"E\x8f", &EXPIRED),
        ("unknown record", false, b"Q", &unread("unknown record")),
        (
            "invalid record",
            false,
            b"F\0\x02",
            &unread("invalid record"),
        ),
    ] {
        let play = move |peer: &Peer| {
            let binding = peer.state_record();
            peer.send(&[if is_bound { &binding[..] } else { b"" }, bytes].concat());
            peer.await_hangup()
        };
        require_refusal(label, Box::new(play), expected, "Z");
    }
    let other_file = |peer: &Peer| {
        let mut record = peer.state_record();
        record[16] ^= 1;
        peer.send(&record);
        peer.await_hangup()
    };
    require_refusal("other file", Box::new(other_file), &disordered, "Z");
    let lost_claim = |peer: &Peer| {
        peer.set_state(b"X");
        peer.send(&peer.state_record());
        peer.await_hangup()
    };
    let lost = failed("popup job lost its claim");
    require_refusal("lost claim", Box::new(lost_claim), &lost, "X");
    let other_challenge = |peer: &Peer| {
        peer.receive(24);
        peer.send(&peer.state_record());
        peer.receive(17);
        peer.send(&[b'R'; 17]);
        peer.await_hangup()
    };
    require_refusal("challenge", Box::new(other_challenge), &disordered, "B");
    let unknown_state = |peer: &Peer| {
        peer.reach_ready();
        peer.set_state(b"?");
        peer.send(b"E\x01");
        1
    };
    let role_failed = failed("popup role failed");
    require_refusal("state", Box::new(unknown_state), &role_failed, "?");

    // What follows a cooperative denial that is ready to be completed.
    let unsuccessful = failed("popup role exited without success");
    for (label, bytes, status, expected) in [
        ("second ready record", &[b'R'; 17][..], 0, &disordered),
        ("record behind", b"F\0\x01T\x01", 0, &disordered),
        ("started record behind", b"F\0\x01T", 0, &disordered),
        ("expired exit", b"F\0\x01", 143, &EXPIRED),
        ("failed exit", b"F\0\x01", 1, &unsuccessful),
    ] {
        let play = move |peer: &Peer| {
            peer.deny();
            peer.send(bytes);
            status
        };
        require_refusal(label, Box::new(play), expected, "Z");
    }
    // The same peer without a deviation finishes the job. A record may arrive in two parts.
    let attempt = Attempt::ample();
    let honest = Box::new(|peer: &Peer| {
        peer.deny();
        peer.send(b"F");
        std::thread::sleep(Duration::from_millis(20));
        peer.send(b"\0\x01");
        0
    });
    assert_eq!(against_recovery(&attempt, false, honest), SUCCESS);
    assert_eq!(attempt.proposal().1, "denied\n");
    assert_eq!(attempt.state(), "F");
}

#[test]
fn tmux_foreground_checks_the_worker_evidence_itself() {
    let invalid = failed("popup worker files are invalid");
    let approved = b"approved\n".as_slice();
    for (label, decision, role, completion) in [
        ("approval with a tail", approved, "worker", &b"T\x01"[..]),
        (
            "evidence of another role",
            approved,
            "supervisor",
            b"F\0\x01",
        ),
        ("denial with evidence", b"denied\n", "worker", b"F\0\x01"),
    ] {
        let play = move |peer: &Peer| {
            peer.reach_ready();
            let evidence = peer.worker_confirmation().replace("worker", role);
            peer.leave_worker_files(decision, Some(&evidence));
            peer.set_state(b"K");
            peer.send(completion);
            0
        };
        require_refusal(label, Box::new(play), &invalid, "Z");
    }
    let foreign_entry = |peer: &Peer| {
        peer.deny();
        fs::create_dir(peer.paths.role(Role::Worker).join("foreign")).unwrap();
        peer.send(b"F\0\x01");
        0
    };
    let incomplete = failed_with_residue("popup role cleanup failed", Fault::Foreign);
    require_refusal("foreign", Box::new(foreign_entry), &incomplete, "Z");
    // The own readback of the foreground is good. It cannot give back what recovery withheld.
    let attempt = Attempt::ample();
    let lost = Box::new(|peer: &Peer| {
        peer.reach_ready();
        peer.leave_worker_files(b"denied\n", None);
        peer.send(b"T\x02");
        0
    });
    assert_eq!(against_recovery(&attempt, false, lost), SUCCESS);
    assert_eq!(attempt.proposal().1, "denied\n");
    assert_eq!(attempt.state(), "B");

    // Neither lost nor restored: the readback decides against both tails.
    for (tail, state) in [(b"T\x01", "K"), (b"T\x02", "B")] {
        let (attempt, terminal) = (Attempt::ample(), Terminal::open());
        let adapter = Faulty {
            distorts_at: Some(3),
            ..Faulty::new(&Arc::new(AtomicBool::new(false)), Errno::IO)
        };
        let play = Box::new(move |peer: &Peer| {
            peer.reach_ready();
            peer.leave_worker_files(b"denied\n", None);
            peer.set_state(state.as_bytes());
            peer.send(tail);
            0
        });
        let io = foreground_of(&terminal, played(&attempt, false, play));
        let env = attempt.env(Arc::new(adapter));
        let exit = serve_foreground(env, io, Ok(Dismissal::default()));
        assert_eq!(exit, failed("popup restoration is unverified"));
        assert_eq!(attempt.state(), state, "no release without the readback");
        attempt.require_no_proposal();
    }
}

#[test]
fn tmux_foreground_keeps_its_claim_without_a_final_recovery_status() {
    // The status of recovery is unknown, so its complete record is no completion.
    let attempt = Attempt::ample();
    let play = Box::new(|peer: &Peer| {
        peer.reach_ready();
        peer.leave_worker_files(b"denied\n", None);
        peer.send(b"F\0\x01");
        0
    });
    let exit = against_recovery(&attempt, true, play);
    assert_eq!(exit, failed("popup recovery status is missing"));
    assert_eq!(attempt.state(), "B");
    attempt.require_no_proposal();

    // Recovery is gone and a worker still holds the release lock. The streams wait for it.
    let attempt = Attempt::ample();
    let lock = attempt.paths.role(Role::Foreground).join("worker.lock");
    let released = Arc::new(AtomicBool::new(false));
    let releasing = Arc::clone(&released);
    let play = Box::new(move |peer: &Peer| {
        peer.reach_ready();
        let held = File::open(&lock).unwrap();
        flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            releasing.store(true, Ordering::SeqCst);
            drop(held);
        });
        1
    });
    let exit = against_recovery(&attempt, false, play);
    assert!(
        released.load(Ordering::SeqCst),
        "returned before the release"
    );
    assert_eq!(exit, failed("popup role ended early"));
    assert_eq!(attempt.state(), "B");

    // A role that was never created activated nothing.
    let (attempt, terminal) = (Attempt::ample(), Terminal::open());
    let refuse: RoleFactory = Box::new(|_| Box::new(|_| Err(io::Error::other("no process"))));
    let io = foreground_of(&terminal, refuse);
    let env = attempt.env(Arc::new(SystemDescriptors));
    let exit = serve_foreground(env, io, Ok(Dismissal::default()));
    assert_eq!(exit, failed("popup role ended early"));
    assert_eq!(attempt.state(), "Z");
    attempt.require_no_proposal();
}

/// Exclusive lock on `path` that ends with the returned description.
fn contended(path: &Path) -> File {
    let held = File::open(path).unwrap();
    flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();
    held
}

/// Ends the exclusion of `held` after a while.
fn release_later(held: File) -> JoinHandle<()> {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        drop(held);
    })
}

#[test]
fn tmux_foreground_waits_out_contention_of_its_records() {
    for name in ["server.state", "foreground.lock"] {
        let mut family = Family::new(Attempt::ample());
        let held = contended(&family.attempt.ownership().join(name));
        let (held, attempts) = (Mutex::new(Some(held)), AtomicUsize::new(0));
        // The owner of the records samples behind each attempt. Three of them find the lock held.
        family.attempt.clock = Clock::default().watched(move |thread| {
            if thread == "handfest-job-records" && attempts.fetch_add(1, Ordering::SeqCst) == 2 {
                drop(held.lock().unwrap().take());
            }
        });
        let typing = family.terminal.answer(b"no\r");
        assert_eq!(family.run(faultless()), SUCCESS, "{name}");
        typing.join().unwrap();
        assert_eq!(family.attempt.state(), "F", "{name}");
    }
    // The same holds while the job checks its own claim.
    let attempt = Attempt::ample();
    let play = Box::new(|peer: &Peer| {
        let releasing = release_later(contended(&peer.record("server.state")));
        peer.reach_ready();
        releasing.join().unwrap();
        peer.leave_worker_files(b"denied\n", None);
        peer.set_state(b"K");
        peer.send(b"F\0\x01");
        0
    });
    assert_eq!(against_recovery(&attempt, false, play), SUCCESS);
    assert_eq!(attempt.state(), "F");
}

/// Runs at the moment at which a role is about to be created.
pub(super) type RefusedLaunch = Box<dyn FnOnce() + Send>;

impl Attempt {
    /// Runs a foreground that must neither start a role nor touch a stream.
    pub(super) fn refuse_claim(&self, process: u32) -> RoleExit {
        let io = ForegroundIo {
            streams: Box::new(|| panic!("streams stay untouched")),
            spawn_recovery: Box::new(|_| panic!("no role starts")),
            process,
        };
        let env = self.env(Arc::new(SystemDescriptors));
        let exit = serve_foreground(env, io, Ok(Dismissal::default()));
        self.require_no_proposal();
        exit
    }

    /// Runs an activated recovery between `lower` and `lift`. No worker may be created. Returns
    /// the status and the recorded state.
    pub(super) fn recover_without_worker(
        lower: RefusedLaunch,
        lift: impl FnOnce(),
    ) -> (u8, String) {
        let (attempt, terminal) = (claimed(), Terminal::open());
        let before = terminal.settings();
        let (env, streams) = (attempt.env(Arc::new(SystemDescriptors)), terminal.streams());
        let child = Child::start(&attempt, move |channel| {
            let io = RecoveryIo {
                channel,
                streams,
                spawn_worker: Box::new(move |_| {
                    lower();
                    Box::new(|_| panic!("no worker without a channel"))
                }),
                draw: fresh_token,
            };
            serve_recovery(env, io, &Dismissal::default())
        });
        child.activate(&attempt, b"");
        let (records, status) = child.finish();
        lift();
        assert_eq!(records, [Record::Failed(1)]);
        assert_eq!(terminal.settings(), before);
        (status, attempt.state())
    }
}

#[test]
fn tmux_foreground_registers_once_with_a_usable_identity() {
    // The refusal cannot register a second time, so it leaves the admission to the caller.
    let attempt = Attempt::ample();
    fs::write(attempt.ownership().join("foreground.lock"), b"x").unwrap();
    let earlier = failed("popup job registration found an earlier record");
    assert_eq!(attempt.refuse_claim(std::process::id()), earlier);
    assert_eq!(
        (attempt.state(), attempt.registered()),
        ("N".into(), b"x".into())
    );

    // The text of the standard library differs between toolchains.
    let beyond = i32::try_from(u32::MAX).unwrap_err().to_string();
    for (process, detail) in [
        (0, "has no usable process identity"),
        (1, "has no usable process identity"),
        (u32::MAX, beyond.as_str()),
    ] {
        let attempt = Attempt::ample();
        let detail = format!("popup job registration {detail}");
        assert_eq!(attempt.refuse_claim(process), failed(&detail), "{process}");
        assert_eq!(
            (attempt.state(), attempt.registered()),
            ("N".into(), vec![])
        );
    }

    // Somebody ignores the lock and changes the record between its check and its transition.
    let started = Instant::now();
    let unrecorded = failed("popup job registration could not be recorded");
    loop {
        assert!(started.elapsed() < PATIENCE, "never changed in between");
        let attempt = Attempt::ample();
        let state = attempt.ownership().join("server.state");
        let state = File::options().write(true).open(state).unwrap();
        let ended = Arc::new(AtomicBool::new(false));
        let ending = Arc::clone(&ended);
        let changing = std::thread::spawn(move || {
            while !ending.load(Ordering::SeqCst) {
                state.write_all_at(b"F", 0).unwrap();
                state.write_all_at(b"N", 0).unwrap();
            }
        });
        let family = Family::new(attempt);
        let io = foreground_of(
            &family.terminal,
            played(&family.attempt, false, Box::new(|_| 1)),
        );
        let env = family.attempt.env(Arc::new(SystemDescriptors));
        let exit = serve_foreground(env, io, Ok(Dismissal::default()));
        ended.store(true, Ordering::SeqCst);
        changing.join().unwrap();
        assert_eq!(exit.status, 1);
        if exit == unrecorded {
            break;
        }
    }
}

#[test]
fn tmux_foreground_ends_its_claim_when_its_entries_cannot_be_created() {
    let (attempt, terminal) = (Attempt::ample(), Terminal::open());
    let occupied = attempt.paths.role(Role::Recovery);
    private_directory(&occupied);
    let io = foreground_of(&terminal, Box::new(|_| panic!("no role starts")));
    let env = attempt.env(Arc::new(SystemDescriptors));
    let exit = serve_foreground(env, io, Ok(Dismissal::default()));
    assert_eq!(exit.status, 1);
    assert_eq!(attempt.state(), "Z", "nothing used the streams");
    assert!(occupied.exists(), "a foreign entry stays");
}

/// What a hook on a sampling thread can change.
pub(super) struct Watched {
    pub(super) clock: Clock,
    pub(super) limit: Tick,
    pub(super) paths: AttemptPaths,
    lease: File,
    cancelled: Arc<AtomicBool>,
}

pub(super) type Raise = fn(&Watched);

pub(super) const EXPIRE: Raise = |watched| watched.clock.advance_to(watched.limit.ns());
pub(super) const DISMISS: Raise = |watched| watched.cancelled.store(true, Ordering::SeqCst);
const END_LEASE: Raise = |watched| flock(&watched.lease, FlockOperation::Unlock).unwrap();
const PANIC: Raise = |_| panic!("fixture panic");

/// Family that raises `event` once, at the first sample of `thread` at which `is_due` holds.
pub(super) fn watched_family(
    thread: &'static str,
    is_due: impl Fn(&AttemptPaths) -> bool + Send + Sync + 'static,
    event: Raise,
) -> Family {
    let clock = Clock::controlled(1_000, false);
    let limit = Tick::from_ns(2_000_000_000);
    let mut family = Family::new(Attempt::new(clock.clone(), limit));
    let watched = Watched {
        clock: clock.clone(),
        limit,
        paths: family.attempt.paths.clone(),
        lease: family.attempt.lease.try_clone().unwrap(),
        cancelled: Arc::clone(&family.dismissal.cancelled),
    };
    let was_raised = AtomicBool::new(false);
    let was_late = Arc::clone(&family.was_installed_late);
    family.attempt.clock = clock.watched(move |name| {
        let is_worker = name == "handfest-worker-files";
        let role = [Role::Foreground, Role::Worker][usize::from(is_worker)];
        let installed = watched.paths.role(role).join("result.txt");
        let is_late = name.ends_with("-files") && was_raised.load(Ordering::SeqCst);
        was_late.fetch_or(is_late && installed.exists(), Ordering::SeqCst);
        let is_raised = name == thread
            && !was_raised.load(Ordering::SeqCst)
            && is_due(&watched.paths)
            && !was_raised.swap(true, Ordering::SeqCst);
        if is_raised {
            event(&watched);
        }
    });
    family
}

pub(super) type Due = fn(&AttemptPaths) -> bool;

/// Types `answer` at the question of a family on a controlled clock and lets the time pass that a
/// reply needs. Half of the budget stays.
pub(super) fn answer_in_time(family: &Family, answer: &'static [u8]) -> JoinHandle<()> {
    let clock = family.attempt.clock.clone();
    family.terminal.at_question(move |master| {
        assert_eq!(rustix::io::write(master, answer), Ok(answer.len()));
        for step in 1..=100 {
            std::thread::sleep(Duration::from_millis(1));
            clock.advance_to((1_000 + step * 5) * 1_000_000);
        }
    })
}

pub(super) const WORKER_STAGED: Due = |paths| {
    let worker = paths.role(Role::Worker);
    worker.join(".stage-result.txt").exists()
};

#[test]
fn tmux_managed_authority_is_checked_at_each_installation() {
    // Each event comes between the staging and the installation of a file or before the record.
    let proposing: Due = |paths| {
        let proposal = paths.role(Role::Foreground);
        proposal.join(".stage-result.txt").exists()
    };
    let finishing: Due = |paths| {
        let record = paths.root().with_file_name(paths.ownership_name());
        let is_cleaned = fs::read(record.join("server.state")).is_ok_and(|state| state == b"K");
        is_cleaned && paths.role(Role::Foreground).join("result.txt").exists()
    };
    let (files, records) = ("handfest-job-files", "handfest-job-records");
    let worker = "handfest-worker-files";
    for (thread, is_due, event, expected) in [
        (files, proposing, EXPIRE, EXPIRED),
        (files, proposing, DISMISS, failed(CANCELLED)),
        (files, proposing, END_LEASE, failed(CANCELLED)),
        (records, finishing, EXPIRE, EXPIRED),
        (worker, WORKER_STAGED, EXPIRE, EXPIRED),
    ] {
        for answer in [&b"yes\r"[..], b"no\r"] {
            let family = watched_family(thread, is_due, event);
            let before = family.terminal.settings();
            let typing = answer_in_time(&family, answer);
            assert_eq!(family.run(faultless()), expected, "{thread} {answer:?}");
            typing.join().unwrap();
            family.attempt.require_no_proposal();
            assert_eq!(family.attempt.state(), "Z", "{thread} {answer:?}");
            assert_eq!(family.terminal.settings(), before);
        }
    }
    // A signal behind the last check cannot undo the record. The exit still withholds success.
    let family = watched_family(records, finishing, DISMISS);
    let typing = answer_in_time(&family, b"yes\r");
    assert_eq!(family.run(faultless()), failed(CANCELLED));
    typing.join().unwrap();
    assert_eq!(family.attempt.state(), "F");
}

#[test]
fn tmux_managed_worker_publishes_only_below_live_authority() {
    // The end of the lease reaches every role, so recovery may end the worker before its report.
    let family = watched_family("handfest-worker-files", WORKER_STAGED, END_LEASE);
    let typing = answer_in_time(&family, b"yes\r");
    assert_eq!(family.run(faultless()).status, 1);
    typing.join().unwrap();
    family.attempt.require_no_proposal();
    assert_eq!(family.attempt.state(), "Z");

    // An existing entry is never replaced, whichever of the two files it blocks.
    for name in ["result.txt", "confirmed.v1"] {
        let family = Family::new(Attempt::ample());
        let occupied = family.attempt.paths.role(Role::Worker).join(name);
        let typing = family.terminal.at_question(move |master| {
            write_private(&occupied, b"foreign");
            assert_eq!(rustix::io::write(master, b"yes\r"), Ok(4));
        });
        assert_eq!(
            family.run(faultless()),
            failed("popup role failed"),
            "{name}"
        );
        typing.join().unwrap();
        family.attempt.require_no_proposal();
        assert_eq!(family.attempt.state(), "Z");
        assert_eq!(Family::completion(&family.worker), Some(Record::Failed(1)));
    }

    // A worker directory that was moved away is no destination any more.
    let family = watched_family("handfest-worker-files", WORKER_STAGED, |watched| {
        let worker = watched.paths.role(Role::Worker);
        fs::rename(&worker, worker.with_file_name("moved")).unwrap();
    });
    let typing = answer_in_time(&family, b"yes\r");
    assert_eq!(family.run(faultless()), failed("popup role failed"));
    typing.join().unwrap();
    assert_eq!(Family::completion(&family.worker), Some(Record::Failed(1)));
    let moved = family.attempt.paths.role(Role::Foreground).join("moved");
    assert!(!moved.join("result.txt").exists());
}

#[test]
fn tmux_managed_roles_fail_closed_when_an_owner_is_lost() {
    // Without its records the job can neither claim nor refuse.
    let family = watched_family("handfest-job-records", |_| true, PANIC);
    let exit = family.run(faultless());
    assert_eq!(exit, failed("popup job record owner ended"));
    assert_eq!(family.attempt.state(), "B", "the claim itself was recorded");
    family.attempt.require_no_proposal();

    // The stream thread of the worker is gone after its restoration, before it could report it.
    let terminal = Arc::new(Mutex::new(None::<OwnedFd>));
    let (observed, was_changed) = (Arc::clone(&terminal), AtomicBool::new(false));
    let restored = move |_: &AttemptPaths| {
        let slave = observed.lock().unwrap();
        let flags = slave.as_ref().map(|slave| fcntl_getfl(slave).unwrap());
        let is_changed = flags.is_some_and(|flags| flags.contains(OFlags::NONBLOCK));
        was_changed.fetch_or(is_changed, Ordering::SeqCst) && !is_changed
    };
    let family = watched_family("handfest-worker-streams", restored, PANIC);
    *terminal.lock().unwrap() = Some(family.terminal.slave.try_clone().unwrap());
    let typing = answer_in_time(&family, b"yes\r");
    assert_eq!(family.run(faultless()), failed("popup role failed"));
    typing.join().unwrap();
    family.attempt.require_no_proposal();
    assert_eq!(family.attempt.state(), "Z", "recovery restored on its own");

    // A lost lease observer is a revocation.
    let asked = Arc::new(AtomicBool::new(false));
    let is_asked = Arc::clone(&asked);
    let family = watched_family(
        "handfest-lease",
        move |_| is_asked.load(Ordering::SeqCst),
        PANIC,
    );
    let losing = family
        .terminal
        .at_question(move |_| asked.store(true, Ordering::SeqCst));
    assert_eq!(family.run(faultless()).status, 1);
    losing.join().unwrap();
    family.attempt.require_no_proposal();
    assert_eq!(family.attempt.state(), "Z");
}

#[test]
fn tmux_foreground_leaves_the_streams_when_their_lock_owner_is_lost() {
    // Recovery ended without a record and nothing can prove that its worker stopped.
    let family = watched_family("handfest-job-files", |_| true, PANIC);
    let play = Box::new(|peer: &Peer| {
        peer.reach_ready();
        1
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let adapter = Faulty {
        counts_in: Some(Arc::clone(&calls)),
        ..Faulty::new(&Arc::new(AtomicBool::new(false)), Errno::IO)
    };
    let io = foreground_of(&family.terminal, played(&family.attempt, false, play));
    let env = family.attempt.env(Arc::new(adapter));
    let exit = serve_foreground(env, io, Ok(Dismissal::default()));
    // Nothing shows either whether the private entries are gone.
    let unknown = failed_with_residue("popup role ended early", Fault::Fatal);
    assert_eq!(exit, unknown);
    assert_eq!(family.attempt.state(), "B");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "only the capture");
}

/// Child role of a test on its own thread with the parent end of its channel.
pub(super) struct Child {
    pub(super) parent: Peer,
    pub(super) running: JoinHandle<u8>,
}

impl Child {
    /// Starts `serve` with the child end of a fresh channel.
    pub(super) fn start(
        attempt: &Attempt,
        serve: impl FnOnce(Channel) -> u8 + Send + 'static,
    ) -> Self {
        let (near, far) = connected_pair().unwrap();
        fcntl_setfl(&far, fcntl_getfl(&far).unwrap() | OFlags::NONBLOCK).unwrap();
        Self {
            parent: Peer {
                channel: near,
                paths: attempt.paths.clone(),
            },
            running: std::thread::spawn(move || serve(Channel::new(far))),
        }
    }

    /// Worker that must not touch any stream.
    fn worker(attempt: &Attempt) -> Self {
        let env = attempt.env(Arc::new(SystemDescriptors));
        Self::start(attempt, move |channel| {
            let io = WorkerIo {
                channel,
                streams: Box::new(|| panic!("streams stay untouched")),
                slot: Box::leak(Box::new(StreamSlot::new())),
            };
            serve_worker(env, io)
        })
    }

    /// Recovery on `terminal` whose worker is played by `play`.
    fn recovery(attempt: &Attempt, terminal: &Terminal, vanishes: bool, play: Play) -> Self {
        let env = attempt.env(Arc::new(SystemDescriptors));
        let (streams, worker) = (terminal.streams(), spawned(attempt, vanishes, play));
        Self::start(attempt, move |channel| {
            let io = RecoveryIo {
                channel,
                streams,
                spawn_worker: Box::new(move |_| worker),
                draw: fresh_token,
            };
            serve_recovery(env, io, &Dismissal::default())
        })
    }

    /// Activates a recovery with the challenge `A`. `more` follows at once.
    pub(super) fn activate(&self, attempt: &Attempt, more: &[u8]) {
        let lock = attempt.paths.root().join("control");
        self.parent.send(&prelude(attempt.limit.ns(), &lock));
        self.parent.receive(17);
        self.parent.send(&[&[b'A'; 17][..], more].concat());
    }

    /// Closes the parent end for writing like a parent that gave up, then finishes.
    pub(super) fn settle(self) -> (Vec<Record>, u8) {
        rustix::net::shutdown(&self.parent.channel, rustix::net::Shutdown::Write).unwrap();
        self.finish()
    }

    /// Everything that the role reported and its exit status.
    pub(super) fn finish(self) -> (Vec<Record>, u8) {
        let status = self.running.join().unwrap();
        let (mut bytes, mut chunk) = (Vec::new(), [0; 64]);
        while let Ok(count @ 1..) = rustix::io::read(&self.parent.channel, &mut chunk) {
            bytes.extend_from_slice(&chunk[..count]);
        }
        let records = RecordReader::default().accept(&bytes).unwrap();
        (records, status)
    }
}

/// Prelude with the attempt deadline and the lock at `path`.
pub(super) fn prelude(limit: u64, path: &Path) -> Vec<u8> {
    let mut prelude = limit.to_be_bytes().to_vec();
    prelude.extend(&identified(b'L', path)[1..]);
    prelude
}

#[test]
fn tmux_managed_worker_requires_its_exact_start() {
    let failed = |child: Child, label: &str| {
        let (records, status) = child.finish();
        assert_eq!(status, 1, "{label}");
        assert_eq!(records.last(), Some(&Record::Failed(1)), "{label}");
    };
    let locked = || {
        let attempt = Attempt::ample();
        let lock = attempt.paths.role(Role::Foreground).join("worker.lock");
        write_private(&lock, b"");
        (attempt, lock)
    };
    let (attempt, lock) = locked();
    for (label, limit) in [("missing", 0), ("later", attempt.limit.ns() + 1)] {
        let child = Child::worker(&attempt);
        child.parent.send(&prelude(limit, &lock));
        failed(child, label);
    }
    // The parent is gone before it sent anything.
    let child = Child::worker(&attempt);
    let Child { parent, running } = child;
    drop(parent);
    assert_eq!(running.join().unwrap(), 1);

    let deadline = attempt.limit.ns();
    let child = Child::worker(&attempt);
    let other = attempt.paths.root().join("control");
    child.parent.send(&prelude(deadline, &other));
    failed(child, "identity of another file");
    let held = File::open(&lock).unwrap();
    flock(&held, FlockOperation::NonBlockingLockExclusive).unwrap();
    let child = Child::worker(&attempt);
    child.parent.send(&prelude(deadline, &lock));
    failed(child, "lock in use");
    drop(held);

    // Authority ended between the binding of the worker and its activation.
    let child = Child::worker(&attempt);
    child.parent.send(&prelude(deadline, &lock));
    assert_eq!(child.parent.receive(17), identified(b'L', &lock));
    flock(&attempt.lease, FlockOperation::Unlock).unwrap();
    child.parent.send(&[b'A'; 17]);
    failed(child, "revoked lease");

    let (attempt, lock) = locked();
    let child = Child::worker(&attempt);
    child.parent.send(&prelude(attempt.limit.ns(), &lock));
    child.parent.receive(17);
    child.parent.send(&[b'B'; 17]);
    failed(child, "invalid activation");
}

/// Runs an activated recovery with a played worker. `more` follows the activation at once.
fn activated_recovery(
    attempt: &Attempt,
    vanishes: bool,
    more: &[u8],
    play: Play,
) -> (Vec<Record>, u8) {
    let terminal = Terminal::open();
    let before = terminal.settings();
    let child = Child::recovery(attempt, &terminal, vanishes, play);
    child.activate(attempt, more);
    let finished = child.finish();
    assert_eq!(terminal.settings(), before);
    finished
}

pub(super) fn claimed() -> Attempt {
    let attempt = Attempt::ample();
    attempt.claim();
    attempt
}

#[test]
fn tmux_recovery_reports_only_the_cleanup_it_can_prove() {
    let ready = Record::Ready([b'A'; 16]);
    let lost = Record::Tail(TailProof::TerminalLost);
    // The other state is what the played worker leaves in the record.
    for (label, completion, other, reported, state) in [
        ("clean", &b"F\0\x01"[..], None, Record::Finished, "K"),
        ("tail without a terminal", b"T\x02", None, lost, "B"),
        ("foreign", b"F\0\x01", Some("Z"), Record::Failed(1), "Z"),
    ] {
        let attempt = claimed();
        let play = move |peer: &Peer| {
            let prelude = peer.receive(24);
            peer.send(&[b"L", &prelude[8..]].concat());
            let activation = peer.receive(17);
            peer.send(&[b"R", &activation[1..]].concat());
            peer.send(completion);
            if let Some(other) = other {
                peer.set_state(other.as_bytes());
            }
            // Contention only delays the final record.
            drop(release_later(contended(&peer.record("server.state"))));
            0
        };
        let finished = activated_recovery(&attempt, false, b"", Box::new(play));
        let status = u8::from(reported == Record::Failed(1));
        assert_eq!(finished, (vec![ready, reported], status), "{label}");
        assert_eq!(attempt.state(), state, "{label}");
    }
    let other_lock = |peer: &Peer| {
        peer.receive(24);
        peer.send(&[b'L'; 17]);
        peer.await_hangup()
    };
    for (vanishes, play, state) in [
        (true, Box::new(|_: &Peer| 1_u8) as Play, "B"),
        (false, Box::new(other_lock), "K"),
    ] {
        let attempt = claimed();
        let finished = activated_recovery(&attempt, vanishes, b"", play);
        assert_eq!(finished, (vec![Record::Failed(1)], 1));
        assert_eq!(attempt.state(), state, "unknown status: {vanishes}");
    }
    // A byte behind the activation revokes before any stream or worker is used.
    let attempt = claimed();
    let unused = Box::new(|_: &Peer| panic!("no worker starts"));
    let finished = activated_recovery(&attempt, false, b"A", unused);
    assert_eq!(finished, (vec![Record::Failed(1)], 1));
    assert_eq!(attempt.state(), "K", "nothing used the streams");
}

#[test]
fn tmux_recovery_opens_only_a_claimed_job() {
    for (state, is_contended) in [("N", false), ("X", false), ("B", true)] {
        let (attempt, terminal) = (Attempt::ample(), Terminal::open());
        let record = attempt.ownership().join("server.state");
        fs::write(&record, state).unwrap();
        let releasing = is_contended.then(|| release_later(contended(&record)));
        let play = Box::new(|_: &Peer| panic!("no worker starts"));
        let child = Child::recovery(&attempt, &terminal, false, play);
        let lock = attempt.paths.root().join("control");
        child.parent.send(&prelude(attempt.limit.ns(), &lock));
        if let Some(releasing) = releasing {
            assert_eq!(child.parent.receive(17), child.parent.state_record());
            releasing.join().unwrap();
            shutdown(&child.parent.channel, Shutdown::Write).unwrap();
        }
        assert_eq!(child.finish(), (vec![Record::Failed(1)], 1), "{state}");
        assert_eq!(attempt.state(), state);
    }
}
