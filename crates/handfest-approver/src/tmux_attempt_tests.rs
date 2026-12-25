//! Retained owners, revocation, rollback, retirement, state transitions and capacity.

use std::cell::Cell;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{symlink, FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nix::sys::signal::{SigSet, Signal};
use rustix::fs::{flock, FlockOperation};
use rustix::io::Errno;
use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};

use super::tests::{
    finished_process, free_slots, isolated_in, make_fifo, private_directory, private_tempdir,
    registration, unlock, Job, Paced,
};
use super::tmux_attempt::{
    create_parent, denied, is_trusted_base, pause_after, timed_out, unread_result, Attempt,
    Disposal, Outer, Proposal,
};
use super::tmux_control::{Cutoff, CLEANUP_GRACE};
use super::tmux_deadline::{Clock, Pending, Tick};
use super::tmux_launch::{Disposition, DispositionSource};
use super::tmux_lifetime::{
    BindingEvidence, KernelBinding, RecordAccess, ServerState, StateLock, TransitionFault,
    STATE_FILE,
};
use super::tmux_namespace::{Directory, Fault, ReadFault};
use super::tmux_reservation::{Ownership, ServerPool};
use super::tmux_retirement::{
    is_absence, probe_release, Dispatch, LocalProcesses, ProcessView, Release, ReleaseProof,
    SubmissionFacts,
};
use super::tmux_stage::{Draft, Ledger, Publication, Refusal, Rollback};
use super::tmux_stream_identity::FileId;
use super::tmux_stream_owner::{DirectReport, Settled};
use crate::prompt::PromptError;

fn new_pool() -> &'static ServerPool {
    Box::leak(Box::new(ServerPool::new()))
}

/// One prepared attempt on its own storage and pool.
struct Trial {
    base: tempfile::TempDir,
    clock: Clock,
    pool: &'static ServerPool,
    attempt: Attempt,
    display: PathBuf,
}

/// Prepares an attempt with ten seconds left.
fn trial(initial: ServerState) -> Trial {
    trial_on(Paced::standing(), Duration::from_secs(10), initial)
}

fn trial_within(budget: Duration, initial: ServerState) -> Trial {
    trial_on(Clock::default(), budget, initial)
}

fn trial_on(clock: Clock, budget: Duration, initial: ServerState) -> Trial {
    let base = private_tempdir();
    let pool = new_pool();
    let attempt = Attempt::begin(&clock, clock.now().plus(budget).unwrap()).unwrap();
    let paths = attempt.prepare(base.path().to_path_buf(), "view\n".to_string(), initial);
    let (display, _) = paths.unwrap().unwrap();
    attempt.reserve(pool).unwrap();
    Trial {
        base,
        clock,
        pool,
        attempt,
        display,
    }
}

impl Trial {
    fn root(&self) -> PathBuf {
        self.display.ancestors().nth(2).unwrap().to_path_buf()
    }

    fn outer(&self) -> PathBuf {
        self.root().join("result.txt")
    }
}

fn eventually(what: &str, condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "{what} never happened");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Record whose operations fail in one chosen way.
#[derive(Default)]
struct FaultyRecord {
    contents: Mutex<Vec<u8>>,
    write: Option<fn() -> io::Result<usize>>,
    reread: Option<u8>,
    reads: Cell<usize>,
}

impl RecordAccess for FaultyRecord {
    fn read_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reads.set(self.reads.get() + 1);
        let mut contents = self.contents.lock().unwrap().clone();
        if let (Some(differing), 2) = (self.reread, self.reads.get()) {
            contents = vec![differing];
        }
        buffer[..contents.len()].copy_from_slice(&contents);
        Ok(contents.len())
    }

    fn write_record(&self, bytes: &[u8]) -> io::Result<usize> {
        if let Some(write) = self.write {
            return write();
        }
        *self.contents.lock().unwrap() = bytes.to_vec();
        Ok(bytes.len())
    }
}

#[test]
fn tmux_state_transition_requires_expected_record() {
    let directory = private_tempdir();
    let path = directory.path().join("server.state");
    let transition = |initial: &[u8]| {
        fs::write(&path, initial).unwrap();
        let file = File::options().read(true).write(true).open(&path).unwrap();
        let lock = StateLock::try_acquire(&file).unwrap();
        let result = lock.transition(ServerState::Admitted, ServerState::Claimed);
        // Nobody else can hold the shared lock meanwhile.
        assert!(StateLock::try_acquire(&File::open(&path).unwrap()).is_none());
        drop(lock);
        (result, fs::read(&path).unwrap())
    };
    assert_eq!(transition(b"N"), (Ok(()), b"B".to_vec()));
    for refused in [b"X".as_slice(), b"B", b"", b"NN", b"n"] {
        assert_eq!(
            transition(refused),
            (
                Err(TransitionFault::Unexpected(refused.to_vec())),
                refused.to_vec()
            ),
            "{refused:?} must stay unchanged"
        );
    }

    let unverified = |record: FaultyRecord| {
        *record.contents.lock().unwrap() = b"N".to_vec();
        let lock = StateLock {
            record: &record,
            _lock: None,
        };
        lock.transition(ServerState::Admitted, ServerState::Claimed)
    };
    assert_eq!(unverified(FaultyRecord::default()), Ok(()));
    let write_error = FaultyRecord {
        write: Some(|| Err(io::Error::other("fixture"))),
        ..FaultyRecord::default()
    };
    assert_eq!(unverified(write_error), Err(TransitionFault::Unverified));
    let short_write = FaultyRecord {
        write: Some(|| Ok(0)),
        ..FaultyRecord::default()
    };
    assert_eq!(unverified(short_write), Err(TransitionFault::Unverified));
    let differing_reread = FaultyRecord {
        reread: Some(b'N'),
        ..FaultyRecord::default()
    };
    assert_eq!(
        unverified(differing_reread),
        Err(TransitionFault::Unverified)
    );
}

/// Ownership records on their own storage, for release probes without an attempt.
struct Records {
    _base: tempfile::TempDir,
    path: PathBuf,
    ownership: Ownership,
}

fn records(initial: ServerState) -> Records {
    let base = private_tempdir();
    let private = base.path().join("handfest-private-fixture");
    private_directory(&private);
    let (parent, _) = Directory::open(&private).unwrap();
    let parent = Arc::new(parent);
    let paths = super::tmux_deadline::AttemptPaths::decode(&private, "handfest-tmux-v1-9-9-0");
    let paths = paths.unwrap();
    let ownership = Ownership::create(&mut Ledger::default(), &parent, &paths, initial).unwrap();
    Records {
        path: private.join(paths.ownership_name()),
        _base: base,
        ownership,
    }
}

/// Process view with a fixed binding that counts existence queries.
struct FixedView<'a> {
    binding: KernelBinding,
    established: bool,
    queries: Cell<usize>,
    during_query: &'a dyn Fn(),
}

impl ProcessView for FixedView<'_> {
    fn binding(&self, _lifetime: &File) -> Option<BindingEvidence> {
        Some(BindingEvidence {
            binding: self.binding,
            established: self.established,
            _namespace: None,
        })
    }

    fn is_absent(&self, _process: i32) -> bool {
        self.queries.set(self.queries.get() + 1);
        (self.during_query)();
        true
    }
}

const REGISTERED: SubmissionFacts = SubmissionFacts {
    dispatch: Dispatch::Possible,
    client: Disposition::NeverSpawned,
};

#[test]
fn tmux_binding_tag_two_requires_exact_local_evidence() {
    let exact = KernelBinding {
        platform: 2,
        id: FileId {
            device: u64::MAX - 1,
            inode: 1 << 40,
        },
    };
    let changed = |change: fn(&mut KernelBinding)| {
        let mut binding = exact;
        change(&mut binding);
        binding
    };
    let cases = [
        ("match", exact, true, true),
        ("tag", changed(|binding| binding.platform = 1), true, false),
        ("mount", exact, false, false),
        ("device", changed(|b| b.id.device -= 1 << 32), true, false),
        ("inode", changed(|b| b.id.inode += 1 << 32), true, false),
    ];
    for (label, observed, established, releases) in cases {
        let records = records(ServerState::Finished);
        let record = registration(4_242, exact);
        records
            .ownership
            .lifetime()
            .write_all_at(&record, 0)
            .unwrap();
        let pool = new_pool();
        let charge = pool.reserve().unwrap();
        let view = FixedView {
            binding: observed,
            established,
            queries: Cell::new(0),
            during_query: &|| {},
        };
        let release = probe_release(&records.ownership, REGISTERED, &view);
        assert_eq!(view.queries.get(), usize::from(releases), "{label} queries");
        if let Release::Proven(proof) = release {
            assert!(proof.is_finished(), "{label}");
            charge.release(proof);
        } else {
            assert_eq!(release, Release::Pending, "{label}");
        }
        assert_eq!(
            free_slots(pool),
            1 + usize::from(releases),
            "{label} credit"
        );
    }
}

#[test]
fn tmux_state_lock_free_at_process_wait() {
    let records = records(ServerState::Finished);
    let binding = KernelBinding {
        platform: 1,
        id: FileId {
            device: 4,
            inode: 5,
        },
    };
    let record = registration(4_242, binding);
    records
        .ownership
        .lifetime()
        .write_all_at(&record, 0)
        .unwrap();
    let state_path = records.path.join(STATE_FILE);
    let lifetime_path = records.path.join("foreground.lock");
    let view = FixedView {
        binding,
        established: true,
        queries: Cell::new(0),
        during_query: &|| {
            let state = File::open(&state_path).unwrap();
            assert!(
                StateLock::try_acquire(&state).is_some(),
                "the state lock must be free while the process is awaited"
            );
            let lifetime = File::open(&lifetime_path).unwrap();
            assert!(
                flock(&lifetime, FlockOperation::NonBlockingLockExclusive).is_err(),
                "the lifetime exclusion stays"
            );
        },
    };
    let release = probe_release(&records.ownership, REGISTERED, &view);
    assert!(matches!(release, Release::Proven(_)));
    assert_eq!(view.queries.get(), 1);
}

const LOCAL: KernelBinding = KernelBinding {
    platform: 1,
    id: FileId {
        device: 4,
        inode: 5,
    },
};

/// One probe on a host where every registered process is gone.
fn probe_absent(records: &Records, facts: SubmissionFacts) -> Release {
    let view = FixedView {
        binding: LOCAL,
        established: true,
        queries: Cell::new(0),
        during_query: &|| {},
    };
    probe_release(&records.ownership, facts, &view)
}

fn write_lifetime(records: &Records, record: &[u8]) {
    let lifetime = records.ownership.lifetime();
    lifetime.write_all_at(record, 0).unwrap();
}

#[test]
fn tmux_release_evidence_is_pending_until_every_part_is_present() {
    // Malformed registrations, including an ID that would address a process group.
    for record in [
        Vec::new(),
        vec![1; 20],
        vec![1; 22],
        registration(0, LOCAL),
        registration(1, LOCAL),
        registration(-4, LOCAL),
    ] {
        let records = records(ServerState::Finished);
        write_lifetime(&records, &record);
        assert_eq!(
            probe_absent(&records, REGISTERED),
            Release::Malformed,
            "{record:?}"
        );
    }
    // Only F, Z and Y release a registered job. B and K without a process stay charged for good.
    for (state, released) in [
        (ServerState::Finished, true),
        (ServerState::Abandoned, true),
        (ServerState::Refused, true),
        (ServerState::Claimed, false),
        (ServerState::Cleaned, false),
    ] {
        let records = records(state);
        write_lifetime(&records, &registration(4_242, LOCAL));
        let release = probe_absent(&records, REGISTERED);
        assert_eq!(matches!(release, Release::Proven(_)), released, "{state:?}");
        if !released {
            assert_eq!(release, Release::Quarantined, "{state:?}");
        }
    }
    // A held lifetime lock or a contended state lock is no evidence either way.
    let held = records(ServerState::Finished);
    write_lifetime(&held, &registration(4_242, LOCAL));
    let exclusive = |name: &str| {
        let file = File::open(held.path.join(name)).unwrap();
        flock(&file, FlockOperation::NonBlockingLockExclusive).unwrap();
        file
    };
    let lifetime = exclusive("foreground.lock");
    assert_eq!(probe_absent(&held, REGISTERED), Release::Pending);
    unlock(lifetime);
    let state = exclusive(STATE_FILE);
    assert_eq!(probe_absent(&held, REGISTERED), Release::Pending);
    unlock(state);
    assert!(matches!(
        probe_absent(&held, REGISTERED),
        Release::Proven(_)
    ));
}

#[test]
fn tmux_undispatched_release_requires_the_final_client_wait() {
    // Without a dispatch the empty record, the closed admission and the final wait are the proof.
    let facts = |dispatch, client| SubmissionFacts { dispatch, client };
    let undispatched = [
        (facts(Dispatch::Withheld, Disposition::NeverSpawned), true),
        (
            facts(Dispatch::ZeroTransfer, Disposition::NotWaitable),
            true,
        ),
        (facts(Dispatch::ZeroTransfer, Disposition::Pending), false),
        (facts(Dispatch::Possible, Disposition::NeverSpawned), false),
        (facts(Dispatch::HandedOff, Disposition::NeverSpawned), false),
    ];
    for (facts, released) in undispatched {
        let records = records(ServerState::Waiting);
        let release = probe_absent(&records, facts);
        assert_eq!(matches!(release, Release::Proven(_)), released, "{facts:?}");
        let expected = if released {
            ServerState::Closed
        } else {
            ServerState::Waiting
        };
        let state = records.ownership.lock_state().unwrap().state();
        assert_eq!(state, Some(expected), "{facts:?}");
    }
    let registered = records(ServerState::Waiting);
    write_lifetime(&registered, &registration(4_242, LOCAL));
    let withheld = facts(Dispatch::Withheld, Disposition::NeverSpawned);
    assert_eq!(probe_absent(&registered, withheld), Release::Pending);
}

#[test]
fn tmux_only_a_missing_process_is_absent() {
    use nix::errno::Errno;
    assert!(is_absence(Err(Errno::ESRCH)));
    for query in [Ok(()), Err(Errno::EPERM), Err(Errno::EINVAL)] {
        assert!(!is_absence(query), "{query:?}");
    }
    let own = i32::try_from(std::process::id()).unwrap();
    assert!(!LocalProcesses.is_absent(own));
    // An unprivileged query of the first process is refused. It exists all the same.
    assert!(!LocalProcesses.is_absent(1));
    assert!(LocalProcesses.is_absent(finished_process()));
}

/// Client whose final wait the test controls.
struct SlowClient(Mutex<Disposition>);

impl DispositionSource for SlowClient {
    fn disposition(&self) -> Disposition {
        *self.0.lock().unwrap()
    }
}

fn names_in(directory: &Path) -> Vec<String> {
    let entries = fs::read_dir(directory).unwrap();
    entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}

fn is_ownership_alone(names: &[String]) -> bool {
    names.len() == 1 && names[0].ends_with(".ownership")
}

/// Private parent, cutoff and real start of a conclusion.
type Concluding = Arc<OnceLock<(PathBuf, Tick, Instant)>>;

/// Clock that stands still until the publication tree is gone and then shows the cutoff. A tree
/// that stays only ends the wait after ample real time.
fn cutoff_behind_disposal() -> (Clock, Concluding) {
    let (source, concluding) = (Clock::controlled(1_000, false), Concluding::default());
    let (moved, conclusion) = (source.clone(), Arc::clone(&concluding));
    let caller = std::thread::current().id();
    let clock = source.watched(move |_| {
        if std::thread::current().id() != caller {
            return;
        }
        if let Some((private, cutoff, started)) = conclusion.get() {
            let is_disposed = private.exists() && is_ownership_alone(&names_in(private));
            if is_disposed || started.elapsed() > Duration::from_secs(10) {
                moved.advance_to(cutoff.ns());
            }
        }
    });
    (clock, concluding)
}

#[test]
fn tmux_handed_off_attempt_stays_charged() {
    // A returned error and a timeout of an injected runner both leave a possible job behind.
    for label in ["runner_error", "timeout"] {
        let test = "tmux::attempt_tests::tmux_handed_off_attempt_stays_charged";
        isolated_in(test, label, |_| {
            let outcome = super::outcome_tests::two_charges_then_exhaustion(label == "timeout");
            assert_eq!(
                outcome,
                Err(PromptError::Io(
                    "tmux server reservation capacity exhausted: two popups are open or could not be \
                    confirmed closed; if none is open, restart this process".to_string()
                ))
            );
        });
    }

    // failed_wait: the client is not reaped at the cutoff. The attempt is finalized and its
    // publication tree disposed anyway, and only the charge waits for the child.
    let (clock, concluding) = cutoff_behind_disposal();
    let trial = trial_on(clock, Duration::from_secs(10), ServerState::Waiting);
    let client = Arc::new(SlowClient(Mutex::new(Disposition::Pending)));
    trial
        .attempt
        .record_client(Arc::clone(&client) as Arc<dyn DispositionSource>);
    trial.attempt.record_dispatch(Dispatch::ZeroTransfer);
    let cutoff = trial.attempt.revoke(denied("fixture"));
    let private = trial.display.ancestors().nth(3).unwrap().to_path_buf();
    let conclusion = (private.clone(), cutoff.cleanup, Instant::now());
    concluding.set(conclusion).unwrap();
    assert_eq!(trial.attempt.conclude(), denied("fixture"), "failed_wait");
    assert!(!trial.clock.now().is_before(cutoff.cleanup), "waited to C");
    let left = names_in(&private);
    assert!(
        is_ownership_alone(&left),
        "failed_wait: the publication tree must be disposed, found {left:?}"
    );
    assert_eq!(free_slots(trial.pool), 1, "failed_wait: slot stays charged");
    *client.0.lock().unwrap() = Disposition::NotWaitable;
    let pool = trial.pool;
    let base = trial.base;
    drop(trial.attempt);
    eventually("disposal after the final wait", || {
        fs::read_dir(base.path()).unwrap().next().is_none()
    });
    eventually("one credit", || pool.reserve().is_ok());
}

#[test]
fn tmux_disposal_removes_only_listed_entries() {
    // The disposal waits for its interval, so this case needs the clock of the system.
    let trial = trial_within(Duration::from_secs(10), ServerState::Waiting);
    let root = trial.display.ancestors().nth(2).unwrap().to_path_buf();
    let foreign = root.join("foreign.txt");
    fs::write(&foreign, "keep").unwrap();
    // A replaced name is foreign as well, even below its original directory.
    let replacement = root.join("replacement");
    fs::write(&replacement, "replacement").unwrap();
    fs::rename(&replacement, &trial.display).unwrap();
    trial.attempt.revoke(denied("fixture"));
    let retired = root.with_file_name(format!(
        "{}.retired",
        root.file_name().unwrap().to_str().unwrap()
    ));
    assert_eq!(trial.attempt.conclude(), denied("fixture"));
    // The conclusion waits for the retirement no longer than the grace, which load can use up.
    eventually("removal of the live name", || !root.exists());
    assert_eq!(fs::read(retired.join("foreign.txt")).unwrap(), b"keep");
    let replaced = retired.join("proposal/display.txt");
    assert_eq!(fs::read(&replaced).unwrap(), b"replacement");
    assert_eq!(
        free_slots(trial.pool),
        1,
        "incomplete disposal keeps the charge"
    );

    // retry: the same list completes once the foreign entries are gone.
    let Trial {
        base,
        attempt,
        pool,
        ..
    } = trial;
    drop(attempt);
    // The owner has no pass limit: it is still at work after far more than a few of them.
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(free_slots(pool), 0, "the charge stays while entries remain");
    fs::remove_file(replaced).unwrap();
    fs::remove_file(retired.join("foreign.txt")).unwrap();
    eventually("retried disposal", || {
        fs::read_dir(base.path()).unwrap().next().is_none()
    });
    eventually("one credit", || pool.reserve().is_ok());
}

#[test]
fn tmux_adopted_entry_is_listed_once() {
    let base = private_tempdir();
    let (directory, _) = Directory::open(&base.path().canonicalize().unwrap()).unwrap();
    let directory = Arc::new(directory);
    let mut ledger = Ledger::default();
    ledger.create_file(&directory, "result.txt", b"").unwrap();
    // A repeated disposal pass finds the entry that the previous one could not remove.
    ledger.adopt(&directory, "result.txt");
    assert_eq!(ledger.remove(&directory, "result.txt"), Rollback::Complete);
    fs::write(directory.path().join("result.txt"), "foreign").unwrap();
    assert_eq!(ledger.dispose(None), Rollback::Complete);
    assert_eq!(
        fs::read(directory.path().join("result.txt")).unwrap(),
        b"foreign"
    );
}

#[test]
fn tmux_retained_disposal_backs_off_by_its_cause() {
    let pauses = |disposal: &Disposal| {
        let mut pause = Duration::ZERO;
        [(); 8].map(|()| {
            pause = pause_after(disposal, pause).unwrap();
            pause.as_millis()
        })
    };
    let faulted = Disposal::Faulted(Fault::Foreign);
    assert_eq!(pauses(&faulted), [5, 10, 20, 25, 25, 25, 25, 25]);
    for waiting in [Disposal::Pending, Disposal::Quarantined("fixture")] {
        assert_eq!(pauses(&waiting), [5, 10, 20, 40, 80, 160, 250, 250]);
        // A fault after long release checks is retried at its own pace at once.
        let long = Duration::from_millis(250);
        assert_eq!(pause_after(&waiting, long), Some(long));
        assert_eq!(pause_after(&faulted, long), Some(Duration::from_millis(25)));
    }
    assert_eq!(pause_after(&Disposal::Complete, Duration::ZERO), None);
}

/// Publishes into a directory that turns read-only while the staged file exists.
fn publish_with_failed_unlink(refusal: Refusal) -> (tempfile::TempDir, Ledger, Publication) {
    let base = private_tempdir();
    let (directory, _) = Directory::open(base.path()).unwrap();
    let directory = Arc::new(directory);
    let mut ledger = Ledger::default();
    let mut permit = || {
        fs::set_permissions(base.path(), fs::Permissions::from_mode(0o500)).unwrap();
        Err(refusal.clone())
    };
    let draft = Draft {
        name: "result.txt",
        bytes: b"approved\n",
    };
    let publication = ledger.publish(&directory, &draft, &mut permit);
    fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700)).unwrap();
    (base, ledger, publication)
}

#[test]
fn tmux_failed_staging_unlink_is_reported() {
    let staged = |base: &tempfile::TempDir| {
        let names: Vec<_> = fs::read_dir(base.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            [".stage-result.txt"],
            "no result, one accounted file"
        );
    };
    // direct: an I/O failure names the incomplete cleanup.
    let failed = Refusal::Failed("fixture".to_string());
    let (base, mut ledger, publication) = publish_with_failed_unlink(failed);
    staged(&base);
    let Publication::RolledBack(Refusal::Failed(detail), rollback) = publication else {
        panic!("direct: unexpected {publication:?}");
    };
    assert_eq!(rollback, Rollback::Incomplete(Fault::Fatal), "direct");
    let report = DirectReport {
        outcome: Err(PromptError::Io(detail)),
        cleanup: Some(rollback),
        streams: Some(Settled::Verified),
    };
    assert_eq!(
        report.into_result(),
        Err(PromptError::Io(
            "fixture; private cleanup incomplete: Fatal".to_string()
        )),
        "direct"
    );
    assert_eq!(ledger.dispose(None), Rollback::Complete, "direct retry");

    // managed: the revocation stays the cause and the rollback stays visible beside it.
    let (base, mut ledger, publication) = publish_with_failed_unlink(Refusal::Revoked);
    staged(&base);
    let expected = Publication::RolledBack(Refusal::Revoked, Rollback::Incomplete(Fault::Fatal));
    assert_eq!(publication, expected, "managed");
    assert_eq!(ledger.dispose(None), Rollback::Complete, "managed retry");
    assert_eq!(fs::read_dir(base.path()).unwrap().count(), 0);
}

/// Prepares an attempt whose job finished with an approval and passed the preliminary probe.
fn proven_approval() -> (Trial, Job) {
    let trial = trial(ServerState::Admitted);
    trial.attempt.record_dispatch(Dispatch::Possible);
    let mut job = Job::of(&trial.display);
    job.finish(b"approved\n");
    assert_eq!(trial.attempt.evaluate(), Some(Ok(Proposal::Approved)));
    let release = trial.attempt.probe_release().unwrap();
    assert!(matches!(release, Release::Proven(proof) if ReleaseProof::is_finished(proof)));
    (trial, job)
}

#[test]
fn tmux_publication_rechecks_final_record() {
    let (trial, job) = proven_approval();
    let record = job.open(STATE_FILE);
    let contended = StateLock::try_acquire(&record).unwrap();
    assert_eq!(
        trial.attempt.publish(Proposal::Approved),
        Some(Outer::Pending)
    );
    assert!(!trial.outer().exists(), "no outer result without a fresh F");
    assert_eq!(free_slots(trial.pool), 1, "no credit");
    drop(contended);
    for state in [b"Z", b"K", b"X"] {
        record.write_all_at(state, 0).unwrap();
        let outer = trial.attempt.publish(Proposal::Approved);
        assert_eq!(outer, Some(Outer::Invalid));
        assert!(!trial.outer().exists());
    }
    record.write_all_at(b"F", 0).unwrap();
    assert_eq!(
        trial.attempt.publish(Proposal::Approved),
        Some(Outer::Installed(ServerState::Finished))
    );
    assert_eq!(fs::read(trial.outer()).unwrap(), b"approved\n");
}

#[test]
fn tmux_publication_rechecks_exclusion() {
    let (trial, job) = proven_approval();
    let lifetime = job.open("foreground.lock");
    flock(&lifetime, FlockOperation::NonBlockingLockExclusive).unwrap();
    assert_eq!(job.state(), ServerState::Finished, "F stays valid");
    assert_eq!(
        trial.attempt.publish(Proposal::Approved),
        Some(Outer::Pending)
    );
    assert!(!trial.outer().exists(), "no outer result without exclusion");
    assert_eq!(free_slots(trial.pool), 1, "no credit");
    unlock(lifetime);
    assert_eq!(
        trial.attempt.publish(Proposal::Approved),
        Some(Outer::Installed(ServerState::Finished))
    );
}

#[test]
fn tmux_capacity_requires_owned_disposal() {
    let trial = trial(ServerState::Admitted);
    trial.attempt.record_dispatch(Dispatch::Possible);
    let mut job = Job::of(&trial.display);
    let records = [STATE_FILE, "foreground.lock"].map(|name| job.open(name));
    // Unlocks explicitly, because a program that another test starts shares the description.
    let are_available = || {
        records.iter().all(|record| {
            let is_free = flock(record, FlockOperation::NonBlockingLockExclusive).is_ok();
            flock(record, FlockOperation::Unlock).unwrap();
            is_free
        })
    };
    // Every probe gives its locks back, so the original foreground can still claim.
    assert_eq!(
        trial.attempt.probe_release(),
        Some(Release::Contradicted(ServerState::Admitted))
    );
    assert!(are_available());
    let mut process = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    job.register(i32::try_from(process.id()).unwrap());
    job.advance(ServerState::Admitted, ServerState::Claimed);
    job.advance(ServerState::Claimed, ServerState::Cleaned);
    job.advance(ServerState::Cleaned, ServerState::Finished);
    assert_eq!(trial.attempt.probe_release(), Some(Release::Pending));

    // The lock is free but the process lives. No credit, whatever else is disposed.
    job.exit();
    assert_eq!(trial.attempt.probe_release(), Some(Release::Pending));
    assert_eq!(trial.attempt.dispose(), Some(Disposal::Pending));
    assert!(are_available());
    let second = trial.pool.reserve().unwrap();
    assert!(trial.pool.reserve().is_err(), "the first slot is charged");

    process.kill().unwrap();
    process.wait().unwrap();
    assert_eq!(trial.attempt.dispose(), Some(Disposal::Complete));
    assert_eq!(fs::read_dir(trial.base.path()).unwrap().count(), 0);
    assert_eq!(free_slots(trial.pool), 1, "exactly one credit");
    drop(second);
}

#[test]
fn tmux_attempt_retires_with_one_complete_cancellation_record() {
    // The clock stands still, so load cannot end the disposal early. Its real time must still fit
    // into the grace, and load can only prevent that for some.
    let is_in_time = |_| conclusion_of_a_cancelled_attempt() < CLEANUP_GRACE;
    assert!(
        (0..20).any(is_in_time),
        "every disposal outlasted the grace"
    );
}

/// Real time that the conclusion needs once the retirement can go on.
fn conclusion_of_a_cancelled_attempt() -> Duration {
    let paced = Paced::at(1_000, |_, _| {});
    let budget = Duration::from_secs(10);
    let trial = trial_on(paced.clock.clone(), budget, ServerState::Waiting);
    let root = trial.display.ancestors().nth(2).unwrap().to_path_buf();
    let control = File::open(root.join("control")).unwrap();
    let lease = || flock(&control, FlockOperation::NonBlockingLockShared).is_ok();
    assert!(!lease(), "the caller holds the lease");
    // The retirement cannot rename. The lease still ends, with E and C already complete.
    let private = root.parent().unwrap();
    fs::set_permissions(private, fs::Permissions::from_mode(0o500)).unwrap();
    let cutoff = trial.attempt.revoke(denied("fixture"));
    eventually("lease release", lease);
    assert!(root.exists(), "still under its live name");
    let mut slot = [0; 16];
    control.read_exact_at(&mut slot, 16).unwrap();
    assert_eq!(slot, cutoff.encode());
    assert_eq!(cutoff.cleanup, cutoff.ended.plus(CLEANUP_GRACE).unwrap());

    // The first event wins, also against a later expiry or refinement of another attempt.
    assert_eq!(trial.attempt.revoke(timed_out()), cutoff);
    assert_eq!(trial.attempt.cutoff(), Some(cutoff));
    trial.attempt.refine(denied("refined"));
    fs::set_permissions(private, fs::Permissions::from_mode(0o700)).unwrap();
    let started = Instant::now();
    assert_eq!(trial.attempt.conclude(), denied("refined"));
    let elapsed = started.elapsed();
    assert_eq!(fs::read_dir(trial.base.path()).unwrap().count(), 0);
    assert_eq!(
        free_slots(trial.pool),
        2,
        "closed and disposed without a job"
    );
    elapsed
}

#[test]
fn tmux_expired_attempt_keeps_its_timeout() {
    let expired = || {
        let clock = Clock::controlled(1_000, false);
        let trial = trial_on(clock, Duration::from_secs(1), ServerState::Waiting);
        trial.clock.advance_to(2_000_000_000);
        trial
    };
    // An event that is recorded only after the deadline is the expiry itself.
    let late = expired();
    let cutoff = late.attempt.revoke(denied("late event"));
    assert_eq!(cutoff, Cutoff::at(late.attempt.limit()));
    assert_eq!(late.attempt.conclude(), timed_out());

    let trial = expired();
    assert!(!trial.attempt.is_live());
    let cutoff = trial.attempt.cutoff().unwrap();
    assert_eq!(
        cutoff,
        Cutoff::at(trial.attempt.limit()),
        "E is the deadline"
    );
    trial.attempt.refine(denied("late evidence"));
    assert_eq!(trial.attempt.revoke(denied("late event")), cutoff);
    assert_eq!(trial.attempt.publish(Proposal::Denied), None);
    assert!(!trial.outer().exists());
    assert_eq!(trial.attempt.conclude(), timed_out());
}

/// The thread that holds an owner. A drop lets the owner go and joins the thread.
struct Holder {
    release: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Holder {
    fn drop(&mut self) {
        drop(self.release.take());
        let ended = self.thread.take().map(std::thread::JoinHandle::join);
        if !std::thread::panicking() {
            ended.expect("a thread").expect("holder");
        }
    }
}

/// Holds the owner of `attempt` until [`release`] or for 20 s. A step that waits for the owner
/// without a limit then goes on, and fails its case instead of hanging.
fn held(attempt: &Attempt) -> Holder {
    let (release, released) = mpsc::channel();
    let (holds, held) = mpsc::channel();
    attempt.hold_owner(held);
    let thread = std::thread::spawn(move || {
        let _ = released.recv_timeout(Duration::from_secs(20));
        drop(released);
        drop(holds);
    });
    Holder {
        release: Some(release),
        thread: Some(thread),
    }
}

/// Lets the owner go, which must still be held: no step before this waited for it.
#[track_caller]
fn release(hold: Holder, step: &str) {
    let still_held = hold.release.as_ref().is_some_and(|go| go.send(()).is_ok());
    assert!(still_held, "{step}: something waited for the held owner");
}

#[test]
fn tmux_caller_returns_by_cutoff_with_held_owner() {
    // Hardly any real time passes on the paced clock. A wait that this clock does not see would
    // lengthen every call, and load can only do that to some.
    for step in ["allocation", "evaluate", "publish", "release", "disposal"] {
        let is_in_time = |_| caller_beside_held_owner(step) < Duration::from_millis(200);
        assert!((0..20).any(is_in_time), "{step}: every caller was late");
    }
}

/// Real time that the caller needs at `step` once the owner is held.
fn caller_beside_held_owner(step: &str) -> Duration {
    const BUDGET: Duration = Duration::from_millis(120);
    // The clock stands still until the owner is held.
    let paced = Paced::at(1_000, |_, _| {});
    let start = Tick::from_ns(1_000_000_000);
    let bound = start.plus(BUDGET + CLEANUP_GRACE).unwrap();

    if step == "allocation" {
        // Allocation and staging happen in one owner request behind the held operation.
        let base = private_tempdir();
        let attempt = Attempt::begin(&paced.clock, start.plus(BUDGET).unwrap()).unwrap();
        let hold = held(&attempt);
        let started = Instant::now();
        paced.starter()();
        let paths = attempt.prepare(
            base.path().to_path_buf(),
            "view\n".to_string(),
            ServerState::Waiting,
        );
        assert_eq!(paths, None, "allocation");
        assert_eq!(attempt.conclude(), timed_out(), "allocation");
        paced.require_return_by(bound, "allocation");
        // The owner is still held, so a drop that joined it would never return.
        drop(attempt);
        let elapsed = started.elapsed();
        release(hold, "allocation");
        eventually("disposal of the late preparation", || {
            fs::read_dir(base.path()).unwrap().next().is_none()
        });
        return elapsed;
    }

    let trial = trial_on(paced.clock.clone(), BUDGET, ServerState::Admitted);
    Job::of(&trial.display).finish(b"approved\n");
    let hold = held(&trial.attempt);
    let started = Instant::now();
    paced.starter()();
    let is_unanswered = match step {
        "evaluate" => trial.attempt.evaluate().is_none(),
        "publish" => trial.attempt.publish(Proposal::Approved).is_none(),
        "release" => trial.attempt.probe_release().is_none(),
        _ => trial.attempt.dispose().is_none(),
    };
    assert!(is_unanswered, "{step}");
    assert_eq!(trial.attempt.conclude(), timed_out(), "{step}");
    let elapsed = started.elapsed();
    paced.require_return_by(bound, step);
    assert!(!trial.outer().exists(), "{step}: nothing published");
    assert_eq!(free_slots(trial.pool), 1, "{step}: charged while pending");
    release(hold, step);
    let base = trial.base;
    drop(trial.attempt);
    eventually("late disposal", || {
        fs::read_dir(base.path()).unwrap().next().is_none()
    });
    elapsed
}

fn prepare_below(base: &Path) -> Result<PathBuf, PromptError> {
    let clock = Clock::default();
    let limit = clock.now().plus(Duration::from_secs(60)).unwrap();
    let attempt = Attempt::begin(&clock, limit).unwrap();
    let paths = attempt.prepare(
        base.to_path_buf(),
        "view\n".to_string(),
        ServerState::Waiting,
    );
    let display = paths.unwrap().map(|(display, _)| display);
    if let Ok(display) = &display {
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let proposal = display.parent().unwrap();
        let root = proposal.parent().unwrap();
        let private = root.parent().unwrap();
        for directory in [proposal, root, private] {
            assert_eq!(mode(directory), 0o700, "{directory:?}");
        }
        assert_eq!(mode(display), 0o600);
        assert_eq!(mode(&root.join("control")), 0o600);
        assert_eq!(fs::read(display).unwrap(), b"view\n");
    }
    attempt.revoke(timed_out());
    let _ = attempt.conclude();
    display
}

#[test]
fn tmux_private_namespace_requires_original_handles() {
    let base = private_tempdir();
    let refusal = |path: &Path| match prepare_below(path) {
        Err(PromptError::Io(detail)) => detail,
        other => panic!("{path:?} must be refused, got {other:?}"),
    };
    let set_mode = |mode| {
        fs::set_permissions(base.path(), fs::Permissions::from_mode(mode)).unwrap();
    };
    assert!(prepare_below(base.path()).is_ok());
    let untrusted = "failed to use private tmux storage: base is not trusted";
    for mode in [0o777, 0o770, 0o720, 0o702] {
        set_mode(mode);
        assert_eq!(refusal(base.path()), untrusted, "{mode:o}");
    }
    set_mode(0o1777);
    assert!(prepare_below(base.path()).is_ok(), "sticky like /tmp");
    set_mode(0o700);

    let dotted = "failed to use private tmux storage: base must be absolute without dots";
    for relative in [
        PathBuf::from("relative"),
        PathBuf::from("."),
        PathBuf::from(format!("{}/.", base.path().display())),
        PathBuf::from(format!("/.{}", base.path().display())),
    ] {
        assert_eq!(refusal(&relative), dotted, "{relative:?}");
    }
    let missing = base.path().join("missing");
    assert!(refusal(&missing).starts_with("failed to resolve private tmux storage"));

    // A trusted alias resolves once. The child sees only the resolved name.
    let real = base.path().join("real");
    private_directory(&real);
    let alias = base.path().join("alias");
    symlink(&real, &alias).unwrap();
    let display = prepare_below(&alias).unwrap();
    assert!(display.starts_with(real.canonicalize().unwrap()));

    // A restrictive umask of a fresh process changes no mode.
    let test = "tmux::attempt_tests::tmux_private_namespace_requires_original_handles";
    isolated_in(test, "restrictive_umask", |fixture| {
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o277));
        assert!(prepare_below(&fixture).is_ok());
    });
}

#[test]
fn tmux_attempt_files_are_checked_before_their_bytes_count() {
    let absent = "tmux approval prompt completed without confirmation";
    let invalid = "tmux approval prompt produced invalid confirmation file";
    let unreadable = "tmux approval prompt confirmation file unreadable";
    let unconfirmed = "operator did not confirm approval in tmux popup";
    let evaluate = |arrange: &dyn Fn(&Job)| {
        let trial = trial(ServerState::Admitted);
        arrange(&Job::of(&trial.display));
        trial.attempt.evaluate().unwrap()
    };
    let with_mode = |name: &'static str, mode| {
        move |job: &Job| {
            job.propose(b"approved\n");
            job.confirm();
            let path = job.proposal.join(name);
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    assert_eq!(evaluate(&|_| {}), Err(absent));
    assert_eq!(evaluate(&|job| job.propose(b"approved\n")), Err(invalid));
    assert_eq!(evaluate(&|job| job.propose(b"approve\n")), Err(unconfirmed));
    assert_eq!(
        evaluate(&|job| job.propose(b"denied\n")),
        Ok(Proposal::Denied)
    );
    assert_eq!(evaluate(&|job| job.propose(&[b'a'; 65])), Err(invalid));
    assert_eq!(
        evaluate(&with_mode("result.txt", 0o600)),
        Ok(Proposal::Approved)
    );
    for name in ["result.txt", "confirmed.v1"] {
        for mode in [0o644, 0o400] {
            assert_eq!(evaluate(&with_mode(name, mode)), Err(invalid), "{name}");
        }
    }
    assert_eq!(evaluate(&with_mode("result.txt", 0o000)), Err(unreadable));
    assert_eq!(evaluate(&with_mode("confirmed.v1", 0o000)), Err(invalid));
    let linked = |job: &Job| {
        fs::write(job.root.join("target"), "approved\n").unwrap();
        symlink("../target", job.proposal.join("result.txt")).unwrap();
    };
    assert_eq!(evaluate(&linked), Err(invalid));
    let fifo = |job: &Job| {
        let path = job.proposal.join("result.txt");
        make_fifo(&path);
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    assert_eq!(evaluate(&fifo), Err(invalid), "no regular file");
    let foreign_confirmation = |job: &Job| {
        job.propose(b"approved\n");
        super::tests::write_private(
            &job.proposal.join("confirmed.v1"),
            b"handfest-confirm-v1\nhandfest-tmux-v1-1-1-1\nsupervisor\napproved\n",
        );
    };
    assert_eq!(evaluate(&foreign_confirmation), Err(invalid));
}

#[test]
fn tmux_storage_base_must_exclude_other_writers() {
    for (owner, mode, trusted) in [
        (1_000, 0o700, true),
        (0, 0o755, true),
        (0, 0o1777, true),
        (1_000, 0o1770, true),
        (0, 0o777, false),
        (1_000, 0o720, false),
        (1_000, 0o702, false),
        (1_001, 0o700, false),
        (1_001, 0o1777, false),
    ] {
        assert_eq!(
            is_trusted_base(owner, mode, 1_000),
            trusted,
            "{owner} {mode:o}"
        );
    }
}

#[test]
fn tmux_private_parent_uses_only_an_unused_name() {
    let base = private_tempdir();
    let (directory, _) = Directory::open(base.path()).unwrap();
    let directory = Arc::new(directory);
    let taken = format!("handfest-private-{}", "07".repeat(16));
    private_directory(&base.path().join(&taken));
    let mut ledger = Ledger::default();

    let mut draws = [[9; 16], [7; 16], [7; 16]].to_vec();
    let created = create_parent(&mut ledger, &directory, || Ok(draws.pop().unwrap())).unwrap();
    assert!(created
        .path()
        .ends_with(format!("handfest-private-{}", "09".repeat(16))));

    let mut drawn = 0;
    let exhausted = create_parent(&mut ledger, &directory, || {
        drawn += 1;
        Ok([7; 16])
    });
    assert!(format!("{exhausted:?}").contains("no unused name found"));
    assert_eq!(drawn, 64);
    let failed = PromptError::Io("no entropy".to_string());
    let refused = create_parent(&mut ledger, &directory, || {
        Err(PromptError::Io("no entropy".to_string()))
    });
    assert_eq!(refused.unwrap_err().to_string(), failed.to_string());
    assert_eq!(ledger.dispose(None), Rollback::Complete);
    // The name that somebody else holds is never touched.
    assert!(base.path().join(taken).exists());
}

#[test]
fn tmux_storage_faults_keep_their_meaning() {
    for (errno, fault, read) in [
        (Errno::NOENT, Fault::Absent, ReadFault::Absent),
        (Errno::EXIST, Fault::Foreign, ReadFault::Unreadable),
        (Errno::NOTEMPTY, Fault::Foreign, ReadFault::Unreadable),
        (Errno::NOTDIR, Fault::Foreign, ReadFault::Unreadable),
        (Errno::LOOP, Fault::Foreign, ReadFault::Invalid),
        (Errno::INTR, Fault::Transient, ReadFault::Unreadable),
        (Errno::AGAIN, Fault::Transient, ReadFault::Unreadable),
        (Errno::BUSY, Fault::Transient, ReadFault::Unreadable),
        (Errno::NFILE, Fault::Transient, ReadFault::Unreadable),
        (Errno::MFILE, Fault::Transient, ReadFault::Unreadable),
        (Errno::NXIO, Fault::Fatal, ReadFault::Invalid),
        (Errno::ACCESS, Fault::Fatal, ReadFault::Unreadable),
    ] {
        assert_eq!(
            (Fault::from(errno), ReadFault::from(errno)),
            (fault, read),
            "{errno}"
        );
    }
    let reasons = [
        (ReadFault::Absent, "completed without confirmation"),
        (ReadFault::Invalid, "produced invalid confirmation file"),
        (ReadFault::Unreadable, "confirmation file unreadable"),
        (ReadFault::ReadFailed, "confirmation file read failed"),
    ];
    for (fault, reason) in reasons {
        assert_eq!(
            unread_result(fault),
            format!("tmux approval prompt {reason}")
        );
    }
}

#[test]
fn tmux_attempt_without_files_proves_nothing() {
    let clock = Clock::default();
    let limit = clock.now().plus(Duration::from_secs(10)).unwrap();
    let attempt = Attempt::begin(&clock, limit).unwrap();
    let invalid = "tmux approval prompt produced invalid confirmation file";
    assert_eq!(attempt.evaluate(), Some(Err(invalid)));
    assert_eq!(attempt.probe_release(), Some(Release::Pending));
    assert_eq!(attempt.publish(Proposal::Approved), Some(Outer::Invalid));
    // A result exists only after a terminal event.
    let Err(PromptError::Io(detail)) = attempt.conclude() else {
        panic!("a live attempt has no result");
    };
    assert!(detail.contains("no recorded result"), "{detail}");
    assert_eq!(attempt.dispose(), Some(Disposal::Complete));
    attempt.revoke(denied("operator denied tmux prompt"));
    assert_eq!(attempt.conclude(), denied("operator denied tmux prompt"));
}

#[test]
fn tmux_lost_file_owner_ends_the_attempt_with_an_error() {
    let trial = trial(ServerState::Admitted);
    trial.attempt.observe(Box::new(|_| panic!("fixture panic")));
    trial.attempt.record_dispatch(Dispatch::Possible);
    assert_eq!(trial.attempt.probe_release(), None);
    let Err(PromptError::Io(detail)) = trial.attempt.conclude() else {
        panic!("a lost owner is an error");
    };
    assert_eq!(detail, "tmux popup file owner ended unexpectedly");
    assert_eq!(
        free_slots(trial.pool),
        1,
        "a lost owner returns no capacity"
    );
}

/// Runs `raise` once, when the file owner samples the clock while `due` holds.
fn raised(clock: &Clock, due: impl Fn() -> bool + Send + Sync + 'static, raise: Raise) -> Clock {
    let fired = AtomicBool::new(false);
    let source = clock.clone();
    clock.watched(move |thread| {
        if thread == "handfest-attempt" && due() && !fired.swap(true, Ordering::SeqCst) {
            raise(&source);
        }
    })
}

type Raise = Box<dyn Fn(&Clock) + Send + Sync>;

#[test]
fn tmux_admission_needs_live_authority() {
    let ended = |clock: &Clock| clock.advance_to(2_000_000_000);
    // The clock moves on the owner thread, inside the wait for the contended record.
    let clock = Clock::controlled(1_000, false);
    let contended = Arc::new(AtomicBool::new(false));
    let due = Arc::clone(&contended);
    let watched = raised(&clock, move || due.load(Ordering::SeqCst), Box::new(ended));
    let waiting = trial_on(watched, Duration::from_secs(1), ServerState::Waiting);
    let job = Job::of(&waiting.display);
    let record = job.open(STATE_FILE);
    let held = StateLock::try_acquire(&record).unwrap();
    contended.store(true, Ordering::SeqCst);
    let admitted = waiting.attempt.request_admission();
    let answer = eventual_reply(&admitted);
    assert!(
        format!("{answer:?}").contains("admission expired"),
        "{answer:?}"
    );
    drop(held);
    assert!(job.is_state(ServerState::Waiting));

    // A record that comes free while there is time left is admitted after all.
    let held = Arc::new(Mutex::new(None::<File>));
    let (is_held, releasing) = (Arc::clone(&held), Arc::clone(&held));
    let watched = raised(
        &Clock::controlled(1_000, false),
        move || is_held.lock().unwrap().is_some(),
        Box::new(move |_| unlock(releasing.lock().unwrap().take().unwrap())),
    );
    let waiting = trial_on(watched, Duration::from_secs(1), ServerState::Waiting);
    let job = Job::of(&waiting.display);
    let record = job.open(STATE_FILE);
    flock(&record, FlockOperation::NonBlockingLockExclusive).unwrap();
    // Its answer shows that no earlier work of the owner still samples the clock.
    assert!(waiting.attempt.evaluate().unwrap().is_err());
    *held.lock().unwrap() = Some(record);
    let admitted = eventual_reply(&waiting.attempt.request_admission());
    assert_eq!(admitted, Ok(()));
    assert!(held.lock().unwrap().is_none(), "the owner waited");
    assert_eq!(job.state(), ServerState::Admitted);

    // Revocation before the request leaves the record closed.
    let trial = trial(ServerState::Waiting);
    let job = Job::of(&trial.display);
    let record = job.open(STATE_FILE);
    trial.attempt.revoke(denied("ended"));
    let answer = eventual_reply(&trial.attempt.request_admission());
    assert!(
        format!("{answer:?}").contains("admission was revoked"),
        "{answer:?}"
    );
    assert_eq!(
        StateLock::try_acquire(&record).unwrap().state(),
        Some(ServerState::Closed)
    );
}

/// Waits in real time, whatever clock the attempt uses.
fn eventual_reply<T>(pending: &Pending<T>) -> T {
    let clock = Clock::default();
    let limit = clock.now().plus(Duration::from_secs(10)).unwrap();
    loop {
        if let Some(observed) = pending.poll().expect("the owner lives") {
            return observed.admit(Tick::from_ns(u64::MAX)).unwrap();
        }
        assert!(clock.now().is_before(limit), "no reply");
        clock.pause(limit);
    }
}

/// Finished approval whose publication meets `raise` once, when the file owner samples the clock
/// while `entry` exists in the tree. The flag tells whether the owner ever reported a result in place.
fn publish_against(
    entry: &'static str,
    raise: fn(&Clock, &Path),
) -> (Option<Outer>, Trial, Arc<AtomicBool>) {
    let clock = Clock::controlled(1_000, false);
    let root = Arc::new(OnceLock::<PathBuf>::new());
    let (exists, raised_in) = (Arc::clone(&root), Arc::clone(&root));
    let watched = raised(
        &clock,
        move || exists.get().is_some_and(|root| root.join(entry).exists()),
        Box::new(move |clock| raise(clock, raised_in.get().unwrap())),
    );
    let trial = trial_on(watched, Duration::from_secs(1), ServerState::Admitted);
    trial.attempt.record_dispatch(Dispatch::Possible);
    Job::of(&trial.display).finish(b"approved\n");
    root.set(trial.root()).unwrap();
    let was_published = Arc::new(AtomicBool::new(false));
    let published = Arc::clone(&was_published);
    trial.attempt.observe(Box::new(move |event| {
        published.fetch_or(event == "published", Ordering::SeqCst);
    }));
    let outer = trial.attempt.publish(Proposal::Approved);
    (outer, trial, was_published)
}

#[test]
fn tmux_publication_rechecks_authority_around_its_installation() {
    for entry in [".stage-result.txt", "result.txt"] {
        let (outer, trial, was_published) =
            publish_against(entry, |clock, _| clock.advance_to(2_000_000_000));
        assert_eq!(outer, None, "{entry}");
        // The caller may be back before its owner took the entry away.
        eventually("withdrawal", || !trial.outer().exists());
        assert_eq!(trial.attempt.conclude(), timed_out());
        let Trial { base, attempt, .. } = trial;
        drop(attempt);
        eventually("late disposal", || {
            fs::read_dir(base.path()).unwrap().next().is_none()
        });
        assert!(!was_published.load(Ordering::SeqCst), "{entry}");
    }

    // A revoked attempt installs nothing, even while an occupied name keeps its tree in place.
    let trial = trial(ServerState::Admitted);
    trial.attempt.record_dispatch(Dispatch::Possible);
    Job::of(&trial.display).finish(b"approved\n");
    let retired = format!("{}.retired", trial.root().to_str().unwrap());
    fs::write(&retired, "foreign").unwrap();
    trial.attempt.revoke(denied("fixture"));
    assert_eq!(trial.attempt.publish(Proposal::Approved), None);
    assert!(trial.root().exists() && !trial.outer().exists());
    fs::remove_file(retired).unwrap();
    assert_eq!(trial.attempt.conclude(), denied("fixture"));
}

#[test]
fn tmux_publication_keeps_its_exclusion_through_the_installation() {
    static PROBES: AtomicUsize = AtomicUsize::new(0);
    for entry in [".stage-result.txt", "result.txt"] {
        let (outer, trial, _) = publish_against(entry, |_, root| {
            let lifetime = Job::of(&root.join("proposal/display.txt")).open("foreground.lock");
            let taken = flock(&lifetime, FlockOperation::NonBlockingLockExclusive);
            // A panic here ends the owner, and then no installation is reported.
            assert_eq!(taken, Err(Errno::WOULDBLOCK), "the job could come back");
            PROBES.fetch_add(1, Ordering::SeqCst);
        });
        let installed = Outer::Installed(ServerState::Finished);
        assert_eq!(outer, Some(installed), "{entry}");
        assert_eq!(fs::read(trial.outer()).unwrap(), b"approved\n");
    }
    assert_eq!(PROBES.load(Ordering::SeqCst), 2);
}

#[test]
fn tmux_publication_requires_its_live_tree_and_exact_bytes() {
    // An overwritten result is removed again and never counts.
    let (outer, trial, _) = publish_against("result.txt", |_, root| {
        fs::write(root.join("result.txt"), "approved!").unwrap();
    });
    let detail = "popup result differs after its installation".to_string();
    let differs = Outer::Failed(Refusal::Failed(detail), Rollback::Complete);
    assert_eq!(outer, Some(differs));
    assert!(!trial.outer().exists());
    assert_eq!(trial.attempt.dispose(), Some(Disposal::Complete));

    // A moved tree receives no result, even while its original handle stays valid.
    let (outer, trial, _) = publish_against(".stage-result.txt", |_, root| {
        fs::rename(root, root.with_file_name("moved")).unwrap();
    });
    let expired = Outer::Failed(Refusal::Expired, Rollback::Complete);
    assert_eq!(outer, Some(expired));
    let moved = trial.root().with_file_name("moved");
    for name in ["result.txt", ".stage-result.txt"] {
        assert!(!moved.join(name).exists(), "{name}");
    }
    let absent = Disposal::Faulted(Fault::Absent);
    assert_eq!(trial.attempt.dispose(), Some(absent));
    fs::rename(moved, trial.root()).unwrap();
    assert_eq!(trial.attempt.dispose(), Some(Disposal::Complete));
}

#[test]
fn tmux_disposal_stops_at_a_foreign_record() {
    let trial = trial(ServerState::Admitted);
    let beside = |suffix: &str| {
        let name = trial.root().file_name().unwrap().to_owned();
        let name = format!("{}.{suffix}", name.to_str().unwrap());
        trial.root().with_file_name(name)
    };
    let (retired, ownership) = (beside("retired"), beside("ownership"));
    let kept = trial.base.path().join("kept");
    let foreign = Some(Disposal::Faulted(Fault::Foreign));

    fs::rename(trial.root().join("control"), &kept).unwrap();
    super::tests::write_private(&trial.root().join("control"), b"foreign");
    let mut job = Job::of(&trial.display);
    job.propose(b"denied\n");
    job.exit();
    assert_eq!(trial.attempt.dispose(), foreign);
    assert_eq!(fs::read(retired.join("control")).unwrap(), b"foreign");
    fs::rename(&kept, retired.join("control")).unwrap();

    fs::rename(ownership.join(STATE_FILE), &kept).unwrap();
    super::tests::write_private(&ownership.join(STATE_FILE), b"X");
    assert_eq!(trial.attempt.dispose(), foreign);
    assert!(!retired.exists(), "the tree is gone");
    let second = trial.pool.reserve().unwrap();
    assert!(trial.pool.reserve().is_err(), "no credit yet");
    fs::rename(&kept, ownership.join(STATE_FILE)).unwrap();
    assert_eq!(trial.attempt.dispose(), Some(Disposal::Complete));
    assert_eq!(fs::read_dir(trial.base.path()).unwrap().count(), 0);
    assert_eq!(free_slots(trial.pool), 1, "one credit");
    drop(second);
}

/// Creates nested directories up to a path of exactly `length` bytes.
fn nested(base: &Path, length: usize) -> PathBuf {
    let mut path = base.to_str().unwrap().to_string();
    while path.len() < length {
        let missing = length - path.len() - 1;
        // The rest must stay long enough for one more segment.
        let segment = if missing > 200 { 100 } else { missing };
        path = format!("{path}/{}", "p".repeat(segment));
    }
    let path = PathBuf::from(path);
    private_directory(&path);
    path
}

#[test]
fn tmux_refused_preparation_leaves_no_entry() {
    let test = "tmux::attempt_tests::tmux_refused_preparation_leaves_no_entry";
    isolated_in(test, "path_limit", |fixture| {
        const TOO_LONG: usize = 4_096;
        let fixture = fixture.canonicalize().unwrap();
        let sample = prepare_below(&fixture).unwrap();
        let length = |level| sample.ancestors().nth(level).unwrap().as_os_str().len();
        let (parent, root) = (length(3) - length(4), length(2) - length(4));
        let storage = "failed to create private tmux storage";
        for (what, added, detail) in [
            ("parent", parent, storage),
            ("root", root, storage),
            ("proposal", root + "/proposal".len(), storage),
            (
                "ownership",
                root + ".ownership".len(),
                "failed to create popup ownership directory",
            ),
        ] {
            let base = nested(&fixture, TOO_LONG - added);
            let clock = Clock::default();
            let limit = clock.now().plus(Duration::from_secs(10)).unwrap();
            let attempt = Attempt::begin(&clock, limit).unwrap();
            let paths = attempt.prepare(base.clone(), "view\n".into(), ServerState::Waiting);
            let refusal = paths.unwrap().unwrap_err().to_string();
            let expected = [detail, "name too long"].map(|part| refusal.contains(part));
            assert_eq!(expected, [true; 2], "{what}: {refusal}");
            assert_eq!(attempt.dispose(), Some(Disposal::Complete), "{what}");
            let mut left = fs::read_dir(&base).unwrap().map(|entry| entry.unwrap());
            let is_private = |name: OsString| name.to_str().unwrap().starts_with("handfest");
            assert!(!left.any(|entry| is_private(entry.file_name())), "{what}");
        }
    });
}

#[test]
fn tmux_release_requires_unchanged_records_after_the_process_wait() {
    for changed in [STATE_FILE, "foreground.lock"] {
        let records = records(ServerState::Finished);
        write_lifetime(&records, &registration(4_242, LOCAL));
        let path = records.path.join(changed);
        let view = FixedView {
            binding: LOCAL,
            established: true,
            queries: Cell::new(0),
            during_query: &|| {
                let record = File::options().write(true).open(&path).unwrap();
                record.write_all_at(b"Z", 0).unwrap();
            },
        };
        let release = probe_release(&records.ownership, REGISTERED, &view);
        assert_eq!(release, Release::Pending, "{changed}");
        assert_eq!(view.queries.get(), 1);
    }
}

#[test]
fn tmux_undispatched_release_requires_the_recorded_closure() {
    let test = "tmux::attempt_tests::tmux_undispatched_release_requires_the_recorded_closure";
    isolated_in(test, "unwritable", |_| {
        let records = records(ServerState::Admitted);
        let facts = SubmissionFacts {
            dispatch: Dispatch::Withheld,
            client: Disposition::NeverSpawned,
        };
        // The refused write would otherwise end this process with a signal.
        let mut blocked = SigSet::empty();
        blocked.add(Signal::SIGXFSZ);
        blocked.thread_block().unwrap();
        let before = getrlimit(Resource::Fsize);
        let current = Some(0);
        setrlimit(Resource::Fsize, Rlimit { current, ..before }).unwrap();
        let release = probe_absent(&records, facts);
        setrlimit(Resource::Fsize, before).unwrap();
        assert_eq!(release, Release::Pending);
        assert_eq!(fs::read(records.path.join(STATE_FILE)).unwrap(), b"N");
        let release = probe_absent(&records, facts);
        let is_proven = matches!(release, Release::Proven(ReleaseProof::Undispatched(_)));
        assert!(is_proven, "{release:?}");
    });
}

/// Empty directory with the ledger of its entries.
fn listed() -> (tempfile::TempDir, Arc<Directory>, Ledger) {
    let base = private_tempdir();
    let (directory, _) = Directory::open(base.path()).unwrap();
    (base, Arc::new(directory), Ledger::default())
}

#[test]
fn tmux_failed_installation_names_its_cause() {
    let publish = |occupant: &[u8], arrange: &dyn Fn(&Path)| {
        let (base, directory, mut ledger) = listed();
        if !occupant.is_empty() {
            fs::write(base.path().join(".stage-result.txt"), occupant).unwrap();
        }
        let mut permit = || {
            arrange(base.path());
            Ok(())
        };
        let draft = Draft {
            name: "result.txt",
            bytes: b"approved\n",
        };
        let publication = ledger.publish(&directory, &draft, &mut permit);
        fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let Publication::RolledBack(Refusal::Failed(detail), rollback) = publication else {
            panic!("unexpected {publication:?}");
        };
        let staged = fs::read(base.path().join(".stage-result.txt"));
        (detail, rollback, staged.ok())
    };
    let install = |cause: &str| format!("failed to install private popup entry: {cause}");
    let staged = Some(b"approved\n".to_vec());

    let occupied = |base: &Path| fs::write(base.join("result.txt"), "").unwrap();
    let cause = install("the name is already in use");
    assert_eq!(publish(b"", &occupied), (cause, Rollback::Complete, None));

    let vanished = |base: &Path| fs::remove_file(base.join(".stage-result.txt")).unwrap();
    let cause = install("the directory is no longer live");
    assert_eq!(publish(b"", &vanished), (cause, Rollback::Complete, None));

    let protected = |base: &Path| {
        fs::set_permissions(base, fs::Permissions::from_mode(0o500)).unwrap();
    };
    let fatal = Rollback::Incomplete(Fault::Fatal);
    let cause = install("the rename failed");
    assert_eq!(publish(b"", &protected), (cause, fatal, staged));

    // A staging name of somebody else is neither overwritten nor removed.
    let refused = publish(b"foreign", &|_| panic!("nothing was staged"));
    assert!(refused.0.contains("failed to create private popup entry"));
    let foreign = Some(b"foreign".to_vec());
    assert_eq!((refused.1, refused.2), (Rollback::Complete, foreign));
}

/// Repeats `attempt` until it yields a value while another thread repeats `interfere`.
pub(super) fn raced<T>(
    interfere: impl Fn() + Send + 'static,
    mut attempt: impl FnMut() -> Option<T>,
) -> T {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let other = std::thread::spawn(move || {
        while !stopped.load(Ordering::SeqCst) {
            interfere();
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let value = loop {
        if let Some(value) = attempt() {
            break value;
        }
        assert!(Instant::now() < deadline, "the interference was never seen");
    };
    stop.store(true, Ordering::SeqCst);
    other.join().unwrap();
    value
}

#[test]
fn tmux_created_directory_must_be_the_opened_one() {
    // The verified name leads into another tree than the held handle.
    let (base, _, mut ledger) = listed();
    let (original, moved) = (base.path().join("a"), base.path().join("b"));
    private_directory(&original);
    let within = Arc::new(Directory::open(&original).unwrap().0);
    fs::rename(&original, &moved).unwrap();
    let other = original.join("tree");
    private_directory(&other);
    let created = ledger.create_directory(&within, "tree");
    assert_eq!(created.unwrap_err(), Errno::EXIST);
    assert_eq!(ledger.dispose(None), Rollback::Complete);
    assert!(!moved.join("tree").exists() && other.exists());

    // Somebody opens the directory to others between its protection and its verification.
    let (base, directory, mut ledger) = listed();
    let tree = base.path().join("tree");
    let widen = move || {
        drop(fs::set_permissions(
            &tree,
            fs::Permissions::from_mode(0o755),
        ))
    };
    let refused = raced(widen, || {
        let created = ledger.create_directory(&directory, "tree");
        assert_eq!(ledger.dispose(None), Rollback::Complete);
        created.err()
    });
    assert_eq!(refused, Errno::EXIST);
}

#[test]
#[cfg(target_os = "linux")]
fn tmux_private_read_needs_a_readable_stable_file() {
    // The memory of this process is a private regular file whose first byte cannot be read.
    let own = PathBuf::from(format!("/proc/{}", std::process::id()));
    let (own, _) = Directory::open(&own).unwrap();
    assert_eq!(own.read_private("mem", 64), Err(ReadFault::ReadFailed));

    let (base, directory, _) = listed();
    let [first, second] = ["first", "second"].map(|name| base.path().join(name));
    for path in [&first, &second] {
        super::tests::write_private(path, b"same");
    }
    let exchange = move || {
        let flags = rustix::fs::RenameFlags::EXCHANGE;
        rustix::fs::renameat_with(rustix::fs::CWD, &first, rustix::fs::CWD, &second, flags)
            .unwrap();
    };
    let refused = raced(exchange, || directory.read_private("first", 64).err());
    assert_eq!(refused, ReadFault::Invalid);
    assert_eq!(directory.read_private("first", 64), Ok(b"same".to_vec()));
}
