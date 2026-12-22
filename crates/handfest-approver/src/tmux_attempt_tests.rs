//! Retained owners, revocation, rollback, retirement, state transitions and capacity.

use std::cell::Cell;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{symlink, FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::fs::{flock, FlockOperation};

use super::tests::{free_slots, isolated_in, registration, Job};
use super::tmux_attempt::{denied, pause_after, timed_out, Attempt, Disposal, Outer, Proposal};
use super::tmux_control::{Cutoff, CLEANUP_GRACE};
use super::tmux_deadline::Clock;
use super::tmux_launch::{Disposition, DispositionSource};
use super::tmux_lifetime::{
    BindingEvidence, KernelBinding, RecordAccess, ServerState, StateLock, TransitionFault,
    STATE_FILE,
};
use super::tmux_namespace::{Directory, Fault};
use super::tmux_reservation::{Ownership, ServerPool};
use super::tmux_retirement::{
    probe_release, Dispatch, ProcessView, Release, ReleaseProof, SubmissionFacts,
};
use super::tmux_stage::{Draft, Ledger, Publication, Refusal, Rollback};
use super::tmux_stream_identity::FileId;
use super::tmux_stream_owner::DirectReport;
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
    trial_within(Duration::from_secs(10), initial)
}

fn trial_within(budget: Duration, initial: ServerState) -> Trial {
    let base = tempfile::TempDir::new().unwrap();
    let pool = new_pool();
    let clock = Clock::default();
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
    fn outer(&self) -> PathBuf {
        self.display.ancestors().nth(2).unwrap().join("result.txt")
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
    let directory = tempfile::TempDir::new().unwrap();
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
    let base = tempfile::TempDir::new().unwrap();
    let private = base.path().join("handfest-private-fixture");
    fs::create_dir(&private).unwrap();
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
    drop(lifetime);
    let state = exclusive(STATE_FILE);
    assert_eq!(probe_absent(&held, REGISTERED), Release::Pending);
    drop(state);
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

/// Client whose final wait the test controls.
struct SlowClient(Mutex<Disposition>);

impl DispositionSource for SlowClient {
    fn disposition(&self) -> Disposition {
        *self.0.lock().unwrap()
    }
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
                    "tmux server reservation capacity exhausted".to_string()
                ))
            );
        });
    }

    // failed_wait: the client is not reaped at the cutoff. The attempt is finalized and its
    // publication tree disposed anyway, and only the charge waits for the child.
    let trial = trial(ServerState::Waiting);
    let client = Arc::new(SlowClient(Mutex::new(Disposition::Pending)));
    trial
        .attempt
        .record_client(Arc::clone(&client) as Arc<dyn DispositionSource>);
    trial.attempt.record_dispatch(Dispatch::ZeroTransfer);
    let cutoff = trial.attempt.revoke(denied("fixture"));
    assert_eq!(trial.attempt.conclude(), denied("fixture"), "failed_wait");
    assert!(!trial.clock.now().is_before(cutoff.cleanup), "waited to C");
    let private = trial.display.ancestors().nth(3).unwrap().to_path_buf();
    let left: Vec<_> = fs::read_dir(&private)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        left.len() == 1 && left[0].ends_with(".ownership"),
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
    let trial = trial(ServerState::Waiting);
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
    assert!(!root.exists(), "the live name must be gone");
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
    fs::remove_file(replaced).unwrap();
    fs::remove_file(retired.join("foreign.txt")).unwrap();
    eventually("retried disposal", || {
        fs::read_dir(base.path()).unwrap().next().is_none()
    });
    eventually("one credit", || pool.reserve().is_ok());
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
    let base = tempfile::TempDir::new().unwrap();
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
    drop(lifetime);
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
    let available = |name: &str| {
        let record = job.open(name);
        flock(&record, FlockOperation::NonBlockingLockExclusive).is_ok()
    };
    // Every probe gives its locks back, so the original foreground can still claim.
    assert_eq!(
        trial.attempt.probe_release(),
        Some(Release::Contradicted(ServerState::Admitted))
    );
    assert!(available(STATE_FILE) && available("foreground.lock"));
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
    let job = Job::of(&trial.display);
    let available = |name: &str| {
        let record = job.open(name);
        flock(&record, FlockOperation::NonBlockingLockExclusive).is_ok()
    };
    assert!(available(STATE_FILE) && available("foreground.lock"));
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
    let trial = trial(ServerState::Waiting);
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
    assert_eq!(trial.attempt.conclude(), denied("refined"));
    assert_eq!(fs::read_dir(trial.base.path()).unwrap().count(), 0);
    assert_eq!(
        free_slots(trial.pool),
        2,
        "closed and disposed without a job"
    );
}

#[test]
fn tmux_expired_attempt_keeps_its_timeout() {
    let trial = trial_within(Duration::from_millis(60), ServerState::Waiting);
    std::thread::sleep(Duration::from_millis(70));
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

#[test]
fn tmux_caller_returns_by_cutoff_with_held_owner() {
    const BUDGET: Duration = Duration::from_millis(120);
    /// Scheduling allowance of the measurement, not of the implementation.
    const SLACK: Duration = Duration::from_millis(100);
    let bound = BUDGET + CLEANUP_GRACE + SLACK;

    // Allocation and staging happen in one owner request behind the held operation.
    let base = tempfile::TempDir::new().unwrap();
    let clock = Clock::default();
    let started = Instant::now();
    let attempt = Attempt::begin(&clock, clock.now().plus(BUDGET).unwrap()).unwrap();
    let (release, held) = mpsc::channel();
    attempt.hold_owner(held);
    let paths = attempt.prepare(
        base.path().to_path_buf(),
        "view\n".to_string(),
        ServerState::Waiting,
    );
    assert_eq!(paths, None, "allocation");
    assert_eq!(attempt.conclude(), timed_out(), "allocation");
    assert!(
        started.elapsed() < bound,
        "allocation: {:?}",
        started.elapsed()
    );
    drop(attempt);
    assert!(started.elapsed() < bound, "drop never joins the owner");
    drop(release);
    eventually("disposal of the late preparation", || {
        fs::read_dir(base.path()).unwrap().next().is_none()
    });

    for step in ["evaluate", "publish", "release", "disposal"] {
        let started = Instant::now();
        let trial = trial_within(BUDGET, ServerState::Admitted);
        Job::of(&trial.display).finish(b"approved\n");
        let (release, held) = mpsc::channel();
        trial.attempt.hold_owner(held);
        let is_unanswered = match step {
            "evaluate" => trial.attempt.evaluate().is_none(),
            "publish" => trial.attempt.publish(Proposal::Approved).is_none(),
            "release" => trial.attempt.probe_release().is_none(),
            _ => trial.attempt.dispose().is_none(),
        };
        assert!(is_unanswered, "{step}");
        assert_eq!(trial.attempt.conclude(), timed_out(), "{step}");
        assert!(started.elapsed() < bound, "{step}: {:?}", started.elapsed());
        assert!(!trial.outer().exists(), "{step}: nothing published");
        assert_eq!(free_slots(trial.pool), 1, "{step}: charged while pending");
        drop(release);
        let base = trial.base;
        drop(trial.attempt);
        eventually("late disposal", || {
            fs::read_dir(base.path()).unwrap().next().is_none()
        });
    }
}

fn prepare_below(base: &Path) -> Result<PathBuf, PromptError> {
    let clock = Clock::default();
    let limit = clock.now().plus(Duration::from_secs(5)).unwrap();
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
    let base = tempfile::TempDir::new().unwrap();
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
    fs::create_dir(&real).unwrap();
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
    let foreign_confirmation = |job: &Job| {
        job.propose(b"approved\n");
        super::tests::write_private(
            &job.proposal.join("confirmed.v1"),
            b"handfest-confirm-v1\nhandfest-tmux-v1-1-1-1\nsupervisor\napproved\n",
        );
    };
    assert_eq!(evaluate(&foreign_confirmation), Err(invalid));
}
