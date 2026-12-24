//! Recovery process: sole owner of the reader worker from its creation to the final wait and the
//! verified restoration.

use std::fs::File;
use std::sync::Arc;

use rustix::fs::OFlags;

use super::tmux_control::{fresh_token, CLEANUP_GRACE};
use super::tmux_deadline::{AttemptPaths, Clock, Owner, Role, Waited, POLL_INTERVAL};
use super::tmux_lifetime::{ServerState, StateLock, STATE_FILE};
use super::tmux_managed::{Channel, Prelude, Record, RoleEnv, RoleFailure, TailProof};
use super::tmux_managed_cleanup::{
    await_owner, distinct_challenge, open_private, role_process, Completion, Dismissal, Draw,
    FinalWait, LeaseProbe, LeaseWatch, SpawnRole, Supervised,
};
use super::tmux_modes::{Faults, Restoration, StreamSnapshot};
use super::tmux_stream_identity::FileId;
use super::tmux_stream_owner::{standard_streams, OpenStreams};

/// Creates the process of the next role.
pub(crate) type RoleFactory = Box<dyn FnOnce(&RoleEnv) -> SpawnRole>;

/// Process resources of the recovery role. Tests connect them to local fixtures.
pub(crate) struct RecoveryIo {
    pub(crate) channel: Channel,
    pub(crate) streams: OpenStreams,
    pub(crate) spawn_worker: RoleFactory,
    /// Draws the challenge of the worker.
    pub(crate) draw: Draw,
}

/// Entry of the recovery process.
pub(crate) fn run_recovery(env: RoleEnv) -> u8 {
    let started = Channel::inherited().and_then(|channel| {
        let dismissal = Dismissal::register().inspect_err(|failure| {
            // The original failure decides the status when the channel is lost as well.
            let _ = channel.report(Record::Failed(failure.status()));
        })?;
        Ok((channel, dismissal))
    });
    match started {
        Ok((channel, dismissal)) => {
            let io = RecoveryIo {
                channel,
                streams: Box::new(standard_streams),
                spawn_worker: Box::new(|env| role_process(env, Role::Worker)),
                draw: fresh_token,
            };
            serve_recovery(env, io, &dismissal)
        }
        Err(failure) => failure.status(),
    }
}

/// Owns one worker for the foreground and reports the completed cleanup.
pub(crate) fn serve_recovery(mut env: RoleEnv, io: RecoveryIo, dismissal: &Dismissal) -> u8 {
    let RecoveryIo {
        channel,
        streams,
        spawn_worker,
        draw,
    } = io;
    let served = Joined::join(&mut env, &channel, dismissal).and_then(|joined| {
        let recovery = Recovery {
            env: &env,
            channel: &channel,
            dismissal,
        };
        let record = recovery.run(joined, streams, spawn_worker, draw)?;
        dismissal.arm(&env)?;
        Ok(record)
    });
    let (record, status) = match served {
        Ok(record) => (record, 0),
        Err(failure) => (Record::Failed(failure.status()), failure.status()),
    };
    match channel.report(record) {
        Ok(()) => status,
        Err(failure) => status.max(failure.status()),
    }
}

/// Retained cleanup rights and the activation of this process.
struct Joined {
    prelude: Prelude,
    /// Own description of the claimed state. Only this process may record the cleanup.
    state: Owner<File>,
    lease: LeaseWatch,
    challenge: [u8; 16],
}

impl Joined {
    /// Opens the claimed state and exchanges its identity for the activation.
    fn join(
        env: &mut RoleEnv,
        channel: &Channel,
        dismissal: &Dismissal,
    ) -> Result<Self, RoleFailure> {
        let prelude = channel.join(env, &mut || dismissal.check())?;
        let files = Owner::start("handfest-recovery-files", ()).map_err(RoleFailure::failed)?;
        let paths = env.paths.clone();
        let opened = files.request(&env.clock, move |()| open_claimed_state(&paths));
        let (state, id, probe) = env.settle(&opened, &mut || {
            dismissal.check()?;
            channel.require_quiet()
        })??;
        let state = Owner::start("handfest-recovery-state", state).map_err(RoleFailure::failed)?;
        let lease = LeaseWatch::start(probe)?;
        channel.report(Record::State(id))?;
        let taken = channel.take_activation(env, &mut || dismissal.check());
        let challenge = match taken {
            Ok(challenge) => challenge,
            Err(unused) => {
                if unused.was_received {
                    // The foreground relies on this record once it activated. No stream was
                    // touched and no worker can exist any more.
                    record_cleanup(&state)?;
                }
                return Err(unused.failure);
            }
        };
        Ok(Self {
            prelude,
            state,
            lease,
            challenge,
        })
    }
}

fn open_claimed_state(paths: &AttemptPaths) -> Result<(File, FileId, LeaseProbe), RoleFailure> {
    let ownership = open_private(&paths.root().with_file_name(paths.ownership_name()))?;
    let (state, id) = ownership
        .open_private_file(STATE_FILE, OFlags::RDWR)
        .map_err(|fault| RoleFailure::Failed(format!("popup state refused: {fault:?}")))?;
    let recorded = loop {
        // The foreground holds this lock only for single record operations.
        match StateLock::try_acquire(&state) {
            Some(lock) => break lock.state(),
            None => std::thread::sleep(POLL_INTERVAL),
        }
    };
    if recorded == Some(ServerState::Claimed) {
        Ok((state, id, LeaseProbe::open(paths)?))
    } else {
        Err(RoleFailure::failed("popup job is not claimed"))
    }
}

/// Activated recovery.
struct Recovery<'a> {
    env: &'a RoleEnv,
    channel: &'a Channel,
    dismissal: &'a Dismissal,
}

impl Recovery<'_> {
    fn check(&self) -> Result<(), RoleFailure> {
        self.dismissal.check()?;
        self.channel.require_quiet()
    }

    /// Runs the worker, ends it in every case, restores and records the cleanup.
    fn run(
        &self,
        joined: Joined,
        streams: OpenStreams,
        spawn_worker: RoleFactory,
        draw: Draw,
    ) -> Result<Record, RoleFailure> {
        let Joined {
            prelude,
            state,
            mut lease,
            challenge,
        } = joined;
        if let Err(failure) = self.check() {
            // No stream was touched and no worker can exist any more.
            record_cleanup(&state)?;
            return Err(failure);
        }
        let (streams, captured) = self.retain_streams(streams)?;
        if let Err(failure) = captured {
            // No worker can exist any more, so the originals must only be found unchanged.
            return conclude(&state, Err(failure), compare(self.env, &streams));
        }
        let spawn = spawn_worker(self.env);
        let launched = distinct_challenge(challenge, draw)
            .and_then(|distinct| Supervised::launch(self.env, prelude, spawn, distinct));
        let result = match launched {
            Err(failure) => Err(failure),
            Ok(mut worker) => {
                let result = self.supervise(&mut worker, &mut lease, prelude, challenge);
                // After success the child is already reaped and this only returns its status.
                if worker.finish(true) == FinalWait::Missing {
                    // Nothing proves that the worker stopped using the streams.
                    return Err(RoleFailure::failed("popup worker status is missing"));
                }
                result
            }
        };
        conclude(&state, result, restore(&streams))
    }

    /// Records the original stream state on a retained owner. Nothing is changed yet. A failure
    /// leaves the owner, which may still finish its record.
    fn retain_streams(
        &self,
        streams: OpenStreams,
    ) -> Result<(RetainedStreams, Result<(), RoleFailure>), RoleFailure> {
        let owner = Owner::start("handfest-recovery-streams", None).map_err(RoleFailure::failed)?;
        let adapter = Arc::clone(&self.env.adapter);
        let captured = owner.request(
            &self.env.clock,
            move |retained| -> Result<(), RoleFailure> {
                let (input, output) = streams().map_err(RoleFailure::failed)?;
                let snapshot = StreamSnapshot::capture(adapter, input, output)
                    .map_err(|refused| RoleFailure::from(refused.cause))?;
                *retained = Some(snapshot);
                Ok(())
            },
        );
        let settled = self.env.settle(&captured, &mut || self.check());
        Ok((owner, settled.and_then(|captured| captured)))
    }

    fn supervise(
        &self,
        worker: &mut Supervised,
        lease: &mut LeaseWatch,
        prelude: Prelude,
        challenge: [u8; 16],
    ) -> Result<Completion, RoleFailure> {
        let env = self.env;
        worker.await_binding(env, Record::Lock(prelude.lock), &mut || {
            self.check()?;
            lease.check(&env.clock)
        })?;
        lease.require_fresh(env, &mut || self.check())?;
        worker.activate(env)?;
        let mut watch = || {
            self.check()?;
            lease.check(&env.clock)
        };
        worker.await_ready(env, &mut watch)?;
        self.channel.report(Record::Ready(challenge))?;
        worker.await_completion(env, &mut watch)
    }
}

/// Owner of the original stream state. This thread never touches the streams itself.
type RetainedStreams = Owner<Option<StreamSnapshot>>;

/// Puts the streams back on their owner after the worker is gone. This has no limit of its own.
fn restore(streams: &RetainedStreams) -> Restoration {
    let restored = streams.request(&Clock::default(), |retained| {
        retained
            .as_ref()
            .map(|snapshot| snapshot.verify(snapshot.put_back()))
    });
    await_owner(&restored)
        .flatten()
        .unwrap_or_else(|| Restoration::Failed("popup stream owner ended".to_string()))
}

/// Compares the streams with their originals behind a capture that the role stopped waiting for. A
/// capture may never return, so this ends one cleanup grace after the failure. Without a complete
/// record nothing is proven.
fn compare(env: &RoleEnv, streams: &RetainedStreams) -> Restoration {
    let end = env.clock.now().plus(CLEANUP_GRACE);
    let compared = streams.request(&env.clock, |retained| {
        retained
            .as_ref()
            .map(|snapshot| snapshot.verify(Faults::default()))
    });
    match compared.wait(&env.clock, end.unwrap_or(env.limit)) {
        Waited::Ready(Some(restoration)) => restoration,
        _ => Restoration::Failed("popup streams were not recorded".to_string()),
    }
}

/// Records verified cleanup, then selects the report. Only a buffered-tail denial survives the loss
/// of the input terminal, and it leaves the state unchanged.
fn conclude(
    state: &Owner<File>,
    result: Result<Completion, RoleFailure>,
    restoration: Restoration,
) -> Result<Record, RoleFailure> {
    let lost = TailProof::TerminalLost;
    match (result, restoration) {
        (Ok(Completion::Tail(_)), Restoration::InputTerminalLost) => Ok(Record::Tail(lost)),
        (Ok(Completion::Tail(proof)), Restoration::Verified(_)) if proof == lost => {
            Ok(Record::Tail(lost))
        }
        (result, Restoration::Verified(_)) => {
            record_cleanup(state)?;
            Ok(match result? {
                Completion::Finished => Record::Finished,
                Completion::Tail(proof) => Record::Tail(proof),
            })
        }
        (Err(failure), _) => Err(failure),
        (Ok(_), Restoration::InputTerminalLost) => {
            Err(RoleFailure::failed("popup input terminal was lost"))
        }
        (Ok(_), Restoration::Failed(detail)) => Err(RoleFailure::Failed(detail)),
    }
}

/// Changes B to K on the retained description. This also runs after a cancellation, so it waits for
/// the lock without a limit of its own.
fn record_cleanup(state: &Owner<File>) -> Result<(), RoleFailure> {
    let recorded = state.request(&Clock::default(), |state| loop {
        if let Some(lock) = StateLock::try_acquire(state) {
            break lock.transition(ServerState::Claimed, ServerState::Cleaned);
        }
        std::thread::sleep(POLL_INTERVAL);
    });
    match await_owner(&recorded) {
        Some(Ok(())) => Ok(()),
        _ => Err(RoleFailure::failed("popup cleanup could not be recorded")),
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::os::fd::OwnedFd;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use rustix::fs::{fcntl_setfl, OFlags};
    use rustix::io::Errno;
    use rustix::termios::Termios;

    use super::*;
    use crate::tests::{
        claimed, eventually, prelude, spawned, Attempt, Child, Peer, Play, Terminal,
    };
    use crate::tmux::tmux_control::connected_pair;
    use crate::tmux::tmux_deadline::Tick;
    use crate::tmux::tmux_managed::Unactivated;
    use crate::tmux::tmux_modes::{DescriptorAdapter, SystemDescriptors};

    /// Runs a recovery with the challenge `A` on `terminal` and returns its report and status.
    fn recover(
        attempt: &Attempt,
        terminal: &Terminal,
        adapter: Arc<dyn DescriptorAdapter>,
        change: impl FnOnce(&mut RecoveryIo) + Send + 'static,
        play: Play,
        dismissal: Dismissal,
    ) -> (Vec<Record>, u8) {
        let (env, streams) = (attempt.env(adapter), terminal.streams());
        let worker = spawned(attempt, false, play);
        let child = Child::start(attempt, move |channel| {
            let mut io = RecoveryIo {
                channel,
                streams,
                spawn_worker: Box::new(move |_| worker),
                draw: fresh_token,
            };
            change(&mut io);
            serve_recovery(env, io, &dismissal)
        });
        child.activate(attempt, b"");
        child.finish()
    }

    fn no_worker() -> Play {
        Box::new(|_: &Peer| panic!("no worker starts"))
    }

    /// Cannot read the status flags of any stream.
    struct Unreadable;

    impl DescriptorAdapter for Unreadable {
        fn flags(&self, _fd: &OwnedFd) -> Result<OFlags, Errno> {
            Err(Errno::IO)
        }
    }

    #[test]
    fn tmux_recovery_records_no_cleanup_without_the_original_streams() {
        let system = || Arc::new(SystemDescriptors) as Arc<dyn DescriptorAdapter>;
        let refuse: fn(&mut RecoveryIo) =
            |io| io.streams = Box::new(|| Err(io::Error::from(Errno::MFILE)));
        for (label, adapter, change) in [
            ("unopened", system(), refuse),
            ("unreadable", Arc::new(Unreadable), |_| {}),
        ] {
            let (attempt, terminal) = (claimed(), Terminal::open());
            let before = terminal.settings();
            let dismissal = Dismissal::default();
            let finished = recover(&attempt, &terminal, adapter, change, no_worker(), dismissal);
            assert_eq!(finished, (vec![Record::Failed(1)], 1), "{label}");
            // Without the originals nothing can be compared, so the claim stays as it is.
            assert_eq!(attempt.state(), "B", "{label}");
            assert_eq!(terminal.settings(), before, "{label}");
        }
    }

    #[test]
    fn tmux_recovery_never_passes_its_own_challenge_on() {
        let (attempt, terminal) = (claimed(), Terminal::open());
        let finished = recover(
            &attempt,
            &terminal,
            Arc::new(SystemDescriptors),
            |io| io.draw = || Ok([b'A'; 16]),
            no_worker(),
            Dismissal::default(),
        );
        assert_eq!(finished, (vec![Record::Failed(1)], 1));
        assert_eq!(attempt.state(), "K", "no worker used the streams");
    }

    /// Dismisses recovery while it puts the streams back, behind its last regular check.
    struct Dismissing(Arc<AtomicBool>);

    impl DescriptorAdapter for Dismissing {
        fn set_flags(&self, fd: &OwnedFd, flags: OFlags) -> Result<(), Errno> {
            self.0.store(true, Ordering::SeqCst);
            SystemDescriptors.set_flags(fd, flags)
        }
    }

    #[test]
    fn tmux_recovery_dismissed_during_its_restoration_reports_no_success() {
        let (attempt, terminal) = (claimed(), Terminal::open());
        let dismissal = Dismissal::default();
        let adapter = Dismissing(Arc::clone(&dismissal.cancelled));
        let play = Box::new(|peer: &Peer| {
            let prelude = peer.receive(24);
            peer.send(&[b"L", &prelude[8..]].concat());
            let activation = peer.receive(17);
            peer.send(&[b"R", &activation[1..], b"F\0\x01"].concat());
            0
        });
        let finished = recover(
            &attempt,
            &terminal,
            Arc::new(adapter),
            |_| {},
            play,
            dismissal,
        );
        let ready = Record::Ready([b'A'; 16]);
        assert_eq!(finished, (vec![ready, Record::Failed(1)], 1));
        assert_eq!(attempt.state(), "K", "the cleanup itself was verified");
    }

    /// Attempt whose clock only the test moves, with its job already claimed.
    fn claimed_on_controlled_clock() -> (Attempt, Clock) {
        let clock = Clock::controlled(1_000, false);
        let attempt = Attempt::new(clock.clone(), Tick::from_ns(2_000_000_000));
        attempt.claim();
        (attempt, clock)
    }

    /// Recovery that must neither open a stream nor start a worker.
    fn untouched(attempt: &Attempt) -> Child {
        let env = attempt.env(Arc::new(SystemDescriptors));
        Child::start(attempt, move |channel| {
            let io = RecoveryIo {
                channel,
                streams: Box::new(|| panic!("streams stay untouched")),
                spawn_worker: Box::new(|_| panic!("no worker starts")),
                draw: fresh_token,
            };
            serve_recovery(env, io, &Dismissal::default())
        })
    }

    #[test]
    fn tmux_recovery_settles_an_activation_that_its_deadline_overtakes() {
        let expired = || (vec![Record::Failed(143)], 143);
        // Parts of the record that arrive after the deadline, before the parent gives up.
        let whole = [b'A'; 17];
        for (label, parts, state) in [
            ("whole", vec![&whole[..]], "K"),
            ("in two parts", vec![&whole[..5], &whole[5..]], "K"),
            ("never", vec![], "B"),
            ("incomplete", vec![&whole[..16]], "B"),
            ("foreign", vec![&[b'B'; 17][..]], "B"),
        ] {
            let (mut attempt, clock) = claimed_on_controlled_clock();
            let [due, late] = [(); 2].map(|()| Arc::new(AtomicBool::new(false)));
            let (source, is_due, was_seen) = (clock.clone(), Arc::clone(&due), Arc::clone(&late));
            let end = attempt.limit.ns();
            attempt.clock = clock.watched(move |_| {
                if is_due.load(Ordering::SeqCst) {
                    source.set_ns(end);
                    was_seen.store(true, Ordering::SeqCst);
                }
            });
            let child = untouched(&attempt);
            let lock = attempt.paths.root().join("control");
            child.parent.send(&prelude(attempt.limit.ns(), &lock));
            assert_eq!(child.parent.receive(17).len(), 17, "{label}");
            // The next sample is itself the first one at the deadline. It ends the timely wait, and
            // none need follow it.
            due.store(true, Ordering::SeqCst);
            eventually("late sample", || late.load(Ordering::SeqCst));
            std::thread::sleep(POLL_INTERVAL * 4);
            for part in parts {
                child.parent.send(part);
                std::thread::sleep(POLL_INTERVAL * 2);
            }
            let settled = child.settle();
            assert_eq!(settled, expired(), "{label}");
            assert_eq!(attempt.state(), state, "{label}");
        }
    }

    #[test]
    fn tmux_recovery_keeps_an_activation_that_it_reads_in_its_last_pass() {
        // The record is already there when the first pass finds the deadline or the dismissal.
        for (expires, failure) in [
            (true, RoleFailure::Expired),
            (false, RoleFailure::Cancelled),
        ] {
            let (attempt, clock) = claimed_on_controlled_clock();
            let env = attempt.env(Arc::new(SystemDescriptors));
            let (near, far) = connected_pair().unwrap();
            fcntl_setfl(&far, OFlags::NONBLOCK).unwrap();
            Channel::new(near).activate([b'A'; 16]).unwrap();
            if expires {
                clock.set_ns(attempt.limit.ns());
            }
            let mut check = || {
                if expires {
                    Ok(())
                } else {
                    Err(RoleFailure::Cancelled)
                }
            };
            let taken = Channel::new(far).take_activation(&env, &mut check);
            let unused = Unactivated {
                failure,
                was_received: true,
            };
            assert_eq!(taken, Err(unused));
        }
    }

    /// Counts every write. If it drifts, a later comparison finds other flags than the capture.
    #[derive(Default)]
    struct Observing {
        drifts: bool,
        was_captured: AtomicBool,
        writes: AtomicUsize,
    }

    impl DescriptorAdapter for Observing {
        fn flags(&self, fd: &OwnedFd) -> Result<OFlags, Errno> {
            let flags = SystemDescriptors.flags(fd)?;
            let drifts = self.drifts && self.was_captured.load(Ordering::SeqCst);
            Ok(if drifts {
                flags ^ OFlags::APPEND
            } else {
                flags
            })
        }

        fn attributes(&self, fd: &OwnedFd) -> Result<Termios, Errno> {
            let attributes = SystemDescriptors.attributes(fd);
            self.was_captured.store(true, Ordering::SeqCst);
            attributes
        }

        fn set_attributes(&self, _fd: &OwnedFd, _attributes: &Termios) -> Result<(), Errno> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn set_flags(&self, _fd: &OwnedFd, _flags: OFlags) -> Result<(), Errno> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn tmux_recovery_settles_a_capture_that_its_deadline_overtakes() {
        for (label, drifts, opens, state) in [
            ("unchanged", false, true, "K"),
            ("unopened", false, false, "B"),
            ("changed", true, true, "B"),
        ] {
            let ((attempt, clock), terminal) = (claimed_on_controlled_clock(), Terminal::open());
            let before = terminal.settings();
            let (streams, limit) = (terminal.streams(), attempt.limit);
            let change = move |io: &mut RecoveryIo| {
                io.streams = Box::new(move || {
                    // The recovery gives up while its streams are still being opened.
                    clock.set_ns(limit.ns());
                    std::thread::sleep(POLL_INTERVAL * 10);
                    let opened = streams();
                    let refused = || io::Error::from(Errno::MFILE);
                    opened.and_then(|opened| opens.then_some(opened).ok_or_else(refused))
                });
            };
            let observing = Arc::new(Observing {
                drifts,
                ..Observing::default()
            });
            let (adapter, dismissal) = (Arc::clone(&observing), Dismissal::default());
            let finished = recover(&attempt, &terminal, adapter, change, no_worker(), dismissal);
            assert_eq!(finished, (vec![Record::Failed(143)], 143), "{label}");
            assert_eq!(attempt.state(), state, "{label}");
            assert_eq!(terminal.settings(), before, "{label}");
            let writes = observing.writes.load(Ordering::SeqCst);
            assert_eq!(writes, 0, "{label}: the comparison changes nothing");
        }
    }

    #[test]
    fn tmux_recovery_waits_one_grace_for_a_capture_that_never_returns() {
        let ((attempt, clock), terminal) = (claimed_on_controlled_clock(), Terminal::open());
        let observing = Arc::new(Observing::default());
        let (env, streams) = (attempt.env(observing.clone()), terminal.streams());
        let started = Arc::new(AtomicBool::new(false));
        let (release, held) = std::sync::mpsc::channel::<()>();
        let starting = Arc::clone(&started);
        let child = Child::start(&attempt, move |channel| {
            let io = RecoveryIo {
                channel,
                streams: Box::new(move || {
                    starting.store(true, Ordering::SeqCst);
                    // Ends when the test lets go of its side.
                    let _ = held.recv();
                    streams()
                }),
                spawn_worker: Box::new(|_| panic!("no worker starts")),
                draw: fresh_token,
            };
            serve_recovery(env, io, &Dismissal::default())
        });
        child.activate(&attempt, b"");
        eventually("capture", || started.load(Ordering::SeqCst));
        let end = attempt.limit.plus(Duration::from_millis(250)).unwrap();
        // Enough samples at one tick show that recovery waits there. The first fix its end.
        for now in [attempt.limit.ns(), end.ns() - 1] {
            clock.set_ns(now);
            let seen = clock.samples(None);
            eventually("wait for the capture", || clock.samples(None) > seen + 20);
        }
        clock.set_ns(end.ns());
        eventually("end of recovery", || child.running.is_finished());
        assert_eq!(child.finish(), (vec![Record::Failed(143)], 143));
        assert_eq!(attempt.state(), "B", "nothing is proven");

        // The capture and its comparison still end, but they change and record nothing.
        drop(release);
        eventually("late capture", || Arc::strong_count(&observing) == 1);
        assert!(observing.was_captured.load(Ordering::SeqCst));
        assert_eq!(observing.writes.load(Ordering::SeqCst), 0);
        assert_eq!(attempt.state(), "B");
    }
}
