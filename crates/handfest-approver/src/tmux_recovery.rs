//! Recovery process: sole owner of the reader worker from its creation to the final wait and the
//! verified restoration.

use std::fs::File;
use std::sync::Arc;

use rustix::fs::OFlags;

use super::tmux_control::fresh_token;
use super::tmux_deadline::{AttemptPaths, Clock, Owner, Role, POLL_INTERVAL};
use super::tmux_lifetime::{ServerState, StateLock, STATE_FILE};
use super::tmux_managed::{Channel, Prelude, Record, RoleEnv, RoleFailure, TailProof};
use super::tmux_managed_cleanup::{
    await_owner, distinct_challenge, open_private, role_process, Completion, Dismissal, Draw,
    FinalWait, LeaseProbe, LeaseWatch, SpawnRole, Supervised,
};
use super::tmux_modes::{Restoration, StreamSnapshot};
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
        let challenge = channel.await_activation(env, &mut || dismissal.check())?;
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
        let streams = self.retain_streams(streams)?;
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

    /// Records the original stream state on a retained owner. Nothing is changed yet.
    fn retain_streams(&self, streams: OpenStreams) -> Result<RetainedStreams, RoleFailure> {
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
        self.env.settle(&captured, &mut || self.check())??;
        Ok(owner)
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
    use std::sync::atomic::{AtomicBool, Ordering};

    use rustix::fs::OFlags;
    use rustix::io::Errno;

    use super::*;
    use crate::tests::{claimed, spawned, Attempt, Child, Peer, Play, Terminal};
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
}
