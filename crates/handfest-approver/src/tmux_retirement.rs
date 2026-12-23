//! Proof that no job of a reservation is left: terminal record, exclusion, kernel binding and
//! process completion.

use std::fs::File;
use std::os::unix::fs::FileExt;

use nix::errno::Errno;
use nix::sys::signal::kill;
use nix::unistd::Pid;

use super::tmux_launch::Disposition;
use super::tmux_lifetime::{
    observe_binding, BindingEvidence, ExclusiveLock, KernelBinding, Registration, ServerState,
    REGISTRATION_BYTES,
};
use super::tmux_reservation::Ownership;

/// How far one popup got on its way to a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dispatch {
    /// No program byte was offered to any sender or runner.
    Withheld,
    /// The only send failed terminally without transferring a byte.
    ZeroTransfer,
    /// A job may exist, may have existed or may still appear.
    Possible,
    /// An injected runner received the attempt. No later observation withdraws its possible job.
    HandedOff,
}

/// Evidence that returns one reservation. Only this module creates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReleaseProof {
    Undispatched(Sealed),
    Registered(ServerState, Sealed),
}

/// Keeps the proof variants from being built elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sealed(());

impl ReleaseProof {
    /// Whether the registered job finished with every restoration verified.
    pub(crate) fn is_finished(self) -> bool {
        matches!(self, Self::Registered(ServerState::Finished, _))
    }
}

/// Result of one bounded release probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Release {
    /// Nothing contradicts a later proof.
    Pending,
    /// A readable record contradicts a finished job.
    Contradicted(ServerState),
    /// The lifetime record is readable and malformed.
    Malformed,
    /// The registered job is gone and left no release record. No proof can follow.
    Quarantined,
    Proven(ReleaseProof),
}

/// The one kernel comparison for every platform tag.
fn is_same_kernel(registered: &KernelBinding, observed: &BindingEvidence) -> bool {
    observed.established && *registered == observed.binding
}

/// Local process facts. Production asks the kernel without sending a signal.
pub(crate) trait ProcessView {
    fn binding(&self, lifetime: &File) -> Option<BindingEvidence>;
    /// Whether the process ID positively has no process.
    fn is_absent(&self, process: i32) -> bool;
}

pub(crate) struct LocalProcesses;

impl ProcessView for LocalProcesses {
    fn binding(&self, lifetime: &File) -> Option<BindingEvidence> {
        observe_binding(lifetime).ok()
    }

    fn is_absent(&self, process: i32) -> bool {
        is_absence(kill(Pid::from_raw(process), None))
    }
}

/// Only a missing process proves absence. A refused query still has a process to protect.
pub(crate) fn is_absence(query: nix::Result<()>) -> bool {
    query == Err(Errno::ESRCH)
}

fn read_registration(lifetime: &File) -> Option<Vec<u8>> {
    let mut record = [0; REGISTRATION_BYTES + 1];
    let length = lifetime.read_at(&mut record, 0).ok()?;
    Some(record[..length].to_vec())
}

/// Facts about the submission that the calling thread fixed before it let go of the attempt.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SubmissionFacts {
    pub(crate) dispatch: Dispatch,
    pub(crate) client: Disposition,
}

/// Probes once. Every lock is released again before this returns.
pub(crate) fn probe_release(
    ownership: &Ownership,
    facts: SubmissionFacts,
    processes: &dyn ProcessView,
) -> Release {
    let state = ownership.lock_state().and_then(|lock| lock.state());
    match state {
        None => Release::Pending,
        Some(
            terminal @ (ServerState::Refused | ServerState::Abandoned | ServerState::Finished),
        ) => probe_registered(ownership, terminal, processes),
        Some(claimed @ (ServerState::Claimed | ServerState::Cleaned)) => {
            match completed_registration(ownership, claimed, processes) {
                Ok(()) => Release::Quarantined,
                Err(_) => Release::Contradicted(claimed),
            }
        }
        Some(state) => probe_undispatched(ownership, facts).unwrap_or(Release::Contradicted(state)),
    }
}

fn probe_registered(
    ownership: &Ownership,
    terminal: ServerState,
    processes: &dyn ProcessView,
) -> Release {
    match completed_registration(ownership, terminal, processes) {
        Ok(()) => Release::Proven(ReleaseProof::Registered(terminal, Sealed(()))),
        Err(release) => release,
    }
}

/// Requires exclusion, the matching kernel, the positive absence of the registered process and an
/// unchanged record.
fn completed_registration(
    ownership: &Ownership,
    recorded: ServerState,
    processes: &dyn ProcessView,
) -> Result<(), Release> {
    let lifetime = ownership.lifetime();
    let _exclusion = ExclusiveLock::try_acquire(lifetime).ok_or(Release::Pending)?;
    let record = read_registration(lifetime).ok_or(Release::Pending)?;
    let registration = Registration::decode(&record).ok_or(Release::Malformed)?;
    let is_gone = processes
        .binding(lifetime)
        .is_some_and(|observed| is_same_kernel(&registration.binding, &observed))
        && processes.is_absent(registration.process);
    let is_unchanged = || {
        let state = ownership.lock_state().and_then(|lock| lock.state());
        state == Some(recorded) && read_registration(lifetime) == Some(registration.encode())
    };
    if is_gone && is_unchanged() {
        Ok(())
    } else {
        Err(Release::Pending)
    }
}

/// Without a possible job the closed admission, the empty lifetime record and the final wait of the
/// submission client prove that nothing was created.
fn probe_undispatched(ownership: &Ownership, facts: SubmissionFacts) -> Option<Release> {
    match facts.dispatch {
        Dispatch::Possible | Dispatch::HandedOff => return None,
        Dispatch::Withheld | Dispatch::ZeroTransfer => {}
    }
    if facts.client == Disposition::Pending {
        return Some(Release::Pending);
    }
    let lifetime = ownership.lifetime();
    let Some(_exclusion) = ExclusiveLock::try_acquire(lifetime) else {
        return Some(Release::Pending);
    };
    let is_empty = read_registration(lifetime).is_some_and(|record| record.is_empty());
    let is_closed = ownership.close() == Some(ServerState::Closed);
    Some(if is_empty && is_closed {
        Release::Proven(ReleaseProof::Undispatched(Sealed(())))
    } else {
        Release::Pending
    })
}
