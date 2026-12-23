//! Process creation on a reserved slot thread that stays responsible until the child is reaped.
//!
//! The requester borrows the child through [`OwnedChild`]. Losing that handle, an expired offer or
//! an abandoned launch returns the child to the slot, which terminates and reaps it.

use std::io;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use super::tmux_deadline::{Clock, Observed, Tick, POLL_INTERVAL};

/// Launches that may be outstanding in this process, including children awaiting their reap.
const MAX_LAUNCHES: usize = 64;

/// Longest pause between two reap attempts of an abandoned child.
const REAP_BACKOFF: Duration = Duration::from_millis(25);

static LAUNCHES: AtomicUsize = AtomicUsize::new(0);

/// Wait and termination of one owned child.
pub(crate) trait Waitable: Send {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>>;
    fn terminate(&mut self) -> io::Result<()>;
}

impl Waitable for Child {
    fn poll_status(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait()
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.kill()
    }
}

/// Final knowledge about the process of one launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Disposition {
    /// Creation or reap is still outstanding.
    Pending,
    /// No process was created.
    NeverSpawned,
    Reaped(ExitStatus),
    /// The operating system reports that no waitable child exists. Its status is unknown.
    NotWaitable,
}

/// New child with the parent ends of its pipes.
pub(crate) struct Spawned<P> {
    pub(crate) child: Box<dyn Waitable>,
    pub(crate) pipes: P,
}

enum Handoff<P> {
    Starting,
    Failed(io::Error),
    Offered(Spawned<P>),
    Taken,
    Returned(Box<dyn Waitable>),
    Closed,
}

/// State shared by the slot thread, the requester and the taken child.
struct Shared<P> {
    handoff: Mutex<Handoff<P>>,
    changed: Condvar,
    disposition: Mutex<Disposition>,
    abandoned: AtomicBool,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section only moves complete values, so a poisoned lock is still consistent.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Read-only view of the disposition that outlives the requester.
#[cfg(unix)]
pub(crate) trait DispositionSource: Send + Sync {
    fn disposition(&self) -> Disposition;
}

#[cfg(unix)]
impl<P: Send> DispositionSource for Shared<P> {
    fn disposition(&self) -> Disposition {
        *lock(&self.disposition)
    }
}

/// Counts one outstanding launch.
struct Permit;

impl Permit {
    fn acquire() -> io::Result<Self> {
        let reserved = LAUNCHES.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |count| {
            (count < MAX_LAUNCHES).then_some(count + 1)
        });
        match reserved {
            Ok(_) => Ok(Self),
            Err(_) => Err(io::Error::other("launch capacity exhausted")),
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        LAUNCHES.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Requester side of one launch.
pub(crate) struct Launch<P: Send + 'static> {
    shared: Arc<Shared<P>>,
}

/// Result of waiting for the child.
pub(crate) enum Taken<P: Send + 'static> {
    Child(OwnedChild<P>, P),
    Failed(io::Error),
    Expired,
}

impl<P: Send + 'static> Launch<P> {
    /// Reserves a slot thread and creates the process there, unless `limit` is reached first.
    pub(crate) fn start(
        clock: &Clock,
        limit: Tick,
        spawn: impl FnOnce() -> io::Result<Spawned<P>> + Send + 'static,
    ) -> io::Result<Self> {
        let permit = Permit::acquire()?;
        let shared = Arc::new(Shared {
            handoff: Mutex::new(Handoff::Starting),
            changed: Condvar::new(),
            disposition: Mutex::new(Disposition::Pending),
            abandoned: AtomicBool::new(false),
        });
        let slot = Slot {
            shared: Arc::clone(&shared),
            clock: clock.clone(),
            limit,
        };
        thread::Builder::new()
            .name("handfest-launch".to_string())
            .spawn(move || {
                slot.run(spawn);
                drop(permit);
            })?;
        Ok(Self { shared })
    }

    /// Takes the child strictly before `limit`. A later or missing offer stays with the slot.
    pub(crate) fn take(&self, clock: &Clock, limit: Tick) -> Taken<P> {
        loop {
            if let Some(taken) = self.try_take(clock, limit) {
                return taken;
            }
            if !clock.now().is_before(limit) {
                self.shared.abandoned.store(true, Ordering::SeqCst);
                self.shared.changed.notify_all();
                return Taken::Expired;
            }
            clock.pause(limit);
        }
    }

    fn try_take(&self, clock: &Clock, limit: Tick) -> Option<Taken<P>> {
        let mut handoff = lock(&self.shared.handoff);
        if matches!(*handoff, Handoff::Starting) || !clock.now().is_before(limit) {
            return None;
        }
        match std::mem::replace(&mut *handoff, Handoff::Taken) {
            Handoff::Offered(Spawned { child, pipes }) => {
                let owned = OwnedChild {
                    child: Some(child),
                    shared: Arc::clone(&self.shared),
                };
                Some(Taken::Child(owned, pipes))
            }
            Handoff::Failed(err) => Some(Taken::Failed(err)),
            _ => Some(Taken::Expired),
        }
    }

    #[cfg(unix)]
    pub(crate) fn disposition(&self) -> Arc<dyn DispositionSource> {
        Arc::clone(&self.shared) as Arc<dyn DispositionSource>
    }
}

impl<P: Send + 'static> Drop for Launch<P> {
    fn drop(&mut self) {
        self.shared.abandoned.store(true, Ordering::SeqCst);
        self.shared.changed.notify_all();
    }
}

/// Exclusive use of a running child. Dropping an unfinished child returns it to its slot.
pub(crate) struct OwnedChild<P: Send + 'static> {
    child: Option<Box<dyn Waitable>>,
    shared: Arc<Shared<P>>,
}

impl<P: Send + 'static> OwnedChild<P> {
    /// Observes the final status once. An error keeps the child.
    pub(crate) fn poll_status(
        &mut self,
        clock: &Clock,
    ) -> Observed<io::Result<Option<ExitStatus>>> {
        let result = match &mut self.child {
            Some(child) => child.poll_status(),
            None => Err(io::Error::other("child status was already observed")),
        };
        if let Ok(Some(status)) = &result {
            self.child = None;
            *lock(&self.shared.disposition) = Disposition::Reaped(*status);
            *lock(&self.shared.handoff) = Handoff::Closed;
            self.shared.changed.notify_all();
        }
        Observed::after(clock, || result)
    }

    /// Requests termination of this child only. The slot repeats a failed request after drop.
    pub(crate) fn terminate(&mut self) {
        if let Some(child) = &mut self.child {
            drop(child.terminate());
        }
    }

    /// Terminates the child and waits for its reap up to `cutoff`.
    pub(crate) fn stop(mut self, clock: &Clock, cutoff: Tick) {
        self.terminate();
        while !matches!(
            self.poll_status(clock).admit(cutoff),
            Ok(Ok(Some(_))) | Err(_)
        ) {
            clock.pause(cutoff);
        }
    }
}

impl<P: Send + 'static> Drop for OwnedChild<P> {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            *lock(&self.shared.handoff) = Handoff::Returned(child);
            self.shared.changed.notify_all();
        }
    }
}

struct Slot<P> {
    shared: Arc<Shared<P>>,
    clock: Clock,
    limit: Tick,
}

impl<P> Slot<P> {
    fn is_withdrawn(&self) -> bool {
        self.shared.abandoned.load(Ordering::SeqCst) || !self.clock.now().is_before(self.limit)
    }

    fn settle(&self, disposition: Disposition) {
        *lock(&self.shared.disposition) = disposition;
    }

    fn run(self, spawn: impl FnOnce() -> io::Result<Spawned<P>>) {
        if self.is_withdrawn() {
            self.settle(Disposition::NeverSpawned);
            *lock(&self.shared.handoff) = Handoff::Closed;
            return;
        }
        match spawn() {
            Err(err) => {
                self.settle(Disposition::NeverSpawned);
                *lock(&self.shared.handoff) = Handoff::Failed(err);
            }
            Ok(spawned) => {
                *lock(&self.shared.handoff) = Handoff::Offered(spawned);
                if let Some(child) = self.await_return() {
                    self.settle(reap(child));
                }
            }
        }
    }

    /// Waits until the child is back or its status was observed by the requester.
    fn await_return(&self) -> Option<Box<dyn Waitable>> {
        let mut handoff = lock(&self.shared.handoff);
        loop {
            let withdrawn = self.is_withdrawn();
            match std::mem::replace(&mut *handoff, Handoff::Closed) {
                Handoff::Offered(spawned) if withdrawn => return Some(spawned.child),
                Handoff::Returned(child) => return Some(child),
                Handoff::Closed => return None,
                other => *handoff = other,
            }
            let waited = self
                .shared
                .changed
                .wait_timeout(handoff, POLL_INTERVAL)
                .unwrap_or_else(PoisonError::into_inner);
            handoff = waited.0;
        }
    }
}

/// Terminates and reaps an abandoned child, however long the operating system needs.
fn reap(mut child: Box<dyn Waitable>) -> Disposition {
    let mut backoff = POLL_INTERVAL;
    loop {
        // A failed request is repeated. The wait below decides about completion.
        drop(child.terminate());
        match child.poll_status() {
            Ok(Some(status)) => return Disposition::Reaped(status),
            Err(err) if is_not_waitable(&err) => return Disposition::NotWaitable,
            Ok(None) | Err(_) => {}
        }
        thread::sleep(backoff);
        backoff = (backoff * 2).min(REAP_BACKOFF);
    }
}

#[cfg(unix)]
fn is_not_waitable(err: &io::Error) -> bool {
    err.raw_os_error() == Some(rustix::io::Errno::CHILD.raw_os_error())
}

#[cfg(not(unix))]
const fn is_not_waitable(_err: &io::Error) -> bool {
    false
}

/// Creates the process of `command` and hands its pipes to `connect`.
pub(crate) fn spawn_with<P>(
    mut command: Command,
    connect: impl FnOnce(&mut Child) -> io::Result<P>,
) -> io::Result<Spawned<P>> {
    let mut child = command.spawn()?;
    // The builder may hold copies of child endpoints.
    drop(command);
    match connect(&mut child) {
        Ok(pipes) => Ok(Spawned {
            child: Box::new(child),
            pipes,
        }),
        Err(err) => {
            reap(Box::new(child));
            Err(err)
        }
    }
}
