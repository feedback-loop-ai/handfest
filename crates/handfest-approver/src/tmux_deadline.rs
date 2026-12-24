//! Portable monotonic observations, retained owner threads and the private attempt path codec.
//!
//! Every value that can affect a decision is an [`Observed`] stamped after its operation returned
//! and reaches the decision only through [`Observed::admit`].

use std::io;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// Longest single pause between two observations of the same condition.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// Point on the monotonic clock, in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Tick(u64);

impl Tick {
    pub(crate) const fn from_ns(ns: u64) -> Self {
        Self(ns)
    }

    #[cfg(unix)]
    pub(crate) const fn ns(self) -> u64 {
        self.0
    }

    /// Checked addition. An unrepresentable deadline never becomes a shorter or later one.
    pub(crate) fn plus(self, span: Duration) -> Option<Self> {
        u64::try_from(span.as_nanos())
            .ok()
            .and_then(|ns| self.0.checked_add(ns))
            .map(Self)
    }

    /// The one strict comparison. Equality is expired.
    pub(crate) const fn is_before(self, limit: Self) -> bool {
        self.0 < limit.0
    }

    /// Remaining span up to `limit`, zero once it is reached.
    pub(crate) const fn until(self, limit: Self) -> Duration {
        Duration::from_nanos(limit.0.saturating_sub(self.0))
    }
}

/// Monotonic clock. Test builds can substitute a controlled tick shared between threads.
#[derive(Debug, Clone, Default)]
pub(crate) struct Clock {
    #[cfg(test)]
    controlled: Option<Controlled>,
    #[cfg(test)]
    watcher: Option<Watcher>,
}

/// Test-only hook that runs before each sample with the name of the sampling thread.
#[cfg(test)]
#[derive(Clone)]
struct Watcher(std::sync::Arc<dyn Fn(&str) + Send + Sync>);

#[cfg(test)]
impl std::fmt::Debug for Watcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Watcher")
    }
}

/// Test-only tick source. `stepping` advances by each pause, otherwise only the test advances it.
#[cfg(test)]
#[derive(Debug, Clone)]
struct Controlled {
    now: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// How often each thread read the clock. It shows that a waiting thread took its next sample.
    samples: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<thread::ThreadId, u64>>>,
    stepping: bool,
}

impl Clock {
    pub(crate) fn now(&self) -> Tick {
        #[cfg(test)]
        if let Some(Watcher(watch)) = &self.watcher {
            watch(thread::current().name().unwrap_or_default());
        }
        #[cfg(test)]
        if let Some(controlled) = &self.controlled {
            let now = controlled.now.load(std::sync::atomic::Ordering::SeqCst);
            let mut samples = controlled.samples.lock().unwrap();
            *samples.entry(thread::current().id()).or_default() += 1;
            return Tick(now);
        }
        system_tick()
    }

    /// Sleeps for at most [`POLL_INTERVAL`] and never past `limit`.
    pub(crate) fn pause(&self, limit: Tick) {
        let span = self.now().until(limit).min(POLL_INTERVAL);
        #[cfg(test)]
        if let Some(controlled) = &self.controlled {
            controlled.pause(span);
            return;
        }
        thread::sleep(span);
    }
}

#[cfg(test)]
impl Controlled {
    fn pause(&self, span: Duration) {
        if self.stepping {
            let step = u64::try_from(span.as_nanos()).unwrap().max(1);
            self.now
                .fetch_add(step, std::sync::atomic::Ordering::SeqCst);
        } else {
            thread::sleep(Duration::from_micros(200));
        }
    }
}

#[cfg(test)]
impl Clock {
    /// Clock at `ms` that moves only when the test calls [`Clock::set_ns`]. A `stepping` clock
    /// also advances by exactly the requested span on every pause.
    pub(crate) fn controlled(ms: u64, stepping: bool) -> Self {
        let now = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(ms * 1_000_000));
        Self {
            controlled: Some(Controlled {
                now,
                samples: std::sync::Arc::default(),
                stepping,
            }),
            watcher: None,
        }
    }

    /// Same clock with a hook that decides from the sampling thread what happens before a sample.
    pub(crate) fn watched(&self, watch: impl Fn(&str) + Send + Sync + 'static) -> Self {
        Self {
            watcher: Some(Watcher(std::sync::Arc::new(watch))),
            ..self.clone()
        }
    }

    /// Finished samples of `thread`, or of all threads together.
    pub(crate) fn samples(&self, thread: Option<thread::ThreadId>) -> u64 {
        let controlled = self.controlled.as_ref().expect("controlled clock");
        let samples = controlled.samples.lock().unwrap();
        match thread {
            Some(thread) => samples.get(&thread).copied().unwrap_or_default(),
            None => samples.values().sum(),
        }
    }

    /// Moves the clock forward to `ns`. It never goes back.
    #[cfg(unix)]
    pub(crate) fn advance_to(&self, ns: u64) {
        let controlled = self.controlled.as_ref().expect("controlled clock");
        controlled
            .now
            .fetch_max(ns, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn set_ns(&self, ns: u64) {
        let controlled = self.controlled.as_ref().expect("controlled clock");
        controlled
            .now
            .store(ns, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(unix)]
fn system_tick() -> Tick {
    let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    let span = Duration::try_from(now).unwrap_or(Duration::MAX);
    // An unrepresentable clock reads as the end of time, so every deadline is expired.
    Tick(u64::try_from(span.as_nanos()).unwrap_or(u64::MAX))
}

#[cfg(not(unix))]
fn system_tick() -> Tick {
    static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let span = ORIGIN.get_or_init(std::time::Instant::now).elapsed();
    Tick(u64::try_from(span.as_nanos()).unwrap_or(u64::MAX))
}

/// Value together with the tick sampled after the operation that produced it returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Observed<T> {
    value: T,
    at: Tick,
}

/// The observation completed at or after its limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Expired;

impl<T> Observed<T> {
    /// Runs `operation`, then samples the clock.
    pub(crate) fn after(clock: &Clock, operation: impl FnOnce() -> T) -> Self {
        let value = operation();
        Self {
            value,
            at: clock.now(),
        }
    }

    #[cfg(unix)]
    pub(crate) const fn at(&self) -> Tick {
        self.at
    }

    /// Inspects a value that does not decide anything by itself.
    #[cfg(unix)]
    pub(crate) const fn value(&self) -> &T {
        &self.value
    }

    /// Separates a value observed strictly before `limit` from a late one.
    pub(crate) fn split(self, limit: Tick) -> Result<T, T> {
        if self.at.is_before(limit) {
            Ok(self.value)
        } else {
            Err(self.value)
        }
    }

    /// Yields the value only when it was observed strictly before `limit`.
    pub(crate) fn admit(self, limit: Tick) -> Result<T, Expired> {
        self.split(limit).map_err(|_| Expired)
    }
}

type Job<S> = Box<dyn FnOnce(&mut S) + Send>;

/// Retained thread that owns `S` and runs requests in order.
///
/// Dropping the handle lets already accepted requests finish. It never interrupts one, so work
/// that is blocked in the operating system keeps its resources until it really returns.
pub(crate) struct Owner<S> {
    jobs: mpsc::Sender<Job<S>>,
}

/// Sending half of one [`Pending`] reply.
pub(crate) struct Reply<T> {
    send: mpsc::SyncSender<Observed<T>>,
}

/// Awaited reply of one owner job.
pub(crate) struct Pending<T> {
    reply: mpsc::Receiver<Observed<T>>,
}

/// Connects one reply with its bounded wait.
pub(crate) fn reply_pair<T>() -> (Reply<T>, Pending<T>) {
    let (send, reply) = mpsc::sync_channel(1);
    (Reply { send }, Pending { reply })
}

impl<T> Reply<T> {
    /// Stamps the finished `value`. The requester may have stopped waiting. The effect stays with
    /// the owner state.
    pub(crate) fn send(self, clock: &Clock, value: T) {
        drop(self.send.send(Observed::after(clock, || value)));
    }
}

/// What a bounded wait on an owner produced.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Waited<T> {
    /// Observed strictly before the limit.
    Ready(T),
    /// Still outstanding at the limit, or completed at or after it.
    Expired,
    /// The owner ended without a reply.
    Lost,
}

impl<S: Send + 'static> Owner<S> {
    pub(crate) fn start(name: &str, state: S) -> io::Result<Self> {
        let (jobs, queue) = mpsc::channel::<Job<S>>();
        thread::Builder::new()
            .name(name.to_string())
            .spawn(move || {
                let mut state = state;
                while let Ok(job) = queue.recv() {
                    job(&mut state);
                }
            })?;
        Ok(Self { jobs })
    }

    /// Queues `work` without blocking. The reply is stamped on the owner thread.
    pub(crate) fn request<T: Send + 'static>(
        &self,
        clock: &Clock,
        work: impl FnOnce(&mut S) -> T + Send + 'static,
    ) -> Pending<T> {
        let (reply, pending) = reply_pair();
        let clock = clock.clone();
        let job: Job<S> = Box::new(move |state| reply.send(&clock, work(state)));
        // A lost owner drops the job and its reply sender, which the requester sees as `Lost`.
        drop(self.jobs.send(job));
        pending
    }
}

impl<T> Pending<T> {
    /// Takes the reply when it already arrived. `Err` reports a lost owner.
    pub(crate) fn poll(&self) -> Result<Option<Observed<T>>, Expired> {
        match self.reply.try_recv() {
            Ok(observed) => Ok(Some(observed)),
            Err(mpsc::TryRecvError::Empty) => Ok(None),
            Err(mpsc::TryRecvError::Disconnected) => Err(Expired),
        }
    }

    /// Waits until the reply arrives or `limit` is reached. A late reply keeps its stamp.
    pub(crate) fn observe(
        &self,
        clock: &Clock,
        limit: Tick,
    ) -> Result<Option<Observed<T>>, Expired> {
        loop {
            let arrived = self.poll()?;
            if arrived.is_some() || !clock.now().is_before(limit) {
                return Ok(arrived);
            }
            clock.pause(limit);
        }
    }

    /// Waits as [`Self::observe`] and yields only a reply in time.
    pub(crate) fn wait(&self, clock: &Clock, limit: Tick) -> Waited<T> {
        match self.observe(clock, limit) {
            Ok(Some(observed)) => observed.admit(limit).map_or(Waited::Expired, Waited::Ready),
            Ok(None) => Waited::Expired,
            Err(_) => Waited::Lost,
        }
    }
}

#[cfg(unix)]
pub(crate) use self::paths::{AttemptPaths, PopupPaths, Role};

#[cfg(unix)]
pub(crate) mod paths {
    //! Strict codec for the reserved directory names that carry the caller deadline.

    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use super::Tick;
    use crate::prompt::PromptError;

    pub(crate) const ATTEMPT_PREFIX: &str = "handfest-tmux-v1-";
    pub(crate) const PARENT_PREFIX: &str = "handfest-private-";

    pub(crate) const DISPLAY_FILE: &str = "display.txt";
    pub(crate) const RESULT_FILE: &str = "result.txt";
    /// Private evidence beside an approving result.
    pub(crate) const CONFIRMATION_FILE: &str = "confirmed.v1";

    /// Managed process role selected by the exact directory below the attempt root.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Role {
        Foreground,
        Recovery,
        Worker,
    }

    impl Role {
        const fn directory(self) -> &'static str {
            match self {
                Self::Foreground => "proposal",
                Self::Recovery => "proposal/recovery",
                Self::Worker => "proposal/worker",
            }
        }
    }

    /// Decoded location of one managed attempt.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct AttemptPaths {
        parent: PathBuf,
        basename: String,
        deadline: Tick,
    }

    /// Classification of a hidden helper's display and result pair.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum PopupPaths {
        Ordinary,
        Managed(AttemptPaths, Role),
    }

    impl AttemptPaths {
        pub(crate) fn decode(parent: &Path, basename: &str) -> Result<Self, PromptError> {
            let fields: Vec<&str> = basename
                .strip_prefix(ATTEMPT_PREFIX)
                .map(|rest| rest.split('-').collect())
                .unwrap_or_default();
            let numbers: Vec<u64> = fields.iter().filter_map(|raw| canonical(raw)).collect();
            match numbers[..] {
                [deadline, pid, _] if fields.len() == 3 && deadline > 0 && pid > 0 => Ok(Self {
                    parent: parent.to_path_buf(),
                    basename: basename.to_string(),
                    deadline: Tick::from_ns(deadline),
                }),
                _ => Err(refused("attempt name is malformed")),
            }
        }

        pub(crate) fn basename(&self) -> &str {
            &self.basename
        }

        pub(crate) const fn deadline(&self) -> Tick {
            self.deadline
        }

        pub(crate) fn root(&self) -> PathBuf {
            self.parent.join(&self.basename)
        }

        /// Name of the retained sibling that holds the ownership records.
        pub(crate) fn ownership_name(&self) -> String {
            format!("{}.ownership", self.basename)
        }

        pub(crate) fn role(&self, role: Role) -> PathBuf {
            self.root().join(role.directory())
        }

        /// Exact private evidence that accompanies an approval of `role`.
        pub(crate) fn confirmation(&self, role: &str) -> Vec<u8> {
            let basename = &self.basename;
            format!("handfest-confirm-v1\n{basename}\n{role}\napproved\n").into_bytes()
        }
    }

    impl PopupPaths {
        /// Classifies the pair without touching the filesystem. Any reserved name in either path
        /// must match one role exactly.
        pub(crate) fn classify(display: &Path, result: &Path) -> Result<Self, PromptError> {
            if !is_reserved(display) && !is_reserved(result) {
                return Ok(Self::Ordinary);
            }
            let directory = display.parent().unwrap_or(display);
            if display.as_os_str() != directory.join(DISPLAY_FILE).as_os_str()
                || result.as_os_str() != directory.join(RESULT_FILE).as_os_str()
            {
                return Err(refused("role needs its exact display and result siblings"));
            }
            let mut names = segments(directory);
            if names.first() != Some(&&b""[..]) || names[1..].iter().any(|name| is_relative(name)) {
                return Err(refused("path must be absolute and free of dot segments"));
            }
            let role = match names.pop() {
                Some(b"proposal") => Role::Foreground,
                Some(b"recovery") if names.pop() == Some(b"proposal") => Role::Recovery,
                Some(b"worker") if names.pop() == Some(b"proposal") => Role::Worker,
                _ => return Err(refused("role directory is unknown or mixed")),
            };
            let attempt = names.pop().unwrap_or_default();
            let parent = names.pop().unwrap_or_default();
            if !parent.starts_with(PARENT_PREFIX.as_bytes())
                || names.iter().any(|name| has_reserved_prefix(name))
            {
                return Err(refused("attempt is not directly below one private parent"));
            }
            names.push(parent);
            let parent = PathBuf::from(OsStr::from_bytes(&names.join(&b'/')));
            let paths = AttemptPaths::decode(&parent, &String::from_utf8_lossy(attempt))?;
            Ok(Self::Managed(paths, role))
        }
    }

    fn refused(detail: &str) -> PromptError {
        PromptError::Io(format!("reserved popup path refused: {detail}"))
    }

    /// Parses a decimal number that is written in its only accepted form.
    pub(crate) fn canonical(field: &str) -> Option<u64> {
        let value = field.parse::<u64>().ok()?;
        (value.to_string() == field).then_some(value)
    }

    /// Raw segments. Path component iteration would silently drop interior dots.
    fn segments(path: &Path) -> Vec<&[u8]> {
        path.as_os_str().as_bytes().split(|&b| b == b'/').collect()
    }

    fn is_relative(name: &[u8]) -> bool {
        matches!(name, b"" | b"." | b"..")
    }

    fn has_reserved_prefix(name: &[u8]) -> bool {
        name.starts_with(ATTEMPT_PREFIX.as_bytes()) || name.starts_with(PARENT_PREFIX.as_bytes())
    }

    fn is_reserved(path: &Path) -> bool {
        segments(path).iter().any(|name| has_reserved_prefix(name))
    }
}
