//! The synthetic store: realms with queues and runs behind locks, all in memory.
//!
//! Every operation takes one hold, on the queue for a claim and on the run otherwise, and never waits
//! for it. One watcher is told each step. It may fail a step, which is how a test injects a fault.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use handfest_core::ast::KeyId;
use handfest_core::trust::TenantId;

use crate::mapping::{Effect, Mapped, Precondition};

/// The steps of one operation, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Lookup,
    Hold,
    Observe,
    Change,
    Release,
}

/// The store failed at this step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoreFault(pub(crate) Step);

impl fmt::Display for StoreFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the store failed at the step {:?}", self.0)
    }
}

/// Why a view did not open. For the broker's own log, and never for a caller or a receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Closed {
    /// The resource is not in the realm of the caller.
    OtherRealm,
    Unmet(Precondition),
    /// Another operation holds the queue or the run.
    Busy,
    Fault(StoreFault),
}

/// Told each step before the store takes it, except the hold, which it is told once it is taken.
pub(crate) type Watcher = Box<dyn Fn(Step) -> Result<(), StoreFault>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Run {
    /// The key that claimed the run, or none.
    pub(crate) assigned: Option<KeyId>,
    pub(crate) platform: Option<String>,
    pub(crate) cancelled: bool,
    pub(crate) lines: Vec<String>,
}

impl Run {
    /// The head is the number of lines.
    pub(crate) fn head(&self) -> u64 {
        self.lines.len() as u64
    }
}

/// Where a run is, once there is one. It is filled once and never emptied.
type Slot = Arc<OnceLock<Mutex<Run>>>;

/// Work that waits. It is not a run yet.
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) run: String,
    pub(crate) platform: Option<String>,
    slot: Slot,
}

pub(crate) type Queue = VecDeque<Entry>;

/// Whoever fills a realm uses each run name once, for a run or for an entry.
#[derive(Debug, Default)]
pub(crate) struct Realm {
    pub(crate) queues: BTreeMap<String, Mutex<Queue>>,
    pub(crate) runs: BTreeMap<String, Slot>,
}

impl Realm {
    pub(crate) fn add_run(&mut self, name: &str, run: Run) {
        let slot = Arc::new(OnceLock::from(Mutex::new(run)));
        self.runs.insert(name.into(), slot);
    }

    /// Adds a queue whose entries wait in the order given, each as a run name and a label.
    pub(crate) fn add_queue(&mut self, name: &str, entries: &[(&str, Option<&str>)]) {
        let mut queue = Queue::new();
        for (run, platform) in entries {
            let slot = Slot::default();
            self.runs.insert((*run).into(), Arc::clone(&slot));
            queue.push_back(Entry {
                run: (*run).into(),
                platform: platform.map(str::to_string),
                slot,
            });
        }
        self.queues.insert(name.into(), Mutex::new(queue));
    }

    fn run(&self, name: &str) -> Option<&Mutex<Run>> {
        self.runs.get(name)?.get()
    }
}

pub(crate) type Realms = BTreeMap<TenantId, Realm>;

/// One way to the realms. Several may share them, each with a watcher of its own.
pub(crate) struct Store {
    realms: Arc<Realms>,
    watcher: Watcher,
}

/// What is held, by the one effect that it was taken for.
pub(crate) enum Held<'a> {
    View(MutexGuard<'a, Run>),
    Claim(MutexGuard<'a, Queue>),
    Append(MutexGuard<'a, Run>),
    Cancel(MutexGuard<'a, Run>),
}

/// One hold. Nothing else reads or changes the queue or the run until it is dropped.
pub(crate) struct Hold<'a> {
    held: Held<'a>,
    watcher: &'a Watcher,
}

impl Store {
    pub(crate) fn new(realms: Arc<Realms>, watcher: Watcher) -> Self {
        Self { realms, watcher }
    }

    /// Looks the resource up within the realm of the caller alone, and holds it.
    pub(crate) fn hold(&self, caller: &TenantId, asked: &Mapped) -> Result<Hold<'_>, Closed> {
        (self.watcher)(Step::Lookup).map_err(Closed::Fault)?;
        if asked.realm != *caller {
            return Err(Closed::OtherRealm);
        }
        let realm = self.realms.get(caller);
        let queue = || take(realm.and_then(|realm| realm.queues.get(&asked.name)));
        let run = || take(realm.and_then(|realm| realm.run(&asked.name)));
        let held = match asked.row.effect {
            Effect::View => Held::View(run()?),
            Effect::Claim => Held::Claim(queue()?),
            Effect::Append => Held::Append(run()?),
            Effect::Cancel => Held::Cancel(run()?),
        };
        let watcher = &self.watcher;
        let hold = Hold { held, watcher };
        watcher(Step::Hold).map_err(Closed::Fault)?;
        Ok(hold)
    }
}

/// Takes a lock without waiting. One that a panic has poisoned stays closed.
fn take<T>(lock: Option<&Mutex<T>>) -> Result<MutexGuard<'_, T>, Closed> {
    let lock = lock.ok_or(Closed::Unmet(Precondition::Exists))?;
    lock.try_lock().map_err(|_| Closed::Busy)
}

impl<'a> Hold<'a> {
    /// The held run, or none for a queue.
    pub(crate) fn run(&self) -> Option<&Run> {
        match &self.held {
            Held::View(run) | Held::Append(run) | Held::Cancel(run) => Some(run),
            Held::Claim(_) => None,
        }
    }

    /// The entry that a claim takes, or none for a run or an empty queue.
    pub(crate) fn front(&self) -> Option<&Entry> {
        match &self.held {
            Held::Claim(queue) => queue.front(),
            Held::View(_) | Held::Append(_) | Held::Cancel(_) => None,
        }
    }

    /// Reads the label of the held run or of the front entry, or none where the store has none.
    pub(crate) fn platform(&self) -> Result<Option<String>, StoreFault> {
        (self.watcher)(Step::Observe)?;
        let entry = self.front().map(|entry| &entry.platform);
        let label = entry.or_else(|| self.run().map(|run| &run.platform));
        Ok(label.cloned().flatten())
    }

    /// The only way to change what is held. A fault is read first, so that it leaves no change.
    pub(crate) fn change(&mut self) -> Result<&mut Held<'a>, StoreFault> {
        (self.watcher)(Step::Change)?;
        Ok(&mut self.held)
    }
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        // A hold is given back whatever the watcher says.
        let _ = (self.watcher)(Step::Release);
    }
}

/// Moves the front entry into its slot, as a run of `worker`. It never replaces a run.
pub(crate) fn claim(queue: &mut Queue, worker: &KeyId) -> Result<String, StoreFault> {
    let entry = queue.pop_front().ok_or(StoreFault(Step::Change))?;
    entry.slot.get_or_init(|| {
        Mutex::new(Run {
            assigned: Some(worker.clone()),
            platform: entry.platform,
            cancelled: false,
            lines: Vec::new(),
        })
    });
    Ok(entry.run)
}
