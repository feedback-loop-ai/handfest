//! In-process bookkeeping of open ledger handles and of the raw descriptors that must outlive them.
//!
//! POSIX drops every `fcntl` lock a process holds on a file when the process closes any descriptor of
//! that file. So no raw descriptor of a file is closed while a handle registered for it exists.
//!
//! Two levels keep that rule without holding up unrelated ledgers. The registry mutex guards memory
//! only: it is never held across a filesystem call or a connection open. Each inode with a retained
//! descriptor, or with a raw access, a close or a first registration in progress, has a [`Slot`],
//! whose mutex owns the retained descriptors and is held across that file's disk calls.
//!
//! A thread may take the registry mutex while it holds a slot. It never waits for a slot while it
//! holds the registry mutex, and never holds two slots.
//!
//! The last close of a deleted file frees its blocks, and a busy disk can hold that up for seconds. A
//! journal probe is part of a read with a time limit, so the files that it releases are closed by one
//! thread of the process ([`close_deleted`]). The drop of the process's last handle has no such limit:
//! it closes every descriptor still retained itself ([`drain`]) and waits for those closes.

use std::collections::BTreeMap;
#[cfg(unix)]
use std::collections::HashMap;
use std::fs::{File, Metadata};
#[cfg(unix)]
use std::io;
#[cfg(unix)]
use std::sync::{
    mpsc::{sync_channel, SyncSender},
    Arc, TryLockError,
};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

#[cfg(unix)]
use rusqlite::Connection;

use super::{FileIdentity, ReadCaller};
use crate::LedgerError;

#[path = "retired.rs"]
mod retired;

pub(crate) use retired::UncheckedConnection;

#[cfg(unix)]
pub(super) const MAX_DEFERRED_FDS: usize = 64;

/// Device and inode of a file. Only Unix has them.
pub(super) type InodeKey = (u64, u64);

/// Counts of handles and retained descriptors. The descriptors themselves are in the slots.
#[derive(Default)]
pub(super) struct ActiveHandleRegistry {
    pub(super) counts: BTreeMap<FileIdentity, usize>,
    pub(super) active_writers: usize,
    /// Retained descriptors per inode, counted by the cap.
    #[cfg(unix)]
    pub(super) deferred_fds: HashMap<InodeKey, usize>,
    /// Retained descriptors of journals probed by an open reader, and of ledgers that a reader asked
    /// the kernel about. Not counted by the cap.
    #[cfg(unix)]
    pub(super) reader_journal_fds: HashMap<InodeKey, usize>,
    /// Places under the cap taken by raw opens that have not decided yet.
    #[cfg(unix)]
    reserved: usize,
    #[cfg(unix)]
    slots: HashMap<InodeKey, Arc<Slot>>,
    /// Connections of dropped handles of files that still have a handle. See [`retired`].
    #[cfg(unix)]
    retired: HashMap<InodeKey, Vec<Connection>>,
}

/// The mutex of one inode. It owns the retained descriptors of that inode.
#[cfg(unix)]
type Slot = Mutex<RetainedFds>;

/// Retained descriptors of one inode. They are never shared, so only a holder of the slot can read or
/// close them.
#[cfg(unix)]
#[derive(Default)]
struct RetainedFds {
    deferred: Vec<File>,
    reader_journals: Vec<File>,
}

#[cfg(unix)]
impl RetainedFds {
    fn is_empty(&self) -> bool {
        self.deferred.is_empty() && self.reader_journals.is_empty()
    }

    /// Whether no path names any of these files any more.
    fn is_deleted(&self, links: impl Fn(&File) -> io::Result<u64>) -> bool {
        let mut files = self.deferred.iter().chain(&self.reader_journals);
        files.all(|file| links(file).is_ok_and(|links| links == 0))
    }

    fn take(&mut self) -> Vec<File> {
        let mut files = std::mem::take(&mut self.deferred);
        files.append(&mut self.reader_journals);
        files
    }
}

impl ActiveHandleRegistry {
    #[cfg(test)]
    pub(super) fn active_count_by_id(&self, id: &FileIdentity) -> usize {
        self.counts.get(id).copied().unwrap_or(0)
    }

    /// No handle is open and no writable open is pending, so no retained descriptor is needed.
    #[cfg(unix)]
    fn is_idle(&self) -> bool {
        self.active_writers == 0 && self.counts.is_empty()
    }
}

#[cfg(unix)]
impl ActiveHandleRegistry {
    pub(super) fn total_deferred_fds(&self) -> usize {
        self.deferred_fds.values().sum()
    }

    fn is_counted(&self, (dev, ino): InodeKey) -> bool {
        self.counts.contains_key(&FileIdentity { dev, ino })
    }

    fn should_defer_inode(&self, key: InodeKey) -> bool {
        self.active_writers > 0 || self.is_counted(key) || self.deferred_fds.contains_key(&key)
    }

    /// Whether a raw open will retain its descriptor. `None` is a path whose inode is not known.
    fn will_defer(&self, key: Option<InodeKey>) -> bool {
        match key {
            Some(key) => self.should_defer_inode(key),
            None => self.active_writers > 0,
        }
    }

    /// Inodes that retain a descriptor.
    fn retaining_inodes(&self) -> Vec<InodeKey> {
        let retained = self.deferred_fds.keys();
        let journals = self.reader_journal_fds.keys();
        let journals = journals.filter(|key| !self.deferred_fds.contains_key(key));
        retained.chain(journals).copied().collect()
    }

    fn deferred_fd_cap_error() -> LedgerError {
        LedgerError::Storage(format!(
            "deferred raw-open fd cap ({MAX_DEFERRED_FDS}) reached while ledger handles are active"
        ))
    }

    fn ensure_deferred_fd_capacity(&self, key: Option<InodeKey>) -> Result<(), LedgerError> {
        let total = self.total_deferred_fds() + self.reserved;
        if total > MAX_DEFERRED_FDS || (self.will_defer(key) && total >= MAX_DEFERRED_FDS) {
            return Err(Self::deferred_fd_cap_error());
        }
        Ok(())
    }

    /// Retains `file` where its close could drop a POSIX lock, and otherwise hands it back to be
    /// closed after the registry mutex is released. `retained` is the locked slot of `key`.
    fn maybe_defer_fd(
        &mut self,
        key: InodeKey,
        retained: &mut RetainedFds,
        file: File,
    ) -> Result<Option<File>, LedgerError> {
        if !self.should_defer_inode(key) {
            let Some(count) = self.reader_journal_fds.get_mut(&key) else {
                return Ok(Some(file));
            };
            *count += 1;
            retained.reader_journals.push(file);
            return Ok(None);
        }
        let at_cap = self.total_deferred_fds() + self.reserved >= MAX_DEFERRED_FDS;
        *self.deferred_fds.entry(key).or_default() += 1;
        retained.deferred.push(file);
        if at_cap {
            return Err(Self::deferred_fd_cap_error());
        }
        Ok(None)
    }

    /// Like [`Self::maybe_defer_fd`]. A journal opened by an already open reader is kept outside the
    /// cap, which must not fail a read on an open handle.
    fn retain_regular_file(
        &mut self,
        key: InodeKey,
        retained: &mut RetainedFds,
        file: File,
        caller: ReadCaller,
    ) -> Result<Option<File>, LedgerError> {
        if caller == ReadCaller::Open {
            return self.maybe_defer_fd(key, retained, file);
        }
        if self.should_defer_inode(key) || self.reader_journal_fds.contains_key(&key) {
            *self.reader_journal_fds.entry(key).or_default() += 1;
            retained.reader_journals.push(file);
            return Ok(None);
        }
        Ok(Some(file))
    }

    /// Takes the descriptors of one inode out of both sets, to be closed under its slot.
    fn forget_retained(&mut self, key: InodeKey, retained: &mut RetainedFds) -> Vec<File> {
        self.deferred_fds.remove(&key);
        self.reader_journal_fds.remove(&key);
        retained.take()
    }
}

static ACTIVE_HANDLES: OnceLock<Mutex<ActiveHandleRegistry>> = OnceLock::new();

pub(super) fn active_handles() -> &'static Mutex<ActiveHandleRegistry> {
    ACTIVE_HANDLES.get_or_init(|| Mutex::new(ActiveHandleRegistry::default()))
}

/// Locks the registry for a change in memory. No caller may make a disk call or wait for a slot while
/// it holds the guard.
pub(super) fn lock_registry(
    registry: &Mutex<ActiveHandleRegistry>,
) -> MutexGuard<'_, ActiveHandleRegistry> {
    registry.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs `act` with the slot of one inode, after every disk call on that inode that is in progress.
#[cfg(unix)]
fn with_slot<T>(
    registry: &Mutex<ActiveHandleRegistry>,
    key: InodeKey,
    act: impl FnOnce(&mut RetainedFds) -> T,
) -> T {
    let slot = slot_of(registry, key);
    let result = act(&mut slot.lock().unwrap_or_else(PoisonError::into_inner));
    release_slot(registry, key, slot);
    result
}

/// Runs `act` with the slot of one inode, unless another thread uses that inode.
#[cfg(unix)]
fn try_with_slot<T>(
    registry: &Mutex<ActiveHandleRegistry>,
    key: InodeKey,
    act: impl FnOnce(&mut RetainedFds) -> T,
) -> Option<T> {
    let slot = slot_of(registry, key);
    let result = match slot.try_lock() {
        Ok(mut retained) => Some(act(&mut retained)),
        Err(TryLockError::Poisoned(poisoned)) => Some(act(&mut poisoned.into_inner())),
        Err(TryLockError::WouldBlock) => None,
    };
    release_slot(registry, key, slot);
    result
}

/// The only place that clones a slot reference, so that [`release_slot`] can rely on the count.
#[cfg(unix)]
fn slot_of(registry: &Mutex<ActiveHandleRegistry>, key: InodeKey) -> Arc<Slot> {
    Arc::clone(lock_registry(registry).slots.entry(key).or_default())
}

/// Gives a slot reference back. A slot that is empty and that no other thread refers to is removed, so
/// an inode never has two slots in use and journal generations leave none behind.
#[cfg(unix)]
fn release_slot(registry: &Mutex<ActiveHandleRegistry>, key: InodeKey, slot: Arc<Slot>) {
    let mut state = lock_registry(registry);
    drop(slot);
    let unused = state.slots.get_mut(&key).and_then(Arc::get_mut);
    if unused.is_some_and(|slot| {
        slot.get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }) {
        state.slots.remove(&key);
    }
}

/// A place under the cap for one raw open. It is given back on every path.
#[cfg(unix)]
struct Reservation<'r> {
    registry: &'r Mutex<ActiveHandleRegistry>,
    held: bool,
}

#[cfg(unix)]
impl<'r> Reservation<'r> {
    /// Applies the capacity check, which an open reader never meets, and reserves a place where the
    /// access `opens` a file and will retain it under the cap.
    fn admit(
        registry: &'r Mutex<ActiveHandleRegistry>,
        key: Option<InodeKey>,
        caller: ReadCaller,
        opens: bool,
    ) -> Result<Self, LedgerError> {
        let mut held = false;
        if caller == ReadCaller::Open {
            let mut state = lock_registry(registry);
            state.ensure_deferred_fd_capacity(key)?;
            held = opens && state.will_defer(key);
            state.reserved += usize::from(held);
        }
        Ok(Self { registry, held })
    }

    fn give_back(mut self, state: &mut ActiveHandleRegistry) {
        state.reserved -= usize::from(self.held);
        self.held = false;
    }
}

#[cfg(unix)]
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.held {
            lock_registry(self.registry).reserved -= 1;
        }
    }
}

/// A raw descriptor whose inode is known and whose fate is not decided yet.
#[cfg(unix)]
struct Opened<'r> {
    key: InodeKey,
    file: File,
    meta: Metadata,
    reservation: Reservation<'r>,
}

/// Reads one file through a raw descriptor: a retained one, or one that `open` makes and that is then
/// retained or closed under the slot of its own inode.
///
/// `key` is the inode that the path named before. `open` returns the outcome of the whole access
/// where it has no file. The registry mutex is held around none of the closures.
#[cfg(unix)]
pub(super) fn with_raw_file<T>(
    registry: &Mutex<ActiveHandleRegistry>,
    key: Option<InodeKey>,
    caller: ReadCaller,
    open: impl FnOnce() -> Result<File, Result<T, LedgerError>>,
    fstat: impl Fn(&File) -> Result<Metadata, LedgerError>,
    read: impl Fn(&mut File, &Metadata) -> Result<T, LedgerError>,
) -> Result<T, LedgerError> {
    use std::ops::ControlFlow::{Break, Continue};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::IntoRawFd;

    let access = |retained: &mut RetainedFds| {
        if let Some(cached) = retained.deferred.first_mut() {
            return Break(fstat(cached).and_then(|meta| read(cached, &meta)));
        }
        let opens = retained.reader_journals.is_empty();
        let reservation = match Reservation::admit(registry, key, caller, opens) {
            Ok(reservation) => reservation,
            Err(err) => return Break(Err(err)),
        };
        if let Some(cached) = retained.reader_journals.first_mut() {
            return Break(fstat(cached).and_then(|meta| read(cached, &meta)));
        }
        let file = match open() {
            Ok(file) => file,
            Err(outcome) => return Break(outcome),
        };
        let meta = match fstat(&file) {
            Ok(meta) => meta,
            Err(err) => {
                // The inode is unknown, so closing the descriptor could drop the locks of a counted
                // ledger. It stays open for the life of the process.
                let _left_open = file.into_raw_fd();
                return Break(Err(err));
            }
        };
        let opened = Opened {
            key: (meta.dev(), meta.ino()),
            file,
            meta,
            reservation,
        };
        if key == Some(opened.key) {
            return Break(settle(registry, opened, retained, caller, &read));
        }
        Continue(opened)
    };
    let step = match key {
        Some(key) => with_slot(registry, key, access),
        None => access(&mut RetainedFds::default()),
    };
    match step {
        Break(outcome) => outcome,
        // The path was swapped, or named no inode before. The descriptor stays open meanwhile.
        Continue(opened) => with_slot(registry, opened.key, |retained| {
            settle(registry, opened, retained, caller, &read)
        }),
    }
}

/// Reads a new descriptor and then retains or closes it, all under the slot of its inode. Whatever
/// the read gave, a cap error is reported first.
#[cfg(unix)]
fn settle<T>(
    registry: &Mutex<ActiveHandleRegistry>,
    opened: Opened<'_>,
    retained: &mut RetainedFds,
    caller: ReadCaller,
    read: impl Fn(&mut File, &Metadata) -> Result<T, LedgerError>,
) -> Result<T, LedgerError> {
    let Opened {
        key,
        mut file,
        meta,
        reservation,
    } = opened;
    let result = read(&mut file, &meta);
    if !meta.is_file() {
        return result;
    }
    let unretained = {
        let mut state = lock_registry(registry);
        reservation.give_back(&mut state);
        state.retain_regular_file(key, retained, file, caller)
    }?;
    drop(unretained);
    result
}

/// Platforms whose close drops no lock retain nothing.
#[cfg(not(unix))]
pub(super) fn with_raw_file<T>(
    _registry: &Mutex<ActiveHandleRegistry>,
    _key: Option<InodeKey>,
    _caller: ReadCaller,
    open: impl FnOnce() -> Result<File, Result<T, LedgerError>>,
    fstat: impl Fn(&File) -> Result<Metadata, LedgerError>,
    read: impl Fn(&mut File, &Metadata) -> Result<T, LedgerError>,
) -> Result<T, LedgerError> {
    let mut file = match open() {
        Ok(file) => file,
        Err(outcome) => return outcome,
    };
    let meta = fstat(&file)?;
    read(&mut file, &meta)
}

/// Number of paths that name an open file.
#[cfg(unix)]
pub(super) fn link_count(file: &File) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(file.metadata()?.nlink())
}

/// Descriptors of one file that no path names and no handle counted when they left the registry.
#[cfg(unix)]
struct DeletedFile {
    registry: &'static Mutex<ActiveHandleRegistry>,
    key: InodeKey,
    descriptors: Vec<File>,
}

#[cfg(unix)]
impl DeletedFile {
    /// Closes the descriptors under the slot of their inode, so that a first count waits for it. A
    /// writable open that had resolved its path before the file was deleted may have counted it since:
    /// they are then retained again.
    fn close(self) {
        let Self {
            registry,
            key,
            mut descriptors,
        } = self;
        with_slot(registry, key, move |retained| {
            let mut state = lock_registry(registry);
            if state.is_counted(key) {
                *state.deferred_fds.entry(key).or_default() += descriptors.len();
                retained.deferred.append(&mut descriptors);
            }
            drop(state);
            drop(descriptors);
        });
    }
}

/// Closes a deleted file on a thread of its own, so that no read waits for the disk to free it. The
/// caller holds the slot of `key` and has found the file uncounted.
#[cfg(unix)]
pub(super) fn close_deleted(
    registry: &'static Mutex<ActiveHandleRegistry>,
    key: InodeKey,
    descriptors: Vec<File>,
) {
    static CLOSER: OnceLock<Option<SyncSender<DeletedFile>>> = OnceLock::new();
    let closer = CLOSER.get_or_init(|| start_closer(DeletedFile::close));
    let file = DeletedFile {
        registry,
        key,
        descriptors,
    };
    hand_over(closer.as_ref(), file);
}

/// `None` where the thread cannot be started.
#[cfg(unix)]
fn start_closer(
    close: impl FnMut(DeletedFile) + Send + 'static,
) -> Option<SyncSender<DeletedFile>> {
    let (sender, deleted) = sync_channel::<DeletedFile>(MAX_DEFERRED_FDS);
    std::thread::Builder::new()
        .name("ledger-close".to_string())
        .spawn(move || deleted.into_iter().for_each(close))
        .ok()?;
    Some(sender)
}

/// Without a thread, or with a full queue, the file comes back and is closed here, under the slot that
/// the caller holds. So the number of files that wait to be closed stays bounded.
#[cfg(unix)]
fn hand_over(closer: Option<&SyncSender<DeletedFile>>, file: DeletedFile) {
    let sent = closer.map(|closer| closer.try_send(file));
    #[cfg(test)]
    if matches!(sent, Some(Ok(()))) {
        tests::HANDED_OVER.set(tests::HANDED_OVER.get() + 1);
    }
    drop(sent);
}

/// Gives retained descriptors on `device` whose file no path and no handle reaches any more to
/// `close`, under the slot of their inode. Closing one releases no lock that another opener could
/// still depend on. An inode in use is skipped.
#[cfg(unix)]
pub(super) fn release_unlinked_fds(
    registry: &Mutex<ActiveHandleRegistry>,
    device: u64,
    links: impl Fn(&File) -> io::Result<u64>,
    close: impl Fn(InodeKey, Vec<File>),
) {
    let candidates = {
        let state = lock_registry(registry);
        let mut inodes = state.retaining_inodes();
        inodes.retain(|&key| key.0 == device && !state.is_counted(key));
        inodes
    };
    for key in candidates {
        try_with_slot(registry, key, |retained| {
            if !retained.is_deleted(&links) {
                return;
            }
            let unlinked = {
                let mut state = lock_registry(registry);
                if state.is_counted(key) {
                    return;
                }
                state.forget_retained(key, retained)
            };
            close(key, unlinked);
        });
    }
}

/// Closes every retained descriptor once no handle is open and no writable open is pending, one inode
/// at a time. An inode in use keeps its descriptors until a later drain, and a handle that appears
/// meanwhile ends this one.
#[cfg(unix)]
fn drain(registry: &'static Mutex<ActiveHandleRegistry>, mut close: impl FnMut(File)) {
    let inodes = {
        let state = lock_registry(registry);
        if !state.is_idle() {
            return;
        }
        state.retaining_inodes()
    };
    for key in inodes {
        let still_idle = try_with_slot(registry, key, |retained| {
            let files = {
                let mut state = lock_registry(registry);
                if !state.is_idle() {
                    return false;
                }
                state.forget_retained(key, retained)
            };
            files.into_iter().for_each(&mut close);
            true
        });
        if still_idle == Some(false) {
            return;
        }
    }
}

/// A writable open before its handle is registered. While it exists every raw descriptor is retained,
/// so no close can drop a lock of the connection being opened.
pub(super) struct PendingWriterGuard {
    registry: &'static Mutex<ActiveHandleRegistry>,
    committed: bool,
}

impl PendingWriterGuard {
    pub(super) fn acquire(registry: &'static Mutex<ActiveHandleRegistry>) -> Self {
        lock_registry(registry).active_writers += 1;
        Self {
            registry,
            committed: false,
        }
    }

    pub(super) fn commit(mut self, id: FileIdentity) -> ActiveHandleGuard {
        let guard = ActiveHandleGuard::register(self.registry, id, true);
        self.committed = true;
        guard
    }
}

impl Drop for PendingWriterGuard {
    fn drop(&mut self) {
        if !self.committed {
            lock_registry(self.registry).active_writers -= 1;
            #[cfg(unix)]
            drain(self.registry, drop);
        }
    }
}

/// RAII registration of any open file-backed [`crate::SqliteLedger`] handle (writable OR read-only)
/// in this process, keyed by [`FileIdentity`].
///
/// While `counts[id] > 0`, `open_read_only_guarded` skips the raw header inspection of that inode, and
/// no raw descriptor of it is closed. On Unix, raw header/journal descriptors are retained by
/// `(st_dev, st_ino)`, one of them being reused through a rewind, whenever `active_writers > 0`, the
/// probed inode is tracked in `counts`, or the inode is already retained. A descriptor that must be
/// retained is retained also past `MAX_DEFERRED_FDS`; that access then fails, and uncached raw opens
/// that the cap applies to are refused before they open. With no writer, uncounted probes close
/// immediately, so a long-lived reader never exhausts the cap. Journals probed by an already open
/// reader, and a ledger whose writer a reader asks the kernel about, follow the same rule in a second
/// set, which the cap does not count.
///
/// Both sets are closed only when BOTH `active_writers == 0` and `counts.is_empty()`. Until then an
/// inode is released only before a journal probe, and only once its file has no links left and no
/// handle counts it. No path reaches such a file, so a descriptor retained for an inode holding an
/// external POSIX lock is never closed prematurely.
pub(crate) struct ActiveHandleGuard {
    registry: &'static Mutex<ActiveHandleRegistry>,
    id: FileIdentity,
    is_writer: bool,
}

impl ActiveHandleGuard {
    /// Counts a further handle of a ledger that is already counted. `None` where it is not: its header
    /// has to be inspected first.
    pub(super) fn counted_again(
        registry: &'static Mutex<ActiveHandleRegistry>,
        id: &FileIdentity,
        is_writer: bool,
    ) -> Option<Self> {
        *lock_registry(registry).counts.get_mut(id)? += 1;
        Some(Self {
            registry,
            id: id.clone(),
            is_writer,
        })
    }

    /// Counts a handle. The first one of an inode waits for that inode's slot: a close decided before
    /// it is then finished before SQLite takes a lock, and one decided after it sees the count.
    pub(super) fn register(
        registry: &'static Mutex<ActiveHandleRegistry>,
        id: FileIdentity,
        is_writer: bool,
    ) -> Self {
        if let Some(guard) = Self::counted_again(registry, &id, is_writer) {
            return guard;
        }
        let count = || {
            *lock_registry(registry)
                .counts
                .entry(id.clone())
                .or_default() += 1
        };
        #[cfg(unix)]
        with_slot(registry, (id.dev, id.ino), |_| count());
        #[cfg(not(unix))]
        count();
        Self {
            registry,
            id,
            is_writer,
        }
    }

    pub(super) fn identity(&self) -> &FileIdentity {
        &self.id
    }

    /// Device and inode of the guarded file, where the platform has them.
    pub(crate) fn device_and_inode(&self) -> Option<InodeKey> {
        #[cfg(unix)]
        return Some((self.id.dev, self.id.ino));
        #[cfg(not(unix))]
        None
    }
}

impl Drop for ActiveHandleGuard {
    fn drop(&mut self) {
        self.end_count();
        if self.is_writer {
            let mut state = lock_registry(self.registry);
            state.active_writers = state.active_writers.saturating_sub(1);
        }
        #[cfg(unix)]
        drain(self.registry, drop);
    }
}

#[cfg(test)]
pub(crate) fn active_handle_count(canonical: &std::path::Path) -> usize {
    let Ok(id) = FileIdentity::from_path(canonical) else {
        return 0;
    };
    lock_registry(active_handles()).active_count_by_id(&id)
}

#[cfg(all(test, unix))]
pub(crate) fn active_writer_count() -> usize {
    lock_registry(active_handles()).active_writers
}

#[cfg(all(test, unix))]
pub(crate) fn deferred_fd_count() -> usize {
    lock_registry(active_handles()).total_deferred_fds()
}

#[cfg(all(test, unix))]
pub(crate) fn defer_fd_for_test(key: InodeKey, file: File) {
    defer_fd_in(active_handles(), key, file)
        .expect("test fixture defer_fd_for_test within MAX_DEFERRED_FDS");
}

/// Retains `file` as a raw open of a new-open probe does.
#[cfg(all(test, unix))]
pub(super) fn defer_fd_in(
    registry: &Mutex<ActiveHandleRegistry>,
    key: InodeKey,
    file: File,
) -> Result<(), LedgerError> {
    with_slot(registry, key, |retained| {
        let unretained = lock_registry(registry).maybe_defer_fd(key, retained, file);
        unretained.map(drop)
    })
}

#[cfg(all(test, unix))]
#[path = "handle_registry_tests.rs"]
mod tests;
