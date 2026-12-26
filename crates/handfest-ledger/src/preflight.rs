//! Portable pre-open read-only file/header/sidecar checks. The handles and raw descriptors they
//! involve are tracked in [`handle_registry`].

use std::fs::{self, File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::LedgerError;

const SQLITE_HEADER_LEN: usize = 100;
const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const ROLLBACK_JOURNAL_HDR_LEN: usize = 28;

#[path = "handle_registry.rs"]
mod handle_registry;

#[cfg(test)]
pub(crate) use handle_registry::active_handle_count;
#[cfg(test)]
use handle_registry::lock_registry;
use handle_registry::{active_handles, with_raw_file, ActiveHandleRegistry, PendingWriterGuard};
#[cfg(all(test, unix))]
pub(crate) use handle_registry::{active_writer_count, defer_fd_for_test, deferred_fd_count};
#[cfg(unix)]
use handle_registry::{close_deleted, link_count, release_unlinked_fds};
#[cfg(all(test, unix))]
use handle_registry::{defer_fd_in, MAX_DEFERRED_FDS};
pub(crate) use handle_registry::{ActiveHandleGuard, UncheckedConnection};

#[cfg(unix)]
use crate::preflight_open::UNIX_O_NOFOLLOW;
#[cfg(all(test, unix))]
use crate::preflight_open::{combine_unix_open_flags, raw_open_calls, UNIX_O_NONBLOCK};
use crate::preflight_open::{is_descriptor_shortage, open_no_follow_read_only};

/// Process-local file identity for POSIX `fcntl` lock preservation and post-open identity checks.
///
/// On Unix, keys by immutable `(st_dev, st_ino)`. On non-Unix platforms (including Windows), keys
/// solely by `canonical` (`PathBuf`) — never by mutable metadata such as `file_size` or
/// `creation_time`, which would break `ActiveHandleRegistry` refcounting across schema init or
/// page growth. Under `#![forbid(unsafe_code)]`, `rusqlite` opens by pathname and Windows uses
/// handle-based mandatory locks rather than POSIX `fcntl` close-drops-locks, while in-place file
/// replacement during SQLite open is outside SQLite's documented concurrency contract
/// ("How To Corrupt An SQLite Database File" §2.1 & §2.4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    canonical: PathBuf,
}

impl FileIdentity {
    #[cfg(unix)]
    fn from_metadata(_canonical: &Path, meta: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    #[cfg(not(unix))]
    fn from_metadata(canonical: &Path, _meta: &Metadata) -> Self {
        Self {
            canonical: canonical.to_path_buf(),
        }
    }

    fn from_path(canonical: &Path) -> io::Result<Self> {
        let meta = fs::metadata(canonical)?;
        Ok(Self::from_metadata(canonical, &meta))
    }
}

/// The read-only operation that probes a rollback journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadCaller {
    /// `open_read_only`, before it returns a handle.
    Open,
    /// A read on a handle that is already open.
    Reader,
}

/// Opens a writable ledger connection and registers its [`ActiveHandleGuard`].
///
/// `active_writers` is raised before `open_conn` runs, so that every raw descriptor is retained from
/// then on. No lock is held while `open_conn` runs or while the path is resolved: a slow open of one
/// ledger holds up no other. Opening a connection takes no file lock, and the first one that SQLite
/// takes comes after the registration.
pub(crate) fn open_writable_guarded<T, F>(
    path: &Path,
    open_conn: F,
) -> Result<(T, ActiveHandleGuard), LedgerError>
where
    F: FnOnce() -> Result<T, LedgerError>,
{
    open_writable_guarded_in(active_handles(), path, open_conn)
}

fn open_writable_guarded_in<T, F>(
    registry: &'static Mutex<ActiveHandleRegistry>,
    path: &Path,
    open_conn: F,
) -> Result<(T, ActiveHandleGuard), LedgerError>
where
    F: FnOnce() -> Result<T, LedgerError>,
{
    let pending = PendingWriterGuard::acquire(registry);
    // A failure below drops the connection first and then the pending count.
    let conn = open_conn()?;
    let canonical = fs::canonicalize(path).map_err(|err| {
        LedgerError::Storage(format!(
            "failed to canonicalize ledger path '{}': {err}",
            path.display()
        ))
    })?;
    let id = FileIdentity::from_path(&canonical).map_err(|err| {
        LedgerError::Storage(format!(
            "failed to stat ledger path '{}': {err}",
            canonical.display()
        ))
    })?;
    let guard = pending.commit(id);
    Ok((conn, guard))
}

/// Validates read-only sidecars, inspects the header of a ledger that no handle counts yet, and opens
/// a read-only connection that is registered before SQLite opens the file.
///
/// The header and the journal are read under the slot of their own inode, so a slow disk holds up only
/// calls that need the same file. No lock is held while a path is resolved, while `open_conn` runs or
/// while the path is checked again afterwards.
///
/// Sidecar checks (`-wal`, and the structure of `-journal`) run once. [`crate::read_gate`] waits on
/// writers afterwards.
pub(crate) fn open_read_only_guarded<T, F>(
    canonical: &Path,
    open_conn: F,
) -> Result<(T, ActiveHandleGuard), LedgerError>
where
    F: FnOnce(&Path) -> Result<T, LedgerError>,
{
    open_read_only_guarded_in(active_handles(), canonical, open_conn)
}

/// Opens a read-only handle inside `registry` and verifies post-open canonical file state.
///
/// Trust boundary: under `#![forbid(unsafe_code)]`, `rusqlite::Connection::open_with_flags` opens
/// by pathname (not fd). Post-open verification rejects concurrent unlink or symlink/non-file
/// substitution (and on Unix, replacement with a different `(st_dev, st_ino)`), whereas in-place
/// file replacement during `sqlite3_open_v2` is outside SQLite's documented concurrency contract
/// ("How To Corrupt An SQLite Database File" §2.1 & §2.4).
fn open_read_only_guarded_in<T, F>(
    registry: &'static Mutex<ActiveHandleRegistry>,
    canonical: &Path,
    open_conn: F,
) -> Result<(T, ActiveHandleGuard), LedgerError>
where
    F: FnOnce(&Path) -> Result<T, LedgerError>,
{
    stat_read_only_regular_file(canonical)?;
    check_wal_sidecar(&append_suffix(canonical, "-wal"))?;
    let journal_path = append_suffix(canonical, "-journal");
    probe_rollback_journal_once(registry, &journal_path, ReadCaller::Open)?;

    let meta = stat_read_only_regular_file(canonical)?;
    let named = FileIdentity::from_metadata(canonical, &meta);
    let guard = match ActiveHandleGuard::counted_again(registry, &named, false) {
        Some(guard) => guard,
        None => {
            let inspected = inspect_sqlite_header(registry, canonical)?;
            ActiveHandleGuard::register(registry, inspected, false)
        }
    };
    // Declared after the guard, so a failure drops the connection before the registration.
    let conn = open_conn(canonical)?;
    verify_post_open_canonical_identity(canonical, guard.identity())?;
    Ok((conn, guard))
}

/// Verifies post-open that `canonical` is still a regular non-symlink file (and on Unix, matches
/// immutable `(st_dev, st_ino)`). On non-Unix/Windows, never compares mutable file size or claims
/// inode identity: under `#![forbid(unsafe_code)]`, `rusqlite` opens by pathname and Windows uses
/// handle-based mandatory locks rather than POSIX `fcntl` close-drops-locks; in-place replacement
/// during SQLite open is outside SQLite's documented concurrency contract (§2.1 & §2.4).
fn verify_post_open_canonical_identity(
    canonical: &Path,
    expected_id: &FileIdentity,
) -> Result<(), LedgerError> {
    const CHANGED: &str = "read-only ledger path changed concurrently during open";
    let post_meta =
        fs::symlink_metadata(canonical).map_err(|_| LedgerError::Integrity(CHANGED.to_string()))?;
    let unchanged = !post_meta.file_type().is_symlink() && post_meta.is_file();
    #[cfg(unix)]
    let unchanged = unchanged && FileIdentity::from_metadata(canonical, &post_meta) == *expected_id;
    #[cfg(not(unix))]
    let _ = expected_id;
    if !unchanged {
        return Err(LedgerError::Integrity(CHANGED.to_string()));
    }
    Ok(())
}

fn map_read_only_stat_error(canonical: &Path, err: &io::Error) -> LedgerError {
    if err.kind() == io::ErrorKind::PermissionDenied {
        LedgerError::Storage(format!(
            "permission denied stating read-only ledger '{}': {err}",
            canonical.display()
        ))
    } else {
        LedgerError::Integrity(format!(
            "failed to stat read-only ledger '{}': {err}",
            canonical.display()
        ))
    }
}

fn stat_read_only_regular_file(canonical: &Path) -> Result<Metadata, LedgerError> {
    let meta =
        fs::symlink_metadata(canonical).map_err(|err| map_read_only_stat_error(canonical, &err))?;
    validate_regular_ledger_metadata(&meta, canonical)?;
    Ok(meta)
}

/// Device and inode that `path` names, where it is a regular file and the platform has them.
#[cfg(unix)]
fn regular_file_inode(meta: &Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    meta.is_file().then(|| (meta.dev(), meta.ino()))
}

fn validate_regular_ledger_metadata(meta: &Metadata, canonical: &Path) -> Result<(), LedgerError> {
    if !meta.is_file() {
        return Err(LedgerError::Integrity(format!(
            "read-only ledger '{}' is not a regular file",
            canonical.display()
        )));
    }
    if meta.len() < SQLITE_HEADER_LEN as u64 {
        return Err(LedgerError::Integrity(format!(
            "read-only ledger '{}' is truncated ({} bytes; minimum {SQLITE_HEADER_LEN})",
            canonical.display(),
            meta.len()
        )));
    }
    Ok(())
}

fn inspect_sqlite_header(
    registry: &Mutex<ActiveHandleRegistry>,
    canonical: &Path,
) -> Result<FileIdentity, LedgerError> {
    inspect_sqlite_header_with_opener(registry, canonical, open_no_follow_read_only)
}

fn inspect_sqlite_header_with_opener(
    registry: &Mutex<ActiveHandleRegistry>,
    canonical: &Path,
    open: impl FnOnce(&Path) -> io::Result<File>,
) -> Result<FileIdentity, LedgerError> {
    inspect_sqlite_header_with(registry, canonical, open, File::metadata)
}

fn inspect_sqlite_header_with(
    registry: &Mutex<ActiveHandleRegistry>,
    canonical: &Path,
    open: impl FnOnce(&Path) -> io::Result<File>,
    fstat: impl Fn(&File) -> io::Result<Metadata>,
) -> Result<FileIdentity, LedgerError> {
    #[cfg(unix)]
    let key = fs::symlink_metadata(canonical)
        .ok()
        .and_then(|meta| regular_file_inode(&meta));
    #[cfg(not(unix))]
    let key = None;
    with_raw_file(
        registry,
        key,
        ReadCaller::Open,
        || open(canonical).map_err(|err| Err(map_header_open_error(canonical, &err))),
        |file| {
            fstat(file).map_err(|err| {
                LedgerError::Integrity(format!(
                    "failed to stat open read-only ledger '{}': {err}",
                    canonical.display()
                ))
            })
        },
        |file, meta| inspect_sqlite_header_from_file(file, meta, canonical),
    )
}

fn map_header_open_error(canonical: &Path, err: &io::Error) -> LedgerError {
    let failed = format!(
        "failed to open read-only ledger '{}': {err}",
        canonical.display()
    );
    if is_descriptor_shortage(err) {
        LedgerError::Storage(failed)
    } else if err.kind() == io::ErrorKind::PermissionDenied {
        LedgerError::Storage(format!(
            "permission denied opening read-only ledger '{}': {err}",
            canonical.display()
        ))
    } else {
        LedgerError::Integrity(failed)
    }
}

fn inspect_sqlite_header_from_file(
    file: &mut File,
    meta: &Metadata,
    canonical: &Path,
) -> Result<FileIdentity, LedgerError> {
    validate_regular_ledger_metadata(meta, canonical)?;
    let mut header = [0u8; SQLITE_HEADER_LEN];
    file.seek(SeekFrom::Start(0)).map_err(|err| {
        LedgerError::Integrity(format!(
            "failed to rewind cached read-only ledger '{}': {err}",
            canonical.display()
        ))
    })?;
    file.read_exact(&mut header).map_err(|err| {
        LedgerError::Integrity(format!(
            "failed to read 100-byte SQLite header of '{}': {err}",
            canonical.display()
        ))
    })?;
    if &header[..SQLITE_HEADER_MAGIC.len()] != SQLITE_HEADER_MAGIC {
        return Err(LedgerError::Integrity(format!(
            "read-only ledger '{}' does not start with SQLite header magic",
            canonical.display()
        )));
    }
    if header[18] == 2 || header[19] == 2 {
        return Err(LedgerError::Integrity(format!(
            "read-only ledger '{}' uses WAL format header (versions {}/{}); rollback-journal mode required",
            canonical.display(),
            header[18],
            header[19]
        )));
    }
    Ok(FileIdentity::from_metadata(canonical, meta))
}

fn check_wal_sidecar(wal_path: &Path) -> Result<(), LedgerError> {
    let meta = match fs::symlink_metadata(wal_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(LedgerError::Integrity(format!(
                "cannot inspect WAL sidecar '{}': {err}",
                wal_path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() {
        return Err(LedgerError::Integrity(format!(
            "symlink WAL sidecar '{}' is forbidden",
            wal_path.display()
        )));
    }
    if !meta.file_type().is_file() || meta.len() > 0 {
        return Err(LedgerError::Integrity(format!(
            "non-empty or invalid WAL sidecar '{}' requires recovery before read-only audit",
            wal_path.display()
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JournalProbe {
    /// No journal, an empty one, or a journal header of zero bytes only.
    Clean,
    /// A journal that a live writer holds or an interrupted writer left.
    Hot(JournalStamp),
}

/// Length and zero-padded header of a hot journal. SQLite draws a new header nonce for every
/// transaction, so two equal stamps mean the same journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JournalStamp {
    len: u64,
    header: [u8; ROLLBACK_JOURNAL_HDR_LEN],
}

/// Probes a ledger's rollback journal once. A hot journal is reported, not refused:
/// [`crate::read_gate`] decides whether a writer holds it.
pub(crate) fn probe_rollback_journal(
    journal_path: &Path,
    caller: ReadCaller,
) -> Result<JournalProbe, LedgerError> {
    probe_rollback_journal_once(active_handles(), journal_path, caller)
}

/// Asks the kernel whether another process holds a writer's lock on `ledger`, which must still name
/// `file`. `None` where it cannot be asked.
///
/// The question needs a descriptor of the ledger, and closing one would drop the locks that SQLite
/// holds in this process. So the registry keeps it, one for each ledger, and gives it to the next
/// question. It is outside the cap, which must not fail a read on an open handle.
///
/// A path that names another file is not opened: the registry would keep that descriptor for the
/// other file, where the next question about `file` does not find it. A replacement between the check
/// and the open can still leave one. The caller must not ask again after [`PathReplaced`], so that it
/// is at most one for each handle.
#[cfg(target_os = "linux")]
pub(crate) fn other_process_writes(
    ledger: &Path,
    file: (u64, u64),
) -> Result<Option<bool>, PathReplaced> {
    other_process_writes_in(active_handles(), ledger, file, open_no_follow_read_only)
}

/// The path of a ledger names another file than the one that a handle opened.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PathReplaced;

#[cfg(target_os = "linux")]
fn other_process_writes_in(
    registry: &Mutex<ActiveHandleRegistry>,
    ledger: &Path,
    file: (u64, u64),
    open: impl FnOnce(&Path) -> io::Result<File>,
) -> Result<Option<bool>, PathReplaced> {
    let asked = with_raw_file(
        registry,
        Some(file),
        ReadCaller::Reader,
        || {
            let named = fs::symlink_metadata(ledger).map_err(|_| Ok(Ok(None)))?;
            if regular_file_inode(&named) != Some(file) {
                return Err(Ok(Err(PathReplaced)));
            }
            open(ledger).map_err(|_| Ok(Ok(None)))
        },
        |open| {
            open.metadata()
                .map_err(|err| LedgerError::Storage(err.to_string()))
        },
        |open, meta| {
            if regular_file_inode(meta) != Some(file) {
                return Ok(Err(PathReplaced));
            }
            Ok(Ok(crate::writer_lock::other_process_writes(open)))
        },
    );
    asked.unwrap_or(Ok(None))
}

fn reject_symlink_without_o_nofollow(
    has_o_nofollow: bool,
    is_symlink: bool,
    journal_path: &Path,
) -> Result<(), LedgerError> {
    if !has_o_nofollow && is_symlink {
        return Err(LedgerError::Integrity(format!(
            "symlink rollback journal '{}' is forbidden",
            journal_path.display()
        )));
    }
    Ok(())
}

fn probe_rollback_journal_once(
    registry: &'static Mutex<ActiveHandleRegistry>,
    journal_path: &Path,
    caller: ReadCaller,
) -> Result<JournalProbe, LedgerError> {
    let meta = match fs::symlink_metadata(journal_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(JournalProbe::Clean),
        Err(err) => {
            return Err(LedgerError::Integrity(format!(
                "cannot inspect rollback journal '{}': {err}",
                journal_path.display()
            )));
        }
    };
    let is_symlink = meta.file_type().is_symlink();
    if meta.file_type().is_file() && meta.len() == 0 {
        return Ok(JournalProbe::Clean);
    }
    #[cfg(unix)]
    let has_o_nofollow = UNIX_O_NOFOLLOW.is_some();
    #[cfg(not(unix))]
    let has_o_nofollow = false;
    reject_symlink_without_o_nofollow(has_o_nofollow, is_symlink, journal_path)?;
    if !is_symlink && !meta.file_type().is_file() {
        return Err(LedgerError::Integrity(format!(
            "invalid non-file rollback journal '{}'",
            journal_path.display()
        )));
    }
    probe_rollback_journal_open_with_opener(
        registry,
        journal_path,
        is_symlink,
        caller,
        open_no_follow_read_only,
    )
}

fn probe_rollback_journal_open_with_opener(
    registry: &'static Mutex<ActiveHandleRegistry>,
    journal_path: &Path,
    is_symlink: bool,
    caller: ReadCaller,
    open: impl FnOnce(&Path) -> io::Result<File>,
) -> Result<JournalProbe, LedgerError> {
    let fstat = File::metadata;
    probe_rollback_journal_open_with(registry, journal_path, is_symlink, caller, open, fstat)
}

fn probe_rollback_journal_open_with(
    registry: &'static Mutex<ActiveHandleRegistry>,
    journal_path: &Path,
    is_symlink: bool,
    caller: ReadCaller,
    open: impl FnOnce(&Path) -> io::Result<File>,
    fstat: impl Fn(&File) -> io::Result<Metadata>,
) -> Result<JournalProbe, LedgerError> {
    #[cfg(unix)]
    let key = {
        use std::os::unix::fs::MetadataExt;
        let named = match fs::symlink_metadata(journal_path) {
            Err(err) if !is_symlink && err.kind() == io::ErrorKind::NotFound => {
                return Ok(JournalProbe::Clean);
            }
            named => named.ok(),
        };
        if let Some(meta) = &named {
            release_unlinked_fds(registry, meta.dev(), link_count, |key, files| {
                close_deleted(registry, key, files);
            });
        }
        named
            .filter(|_| !is_symlink)
            .and_then(|meta| regular_file_inode(&meta))
    };
    #[cfg(not(unix))]
    let key = None;
    with_raw_file(
        registry,
        key,
        caller,
        || open(journal_path).map_err(|err| map_journal_open_error(journal_path, is_symlink, &err)),
        |file| {
            fstat(file).map_err(|err| {
                LedgerError::Integrity(format!(
                    "cannot stat open rollback journal '{}': {err}",
                    journal_path.display()
                ))
            })
        },
        |file, meta| read_rollback_journal_from_file(file, meta, journal_path),
    )
}

/// What a probe that could not open the journal returns.
fn map_journal_open_error(
    journal_path: &Path,
    is_symlink: bool,
    err: &io::Error,
) -> Result<JournalProbe, LedgerError> {
    let unread = format!(
        "cannot read non-empty rollback journal '{}': {err}",
        journal_path.display()
    );
    if is_descriptor_shortage(err) {
        return Err(LedgerError::Storage(unread));
    }
    if is_symlink {
        return Err(LedgerError::Integrity(format!(
            "symlink rollback journal '{}' is forbidden: {err}",
            journal_path.display()
        )));
    }
    if err.kind() == io::ErrorKind::NotFound {
        return Ok(JournalProbe::Clean);
    }
    Err(LedgerError::Integrity(unread))
}

fn read_rollback_journal_from_file(
    file: &mut File,
    meta: &Metadata,
    journal_path: &Path,
) -> Result<JournalProbe, LedgerError> {
    if !meta.is_file() {
        return Err(LedgerError::Integrity(format!(
            "invalid non-file rollback journal '{}'",
            journal_path.display()
        )));
    }
    file.seek(SeekFrom::Start(0)).map_err(|err| {
        LedgerError::Integrity(format!(
            "cannot rewind cached rollback journal '{}': {err}",
            journal_path.display()
        ))
    })?;
    read_rollback_journal_header(meta.len(), journal_path, |buf| file.read(buf))
}

/// Reads a journal header until it is complete or the file ends, and classifies it. An interrupted
/// read is resumed. Any other error says nothing about the journal and is returned at once.
fn read_rollback_journal_header(
    len: u64,
    journal_path: &Path,
    mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
) -> Result<JournalProbe, LedgerError> {
    let mut hdr = [0u8; ROLLBACK_JOURNAL_HDR_LEN];
    let mut filled = 0;
    while filled < ROLLBACK_JOURNAL_HDR_LEN {
        match read(&mut hdr[filled..]) {
            Ok(0) => break,
            Ok(count) => filled += count,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => {
                return Err(LedgerError::Integrity(format!(
                    "cannot read non-empty rollback journal '{}': {err}",
                    journal_path.display()
                )));
            }
        }
    }
    let hot = JournalProbe::Hot(JournalStamp { len, header: hdr });
    if filled < ROLLBACK_JOURNAL_HDR_LEN {
        return Ok(hot);
    }
    if &hdr[..SQLITE_HEADER_MAGIC.len()] == SQLITE_HEADER_MAGIC {
        return Err(LedgerError::Integrity(format!(
            "rollback journal '{}' contains a SQLite database header",
            journal_path.display()
        )));
    }
    if hdr.iter().any(|&b| b != 0) {
        return Ok(hot);
    }
    Ok(JournalProbe::Clean)
}

pub(crate) fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

#[cfg(test)]
#[path = "preflight_tests.rs"]
mod tests;
