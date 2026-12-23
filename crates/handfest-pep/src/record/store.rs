//! Where records are kept: one file for each decision, never replaced and never deleted.
//!
//! A record is written to a temporary file, synced and then linked to its name, so that a file with
//! the name of a record is always a whole record.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use handfest_core::ast::{decode_lower_hex_32, encode_lower_hex, MandateId};

use super::{RecordError, MAX_RECORD_BYTES};
use crate::trust::open_nonblocking;

const EXTENSION: &str = ".json";
/// How many taken temporary names one write passes over.
const MAX_SKIPPED_NAMES: usize = 1024;

/// Keeps records by receipt hash.
pub trait RecordStore: Send + Sync {
    /// Lists what is there without opening it.
    fn names(&self) -> Result<RecordNames, RecordsUnreadable>;

    /// The bytes of one record, or nothing where there is none. At most one byte past
    /// [`MAX_RECORD_BYTES`] is returned, which is enough for the decoder to refuse the size.
    fn read(&self, receipt_hash: &MandateId) -> Result<Option<Vec<u8>>, RecordError>;

    /// Makes one record durable. It replaces nothing; identical bytes already there count as
    /// written.
    fn publish(&self, receipt_hash: &MandateId, bytes: &[u8]) -> Result<(), RecordWriteError>;
}

/// What a listing of a records directory found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordNames {
    /// Receipt hashes that files are named for.
    pub records: BTreeSet<MandateId>,
    /// Files with any other name.
    pub other_files: u64,
}

/// The records could not be listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordsUnreadable;

impl fmt::Display for RecordsUnreadable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the records cannot be listed")
    }
}

impl std::error::Error for RecordsUnreadable {}

/// Why a directory is refused for capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordDirError {
    Missing,
    /// Not a directory. A link to one is refused too.
    NotDirectory,
    /// Group or others have access.
    Open,
    Unreadable,
    /// A trial publication failed.
    Unwritable,
    /// The platform has no owner and mode permissions.
    UnsupportedPlatform,
}

impl RecordDirError {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Missing => "capture_dir_missing",
            Self::NotDirectory => "capture_dir_not_directory",
            Self::Open => "capture_dir_open",
            Self::Unreadable => "capture_dir_unreadable",
            Self::Unwritable => "capture_dir_unwritable",
            Self::UnsupportedPlatform => "capture_unsupported_platform",
        }
    }
}

impl fmt::Display for RecordDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Missing => "the capture directory does not exist",
            Self::NotDirectory => "the capture path is not a directory, or is a link",
            Self::Open => "the capture directory gives access to group or others",
            Self::Unreadable => "the capture directory cannot be examined",
            Self::Unwritable => "a file cannot be written and linked in the capture directory",
            Self::UnsupportedPlatform => "capture needs owner and mode permissions",
        })
    }
}

impl std::error::Error for RecordDirError {}

/// Why a record was not written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordWriteError {
    /// The directory no longer passes the check of the start.
    Directory(RecordDirError),
    /// The name is taken by anything but a regular file with these bytes.
    Taken,
    Io(io::ErrorKind),
}

impl fmt::Display for RecordWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(err) => write!(f, "{err}"),
            Self::Taken => f.write_str("the name of the record is taken"),
            Self::Io(kind) => write!(f, "the record cannot be written: {kind}"),
        }
    }
}

impl std::error::Error for RecordWriteError {}

impl From<io::Error> for RecordWriteError {
    fn from(err: io::Error) -> Self {
        Self::Io(err.kind())
    }
}

/// One step of a publication, for tests that make it fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Create,
    Write,
    Sync,
    Link,
    SyncDirectory,
}

type BeforeStep<'a> = &'a dyn Fn(Step) -> io::Result<()>;

/// Records in one directory.
#[derive(Debug)]
pub struct DirectoryRecords {
    directory: PathBuf,
    next_temporary: AtomicU64,
}

impl DirectoryRecords {
    /// Opens a directory to read records from. It has no permission requirement, because an auditor
    /// works on a copy.
    #[must_use]
    pub fn for_replay(directory: &Path) -> Self {
        Self {
            // Without a trailing separator, which would make a link look like its target.
            directory: directory.components().collect(),
            next_temporary: AtomicU64::new(0),
        }
    }

    /// Opens a directory to write records to. It must be closed to group and others, and a trial
    /// publication must succeed.
    pub fn for_capture(directory: &Path) -> Result<Self, RecordDirError> {
        let records = Self::for_replay(directory);
        check_directory(&records.directory)?;
        records.probe().map_err(|_| RecordDirError::Unwritable)?;
        Ok(records)
    }

    fn path_of(&self, receipt_hash: &MandateId) -> PathBuf {
        let name = encode_lower_hex(receipt_hash.as_bytes());
        self.directory.join(name + EXTENSION)
    }

    fn next_temporary_path(&self) -> PathBuf {
        let counter = self.next_temporary.fetch_add(1, Ordering::Relaxed);
        let process = std::process::id();
        self.directory.join(format!(".{process}-{counter}.partial"))
    }

    /// Runs `make` with fresh temporary names until one is free.
    fn at_free_name<T>(&self, make: impl Fn(&Path) -> io::Result<T>) -> io::Result<(PathBuf, T)> {
        let mut skipped = 0;
        loop {
            let path = self.next_temporary_path();
            match make(&path) {
                Ok(made) => return Ok((path, made)),
                Err(err) if err.kind() != io::ErrorKind::AlreadyExists => return Err(err),
                Err(err) if skipped == MAX_SKIPPED_NAMES => return Err(err),
                Err(_) => skipped += 1,
            }
        }
    }

    /// Does what a publication does, without the name of a record.
    fn probe(&self) -> io::Result<()> {
        let (first, file) = self.at_free_name(create_owner_only)?;
        let linked = file
            .sync_all()
            .and_then(|()| self.at_free_name(|path| fs::hard_link(&first, path)));
        let removed = fs::remove_file(&first);
        let (second, ()) = linked?;
        fs::remove_file(second)?;
        removed
    }

    fn publish_with(
        &self,
        receipt_hash: &MandateId,
        bytes: &[u8],
        before: BeforeStep<'_>,
    ) -> Result<(), RecordWriteError> {
        check_directory(&self.directory).map_err(RecordWriteError::Directory)?;
        before(Step::Create)?;
        let (temporary, file) = self.at_free_name(create_owner_only)?;
        let path = self.path_of(receipt_hash);
        let linked = write_and_link((&temporary, file), &path, bytes, before);
        // One that stays is counted by replay and never read as a record. It is removed once only,
        // because another writer of this process can take the name again.
        let _ = fs::remove_file(temporary);
        linked?;
        before(Step::SyncDirectory)?;
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}

/// Makes the content durable and only then gives it the name of the record.
fn write_and_link(
    (temporary, mut file): (&Path, File),
    path: &Path,
    bytes: &[u8],
    before: BeforeStep<'_>,
) -> Result<(), RecordWriteError> {
    before(Step::Write)?;
    file.write_all(bytes)?;
    before(Step::Sync)?;
    file.sync_all()?;
    before(Step::Link)?;
    match fs::hard_link(temporary, path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => require_identical(path, bytes),
        Err(err) => Err(err.into()),
    }
}

impl RecordStore for DirectoryRecords {
    fn names(&self) -> Result<RecordNames, RecordsUnreadable> {
        let mut names = RecordNames::default();
        for entry in fs::read_dir(&self.directory).map_err(|_| RecordsUnreadable)? {
            let name = entry.map_err(|_| RecordsUnreadable)?.file_name();
            let digits = name.to_str().and_then(|name| name.strip_suffix(EXTENSION));
            match digits.map(decode_lower_hex_32) {
                Some(Ok(hash)) => {
                    names.records.insert(MandateId(hash));
                }
                Some(Err(_)) | None => names.other_files += 1,
            }
        }
        Ok(names)
    }

    fn read(&self, receipt_hash: &MandateId) -> Result<Option<Vec<u8>>, RecordError> {
        let path = self.path_of(receipt_hash);
        match fs::symlink_metadata(&path) {
            Ok(_) => open_record(&path).and_then(read_bounded).map(Some),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(RecordError::Unreadable),
        }
    }

    fn publish(&self, receipt_hash: &MandateId, bytes: &[u8]) -> Result<(), RecordWriteError> {
        self.publish_with(receipt_hash, bytes, &|_| Ok(()))
    }
}

/// Succeeds, once the file is durable, only where it is a regular file with exactly these bytes.
fn require_identical(path: &Path, bytes: &[u8]) -> Result<(), RecordWriteError> {
    let file = open_record(path).map_err(|_| RecordWriteError::Taken)?;
    let present = read_bounded(&file).map_err(|_| RecordWriteError::Taken)?;
    if present != bytes {
        return Err(RecordWriteError::Taken);
    }
    Ok(file.sync_all()?)
}

/// Opens a file with the name of a record. A link is refused, and a pipe cannot stall the caller.
fn open_record(path: &Path) -> Result<File, RecordError> {
    let found = fs::symlink_metadata(path).map_err(|_| RecordError::Unreadable)?;
    if !found.is_file() {
        return Err(RecordError::NotARegularFile);
    }
    require_regular(open_nonblocking(path).map_err(|_| RecordError::Unreadable)?)
}

/// Checks what was opened, because the name can have changed since it was looked at.
fn require_regular(file: File) -> Result<File, RecordError> {
    let opened = file.metadata().map_err(|_| RecordError::Unreadable)?;
    if !opened.is_file() {
        return Err(RecordError::NotARegularFile);
    }
    Ok(file)
}

fn read_bounded(file: impl Read) -> Result<Vec<u8>, RecordError> {
    let mut bytes = Vec::new();
    file.take(MAX_RECORD_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RecordError::Unreadable)?;
    Ok(bytes)
}

#[cfg(unix)]
fn check_directory(path: &Path) -> Result<(), RecordDirError> {
    use std::os::unix::fs::PermissionsExt;

    let found = fs::symlink_metadata(path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => RecordDirError::Missing,
        _ => RecordDirError::Unreadable,
    })?;
    if !found.is_dir() {
        return Err(RecordDirError::NotDirectory);
    }
    if found.permissions().mode() & 0o077 != 0 {
        return Err(RecordDirError::Open);
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_directory(_path: &Path) -> Result<(), RecordDirError> {
    Err(RecordDirError::UnsupportedPlatform)
}

/// Creates a new file that only its owner can read and write, whatever the process mask is.
#[cfg(unix)]
fn create_owner_only(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut options = OpenOptions::new();
    let file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // The mask can only have taken rights from the owner.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(not(unix))]
fn create_owner_only(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(all(test, unix))]
mod tests {
    use std::process::Command;

    use tempfile::TempDir;

    use super::*;

    const BYTES: &[u8] = b"synthetic record";
    const HASH: MandateId = MandateId([7; 32]);

    fn store() -> (TempDir, DirectoryRecords) {
        use std::os::unix::fs::PermissionsExt;

        let directory = TempDir::new().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = DirectoryRecords::for_capture(directory.path()).unwrap();
        (directory, store)
    }

    fn files(directory: &TempDir) -> usize {
        fs::read_dir(directory.path()).unwrap().count()
    }

    #[test]
    fn hf212_a_fault_at_any_step_leaves_no_partial_record() {
        for step in [Step::Create, Step::Write, Step::Sync, Step::Link] {
            let (directory, store) = store();
            let fault = |at| match at == step {
                true => Err(io::ErrorKind::StorageFull.into()),
                false => Ok(()),
            };
            let failed = store.publish_with(&HASH, BYTES, &fault);
            let expected = RecordWriteError::Io(io::ErrorKind::StorageFull);
            assert_eq!(failed, Err(expected), "{step:?}");
            assert_eq!(store.read(&HASH), Ok(None), "{step:?}");
            assert_eq!(files(&directory), 0, "{step:?}");
        }
        // After the link the record is whole, and the write still reports that it may not last.
        let (directory, store) = store();
        let fault = |at| match at == Step::SyncDirectory {
            true => Err(io::ErrorKind::StorageFull.into()),
            false => Ok(()),
        };
        assert!(store.publish_with(&HASH, BYTES, &fault).is_err());
        assert_eq!(store.read(&HASH), Ok(Some(BYTES.to_vec())));
        assert_eq!(files(&directory), 1);
        assert_eq!(store.publish(&HASH, BYTES), Ok(()));
    }

    #[test]
    fn hf212_a_link_that_cannot_be_made_is_a_failed_write() {
        let (directory, store) = store();
        let lose_the_file = |step| {
            if step == Step::Link {
                let file = fs::read_dir(directory.path())?.next().unwrap()?;
                fs::remove_file(file.path())?;
            }
            Ok(())
        };
        let failed = store.publish_with(&HASH, BYTES, &lose_the_file);
        let expected = RecordWriteError::Io(io::ErrorKind::NotFound);
        assert_eq!(failed, Err(expected));
        assert_eq!(store.read(&HASH), Ok(None));
        assert_eq!(files(&directory), 0);
    }

    /// Linux refuses to sync the null device and files of `/proc`.
    #[cfg(target_os = "linux")]
    #[test]
    fn hf212_content_that_cannot_be_synced_is_a_failed_write() {
        let refused = Err(RecordWriteError::Io(io::ErrorKind::InvalidInput));
        let (directory, _store) = store();
        let temporary = directory.path().join("temporary");
        fs::write(&temporary, BYTES).unwrap();
        let record = directory.path().join("record");
        let null = OpenOptions::new().write(true).open("/dev/null").unwrap();
        let written = write_and_link((&temporary, null), &record, BYTES, &|_| Ok(()));
        assert_eq!(written, refused);
        assert!(!record.exists());

        let present = Path::new("/proc/version");
        let bytes = fs::read(present).unwrap();
        assert_eq!(require_identical(present, &bytes), refused);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hf212_a_directory_that_cannot_be_synced_is_a_failed_write() {
        let (parent, _store) = store();
        let path = parent.path().join("records");
        fs::create_dir(&path).unwrap();
        let mode = fs::metadata(parent.path()).unwrap().permissions();
        fs::set_permissions(&path, mode).unwrap();
        let store = DirectoryRecords::for_capture(&path).unwrap();
        let replace_the_directory = |step| {
            if step == Step::SyncDirectory {
                fs::rename(&path, parent.path().join("moved"))?;
                std::os::unix::fs::symlink("/dev/null", &path)?;
            }
            Ok(())
        };
        let failed = store.publish_with(&HASH, BYTES, &replace_the_directory);
        let expected = RecordWriteError::Io(io::ErrorKind::InvalidInput);
        assert_eq!(failed, Err(expected));
    }

    #[test]
    fn hf212_a_record_that_is_not_read_to_its_end_is_unreadable() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::TimedOut.into())
            }
        }
        assert_eq!(
            read_bounded(BYTES.chain(Failing)),
            Err(RecordError::Unreadable)
        );
    }

    #[test]
    fn hf212_a_failed_lookup_is_not_an_absent_record() {
        let directory = TempDir::new().unwrap();
        let file = directory.path().join("file");
        fs::write(&file, BYTES).unwrap();
        assert_eq!(
            DirectoryRecords::for_replay(directory.path()).read(&HASH),
            Ok(None)
        );
        let below_a_file = DirectoryRecords::for_replay(&file);
        assert_eq!(below_a_file.read(&HASH), Err(RecordError::Unreadable));
    }

    #[test]
    fn hf212_the_record_has_no_name_until_it_is_whole() {
        let (_directory, store) = store();
        let seen = |step| {
            let present = store.read(&HASH).unwrap();
            let expected = (step == Step::SyncDirectory).then(|| BYTES.to_vec());
            assert_eq!(present, expected, "{step:?}");
            Ok(())
        };
        store.publish_with(&HASH, BYTES, &seen).unwrap();
    }

    #[test]
    fn hf212_taken_temporary_names_are_skipped_and_kept() {
        let (directory, store) = store();
        let next = store.next_temporary.load(Ordering::Relaxed);
        let leave = |counter: u64| {
            let name = format!(".{}-{counter}.partial", std::process::id());
            fs::write(directory.path().join(name), "left").unwrap();
        };
        let skipped = MAX_SKIPPED_NAMES as u64;
        (next..next + skipped).for_each(leave);
        assert_eq!(store.publish(&HASH, BYTES), Ok(()));
        assert_eq!(files(&directory), MAX_SKIPPED_NAMES + 1);

        let next = store.next_temporary.load(Ordering::Relaxed);
        (next..=next + skipped).for_each(leave);
        let other = MandateId([8; 32]);
        let expected = RecordWriteError::Io(io::ErrorKind::AlreadyExists);
        assert_eq!(store.publish(&other, BYTES), Err(expected));
        assert_eq!(store.read(&other), Ok(None));
        assert_eq!(files(&directory), 2 * MAX_SKIPPED_NAMES + 2);
    }

    #[test]
    fn hf212_the_opened_file_is_checked_again() {
        let directory = TempDir::new().unwrap();
        let pipe = directory.path().join("pipe");
        assert!(Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success());
        for held in [directory.path(), &pipe] {
            let held = open_nonblocking(held).unwrap();
            let refused = require_regular(held).map(|_| ());
            assert_eq!(refused, Err(RecordError::NotARegularFile));
        }
        let regular = directory.path().join("regular");
        fs::write(&regular, BYTES).unwrap();
        assert!(require_regular(File::open(regular).unwrap()).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hf212_a_record_is_opened_without_blocking() {
        use std::os::fd::AsRawFd;

        let (directory, _store) = store();
        let path = directory.path().join("record");
        fs::write(&path, BYTES).unwrap();
        let file = open_record(&path).unwrap();
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).unwrap();
        let flags = info.lines().find_map(|line| line.strip_prefix("flags:"));
        let flags = i32::from_str_radix(flags.unwrap().trim(), 8).unwrap();
        let nonblocking = crate::UNIX_O_NONBLOCK.unwrap();
        assert_eq!(flags & nonblocking, nonblocking);
    }
}
