//! Verified directories, typed filesystem faults and bounded reads of private entries.

use std::fs::File;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{
    fstat, lstat, open, openat, statat, AtFlags, FileType, Mode, OFlags, RawMode, Stat,
};
use rustix::io::Errno;

use super::tmux_stream_identity::FileId;
use crate::prompt::PromptError;

/// Largest display file a prompt renders.
pub(crate) const MAX_DISPLAY_BYTES: u64 = 1024 * 1024;

/// Meaning of a filesystem failure, decided from the error code alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// May succeed when repeated by the retained owner.
    Transient,
    Absent,
    /// Another object holds the name, or the directory still holds entries of others.
    Foreign,
    Fatal,
}

impl From<Errno> for Fault {
    fn from(err: Errno) -> Self {
        match err {
            Errno::NOENT => Self::Absent,
            Errno::EXIST | Errno::NOTEMPTY | Errno::LOOP | Errno::NOTDIR => Self::Foreign,
            Errno::INTR | Errno::AGAIN | Errno::BUSY | Errno::NFILE | Errno::MFILE => {
                Self::Transient
            }
            _ => Self::Fatal,
        }
    }
}

/// Open directory together with the name and identity it was verified under.
#[derive(Debug)]
pub(crate) struct Directory {
    fd: OwnedFd,
    path: PathBuf,
    id: FileId,
}

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

/// Whether `stat` is an owner-only object of the effective user with exactly `mode`.
pub(crate) fn is_private(stat: &Stat, kind: FileType, mode: RawMode) -> bool {
    FileType::from_raw_mode(stat.st_mode) == kind
        && stat.st_mode & 0o7777 == mode
        && stat.st_uid == rustix::process::geteuid().as_raw()
}

impl Directory {
    /// Opens an existing directory without following its last component.
    pub(crate) fn open(path: &Path) -> Result<(Self, Stat), Errno> {
        let fd = open(path, DIRECTORY_FLAGS, Mode::empty())?;
        let stat = fstat(&fd)?;
        let directory = Self {
            id: FileId::of(&stat),
            path: path.to_path_buf(),
            fd,
        };
        Ok((directory, stat))
    }

    pub(crate) const fn fd(&self) -> &OwnedFd {
        &self.fd
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) const fn id(&self) -> FileId {
        self.id
    }

    /// Whether the original name still resolves to this directory.
    pub(crate) fn is_live(&self) -> bool {
        lstat(&self.path).is_ok_and(|stat| FileId::of(&stat) == self.id)
    }

    /// Opens an existing private `0600` regular file and returns its identity.
    pub(crate) fn open_private_file(
        &self,
        name: &str,
        access: OFlags,
    ) -> Result<(File, FileId), ReadFault> {
        let flags = READ_FLAGS.difference(OFlags::ACCMODE).union(access);
        let fd = openat(&self.fd, name, flags, Mode::empty())?;
        let stat = fstat(&fd)?;
        let named = statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
        let id = FileId::of(&stat);
        if is_private(&stat, FileType::RegularFile, 0o600) && FileId::of(&named) == id {
            Ok((File::from(fd), id))
        } else {
            Err(ReadFault::Invalid)
        }
    }

    /// Reads one private file completely, at most `limit` bytes.
    pub(crate) fn read_private(&self, name: &str, limit: u64) -> Result<Vec<u8>, ReadFault> {
        let (file, _) = self.open_private_file(name, OFlags::RDONLY)?;
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| ReadFault::ReadFailed)?;
        if u64::try_from(bytes.len()).is_ok_and(|length| length <= limit) {
            Ok(bytes)
        } else {
            Err(ReadFault::Invalid)
        }
    }
}

/// Why a private file could not supply its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadFault {
    Absent,
    /// Wrong type, owner, mode, identity or size.
    Invalid,
    /// The entry exists but could not be opened.
    Unreadable,
    ReadFailed,
}

impl From<Errno> for ReadFault {
    fn from(err: Errno) -> Self {
        match err {
            Errno::NOENT => Self::Absent,
            Errno::LOOP | Errno::NXIO => Self::Invalid,
            _ => Self::Unreadable,
        }
    }
}

fn display_error(action: &str, err: impl std::fmt::Display) -> PromptError {
    PromptError::Io(format!("failed to {action} tmux display file: {err}"))
}

fn not_regular() -> PromptError {
    PromptError::Io("tmux display file must be a regular file".to_string())
}

/// Reads the bounded canonical view. Refuses anything but a non-empty UTF-8 regular file.
pub(crate) fn read_display(path: &Path) -> Result<String, PromptError> {
    let named = lstat(path).map_err(|err| display_error("stat", err))?;
    if FileType::from_raw_mode(named.st_mode) != FileType::RegularFile {
        return Err(not_regular());
    }
    let fd = open(path, READ_FLAGS, Mode::empty()).map_err(|err| display_error("open", err))?;
    let opened = fstat(&fd).map_err(|err| display_error("stat open", err))?;
    if FileId::of(&opened) != FileId::of(&named) {
        return Err(not_regular());
    }
    read_display_content(File::from(fd))
}

pub(crate) fn read_display_content(source: impl Read) -> Result<String, PromptError> {
    let mut content = String::new();
    match source
        .take(MAX_DISPLAY_BYTES + 1)
        .read_to_string(&mut content)
    {
        Err(err) if err.kind() == io::ErrorKind::InvalidData => Err(PromptError::Io(format!(
            "tmux display file is not valid UTF-8: {err}"
        ))),
        Err(err) => Err(display_error("read", err)),
        Ok(length) if u64::try_from(length).is_ok_and(|length| length > MAX_DISPLAY_BYTES) => {
            Err(PromptError::Io(format!(
                "tmux display file exceeded maximum size of {MAX_DISPLAY_BYTES} bytes"
            )))
        }
        Ok(_) if content.trim().is_empty() => {
            Err(PromptError::Io("tmux display file is empty".to_string()))
        }
        Ok(_) => Ok(content),
    }
}
