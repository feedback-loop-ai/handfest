//! List of created entries, no-replace publication and identity-matched disposal.
//!
//! Disposal removes only what the list names, never recursively, and stays repeatable: an entry
//! leaves the list when its removal is verified.

use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{
    chmodat, fchmod, fstat, mkdirat, openat, renameat_with, statat, unlinkat, AtFlags, FileType,
    Mode, OFlags, RenameFlags, CWD,
};
use rustix::io::Errno;

use super::tmux_namespace::{is_private, Directory, Fault};
use super::tmux_stream_identity::FileId;
use crate::prompt::PromptError;

#[derive(Debug)]
struct Entry {
    within: Arc<Directory>,
    name: PathBuf,
    id: FileId,
    kind: FileType,
}

/// Entries created by one owner, in creation order.
#[derive(Debug, Default)]
pub(crate) struct Ledger {
    entries: Vec<Entry>,
}

/// Cleanup result of a publication that was not completed or of a whole disposal.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rollback {
    Complete,
    /// The named kind of fault left at least one listed entry in place.
    Incomplete(Fault),
}

impl Rollback {
    /// Keeps the first fault of two removals.
    pub(crate) fn and(self, later: Self) -> Self {
        match self {
            Self::Complete => later,
            Self::Incomplete(_) => self,
        }
    }
}

/// Why a publication stopped before or after its installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    Expired,
    Revoked,
    Failed(String),
}

/// Result of one publication attempt.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Publication {
    Installed,
    RolledBack(Refusal, Rollback),
}

/// One private file to publish under a final name that must not exist yet.
pub(crate) struct Draft<'a> {
    pub(crate) name: &'a str,
    pub(crate) bytes: &'a [u8],
}

/// Private name under which an entry is staged before its installation.
pub(crate) fn staged_name(name: &str) -> String {
    format!(".stage-{name}")
}

fn stage_error(action: &str, err: impl std::fmt::Display) -> PromptError {
    PromptError::Io(format!("failed to {action} private popup entry: {err}"))
}

fn install_error(fault: Fault) -> String {
    let detail = match fault {
        Fault::Foreign => "the name is already in use",
        Fault::Absent => "the directory is no longer live",
        Fault::Transient | Fault::Fatal => "the rename failed",
    };
    format!("failed to install private popup entry: {detail}")
}

impl Ledger {
    fn record(&mut self, within: &Arc<Directory>, name: &str, id: FileId, kind: FileType) {
        self.entries.push(Entry {
            within: Arc::clone(within),
            name: PathBuf::from(name),
            id,
            kind,
        });
    }

    /// Creates `name` below `within` as a new private directory, whatever the umask is.
    pub(crate) fn create_directory(
        &mut self,
        within: &Arc<Directory>,
        name: &str,
    ) -> Result<Arc<Directory>, Errno> {
        mkdirat(within.fd(), name, Mode::RWXU)?;
        let created = statat(within.fd(), name, AtFlags::SYMLINK_NOFOLLOW)?;
        self.record(within, name, FileId::of(&created), FileType::Directory);
        chmodat(within.fd(), name, Mode::RWXU, AtFlags::empty())?;
        let (directory, stat) = Directory::open(&within.path().join(name))?;
        if directory.id() == FileId::of(&created) && is_private(&stat, FileType::Directory, 0o700) {
            Ok(Arc::new(directory))
        } else {
            Err(Errno::EXIST)
        }
    }

    /// Creates `name` below `within` as a new private file. The mode is set on the descriptor
    /// before anything is written.
    pub(crate) fn create_file(
        &mut self,
        within: &Arc<Directory>,
        name: &str,
        bytes: &[u8],
    ) -> Result<(File, FileId), PromptError> {
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(within.fd(), name, flags, Mode::RUSR | Mode::WUSR)
            .map_err(|err| stage_error("create", err))?;
        let id = FileId::of(&fstat(&fd).map_err(|err| stage_error("inspect", err))?);
        self.record(within, name, id, FileType::RegularFile);
        fchmod(&fd, Mode::RUSR | Mode::WUSR).map_err(|err| stage_error("protect", err))?;
        let mut file = File::from(fd);
        file.write_all(bytes)
            .map_err(|err| stage_error("write", err))?;
        Ok((file, id))
    }

    /// Lists an entry that a cooperating role created under a name reserved for this attempt.
    pub(crate) fn adopt(&mut self, within: &Arc<Directory>, name: &str) {
        let known = self.position(within, name).is_some();
        if let Ok(stat) = statat(within.fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
            if !known && is_private(&stat, FileType::RegularFile, 0o600) {
                self.record(within, name, FileId::of(&stat), FileType::RegularFile);
            }
        }
    }

    fn position(&self, within: &Directory, name: &str) -> Option<usize> {
        self.entries
            .iter()
            .position(|entry| entry.within.id() == within.id() && entry.name == Path::new(name))
    }

    /// Stages `draft`, installs it without replacing an existing entry and rechecks authority on
    /// both sides. The installation always names the live absolute destination.
    pub(crate) fn publish(
        &mut self,
        within: &Arc<Directory>,
        draft: &Draft<'_>,
        permit: &mut dyn FnMut() -> Result<(), Refusal>,
    ) -> Publication {
        let staged = staged_name(draft.name);
        let mut current = staged.as_str();
        let outcome = self
            .create_file(within, &staged, draft.bytes)
            .map_err(|err| Refusal::Failed(err.to_string()))
            .and_then(|_| permit())
            .and_then(|()| {
                self.relocate(within, &staged, draft.name)
                    .map_err(|fault| Refusal::Failed(install_error(fault)))
            })
            .and_then(|()| {
                current = draft.name;
                permit()
            });
        match outcome {
            Ok(()) => Publication::Installed,
            Err(refusal) => Publication::RolledBack(refusal, self.remove(within, current)),
        }
    }

    /// Moves a listed entry to an unused name in the same directory. Both names are live absolute
    /// paths, so a retired directory can never receive an entry.
    pub(crate) fn relocate(
        &mut self,
        within: &Directory,
        name: &str,
        new_name: &str,
    ) -> Result<(), Fault> {
        let index = self.position(within, name).ok_or(Fault::Absent)?;
        self.entries[index].require_identity()?;
        let source = within.path().join(name);
        let target = within.path().join(new_name);
        renameat_with(CWD, source, CWD, target, RenameFlags::NOREPLACE)?;
        self.entries[index].name = PathBuf::from(new_name);
        Ok(())
    }

    /// Removes one listed entry. An entry that was never created needs no removal.
    pub(crate) fn remove(&mut self, within: &Directory, name: &str) -> Rollback {
        match self.position(within, name) {
            Some(index) => self.remove_at(index),
            None => Rollback::Complete,
        }
    }

    fn remove_at(&mut self, index: usize) -> Rollback {
        match self.entries[index].unlink() {
            Ok(()) | Err(Fault::Absent) => {
                self.entries.remove(index);
                Rollback::Complete
            }
            Err(fault) => Rollback::Incomplete(fault),
        }
    }

    /// Removes every listed entry below `within`, newest first. Reports the first fault and keeps
    /// what could not be removed for the next attempt.
    pub(crate) fn dispose(&mut self, within: Option<&Directory>) -> Rollback {
        let mut result = Rollback::Complete;
        for index in (0..self.entries.len()).rev() {
            let owner = self.entries[index].within.path();
            if within.is_none_or(|within| owner.starts_with(within.path())) {
                result = result.and(self.remove_at(index));
            }
        }
        result
    }
}

impl Entry {
    fn directory(&self) -> &OwnedFd {
        self.within.fd()
    }

    /// A replaced name is foreign and stays.
    fn require_identity(&self) -> Result<(), Fault> {
        let stat = statat(self.directory(), &self.name, AtFlags::SYMLINK_NOFOLLOW)?;
        let found = (FileId::of(&stat), FileType::from_raw_mode(stat.st_mode));
        if found == (self.id, self.kind) {
            Ok(())
        } else {
            Err(Fault::Foreign)
        }
    }

    fn unlink(&self) -> Result<(), Fault> {
        self.require_identity()?;
        let flags = if self.kind == FileType::Directory {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        Ok(unlinkat(self.directory(), &self.name, flags)?)
    }
}
