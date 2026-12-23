//! The staged checkpoint record: written before its write commits, marked once it has and moved to
//! the log after that. Only the write that staged it, a failed commit's rule and repair touch it.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::checkpoint_store::{open_log_for_append, parse_record_line, record_line, sync_log};
#[cfg(test)]
use crate::log_files::faults::{self, Step};
use crate::log_files::{
    checkpoint_staged_paths, create_with_log_access, is_present, published_path, storage_error,
    sync_directory, CheckpointStagedPaths,
};
use crate::preflight_open::open_no_follow_read_only;
use crate::witness::StoredCheckpoint;
use crate::{CommitOutcome, LedgerError};

/// What is known of a write whose checkpoint was not confirmed as published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpublishedState {
    /// The commit succeeded and was marked. The publication failed.
    Committed,
    /// The commit returned an error, but the write is in the ledger and was marked.
    CommittedWithError,
    /// The write is in the ledger, but neither a mark nor a retained copy is confirmed.
    CommittedUnmarked,
    /// The commit returned an error and the ledger could not be read.
    Unknown,
}

impl fmt::Display for UnpublishedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Committed => "the write is recorded but its checkpoint was not published",
            Self::CommittedWithError => {
                "the commit reported an error but the write is in the ledger; durability is not confirmed"
            }
            Self::CommittedUnmarked => {
                "the write is in the ledger but its checkpoint could not be marked or retained"
            }
            Self::Unknown => {
                "the commit reported an error and the ledger could not be read; the write may or may not be recorded"
            }
        })
    }
}

/// The kind of write that anchored a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AnchoredWrite {
    Permit,
    Revocation,
}

/// The staged file of a write in progress. Dropping it before its commit removes the file.
#[derive(Debug)]
pub(crate) struct StagedRecord {
    log: PathBuf,
    paths: CheckpointStagedPaths,
    line: Vec<u8>,
    log_file: Option<File>,
    write: AnchoredWrite,
    save: bool,
    commit_reached: bool,
}

impl StagedRecord {
    /// Stages `record` beside `log`. `save` keeps a copy of it once it is published.
    pub(crate) fn create(
        log: &Path,
        record: &StoredCheckpoint,
        write: AnchoredWrite,
        save: bool,
    ) -> Result<Self, LedgerError> {
        let line = record_line(record)?;
        let log_file = open_log_for_append(log)?;
        let paths = checkpoint_staged_paths(log);
        let file = create_with_log_access(&paths.pending, log_file.as_ref())?;
        let staged = Self {
            log: log.to_path_buf(),
            paths,
            line,
            log_file,
            write,
            save,
            commit_reached: false,
        };
        staged
            .write_durably(file)
            .map_err(|err| storage_error("write", &staged.paths.pending, &err))?;
        Ok(staged)
    }

    fn write_durably(&self, mut file: File) -> io::Result<()> {
        #[cfg(test)]
        faults::check_io(Step::StageWrite)?;
        file.write_all(&self.line)?;
        #[cfg(test)]
        faults::check_io(Step::StageSync)?;
        file.sync_all()?;
        #[cfg(test)]
        faults::check_io(Step::StageDirectorySync)?;
        sync_directory(&self.log)
    }

    /// Settles the record under the write lock once its commit is known.
    pub(crate) fn settle(mut self, outcome: CommitOutcome) -> Result<(), LedgerError> {
        self.commit_reached = true;
        match outcome {
            CommitOutcome::Committed => self.publish(),
            CommitOutcome::Persisted => {
                let marked = self.holds_own_record() && self.mark().is_ok();
                Err(self.unpublished(if marked {
                    UnpublishedState::CommittedWithError
                } else {
                    UnpublishedState::CommittedUnmarked
                }))
            }
            CommitOutcome::Absent => {
                if self.holds_own_record() {
                    // A file that cannot be removed stays for repair.
                    let _ = fs::remove_file(&self.paths.pending);
                }
                Ok(())
            }
            CommitOutcome::Unknown => Err(self.unpublished(UnpublishedState::Unknown)),
        }
    }

    fn unpublished(&self, state: UnpublishedState) -> LedgerError {
        LedgerError::CheckpointUnpublished {
            state,
            log: self.log.clone(),
        }
    }

    /// After a failed commit gave up the lock, a repair and a later writer may have run.
    fn holds_own_record(&self) -> bool {
        let mut bytes = Vec::new();
        open_no_follow_read_only(&self.paths.pending)
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .is_ok_and(|_| bytes == self.line)
    }

    fn publish(mut self) -> Result<(), LedgerError> {
        let marked = self.mark().is_ok();
        if self.append().is_err() {
            return Err(self.unpublished(if marked {
                UnpublishedState::Committed
            } else {
                UnpublishedState::CommittedUnmarked
            }));
        }
        let staged = if fs::symlink_metadata(&self.paths.committed).is_ok() {
            &self.paths.committed
        } else {
            &self.paths.pending
        };
        if self.save {
            let retained = retain(&self.log, staged, &self.line).is_ok();
            if self.write == AnchoredWrite::Revocation && !marked && !retained {
                return Err(self.unpublished(UnpublishedState::CommittedUnmarked));
            }
        } else {
            // The record is in the log. A file that cannot be removed stays for repair.
            let _ = remove(staged);
        }
        Ok(())
    }

    /// Records that the write committed. It counts only when the rename and its sync succeed.
    fn mark(&self) -> io::Result<()> {
        #[cfg(test)]
        faults::check_io(Step::MarkRename)?;
        fs::rename(&self.paths.pending, &self.paths.committed)?;
        #[cfg(test)]
        faults::check_io(Step::MarkDirectorySync)?;
        sync_directory(&self.log)
    }

    fn append(&mut self) -> Result<(), LedgerError> {
        #[cfg(test)]
        faults::check(Step::Append)?;
        append_to_log(&self.log, self.log_file.take(), &self.line)
    }
}

impl Drop for StagedRecord {
    fn drop(&mut self) {
        if !self.commit_reached {
            // The write is refused with its own error. A file that stays is left for repair.
            let _ = fs::remove_file(&self.paths.pending);
        }
    }
}

/// Appends `bytes` to the open log, or to one that it creates, and makes them durable.
fn append_to_log(log: &Path, open: Option<File>, bytes: &[u8]) -> Result<(), LedgerError> {
    let created = open.is_none();
    let mut file = match open {
        Some(file) => file,
        None => crate::checkpoint_store::create_log(log)?,
    };
    file.write_all(bytes)
        .map_err(|err| storage_error("append to", log, &err))?;
    sync_log(&file, log)?;
    if created {
        #[cfg(test)]
        faults::check(Step::LogDirectorySync)?;
        sync_directory(log).map_err(|err| storage_error("sync the directory of", log, &err))?;
    }
    Ok(())
}

fn remove(staged: &Path) -> io::Result<()> {
    #[cfg(test)]
    faults::check_io(Step::Remove)?;
    fs::remove_file(staged)
}

/// Moves a published staged file to its retained name, which only ever holds the same bytes.
pub(crate) fn retain(log: &Path, staged: &Path, bytes: &[u8]) -> io::Result<PathBuf> {
    let target = published_path(log, bytes);
    move_to(log, staged, &target)?;
    Ok(target)
}

/// Moves a staged file to `target` durably. The caller has checked that anything already there
/// holds the same bytes, in which case only the staged file goes.
pub(crate) fn move_to(log: &Path, staged: &Path, target: &Path) -> io::Result<()> {
    #[cfg(test)]
    faults::check_io(Step::RetainRename)?;
    match fs::symlink_metadata(target) {
        Ok(_) => fs::remove_file(staged)?,
        Err(err) if err.kind() == io::ErrorKind::NotFound => fs::rename(staged, target)?,
        Err(err) => return Err(err),
    }
    #[cfg(test)]
    faults::check_io(Step::RetainDirectorySync)?;
    sync_directory(log)
}

/// What audit can say of the staged file beside a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagedKind {
    /// One well-formed record whose write is not known to have committed.
    Pending,
    /// One well-formed record whose write committed.
    Committed,
    /// An unmarked file that is empty or lacks its final newline, so that no commit followed it.
    Partial,
    /// Both staged paths are taken.
    Both,
    Unreadable,
}

impl StagedKind {
    /// The name of the kind in reports.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Committed => "committed",
            Self::Partial => "partial",
            Self::Both => "both",
            Self::Unreadable => "unreadable",
        }
    }
}

/// An unpublished checkpoint as audit reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnpublishedCheckpoint {
    pub staged: StagedKind,
    /// Whether the ledger holds the write of the record, where audit can tell.
    pub in_ledger: Option<bool>,
}

/// What stands at the staged paths of a log.
#[derive(Debug)]
pub(crate) enum StagedFiles {
    None,
    Both,
    One(StagedFile),
}

#[derive(Debug)]
pub(crate) struct StagedFile {
    pub(crate) path: PathBuf,
    pub(crate) content: StagedContent,
}

#[derive(Debug)]
pub(crate) enum StagedContent {
    /// Not a regular file, not readable or complete but not one well-formed record.
    Unreadable,
    /// An unmarked file that is empty or lacks its final newline.
    Partial { file: File, bytes: Vec<u8> },
    Record {
        file: File,
        line: Vec<u8>,
        record: Box<StoredCheckpoint>,
        marked: bool,
    },
}

/// Whether anything is at either staged path.
pub(crate) fn staged_file_exists(log: &Path) -> Result<bool, LedgerError> {
    let paths = checkpoint_staged_paths(log);
    let pending = is_present(&paths.pending)?;
    Ok(is_present(&paths.committed)? || pending)
}

/// Reads the staged paths without following a link and without changing anything.
pub(crate) fn read_staged_files(log: &Path) -> Result<StagedFiles, LedgerError> {
    let paths = checkpoint_staged_paths(log);
    let pending = is_present(&paths.pending)?;
    let committed = is_present(&paths.committed)?;
    let (path, marked) = match (pending, committed) {
        (false, false) => return Ok(StagedFiles::None),
        (true, true) => return Ok(StagedFiles::Both),
        (true, false) => (paths.pending, false),
        (false, true) => (paths.committed, true),
    };
    let content = read_staged_file(&path, marked).unwrap_or(StagedContent::Unreadable);
    Ok(StagedFiles::One(StagedFile { path, content }))
}

fn read_staged_file(path: &Path, marked: bool) -> io::Result<StagedContent> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Ok(StagedContent::Unreadable);
    }
    let mut file = open_no_follow_read_only(path)?;
    let mut line = Vec::new();
    file.read_to_end(&mut line)?;
    Ok(match parse_record_line(&line) {
        Some(record) => StagedContent::Record {
            file,
            line,
            record: Box::new(record),
            marked,
        },
        None if !marked && !line.ends_with(b"\n") => StagedContent::Partial { file, bytes: line },
        None => StagedContent::Unreadable,
    })
}
