//! The files beside a checkpoint log: their names, the check that those names can be created, how
//! a path is examined and the access that a new file takes.

use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use handfest_core::ast::{encode_lower_hex, MandateId};

use crate::LedgerError;

const PENDING: &str = ".pending";
const COMMITTED: &str = ".committed";
const COPYING: &str = ".copying";
const PUBLISHED: &str = ".published-";
const SET_ASIDE: &str = ".set-aside-";

/// Every name that a checkpoint record can have beside its log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointStagedPaths {
    /// A record whose write is not known to have committed.
    pub pending: PathBuf,
    /// A record whose write committed and is not yet published.
    pub committed: PathBuf,
    /// A retained copy that a transition is still writing.
    pub copying: PathBuf,
    /// Followed by the SHA-256 of its bytes: a record that must stay in the log.
    pub published_prefix: PathBuf,
    /// Followed by the SHA-256 of its bytes: a record that repair set aside.
    pub set_aside_prefix: PathBuf,
}

/// Names the files that can stand beside the checkpoint log at `log`.
#[must_use]
pub fn checkpoint_staged_paths(log: &Path) -> CheckpointStagedPaths {
    CheckpointStagedPaths {
        pending: beside(log, PENDING),
        committed: beside(log, COMMITTED),
        copying: beside(log, COPYING),
        published_prefix: beside(log, PUBLISHED),
        set_aside_prefix: beside(log, SET_ASIDE),
    }
}

fn beside(log: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(log.as_os_str());
    name.push(suffix);
    PathBuf::from(name)
}

/// The name of the retained copy that holds exactly `bytes`.
pub(crate) fn published_path(log: &Path, bytes: &[u8]) -> PathBuf {
    beside(log, &format!("{PUBLISHED}{}", hash_suffix(bytes)))
}

pub(crate) fn set_aside_path(log: &Path, bytes: &[u8]) -> PathBuf {
    beside(log, &format!("{SET_ASIDE}{}", hash_suffix(bytes)))
}

pub(crate) fn hash_suffix(bytes: &[u8]) -> String {
    encode_lower_hex(MandateId::sha256(bytes).as_bytes())
}

/// The directory of the log, which is the current one for a path without a directory part.
pub(crate) fn directory(log: &Path) -> &Path {
    match log.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        Some(_) | None => Path::new("."),
    }
}

pub(crate) fn storage_error(action: &str, path: &Path, err: &io::Error) -> LedgerError {
    LedgerError::Storage(format!(
        "failed to {action} checkpoint file '{}': {err}",
        path.display()
    ))
}

/// Makes the names in the log's directory durable, where the platform offers it.
pub(crate) fn sync_directory(log: &Path) -> io::Result<()> {
    if cfg!(unix) {
        File::open(directory(log))?.sync_all()
    } else {
        Ok(())
    }
}

/// Whether anything is at a staged path, from an examination that followed no link. An error that
/// does not say so is never read as absent.
fn read_examination(path: &Path, examined: io::Result<Metadata>) -> Result<bool, LedgerError> {
    match examined {
        Ok(_) => Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::InvalidFilename
            ) =>
        {
            Ok(false)
        }
        Err(err) => Err(storage_error("examine", path, &err)),
    }
}

pub(crate) fn is_present(path: &Path) -> Result<bool, LedgerError> {
    read_examination(path, fs::symlink_metadata(path))
}

/// Asks the filesystem whether the longest name that a record can need beside `log` can exist.
pub(crate) fn check_names(log: &Path) -> Result<(), LedgerError> {
    let probe = beside(log, &format!("{SET_ASIDE}{}", "0".repeat(64)));
    match create_exclusively(&probe) {
        Ok(_) => fs::remove_file(&probe).map_err(|err| storage_error("remove", &probe, &err)),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(source) if source.kind() == io::ErrorKind::InvalidFilename => {
            Err(LedgerError::CheckpointNameUnavailable {
                path: probe,
                source,
            })
        }
        Err(err) => Err(storage_error("create", &probe, &err)),
    }
}

/// Creates a file that did not exist. Exclusive creation follows no link at `path`.
fn create_exclusively(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Creates `path` exclusively with the access of the open `log`, or owner-only without one.
///
/// A file whose access cannot be set is removed again.
pub(crate) fn create_with_log_access(path: &Path, log: Option<&File>) -> Result<File, LedgerError> {
    let file = create_exclusively(path).map_err(|err| storage_error("create", path, &err))?;
    if let Err(err) = access::take_from_log(&file, log) {
        drop(file);
        // The refusal is reported. A file that stays is one more unpublished record for repair.
        let _ = fs::remove_file(path);
        return Err(storage_error("set the access of", path, &err));
    }
    Ok(file)
}

/// Applies the log's present access to a staged file that is going to move.
pub(crate) fn renew_access(
    path: &Path,
    file: &File,
    log: Option<&File>,
) -> Result<(), LedgerError> {
    access::renew(file, log).map_err(|err| storage_error("set the access of", path, &err))
}

/// Gives a log that repair created the owner and group of the staged record, where it can.
pub(crate) fn take_owner(log: &File, staged: &File) -> io::Result<()> {
    access::take_owner(log, staged).map(|_| ())
}

#[cfg(unix)]
mod access {
    use std::fs::{File, Permissions};
    use std::io;
    use std::os::unix::fs::{fchown, MetadataExt, PermissionsExt};

    #[cfg(test)]
    use super::faults::{self, Step};

    /// Sets the owner and group of `file`, or the group alone where that is refused, and tells
    /// whether it now has the group.
    pub(super) fn take_owner(file: &File, from: &File) -> io::Result<bool> {
        let wanted = from.metadata()?;
        let (uid, gid) = (wanted.uid(), wanted.gid());
        if fchown(file, Some(uid), Some(gid)).is_err() {
            // The group read back below decides what the file may allow.
            let _ = fchown(file, None, Some(gid));
        }
        Ok(file.metadata()?.gid() == gid)
    }

    pub(super) fn take_from_log(file: &File, log: Option<&File>) -> io::Result<()> {
        let mode = allowed_mode(file, log)?;
        set_mode(file, mode)
    }

    /// As [`take_from_log`], except that a mode which cannot be set is refused only where the file
    /// allows more than it may.
    pub(super) fn renew(file: &File, log: Option<&File>) -> io::Result<()> {
        let allowed = allowed_mode(file, log)?;
        match set_mode(file, allowed) {
            Err(err) if exceeds(file.metadata()?.mode(), allowed) => Err(err),
            Ok(()) | Err(_) => Ok(()),
        }
    }

    fn set_mode(file: &File, mode: u32) -> io::Result<()> {
        #[cfg(test)]
        faults::check_io(Step::SetMode)?;
        file.set_permissions(Permissions::from_mode(mode))
    }

    fn allowed_mode(file: &File, log: Option<&File>) -> io::Result<u32> {
        let Some(log) = log else {
            return Ok(0o600);
        };
        let same_group = take_owner(file, log)?;
        let no_list = super::acl::is_ruled_out(log)? && super::acl::is_ruled_out(file)?;
        Ok(mode_from_log(log.metadata()?.mode(), same_group, no_list))
    }

    /// With an access list the group bits are the list's mask, so only the owner bits are taken.
    /// With another group, others keep only what the log's own group has too.
    pub(super) const fn mode_from_log(log_mode: u32, same_group: bool, no_list: bool) -> u32 {
        if !no_list {
            log_mode & 0o700
        } else if same_group {
            log_mode & 0o777
        } else {
            (log_mode & 0o700) | (log_mode & (log_mode >> 3) & 0o007)
        }
    }

    pub(super) const fn exceeds(mode: u32, allowed: u32) -> bool {
        mode & 0o777 & !allowed != 0
    }
}

#[cfg(not(unix))]
mod access {
    use std::fs::File;
    use std::io;

    pub(super) fn take_owner(_file: &File, _from: &File) -> io::Result<bool> {
        Ok(true)
    }

    pub(super) fn take_from_log(_file: &File, _log: Option<&File>) -> io::Result<()> {
        Ok(())
    }

    pub(super) fn renew(_file: &File, _log: Option<&File>) -> io::Result<()> {
        Ok(())
    }
}

/// Whether a file is known to carry no access list.
#[cfg(target_os = "linux")]
mod acl {
    use std::fs::File;
    use std::io;

    use rustix::io::Errno;

    pub(super) fn is_ruled_out(file: &File) -> io::Result<bool> {
        let ask = |name: &str| rustix::fs::fgetxattr(file, name, &mut [0u8; 0][..]).map(|_| ());
        ruled_out(ask("system.posix_acl_access"), ask("system.nfs4_acl"))
    }

    /// A filesystem can deny a POSIX list while its list applies under the NFSv4 name, so both
    /// answers count. One that cannot answer for the first name rules nothing out.
    pub(super) fn ruled_out(posix: Result<(), Errno>, nfs4: Result<(), Errno>) -> io::Result<bool> {
        let posix_absent = match posix {
            Err(Errno::NODATA) => true,
            Ok(()) | Err(Errno::OPNOTSUPP) => false,
            Err(err) => return Err(err.into()),
        };
        let nfs4_absent = match nfs4 {
            Err(Errno::NODATA | Errno::OPNOTSUPP) => true,
            Ok(()) => false,
            Err(err) => return Err(err.into()),
        };
        Ok(posix_absent && nfs4_absent)
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
mod acl {
    use std::fs::File;
    use std::io;

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the Linux form can fail and both share their callers"
    )]
    pub(super) fn is_ruled_out(_file: &File) -> io::Result<bool> {
        Ok(false)
    }
}

/// Failures and process deaths that a test asks for at one step.
#[cfg(test)]
pub(crate) mod faults {
    use std::cell::{Cell, RefCell};
    use std::io;

    use crate::LedgerError;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        /// Before a write takes its lock.
        Begin,
        RevocationsRead,
        /// After the whole ledger is verified for an identified call or a fresh check.
        OperationVerified,
        /// After the lookup of an identity, whatever it found.
        OperationLookedUp,
        EntryInserted,
        CountersApplied,
        OperationInserted,
        SetMode,
        StageWrite,
        StageSync,
        StageDirectorySync,
        Commit,
        CommitReport,
        ReadBack,
        MarkRename,
        MarkDirectorySync,
        Append,
        LogSync,
        LogDirectorySync,
        RetainRename,
        RetainDirectorySync,
        Remove,
        Release,
        JournalModeSet,
        LayoutRebuilt,
        CopyWrite,
        CopySync,
        CopyRename,
        CopyDirectorySync,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Fault {
        /// Passes once and fails from then on.
        FailLater,
        Fail,
        Abort,
    }

    type Visit = (Step, Box<dyn FnOnce()>);

    thread_local! {
        static ARMED: Cell<[Option<(Step, Fault)>; 3]> = const { Cell::new([None; 3]) };
        static VISIT: RefCell<Option<Visit>> = const { RefCell::new(None) };
    }

    /// Runs `visit` when this thread first passes the step, with whatever locks it then holds.
    pub(crate) fn visit_at(step: Step, visit: impl FnOnce() + 'static) {
        VISIT.with_borrow_mut(|slot| *slot = Some((step, Box::new(visit))));
    }

    fn run_visit(step: Step) {
        // Taken out first, so that a visit which passes the step itself does not run again.
        let visit = VISIT.with_borrow_mut(|slot| slot.take_if(|(at, _)| *at == step));
        if let Some((_, visit)) = visit {
            visit();
        }
    }

    /// Makes every pass of the given steps on this thread fail until [`clear`].
    pub(crate) fn fail_at(steps: &[Step]) {
        let mut armed = [None; 3];
        for (slot, step) in armed.iter_mut().zip(steps) {
            *slot = Some((*step, Fault::Fail));
        }
        ARMED.set(armed);
    }

    /// Lets the first pass of the step succeed and makes every later one fail.
    pub(crate) fn fail_after_first(step: Step) {
        ARMED.set([Some((step, Fault::FailLater)), None, None]);
    }

    pub(crate) fn abort_at(step: Step) {
        ARMED.set([Some((step, Fault::Abort)), None, None]);
    }

    pub(crate) fn clear() {
        ARMED.set([None; 3]);
    }

    pub(crate) fn check_io(step: Step) -> io::Result<()> {
        run_visit(step);
        let armed = ARMED.get();
        match armed.iter().flatten().find(|(at, _)| *at == step) {
            Some((_, Fault::FailLater)) => {
                fail_at(&[step]);
                Ok(())
            }
            Some((_, Fault::Fail)) => Err(io::Error::other(format!("injected at {step:?}"))),
            Some((_, Fault::Abort)) => std::process::abort(),
            None => Ok(()),
        }
    }

    pub(crate) fn check(step: Step) -> Result<(), LedgerError> {
        check_io(step).map_err(|err| LedgerError::Storage(err.to_string()))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::faults::Step;
    use super::*;

    fn log_in(dir: &tempfile::TempDir) -> (PathBuf, File) {
        let log = dir.path().join("ledger.checkpoints.jsonl");
        fs::write(&log, b"line\n").unwrap();
        let file = File::open(&log).unwrap();
        (log, file)
    }

    #[test]
    fn mode_follows_the_log_only_where_it_means_the_same() {
        // (log mode, same group, no list, mode of the new file)
        for (log_mode, same_group, no_list, expected) in [
            (0o600, true, true, 0o600),
            (0o644, true, true, 0o644),
            (0o660, true, true, 0o660),
            (0o664, true, true, 0o664),
            (0o100_644, true, true, 0o644),
            // The group cannot be set: others keep only what the log's group has too.
            (0o660, false, true, 0o600),
            (0o664, false, true, 0o604),
            (0o604, false, true, 0o600),
            (0o646, false, true, 0o604),
            // The group bits are the mask of a list.
            (0o644, true, false, 0o600),
            (0o664, false, false, 0o600),
            (0o444, true, false, 0o400),
        ] {
            let mode = access::mode_from_log(log_mode, same_group, no_list);
            assert_eq!(
                mode, expected,
                "{log_mode:o} same group {same_group} no list {no_list}: {mode:o}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_two_absent_answers_rule_a_list_out() {
        use rustix::io::Errno;

        let absent = Err(Errno::NODATA);
        let unsupported = Err(Errno::OPNOTSUPP);
        for (posix, nfs4, ruled_out) in [
            (absent, absent, true),
            (absent, unsupported, true),
            (absent, Ok(()), false),
            (Ok(()), absent, false),
            (Ok(()), unsupported, false),
            (unsupported, absent, false),
            (unsupported, unsupported, false),
            (unsupported, Ok(()), false),
        ] {
            assert_eq!(acl::ruled_out(posix, nfs4).unwrap(), ruled_out);
        }
        for (posix, nfs4) in [(Err(Errno::IO), absent), (absent, Err(Errno::ACCESS))] {
            assert!(acl::ruled_out(posix, nfs4).is_err());
        }
    }

    #[test]
    fn name_check_gives_each_of_its_results() {
        let dir = tempfile::tempdir().unwrap();
        let named = |length: usize| dir.path().join("n".repeat(length));
        let entries = || fs::read_dir(dir.path()).unwrap().count();
        check_names(&named(180)).unwrap();
        assert_eq!(entries(), 0);
        let error = check_names(&named(181)).unwrap_err();
        assert!(matches!(
            error,
            LedgerError::CheckpointNameUnavailable { ref path, ref source }
                if path.file_name().unwrap().len() == 256
                    && source.kind() == io::ErrorKind::InvalidFilename
        ));
        assert_eq!(entries(), 0);
        // A probe that a killed program left shows that the name can exist.
        let probe = beside(&named(180), &format!("{SET_ASIDE}{}", "0".repeat(64)));
        fs::write(&probe, b"").unwrap();
        check_names(&named(180)).unwrap();
        assert!(probe.exists());
        let missing = check_names(&dir.path().join("absent/log")).unwrap_err();
        assert!(matches!(missing, LedgerError::Storage(_)));
    }

    #[test]
    fn mode_that_cannot_be_set_removes_the_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let (log, file) = log_in(&dir);
        let pending = checkpoint_staged_paths(&log).pending;
        faults::fail_at(&[Step::SetMode]);
        let result = create_with_log_access(&pending, Some(&file));
        faults::clear();
        assert!(matches!(result, Err(LedgerError::Storage(_))), "{result:?}");
        assert!(!pending.exists());
        assert_eq!(fs::read(&log).unwrap(), b"line\n");
    }

    #[test]
    fn failed_mode_change_stops_repair_only_on_extra_bits() {
        for (mode, allowed, stops) in [
            (0o600, 0o600, false),
            (0o644, 0o644, false),
            (0o400, 0o600, false),
            (0o600, 0o644, false),
            (0o100_600, 0o600, false),
            (0o700, 0o600, true),
            (0o640, 0o600, true),
            (0o601, 0o600, true),
            (0o604, 0o640, true),
        ] {
            let exceeds = access::exceeds(mode, allowed);
            assert_eq!(exceeds, stops, "{mode:o} {allowed:o}");
        }
    }

    #[test]
    fn unexaminable_staged_path_is_a_storage_error() {
        let dir = tempfile::tempdir().unwrap();
        let (log, _) = log_in(&dir);
        let below_a_file = is_present(&log.join("below"));
        assert!(
            matches!(below_a_file, Err(LedgerError::Storage(_))),
            "{below_a_file:?}"
        );
        assert!(!is_present(&dir.path().join("n".repeat(256))).unwrap());
        assert!(!is_present(&dir.path().join("absent")).unwrap());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink("nowhere", &link).unwrap();
        assert!(is_present(&link).unwrap());
        assert!(is_present(dir.path()).unwrap());
    }

    #[test]
    fn new_file_is_owner_only_before_its_mode_is_set() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new");
        drop(create_exclusively(&path).unwrap());
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
