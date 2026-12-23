//! Retained copies of saved checkpoint records, which must stay in their log.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::checkpoint_store::{parse_record_line, read_log_bytes};
use crate::log_files::{checkpoint_staged_paths, directory, hash_suffix};
use crate::preflight_open::open_no_follow_read_only;
use crate::schema::quote_path;
use crate::witness::LedgerCheckpoint;
use crate::LedgerError;

/// Why a retained copy fails its check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetainedCopyFault {
    /// A symlink, a directory or anything else that is not a regular file.
    NotRegularFile,
    Unreadable,
    /// Not one well-formed record, or not the bytes that its name promises.
    Malformed,
    /// Not, byte for byte, a complete line of the log.
    NotInLog,
}

impl RetainedCopyFault {
    /// The name of the fault in messages and reports.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotRegularFile => "not_regular_file",
            Self::Unreadable => "unreadable",
            Self::Malformed => "malformed",
            Self::NotInLog => "not_in_log",
        }
    }
}

/// A retained copy that fails its check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LostRecord {
    pub path: PathBuf,
    /// The part of the file name after the prefix of retained copies.
    pub suffix: OsString,
    pub fault: RetainedCopyFault,
}

pub(crate) fn write_lost_records(
    f: &mut fmt::Formatter<'_>,
    records: &[LostRecord],
) -> fmt::Result {
    let Some(first) = records.first() else {
        return f.write_str("a saved checkpoint record fails its check");
    };
    write!(
        f,
        "checkpoint copy {} fails its check ({}): a saved checkpoint record must be in its log; witnessed writes and witnessed audit are refused; keep every file and follow \"Lost saved checkpoint record\" in docs/reference/cli.md",
        quote_path(&first.path),
        first.fault.code()
    )
}

/// The one rule for which published records are saved: those that are first to cover a revocation.
pub(crate) fn first_covers_revocation(
    previous: Option<&LedgerCheckpoint>,
    record: &LedgerCheckpoint,
) -> bool {
    record.revocation_seq > previous.map_or(0, |cp| cp.revocation_seq)
}

/// Refuses unless every retained copy beside `log` is a complete line of it.
pub(crate) fn check_retained_copies(log: &Path) -> Result<(), LedgerError> {
    let records = lost_records(log)?;
    if records.is_empty() {
        Ok(())
    } else {
        Err(LedgerError::PublishedRecordLost { records })
    }
}

/// Every faulty retained copy in name order. The log is read only where a copy exists.
pub(crate) fn lost_records(log: &Path) -> Result<Vec<LostRecord>, LedgerError> {
    let copies = list_copies(log)?;
    if copies.is_empty() {
        return Ok(Vec::new());
    }
    let raw_log = read_log_bytes(log)?.unwrap_or_default();
    let lines: BTreeSet<&[u8]> = raw_log.split_inclusive(|byte| *byte == b'\n').collect();
    let mut lost = Vec::new();
    for (suffix, path) in copies {
        if let Some(fault) = fault_of(&path, &suffix, &lines) {
            lost.push(LostRecord {
                path,
                suffix,
                fault,
            });
        }
    }
    Ok(lost)
}

/// The path of every retained copy by the part of its name after the prefix.
fn list_copies(log: &Path) -> Result<BTreeMap<OsString, PathBuf>, LedgerError> {
    let prefix = checkpoint_staged_paths(log).published_prefix;
    let prefix = prefix.file_name().unwrap_or_default();
    let directory = directory(log);
    let unlistable = |err: std::io::Error| {
        LedgerError::Storage(format!(
            "failed to list checkpoint log directory '{}': {err}",
            directory.display()
        ))
    };
    let mut copies = BTreeMap::new();
    for entry in fs::read_dir(directory).map_err(unlistable)? {
        let name = entry.map_err(unlistable)?.file_name();
        if let Some(suffix) = strip_name_prefix(&name, prefix) {
            copies.insert(suffix, log.with_file_name(&name));
        }
    }
    Ok(copies)
}

#[cfg(unix)]
fn strip_name_prefix(name: &OsStr, prefix: &OsStr) -> Option<OsString> {
    use std::os::unix::ffi::OsStrExt;
    let suffix = name.as_bytes().strip_prefix(prefix.as_bytes())?;
    Some(OsStr::from_bytes(suffix).to_os_string())
}

#[cfg(not(unix))]
fn strip_name_prefix(name: &OsStr, prefix: &OsStr) -> Option<OsString> {
    let name = name.to_string_lossy();
    name.strip_prefix(prefix.to_string_lossy().as_ref())
        .map(OsString::from)
}

fn fault_of(path: &Path, suffix: &OsStr, lines: &BTreeSet<&[u8]>) -> Option<RetainedCopyFault> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => return Some(RetainedCopyFault::NotRegularFile),
        Ok(_) => {}
        Err(_) => return Some(RetainedCopyFault::Unreadable),
    }
    let mut bytes = Vec::new();
    let read = open_no_follow_read_only(path).and_then(|mut file| file.read_to_end(&mut bytes));
    if read.is_err() {
        Some(RetainedCopyFault::Unreadable)
    } else if suffix != hash_suffix(&bytes).as_str() || parse_record_line(&bytes).is_none() {
        Some(RetainedCopyFault::Malformed)
    } else if !lines.contains(bytes.as_slice()) {
        Some(RetainedCopyFault::NotInLog)
    } else {
        None
    }
}
