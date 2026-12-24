//! Descriptor identity, direction and source classification. Nothing here reads or changes a
//! stream, and no answer depends on a caller supplied name.

use std::os::fd::{AsFd, OwnedFd};

use rustix::fs::{fcntl_getfl, fstat, FileType, OFlags, Stat};
use rustix::io::Errno;

use crate::prompt::PromptError;

/// Full-width identity of one filesystem object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileId {
    pub(crate) device: u64,
    pub(crate) inode: u64,
}

/// Widens a platform device number without truncation or sign extension.
#[cfg(target_os = "macos")]
const fn wide_device(raw: i32) -> u64 {
    raw.cast_unsigned() as u64
}

#[cfg(not(target_os = "macos"))]
const fn wide_device(raw: u64) -> u64 {
    raw
}

impl FileId {
    pub(crate) const fn of(stat: &Stat) -> Self {
        Self {
            device: wide_device(stat.st_dev),
            inode: stat.st_ino,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamClass {
    Terminal,
    Pipe,
    Regular,
    NullDevice,
}

/// Classified open descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub(crate) class: StreamClass,
    id: FileId,
    device_number: u64,
}

/// Host evidence that tells an anonymous pipe from a named FIFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PipeEvidence {
    Anonymous,
    Named,
    Unavailable,
}

fn refused(detail: impl std::fmt::Display) -> PromptError {
    PromptError::Io(format!("popup stream refused: {detail}"))
}

fn stat_of(fd: &OwnedFd) -> Result<Stat, PromptError> {
    fstat(fd).map_err(|err| refused(format_args!("descriptor metadata unavailable: {err}")))
}

impl Endpoint {
    /// Endpoint of a class that the caller establishes by other evidence.
    pub(crate) fn of(stat: &Stat, class: StreamClass) -> Self {
        Self {
            class,
            id: FileId::of(stat),
            device_number: wide_device(stat.st_rdev),
        }
    }

    /// Classifies the open descriptor from its own metadata.
    fn classify(fd: &OwnedFd) -> Result<Self, PromptError> {
        let stat = stat_of(fd)?;
        let class = match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => StreamClass::Regular,
            FileType::Fifo => {
                admit_pipe(&stat, pipe_evidence(fd))?;
                StreamClass::Pipe
            }
            FileType::CharacterDevice if is_null_device(&stat) => StreamClass::NullDevice,
            FileType::CharacterDevice => {
                require_terminal_slave(fd, &stat)?;
                StreamClass::Terminal
            }
            _ => return Err(refused("unsupported descriptor type")),
        };
        Ok(Self::of(&stat, class))
    }

    /// Whether the descriptor still refers to the object that was classified. A disconnected
    /// terminal keeps its identity, so this holds during restoration as well.
    pub(crate) fn is_unchanged(&self, fd: &OwnedFd) -> bool {
        stat_of(fd).is_ok_and(|stat| Self::of(&stat, self.class) == *self)
    }
}

/// Classifies the dedicated input and output and requires one direction for each.
pub(crate) fn admit_streams(
    input: &OwnedFd,
    output: &OwnedFd,
) -> Result<(Endpoint, Endpoint), PromptError> {
    let source = Endpoint::classify(input)?;
    let sink = Endpoint::classify(output)?;
    if access_mode(input)? == OFlags::WRONLY {
        return Err(refused("input is not readable"));
    }
    let sink_access = access_mode(output)?;
    match sink.class {
        StreamClass::Terminal if sink_access != OFlags::RDONLY => {}
        StreamClass::Pipe if sink_access == OFlags::WRONLY && sink.id != source.id => {}
        _ => return Err(refused("output is not a writable terminal or capture pipe")),
    }
    Ok((source, sink))
}

fn access_mode(fd: &OwnedFd) -> Result<OFlags, PromptError> {
    fcntl_getfl(fd)
        .map(|flags| flags & OFlags::ACCMODE)
        .map_err(|err| refused(format_args!("descriptor flags unavailable: {err}")))
}

/// A named FIFO is admitted only as a private object of the effective user. A restrictive parent
/// directory does not admit a permissive FIFO.
pub(crate) fn admit_pipe(stat: &Stat, evidence: PipeEvidence) -> Result<(), PromptError> {
    let private = stat.st_uid == rustix::process::geteuid().as_raw() && stat.st_mode & 0o077 == 0;
    match evidence {
        PipeEvidence::Anonymous => Ok(()),
        PipeEvidence::Named if private => Ok(()),
        PipeEvidence::Named => Err(refused("named FIFO is not private to this user")),
        PipeEvidence::Unavailable => Err(refused("pipe type cannot be established")),
    }
}

/// Linux reports `pipefs` for a descriptor without a filesystem name.
#[cfg(target_os = "linux")]
fn pipe_evidence(fd: &OwnedFd) -> PipeEvidence {
    filesystem_evidence(
        rustix::fs::fstatfs(fd).map(|filesystem| u64::try_from(filesystem.f_type).ok()),
    )
}

/// Meaning of the filesystem type that a pipe descriptor reports.
#[cfg(target_os = "linux")]
pub(crate) const fn filesystem_evidence(kind: Result<Option<u64>, Errno>) -> PipeEvidence {
    const PIPEFS_MAGIC: u64 = 0x5049_5045;
    match kind {
        Ok(Some(PIPEFS_MAGIC)) => PipeEvidence::Anonymous,
        Ok(_) => PipeEvidence::Named,
        Err(_) => PipeEvidence::Unavailable,
    }
}

/// macOS has no vnode behind an anonymous pipe and answers `EINVAL`.
#[cfg(target_os = "macos")]
fn pipe_evidence(fd: &OwnedFd) -> PipeEvidence {
    match rustix::fs::fstatfs(fd) {
        Ok(_) => PipeEvidence::Named,
        Err(Errno::INVAL) => PipeEvidence::Anonymous,
        Err(_) => PipeEvidence::Unavailable,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn pipe_evidence(_fd: &OwnedFd) -> PipeEvidence {
    PipeEvidence::Unavailable
}

fn is_null_device(stat: &Stat) -> bool {
    rustix::fs::stat("/dev/null").is_ok_and(|null| null.st_rdev == stat.st_rdev)
}

/// Requires the slave side of an ordinary pseudo terminal. A master also answers terminal queries,
/// so the device number and its own node must agree.
fn require_terminal_slave(fd: &OwnedFd, stat: &Stat) -> Result<(), PromptError> {
    let name = terminal_name(fd)
        .map_err(|err| refused(format_args!("device is not a terminal slave: {err}")))?;
    let node = rustix::fs::lstat(name.as_str())
        .map_err(|err| refused(format_args!("terminal node unavailable: {err}")))?;
    if is_native_slave(&name, &node, stat) {
        Ok(())
    } else {
        Err(refused("terminal is not a native slave device"))
    }
}

/// Whether the node behind `name` is exactly the opened device and a pseudo terminal slave.
pub(crate) fn is_native_slave(name: &str, node: &Stat, opened: &Stat) -> bool {
    FileId::of(node) == FileId::of(opened)
        && node.st_rdev == opened.st_rdev
        && node.st_mode == opened.st_mode
        && is_slave_device(name, opened)
}

fn terminal_name(fd: &OwnedFd) -> Result<String, Errno> {
    let name = rustix::termios::ttyname(fd.as_fd(), Vec::new())?;
    name.into_string().map_err(|_| Errno::ILSEQ)
}

#[cfg(target_os = "linux")]
fn is_slave_device(_name: &str, stat: &Stat) -> bool {
    const UNIX98_SLAVE_MAJOR: u32 = 136;
    rustix::fs::major(stat.st_rdev) == UNIX98_SLAVE_MAJOR
}

#[cfg(target_os = "macos")]
fn is_slave_device(name: &str, _stat: &Stat) -> bool {
    name.strip_prefix("/dev/ttys")
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn is_slave_device(_name: &str, _stat: &Stat) -> bool {
    false
}
