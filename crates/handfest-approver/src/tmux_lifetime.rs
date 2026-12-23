//! `server.state` codec with its one checked transition, the foreground record layout, kernel
//! binding collection and the lock primitives used on both sides of one managed job.

use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileExt;

use rustix::fs::{flock, fstat, FlockOperation};

use super::tmux_stream_identity::FileId;

pub(crate) const STATE_FILE: &str = "server.state";
pub(crate) const LIFETIME_FILE: &str = "foreground.lock";

/// Platform tag, process ID and kernel binding of the one registered foreground.
pub(crate) const REGISTRATION_BYTES: usize = 21;

/// Admission and completion state of one reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum ServerState {
    /// Native discovery done, targeted start not confirmed.
    Waiting = b'W',
    /// One foreground may claim.
    Admitted = b'N',
    Claimed = b'B',
    /// Recovery verified its cleanup.
    Cleaned = b'K',
    /// Successful completion with every restoration verified.
    Finished = b'F',
    /// Failed or cancelled, with every restoration verified.
    Abandoned = b'Z',
    Closed = b'X',
    /// A job acknowledged the closed admission.
    Refused = b'Y',
}

impl ServerState {
    fn decode(byte: u8) -> Option<Self> {
        [
            Self::Waiting,
            Self::Admitted,
            Self::Claimed,
            Self::Cleaned,
            Self::Finished,
            Self::Abandoned,
            Self::Closed,
            Self::Refused,
        ]
        .into_iter()
        .find(|state| *state as u8 == byte)
    }
}

/// Positional access to a one byte record. Production uses the retained descriptor.
pub(crate) trait RecordAccess {
    fn read_record(&self, buffer: &mut [u8]) -> io::Result<usize>;
    fn write_record(&self, bytes: &[u8]) -> io::Result<usize>;
}

impl RecordAccess for File {
    fn read_record(&self, buffer: &mut [u8]) -> io::Result<usize> {
        self.read_at(buffer, 0)
    }

    fn write_record(&self, bytes: &[u8]) -> io::Result<usize> {
        self.write_at(bytes, 0)
    }
}

/// Why a requested state change did not take effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TransitionFault {
    /// The record differs from the expected state and was left unchanged.
    Unexpected(Vec<u8>),
    /// The change could not be confirmed. It establishes no completion.
    Unverified,
}

/// Exclusive advisory lock on one open description, released on drop.
#[derive(Debug)]
pub(crate) struct ExclusiveLock<'a> {
    file: &'a File,
}

impl<'a> ExclusiveLock<'a> {
    /// Contention and every lock error mean that exclusion is still pending.
    pub(crate) fn try_acquire(file: &'a File) -> Option<Self> {
        flock(file, FlockOperation::NonBlockingLockExclusive)
            .is_ok()
            .then_some(Self { file })
    }
}

impl Drop for ExclusiveLock<'_> {
    fn drop(&mut self) {
        // The description is closed with its owner if an unlock ever fails.
        let _ = flock(self.file, FlockOperation::Unlock);
    }
}

/// Held state lock. The only way to read or change `server.state`.
#[derive(Debug)]
pub(crate) struct StateLock<'a, R: RecordAccess = File> {
    pub(crate) record: &'a R,
    /// Absent only where a test substitutes the positional access.
    pub(crate) _lock: Option<ExclusiveLock<'a>>,
}

impl<'a> StateLock<'a> {
    pub(crate) fn try_acquire(file: &'a File) -> Option<Self> {
        ExclusiveLock::try_acquire(file).map(|lock| Self {
            record: file,
            _lock: Some(lock),
        })
    }
}

impl<R: RecordAccess> StateLock<'_, R> {
    fn contents(&self) -> Result<Vec<u8>, TransitionFault> {
        let mut buffer = [0; 2];
        let length = self
            .record
            .read_record(&mut buffer)
            .map_err(|_| TransitionFault::Unverified)?;
        Ok(buffer[..length].to_vec())
    }

    /// Reads the recorded state. `None` means that the record is unreadable or malformed.
    pub(crate) fn state(&self) -> Option<ServerState> {
        match self.contents().ok()?[..] {
            [byte] => ServerState::decode(byte),
            _ => None,
        }
    }

    /// The single change of an existing record. The caller checks authority, cancellation,
    /// deadline, lifetime exclusion and cleanup proof under this same lock beforehand.
    pub(crate) fn transition(
        &self,
        expected: ServerState,
        next: ServerState,
    ) -> Result<(), TransitionFault> {
        let current = self.contents()?;
        if current != [expected as u8] {
            return Err(TransitionFault::Unexpected(current));
        }
        let written = self.record.write_record(&[next as u8]);
        if written.is_ok_and(|count| count == 1) && self.contents()? == [next as u8] {
            Ok(())
        } else {
            Err(TransitionFault::Unverified)
        }
    }
}

/// Kernel in which a process ID has its meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KernelBinding {
    pub(crate) platform: u8,
    pub(crate) id: FileId,
}

/// The one registered foreground: its process and the kernel in which that ID has a meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Registration {
    pub(crate) process: i32,
    pub(crate) binding: KernelBinding,
}

impl Registration {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut record = vec![self.binding.platform];
        record.extend_from_slice(&self.process.to_be_bytes());
        record.extend_from_slice(&self.binding.id.device.to_be_bytes());
        record.extend_from_slice(&self.binding.id.inode.to_be_bytes());
        record
    }

    /// Refuses every other length and an ID that names no ordinary process.
    pub(crate) fn decode(record: &[u8]) -> Option<Self> {
        let record: &[u8; REGISTRATION_BYTES] = record.try_into().ok()?;
        let (platform, rest) = record.split_first()?;
        let (process, rest) = rest.split_first_chunk::<4>()?;
        let (device, rest) = rest.split_first_chunk::<8>()?;
        let (inode, _) = rest.split_first_chunk::<8>()?;
        let process = i32::from_be_bytes(*process);
        (process > 1).then_some(Self {
            process,
            binding: KernelBinding {
                platform: *platform,
                id: FileId {
                    device: u64::from_be_bytes(*device),
                    inode: u64::from_be_bytes(*inode),
                },
            },
        })
    }
}

/// Locally observed binding and whether its host precondition was established.
#[derive(Debug)]
pub(crate) struct BindingEvidence {
    pub(crate) binding: KernelBinding,
    pub(crate) established: bool,
    /// Keeps the observed namespace from being recycled while the evidence is in use.
    pub(crate) _namespace: Option<OwnedFd>,
}

/// Reads the process namespace of this thread from the trusted local procfs.
#[cfg(target_os = "linux")]
pub(crate) fn observe_binding(_lifetime: &File) -> io::Result<BindingEvidence> {
    let namespace = OwnedFd::from(File::open("/proc/thread-self/ns/pid")?);
    let id = FileId::of(&fstat(&namespace)?);
    Ok(BindingEvidence {
        binding: KernelBinding { platform: 1, id },
        established: true,
        _namespace: Some(namespace),
    })
}

/// Binds both sides through the same lifetime file on a local filesystem.
#[cfg(target_os = "macos")]
pub(crate) fn observe_binding(lifetime: &File) -> io::Result<BindingEvidence> {
    const MNT_LOCAL: u32 = 0x1000;
    let filesystem = rustix::fs::fstatfs(lifetime)?;
    Ok(BindingEvidence {
        binding: KernelBinding {
            platform: 2,
            id: FileId::of(&fstat(lifetime)?),
        },
        established: filesystem.f_flags & MNT_LOCAL != 0,
        _namespace: None,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn observe_binding(_lifetime: &File) -> io::Result<BindingEvidence> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}
