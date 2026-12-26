//! Fresh token draw, the control record and the private sockets of both targets.
//!
//! The caller owner holds an exclusive lock on the `control` file for as long as the attempt has
//! authority. Releasing it, or writing any byte into the cancellation slot, ends that authority.

use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
use rustix::io::Errno;
use rustix::net::{send, socketpair, AddressFamily, SendFlags, SocketType};

use super::tmux_deadline::Tick;
use crate::prompt::PromptError;

/// Interval after the first terminal event during which synchronous cleanup may still be awaited.
pub(crate) const CLEANUP_GRACE: Duration = Duration::from_millis(250);

/// Name of the control record below the attempt root.
pub(crate) const CONTROL_FILE: &str = "control";

const MAGIC: &[u8; 8] = b"HFCTRL2\n";
/// Offset of the 16-byte slot holding E and C.
pub(crate) const SLOT_OFFSET: usize = 16;

/// Draws 16 bytes from the operating system.
pub(crate) fn fresh_token() -> Result<[u8; 16], PromptError> {
    let mut token = [0; 16];
    getrandom::fill(&mut token)
        .map_err(|err| PromptError::Io(format!("failed to draw a fresh popup token: {err}")))?;
    Ok(token)
}

/// First terminal event E and the fixed end C of its cleanup interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Cutoff {
    pub(crate) ended: Tick,
    pub(crate) cleanup: Tick,
}

impl Cutoff {
    /// Fixes C once from E.
    pub(crate) fn at(ended: Tick) -> Self {
        Self {
            ended,
            cleanup: ended.plus(CLEANUP_GRACE).unwrap_or(ended),
        }
    }

    pub(crate) fn encode(self) -> [u8; 16] {
        let mut slot = [0; 16];
        slot[..8].copy_from_slice(&self.ended.ns().to_be_bytes());
        slot[8..].copy_from_slice(&self.cleanup.ns().to_be_bytes());
        slot
    }
}

/// Complete initial content: header, empty slot and the attempt basename.
pub(crate) fn encode_control(basename: &str, deadline: Tick) -> Vec<u8> {
    let mut record = Vec::from(*MAGIC);
    record.extend_from_slice(&deadline.ns().to_be_bytes());
    record.extend_from_slice(&[0; 16]);
    record.extend_from_slice(basename.as_bytes());
    record
}

/// Connected nonblocking stream socket pair whose ends are not inherited by other processes.
pub(crate) fn connected_pair() -> Result<(OwnedFd, OwnedFd), Errno> {
    let (near, far) = open_pair()?;
    // Only this side is nonblocking. The peer has its own open file description.
    fcntl_setfl(&near, fcntl_getfl(&near)? | OFlags::NONBLOCK)?;
    #[cfg(target_vendor = "apple")]
    {
        use rustix::net::sockopt::{set_socket_nosigpipe, socket_nosigpipe};
        set_socket_nosigpipe(&near, true)?;
        if !socket_nosigpipe(&near)? {
            return Err(Errno::OPNOTSUPP);
        }
    }
    Ok((near, far))
}

#[cfg(not(target_vendor = "apple"))]
fn open_pair() -> Result<(OwnedFd, OwnedFd), Errno> {
    use rustix::net::SocketFlags;
    socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
}

#[cfg(target_vendor = "apple")]
fn open_pair() -> Result<(OwnedFd, OwnedFd), Errno> {
    use rustix::io::{fcntl_setfd, FdFlags};
    let flags = rustix::net::SocketFlags::empty();
    let pair = socketpair(AddressFamily::UNIX, SocketType::STREAM, flags, None)?;
    fcntl_setfd(&pair.0, FdFlags::CLOEXEC)?;
    fcntl_setfd(&pair.1, FdFlags::CLOEXEC)?;
    Ok(pair)
}

/// One nonblocking send that reports a lost peer as an error instead of a signal.
pub(crate) fn send_protected(socket: &OwnedFd, bytes: &[u8]) -> Result<usize, Errno> {
    #[cfg(target_vendor = "apple")]
    let flags = SendFlags::empty();
    #[cfg(not(target_vendor = "apple"))]
    let flags = SendFlags::NOSIGNAL;
    send(socket, bytes, flags)
}

#[cfg(test)]
mod tests {
    use super::fresh_token;

    /// Eight equal bytes at one place would come from a fair source once in 2^56 draws.
    #[test]
    fn every_byte_of_a_token_is_drawn() {
        let tokens: Vec<_> = (0..8).map(|_| fresh_token().unwrap()).collect();
        for at in 0..16 {
            assert!(
                tokens.iter().any(|token| token[at] != tokens[0][at]),
                "byte {at} of the token is the same in every draw"
            );
        }
    }
}
