//! Bounded exact reply grammar shared by the standalone TTY prompt and the popup.

use crate::prompt::ApprovalOutcome;

/// Maximum raw bytes accepted before the line terminator, including a final CR.
const MAX_REPLY_BYTES: usize = 1024;

/// Bytes of the one reply line collected so far.
#[derive(Debug, Default)]
pub(crate) struct ReplyBuffer {
    bytes: Vec<u8>,
    overflowed: bool,
}

pub(crate) fn denied(reason: &str) -> ApprovalOutcome {
    ApprovalOutcome::Denied {
        reason: reason.to_string(),
    }
}

pub(crate) fn ambiguous() -> ApprovalOutcome {
    denied("ambiguous multi-line TTY input rejected")
}

pub(crate) fn interrupted() -> ApprovalOutcome {
    denied("operator interrupted prompt")
}

impl ReplyBuffer {
    /// Collects raw line bytes. Bytes past the limit are dropped and the reply is refused.
    pub(crate) fn push(&mut self, bytes: &[u8]) {
        if !self.overflowed && self.bytes.len().saturating_add(bytes.len()) <= MAX_REPLY_BYTES {
            self.bytes.extend_from_slice(bytes);
        } else {
            self.overflowed = true;
        }
    }

    /// Accepts one slice of an LF-delimited source. Returns the bytes behind the terminator once
    /// the line is complete.
    pub(crate) fn accept<'a>(&mut self, slice: &'a [u8]) -> Option<&'a [u8]> {
        let line = slice.split(|&b| b == b'\n').next().unwrap_or_default();
        self.push(line);
        slice.get(line.len() + 1..)
    }

    /// Outcome of a source that ended before the terminator.
    pub(crate) fn closed(&self) -> ApprovalOutcome {
        if self.overflowed {
            denied("operator input exceeded maximum reply length")
        } else if self.bytes.is_empty() {
            denied("operator closed prompt (EOF)")
        } else {
            denied("operator closed prompt before newline (EOF)")
        }
    }

    /// Classifies an LF-delimited line. This is the only place that removes the optional final CR.
    pub(crate) fn classify_line(mut self) -> ApprovalOutcome {
        if self.bytes.last() == Some(&b'\r') {
            self.bytes.pop();
        }
        self.classify_body()
    }

    /// Classifies a body whose terminator was already decoded by the terminal adapter.
    pub(crate) fn classify_body(&self) -> ApprovalOutcome {
        if self.overflowed {
            return denied("operator input exceeded maximum reply length");
        }
        if self.bytes == b"yes" {
            return ApprovalOutcome::Approved;
        }
        let text = String::from_utf8_lossy(&self.bytes);
        match text.trim().to_ascii_lowercase().as_str() {
            "" => denied("operator declined (default No)"),
            "n" | "no" => denied("operator denied request"),
            _ => denied("operator did not confirm approval"),
        }
    }
}
