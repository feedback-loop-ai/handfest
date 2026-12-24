//! The server's own source of revocations, and what a wait gate remembers of its answers.

use std::fmt;

use handfest_core::gate::RevocationSnapshot;

use super::outcome::SourceFault;
use super::time::{is_over, Reading};

/// One answer of a [`RevocationSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceReading {
    /// The whole set of the source, already authenticated by the server, never only the news.
    pub revocations: RevocationSnapshot,
    /// The wall time in UTC seconds at which the source read it. A cached answer states the time
    /// of the original reading. A time later than the wall clock makes the answer unusable.
    pub read_at: i64,
}

/// The source could not answer. It carries no detail: log the cause on your own side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationSourceUnavailable;

impl fmt::Display for RevocationSourceUnavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the revocation source could not answer")
    }
}

impl std::error::Error for RevocationSourceUnavailable {}

/// Revocations that the server learns from elsewhere than its ledger. A wait gate asks for them
/// once in each registration, delivery, handoff and check, outside every ledger transaction.
///
/// An answer must come within a bounded time. Until it does, the wait gate serves no other call, and
/// a check ends no idle wait. A source that cannot answer in time returns
/// [`RevocationSourceUnavailable`].
pub trait RevocationSource {
    fn read(&mut self) -> Result<SourceReading, RevocationSourceUnavailable>;
}

/// Whether the server has revocations besides those stored in its ledger. There is no default.
pub enum ServerRevocations {
    /// The ledger is the only source.
    StoredOnly,
    Source(Box<dyn RevocationSource + Send>),
}

/// The server's source with every revocation it has ever given.
///
/// A revocation is permanent, so a later answer that drops one restores nothing. Age and time
/// decide only whether an answer counts as current.
pub(super) struct Remembered {
    pub(super) source: ServerRevocations,
    pub(super) revocations: RevocationSnapshot,
}

impl Remembered {
    /// Asks the source once and remembers what it gives. `asked` is a reading taken just before.
    /// None means that there is no source.
    pub(super) fn ask(&mut self, asked: Reading) -> Option<Answer> {
        let ServerRevocations::Source(source) = &mut self.source else {
            return None;
        };
        Some(Answer(source.read().ok().map(|reading| {
            self.revocations.extend_from(&reading.revocations);
            Reading {
                wall: reading.read_at,
                monotonic: asked.monotonic,
            }
        })))
    }
}

/// The moment from which the age of an answer counts, or none where the source failed.
pub(super) struct Answer(Option<Reading>);

impl Answer {
    /// Judges the answer on clocks that were read after it arrived, and returns the moment from
    /// which its age counts.
    pub(super) fn judge(self, now: Reading, max_age: u64) -> Result<Reading, SourceFault> {
        let since = self.0.ok_or(SourceFault::Unavailable)?;
        if since.wall > now.wall {
            return Err(SourceFault::FromTheFuture);
        }
        if is_over(since, now, max_age) {
            return Err(SourceFault::TooOld);
        }
        Ok(since)
    }
}
