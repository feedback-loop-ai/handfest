//! Two clocks, the highest reading seen of each, and the one measure of elapsed time.

use std::cell::Cell;
use std::time::{Duration, Instant};

use crate::clock::Clock;

/// A clock that no change of the wall clock moves. It may stand still while the host is suspended.
///
/// It must never decrease. A wait gate that reads a lower value than before ends every open
/// registration. Like [`Clock`], it is read inside a ledger transaction: it returns promptly and
/// never waits for a view or for the ledger.
pub trait MonotonicClock {
    /// The time since a fixed moment of the clock's own choice.
    fn monotonic_now(&self) -> Duration;
}

/// Production monotonic clock backed by [`Instant`].
#[derive(Debug, Clone, Copy)]
pub struct SystemMonotonicClock {
    origin: Instant,
}

impl SystemMonotonicClock {
    /// A clock that starts at zero now.
    #[must_use]
    #[expect(
        clippy::new_without_default,
        reason = "two of these clocks start at different moments, which a default would hide"
    )]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl MonotonicClock for SystemMonotonicClock {
    fn monotonic_now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Both clocks at one moment.
#[derive(Debug, Clone, Copy)]
pub(super) struct Reading {
    pub(super) wall: i64,
    pub(super) monotonic: Duration,
}

/// The highest value that each clock has shown, and whether one has since read below it.
pub(super) struct Mark {
    highest: Cell<Reading>,
    went_back: Cell<bool>,
}

impl Mark {
    pub(super) fn starting(wall: &impl Clock, monotonic: &impl MonotonicClock) -> Self {
        Self {
            highest: Cell::new(take(wall, monotonic)),
            went_back: Cell::new(false),
        }
    }

    /// Whether a clock has read below its mark and no call has yet ended every registration for it.
    pub(super) fn went_back(&self) -> bool {
        self.went_back.get()
    }

    /// Every registration has ended for the noted reading.
    pub(super) fn settle(&self) {
        self.went_back.set(false);
    }

    fn pass(&self, now: Reading) {
        let highest = self.highest.get();
        if now.wall < highest.wall || now.monotonic < highest.monotonic {
            self.went_back.set(true);
        }
        self.highest.set(Reading {
            wall: now.wall.max(highest.wall),
            monotonic: now.monotonic.max(highest.monotonic),
        });
    }
}

/// The only way to read the clocks: every reading passes the mark.
pub(super) struct Clocks<'a, C, M> {
    pub(super) wall: &'a C,
    pub(super) monotonic: &'a M,
    pub(super) mark: &'a Mark,
}

impl<C: Clock, M: MonotonicClock> Clocks<'_, C, M> {
    pub(super) fn read(&self) -> Reading {
        let now = take(self.wall, self.monotonic);
        self.mark.pass(now);
        now
    }
}

fn take(wall: &impl Clock, monotonic: &impl MonotonicClock) -> Reading {
    Reading {
        wall: wall.now_unix(),
        monotonic: monotonic.monotonic_now(),
    }
}

/// The greater of the two elapsed times, or none where one cannot be computed or is negative. None
/// is over every bound, never young.
fn elapsed(since: Reading, now: Reading) -> Option<Duration> {
    let wall = u64::try_from(now.wall.checked_sub(since.wall)?).ok()?;
    let monotonic = now.monotonic.checked_sub(since.monotonic)?;
    Some(monotonic.max(Duration::from_secs(wall)))
}

/// Whether more than `seconds` have passed.
pub(super) fn is_over(since: Reading, now: Reading, seconds: u64) -> bool {
    elapsed(since, now).is_none_or(|age| age > Duration::from_secs(seconds))
}

/// Whether at least `seconds` have passed.
pub(super) fn reaches(since: Reading, now: Reading, seconds: u64) -> bool {
    elapsed(since, now).is_none_or(|age| age >= Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(wall: i64, monotonic: u64) -> Reading {
        Reading {
            wall,
            monotonic: Duration::from_secs(monotonic),
        }
    }

    #[test]
    fn the_greater_elapsed_time_counts() {
        for (since, now, seconds) in [
            (at(10, 5), at(12, 5), 2),
            (at(10, 5), at(10, 8), 3),
            (at(-4, 0), at(4, 1), 8),
        ] {
            assert_eq!(elapsed(since, now), Some(Duration::from_secs(seconds)));
            assert!(is_over(since, now, seconds - 1) && !is_over(since, now, seconds));
            assert!(reaches(since, now, seconds) && !reaches(since, now, seconds + 1));
        }
    }

    #[test]
    fn a_time_that_cannot_be_computed_is_over_every_bound_and_equal_readings_are_young() {
        for (since, now) in [
            (at(i64::MIN, 0), at(1_795_600_000, 0)),
            (at(i64::MIN, 0), at(i64::MAX, 0)),
            (at(i64::MAX, 0), at(i64::MIN, 0)),
            (at(1, 0), at(0, 0)),
            (at(0, 1), at(0, 0)),
        ] {
            assert_eq!(elapsed(since, now), None, "{since:?} {now:?}");
            assert!(is_over(since, now, u64::MAX) && reaches(since, now, u64::MAX));
        }
        for wall in [i64::MIN, -1, 0, i64::MAX] {
            assert_eq!(elapsed(at(wall, 7), at(wall, 7)), Some(Duration::ZERO));
            assert!(!is_over(at(wall, 7), at(wall, 7), 1));
        }
    }
}
