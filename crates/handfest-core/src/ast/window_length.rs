//! Length of a limit over a period of time: its range, its units and its one spelling.

use alloc::format;
use alloc::string::ToString;
use core::fmt;
use core::num::NonZeroU32;

use super::AstError;

/// Longest length: 366 days.
const MAX_SECONDS: u32 = 366 * 86_400;

/// Singular, plural and seconds of each unit, the largest first.
const UNITS: [(&str, &str, u32); 4] = [
    ("day", "days", 86_400),
    ("hour", "hours", 3_600),
    ("minute", "minutes", 60),
    ("second", "seconds", 1),
];

/// Number of UTC seconds, from 1 second to 366 days, over which a limit counts.
///
/// Displays its canonical spelling: the largest unit that divides it exactly. A day is 86400
/// seconds wherever and whenever it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WindowLength(NonZeroU32);

impl WindowLength {
    /// Reads a count and a unit word as a draft may spell them.
    pub(crate) fn parse(count: &str, unit: &str) -> Result<Self, AstError> {
        let invalid =
            |detail: &str| AstError::InvalidQuota(format!("period '{count} {unit}' {detail}"));
        let (_, _, unit_seconds) = UNITS
            .iter()
            .find(|(one, many, _)| unit == *one || unit == *many)
            .ok_or_else(|| invalid("has no unit second, minute, hour or day"))?;
        let units = count
            .parse::<u64>()
            .map_err(|_| invalid("is not a whole number of units"))?;
        units
            .checked_mul(u64::from(*unit_seconds))
            .and_then(|seconds| u32::try_from(seconds).ok())
            .filter(|seconds| *seconds <= MAX_SECONDS)
            .and_then(NonZeroU32::new)
            .map(Self)
            .ok_or_else(|| invalid("is not between 1 second and 366 days"))
    }

    /// Reads a length that [`seconds`](Self::seconds) gave.
    pub fn from_seconds(seconds: u32) -> Result<Self, AstError> {
        Self::parse(&seconds.to_string(), "seconds")
    }

    /// Returns the length in seconds.
    #[must_use]
    pub const fn seconds(self) -> u32 {
        self.0.get()
    }

    /// Largest number of separate windows of this length that can start inside one window of the
    /// length `outer`, both ends of which count.
    pub(crate) fn starts_within(self, outer: Self) -> u64 {
        u64::from(outer.seconds()) / (u64::from(self.seconds()) + 1) + 1
    }
}

impl fmt::Display for WindowLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let seconds = self.seconds();
        let exact = UNITS
            .iter()
            .find(|(_, _, unit)| seconds.is_multiple_of(*unit));
        // One second divides every length.
        let (one, many, unit) = exact.unwrap_or(&UNITS[3]);
        let count = seconds / unit;
        write!(f, "{count} {}", if count == 1 { one } else { many })
    }
}
