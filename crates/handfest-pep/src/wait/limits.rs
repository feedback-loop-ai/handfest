//! The bounds of a wait gate.

use std::fmt;

/// How many registrations a wait gate holds, for how long, and how old a reading of the
/// revocations may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitLimits {
    pub(super) max_open: usize,
    pub(super) max_open_per_caller: usize,
    pub(super) max_lifetime: u64,
    pub(super) max_revocation_age: u64,
}

impl WaitLimits {
    /// The highest number of open registrations, in total and for each caller, and the longest
    /// lifetime of one in seconds. No value suits every server, so none has a default.
    pub fn new(
        max_open: usize,
        max_open_per_caller: usize,
        max_lifetime_seconds: u64,
    ) -> Result<Self, LimitsError> {
        if max_open == 0 {
            return Err(LimitsError::NoRegistration);
        }
        if max_open_per_caller == 0 {
            return Err(LimitsError::NoRegistrationPerCaller);
        }
        if max_lifetime_seconds == 0 {
            return Err(LimitsError::NoLifetime);
        }
        Ok(Self {
            max_open,
            max_open_per_caller,
            max_lifetime: max_lifetime_seconds,
            max_revocation_age: 1,
        })
    }

    /// Sets the maximum age of a reading of the revocations. It is one second unless it is set, and
    /// no smaller value is accepted: grants, revocations and receipts count whole seconds. A
    /// delivery that takes longer is withheld after its permit was charged.
    pub fn with_max_revocation_age(mut self, seconds: u64) -> Result<Self, LimitsError> {
        if seconds == 0 {
            return Err(LimitsError::NoRevocationAge);
        }
        self.max_revocation_age = seconds;
        Ok(self)
    }
}

/// A bound that is zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitsError {
    NoRegistration,
    NoRegistrationPerCaller,
    NoLifetime,
    NoRevocationAge,
}

impl fmt::Display for LimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoRegistration => "the highest number of open registrations is zero",
            Self::NoRegistrationPerCaller => {
                "the highest number of open registrations of one caller is zero"
            }
            Self::NoLifetime => "the longest lifetime of a registration is zero",
            Self::NoRevocationAge => "the maximum age of a reading of the revocations is zero",
        })
    }
}

impl std::error::Error for LimitsError {}
