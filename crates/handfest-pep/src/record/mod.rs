//! The record of one decision's inputs (HF-212), version 1.
//!
//! A record holds everything that the evaluation of one decision read, so that the existing
//! evaluators can repeat it. It is confidential: it carries grants, facts, policy and blinding
//! values. No `Debug` form here and no error shows any of them.

mod codec;
mod store;

use std::collections::BTreeMap;
use std::fmt;

use handfest_anchors::{SignedMandate, SignedRevocation};
use handfest_core::ast::{MandateId, Scalar};
use handfest_core::gate::{ActionRequest, QuotaSnapshot};
use handfest_core::profile::ProfileDigest;

pub use store::{
    DirectoryRecords, RecordDirError, RecordNames, RecordStore, RecordWriteError, RecordsUnreadable,
};

/// Largest accepted record in bytes (8 MiB). It leaves room for the largest trust policy.
pub const MAX_RECORD_BYTES: usize = 8 * 1024 * 1024;
/// Most mandates in the chain of one record.
pub const MAX_RECORD_CHAIN: usize = 64;
/// Most revocations in one record.
pub const MAX_RECORD_REVOCATIONS: usize = 1024;
/// Most facts, or supplied items, in one record.
pub const MAX_RECORD_FACTS: usize = 4096;
/// Most usage rows in one record. The usage of limits over a period has rows of its own, with the
/// same bound.
pub const MAX_RECORD_USAGE: usize = 64;
/// Most sums in one usage row. In a row for limits over a period it bounds the counts of calls and
/// the sums, each on its own, so a grant with more limits on calls over a period has no record.
pub const MAX_RECORD_SUMS: usize = 256;
/// Deepest JSON nesting of a version 1 record.
pub(crate) const MAX_RECORD_DEPTH: usize = 6;

/// Gives a type a `Debug` form that shows nothing but its name.
macro_rules! opaque_debug {
    ($($name:ident),+) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}

/// A recorded value, or the marker that stands where someone removed it. Capture never removes.
#[derive(Clone, PartialEq, Eq)]
pub enum Redactable<T> {
    Value(T),
    Redacted,
}

impl<T> Redactable<T> {
    /// The value, unless it was removed.
    pub const fn value(&self) -> Option<&T> {
        match self {
            Self::Value(value) => Some(value),
            Self::Redacted => None,
        }
    }
}

impl<T> fmt::Debug for Redactable<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Value(_) => "Value(..)",
            Self::Redacted => "Redacted",
        })
    }
}

/// Everything that the evaluation of one decision read.
#[derive(Clone, PartialEq, Eq)]
pub struct DecisionRecord {
    /// The ledger entry that the record belongs to.
    pub receipt_hash: MandateId,
    /// Decision time in UTC seconds.
    pub decided_at: i64,
    pub previous_receipt_hash: Option<MandateId>,
    /// Signed mandates, root first.
    pub chain: Vec<Redactable<SignedMandate>>,
    pub request: ActionRequest,
    /// Signed revocations that can apply to the chain, in the order in which they were taken.
    pub revocations: Vec<Redactable<SignedRevocation>>,
    /// Prior usage of the chain. An absent row or sum is not a zero.
    pub usage: QuotaSnapshot,
    pub inputs: RecordedInputs,
}

/// What the evaluation read beside the members that every decision has.
#[derive(Clone, PartialEq, Eq)]
pub enum RecordedInputs {
    Grant(GrantInputs),
    Profiled(ProfiledRecordInputs),
}

/// Facts and trust choice of an ordinary decision.
#[derive(Clone, PartialEq, Eq)]
pub struct GrantInputs {
    pub facts: BTreeMap<String, Redactable<Scalar>>,
    pub trust: RecordedTrust,
}

/// The operator's trust choice for the decision.
#[derive(Clone, PartialEq, Eq)]
pub enum RecordedTrust {
    Unpinned,
    Policy {
        /// The exact bytes of the policy, which are always UTF-8.
        policy: Redactable<String>,
        tenant: Option<String>,
    },
}

/// Supplied items, definition and blinding value of a profile-aware decision.
#[derive(Clone, PartialEq, Eq)]
pub struct ProfiledRecordInputs {
    /// Everything supplied. Encoding orders the items by field; the items of one field keep the
    /// order in which they were supplied.
    pub items: Vec<RecordedItem>,
    pub definition: Redactable<String>,
    pub blinding: Redactable<[u8; 32]>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RecordedItem {
    pub field: String,
    pub state: RecordedState,
}

#[derive(Clone, PartialEq, Eq)]
pub enum RecordedState {
    Observed(RecordedObservation),
    Unverified,
    Unknown,
}

/// Every member of a [`ProfileObservation`](handfest_core::profile::ProfileObservation).
#[derive(Clone, PartialEq, Eq)]
pub struct RecordedObservation {
    pub value: Redactable<Scalar>,
    pub unit: Option<String>,
    pub producer: String,
    pub resource_kind: String,
    pub resource_id: String,
    pub observed_at: i64,
    pub max_age_seconds: u64,
    pub profile: ProfileDigest,
}

opaque_debug!(
    DecisionRecord,
    GrantInputs,
    ProfiledRecordInputs,
    RecordedItem,
    RecordedObservation
);

impl fmt::Debug for RecordedInputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Grant(_) => "Grant(..)",
            Self::Profiled(_) => "Profiled(..)",
        })
    }
}

impl fmt::Debug for RecordedTrust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unpinned => "Unpinned",
            Self::Policy { .. } => "Policy { .. }",
        })
    }
}

impl fmt::Debug for RecordedState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Observed(_) => "Observed(..)",
            Self::Unverified => "Unverified",
            Self::Unknown => "Unknown",
        })
    }
}

impl DecisionRecord {
    /// The one encoding of this record. Refuses a record over a bound.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        codec::encode(self)
    }

    /// Reads a version 1 record. Only the exact bytes that [`Self::encode`] gives are accepted.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        codec::decode(bytes)
    }

    /// Whether anything was replaced by the redaction marker.
    #[must_use]
    pub fn is_redacted(&self) -> bool {
        let envelopes = self.chain.iter().any(|item| item.value().is_none())
            || self.revocations.iter().any(|item| item.value().is_none());
        envelopes
            || match &self.inputs {
                RecordedInputs::Grant(grant) => grant.is_redacted(),
                RecordedInputs::Profiled(profiled) => profiled.is_redacted(),
            }
    }
}

impl GrantInputs {
    fn is_redacted(&self) -> bool {
        let policy_removed = match &self.trust {
            RecordedTrust::Unpinned => false,
            RecordedTrust::Policy { policy, .. } => policy.value().is_none(),
        };
        policy_removed || self.facts.values().any(|fact| fact.value().is_none())
    }
}

impl ProfiledRecordInputs {
    fn is_redacted(&self) -> bool {
        self.definition.value().is_none()
            || self.blinding.value().is_none()
            || self.items.iter().any(|item| match &item.state {
                RecordedState::Observed(seen) => seen.value.value().is_none(),
                RecordedState::Unverified | RecordedState::Unknown => false,
            })
    }
}

/// Why a file is not a record that this program can read. It carries no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// A failed read, a syntax error, a missing or repeated member, or an invalid value.
    Unreadable,
    /// The content parses, but these are not the bytes of its one encoding.
    NotCanonical,
    /// Over a bound of version 1.
    TooLarge,
    /// A later version of the format.
    UnsupportedVersion,
    /// The name belongs to a directory, a link, a pipe or another special file.
    NotARegularFile,
}

impl RecordError {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unreadable => "record_unreadable",
            Self::NotCanonical => "not_canonical",
            Self::TooLarge => "too_large",
            Self::UnsupportedVersion => "unsupported_version",
            Self::NotARegularFile => "not_a_regular_file",
        }
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for RecordError {}
