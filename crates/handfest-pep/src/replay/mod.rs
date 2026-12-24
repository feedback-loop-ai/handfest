//! Offline replay of recorded decisions (HF-212): its results, its causes and its report.
//!
//! Replay decides nothing itself. It gives recorded inputs to the evaluators that made the decision
//! and compares what they return. No result, cause or report shows a recorded value.

mod ledger;
mod rebuild;

use std::fmt;

use handfest_core::ast::MandateId;
use handfest_core::trust::{TenantId, TrustBinding, TrustPolicyId};

use crate::record::RecordError;

pub use ledger::replay_ledger;
pub use rebuild::replay_receipt;

/// What one entry, or a whole run, came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayResult {
    Reproduced,
    /// Record and ledger, or record and receipt, contradict each other.
    Mismatch,
    /// Something that is needed for a judgement is not there.
    Incomplete,
    /// An input was removed from the record.
    InsufficientCommitments,
    UnsupportedVersion,
    Unreadable,
}

impl ReplayResult {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Reproduced => "reproduced",
            Self::Mismatch => "mismatch",
            Self::Incomplete => "incomplete",
            Self::InsufficientCommitments => "insufficient_commitments",
            Self::UnsupportedVersion => "unsupported_version",
            Self::Unreadable => "unreadable",
        }
    }

    /// Exit status of `handfest replay`.
    #[must_use]
    pub const fn exit_status(self) -> u8 {
        match self {
            Self::Reproduced => 0,
            Self::Mismatch => 10,
            Self::Incomplete => 11,
            Self::InsufficientCommitments => 12,
            Self::UnsupportedVersion => 13,
            Self::Unreadable => 14,
        }
    }

    /// A run takes the result of its entry with the highest severity.
    const fn severity(self) -> u8 {
        match self {
            Self::Reproduced => 0,
            Self::Incomplete => 1,
            Self::InsufficientCommitments => 2,
            Self::UnsupportedVersion => 3,
            Self::Unreadable => 4,
            Self::Mismatch => 5,
        }
    }
}

/// Why an entry has its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryCause {
    Reproduced,
    NameDiffers,
    SignatureInvalid,
    TrustNotAccepted,
    ProfileUnresolved,
    PredecessorDiffers,
    PriorUsageDiffers,
    ReceiptDiffers,
    ReasonDiffers,
    Version1Receipt,
    RecordNamesV1Receipt,
    PreGateDenial,
    RecordNamesPreGateDenial,
    NoRecord,
    NoProfiledRecord,
    RecordWithoutEntry,
    Record(RecordError),
    RedactedInput,
    CarriedSumUnproven,
}

impl EntryCause {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Reproduced => "reproduced",
            Self::NameDiffers => "name_differs",
            Self::SignatureInvalid => "signature_invalid",
            Self::TrustNotAccepted => "trust_not_accepted",
            Self::ProfileUnresolved => "profile_unresolved",
            Self::PredecessorDiffers => "predecessor_differs",
            Self::PriorUsageDiffers => "prior_usage_differs",
            Self::ReceiptDiffers => "receipt_differs",
            Self::ReasonDiffers => "reason_differs",
            Self::Version1Receipt => "version_1_receipt",
            Self::RecordNamesV1Receipt => "record_names_v1_receipt",
            Self::PreGateDenial => "pre_gate_denial",
            Self::RecordNamesPreGateDenial => "record_names_pre_gate_denial",
            Self::NoRecord => "no_record",
            Self::NoProfiledRecord => "no_profiled_record",
            Self::RecordWithoutEntry => "record_without_entry",
            Self::Record(err) => err.code(),
            Self::RedactedInput => "redacted_input",
            Self::CarriedSumUnproven => "carried_sum_unproven",
        }
    }

    #[must_use]
    pub const fn result(self) -> ReplayResult {
        match self {
            Self::Reproduced => ReplayResult::Reproduced,
            Self::NameDiffers
            | Self::SignatureInvalid
            | Self::TrustNotAccepted
            | Self::ProfileUnresolved
            | Self::PredecessorDiffers
            | Self::PriorUsageDiffers
            | Self::ReceiptDiffers
            | Self::ReasonDiffers
            | Self::RecordNamesV1Receipt
            | Self::RecordNamesPreGateDenial
            | Self::RecordWithoutEntry => ReplayResult::Mismatch,
            Self::Version1Receipt
            | Self::PreGateDenial
            | Self::NoRecord
            | Self::NoProfiledRecord
            | Self::CarriedSumUnproven => ReplayResult::Incomplete,
            Self::RedactedInput => ReplayResult::InsufficientCommitments,
            Self::Record(RecordError::UnsupportedVersion) => ReplayResult::UnsupportedVersion,
            Self::Record(
                RecordError::Unreadable
                | RecordError::NotCanonical
                | RecordError::TooLarge
                | RecordError::NotARegularFile,
            ) => ReplayResult::Unreadable,
        }
    }
}

/// Why a run judged no entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunCause {
    NothingReplayed,
    LedgerAuditFailed,
    LedgerUnreadable,
    RecordsUnreadable,
}

impl RunCause {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NothingReplayed => "nothing_replayed",
            Self::LedgerAuditFailed => "ledger_audit_failed",
            Self::LedgerUnreadable => "ledger_unreadable",
            Self::RecordsUnreadable => "records_unreadable",
        }
    }

    #[must_use]
    pub const fn result(self) -> ReplayResult {
        match self {
            Self::NothingReplayed => ReplayResult::Incomplete,
            Self::LedgerAuditFailed => ReplayResult::Mismatch,
            Self::LedgerUnreadable | Self::RecordsUnreadable => ReplayResult::Unreadable,
        }
    }
}

/// The trust choices that an auditor or a host accepts. They never come from a record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AcceptedTrust {
    unpinned: bool,
    bindings: Vec<TrustBinding>,
}

impl AcceptedTrust {
    #[must_use]
    pub const fn new(unpinned: bool, bindings: Vec<TrustBinding>) -> Self {
        Self { unpinned, bindings }
    }

    /// Whether decisions that no trust policy ruled on are accepted. Profiled ones are such.
    #[must_use]
    pub const fn accepts_unpinned(&self) -> bool {
        self.unpinned
    }

    #[must_use]
    pub fn accepts(&self, binding: &TrustBinding) -> bool {
        self.bindings.contains(binding)
    }
}

/// The trust choice that a reproduced record states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatedTrust {
    Unpinned,
    Policy {
        policy: TrustPolicyId,
        /// Present only under a multi-tenant policy.
        tenant: Option<TenantId>,
    },
}

/// One record that reproduces one receipt.
///
/// It says nothing about a ledger, the order of decisions, prior totals or a reason: none of these
/// was checked. A refusal by a trust policy (code 29) commits no policy, tenant or cause, so
/// success then shows that the stated choice refuses with this receipt, not that it is the one that
/// refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReproducedReceipt {
    receipt_hash: MandateId,
    trust: StatedTrust,
}

impl ReproducedReceipt {
    #[must_use]
    pub const fn receipt_hash(&self) -> MandateId {
        self.receipt_hash
    }

    #[must_use]
    pub const fn trust(&self) -> &StatedTrust {
        &self.trust
    }
}

impl fmt::Display for ReproducedReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hash = self.receipt_hash;
        write!(f, "the record reproduces {hash}; no ledger was checked")
    }
}

/// Why a record does not reproduce a receipt. It carries a code only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayFailure(EntryCause);

impl ReplayFailure {
    #[must_use]
    pub const fn cause(self) -> EntryCause {
        self.0
    }
}

impl fmt::Display for ReplayFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.code())
    }
}

impl std::error::Error for ReplayFailure {}

/// What a report speaks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayScope {
    /// Every entry of the ledger and every record.
    Ledger,
    /// The one receipt that was named.
    Entry,
}

impl ReplayScope {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Ledger => "ledger",
            Self::Entry => "entry",
        }
    }
}

/// How far a check of the report goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    Verified,
    NotVerified,
    /// Verified, but some totals continue from amounts that no receipt records.
    CarriedUnreconstructed,
    NotChecked,
}

impl CheckState {
    /// Stable machine-readable name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::NotVerified => "not_verified",
            Self::CarriedUnreconstructed => "carried_unreconstructed",
            Self::NotChecked => "not_checked",
        }
    }
}

/// The result of one ledger entry, or of one record without an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayedEntry {
    /// 1-based ledger position. Absent for a record without an entry.
    pub position: Option<u64>,
    pub receipt_hash: MandateId,
    pub cause: EntryCause,
    /// Present only where the entry is reproduced.
    pub trust: Option<StatedTrust>,
}

/// The report of one replay over a ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    scope: ReplayScope,
    cause: Option<RunCause>,
    entries: Vec<ReplayedEntry>,
    carried_unreconstructed_sums: u64,
    other_files: u64,
}

impl ReplayReport {
    fn stopped(scope: ReplayScope, cause: RunCause, other_files: u64) -> Self {
        Self {
            scope,
            cause: Some(cause),
            entries: Vec::new(),
            carried_unreconstructed_sums: 0,
            other_files,
        }
    }

    #[must_use]
    pub const fn scope(&self) -> ReplayScope {
        self.scope
    }

    /// Present only where no entry was judged.
    #[must_use]
    pub const fn cause(&self) -> Option<RunCause> {
        self.cause
    }

    /// Entries in ledger order, then records without an entry in the order of their hashes.
    #[must_use]
    pub fn entries(&self) -> &[ReplayedEntry] {
        &self.entries
    }

    /// Stored sums in the scope that no receipt can reconstruct.
    #[must_use]
    pub const fn carried_unreconstructed_sums(&self) -> u64 {
        self.carried_unreconstructed_sums
    }

    /// Files in the records directory that do not have the name of a record.
    #[must_use]
    pub const fn other_files(&self) -> u64 {
        self.other_files
    }

    /// The most severe result of the run and its entries.
    #[must_use]
    pub fn result(&self) -> ReplayResult {
        let entries = self.entries.iter().map(|entry| entry.cause.result());
        self.cause
            .map(RunCause::result)
            .into_iter()
            .chain(entries)
            .max_by_key(|result| result.severity())
            // An empty report claims nothing.
            .unwrap_or(ReplayResult::Incomplete)
    }

    /// Whether the audit established the order of the entries.
    #[must_use]
    pub const fn order(&self) -> CheckState {
        if self.cause.is_some() {
            CheckState::NotVerified
        } else {
            CheckState::Verified
        }
    }

    #[must_use]
    pub fn charges(&self) -> CheckState {
        match self.result() {
            ReplayResult::Reproduced => CheckState::Verified,
            ReplayResult::Mismatch
            | ReplayResult::Incomplete
            | ReplayResult::InsufficientCommitments
            | ReplayResult::UnsupportedVersion
            | ReplayResult::Unreadable => CheckState::NotVerified,
        }
    }

    #[must_use]
    pub fn totals(&self) -> CheckState {
        match self.charges() {
            CheckState::Verified if self.carried_unreconstructed_sums > 0 => {
                CheckState::CarriedUnreconstructed
            }
            state => state,
        }
    }

    /// Replay never checks a witness.
    #[must_use]
    pub const fn checkpoint(&self) -> CheckState {
        CheckState::NotChecked
    }
}
