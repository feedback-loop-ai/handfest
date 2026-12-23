//! Versioned decision receipts (`HANDFEST-RECEIPT-v2`), canonical charge and evidence commitments,
//! and strict mixed-version chain verification.

pub(crate) mod codec;
pub(crate) mod evidence;
mod reader;

pub use evidence::{EvidenceBlinding, EvidenceDigest, EvidenceKnowledge, EvidenceState};
pub use reader::{verify_receipt_chain, ReceiptCursor, VerifiedReceipt};

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::ast::{Decimal, KeyId, MandateId};
use crate::gate::DecisionReceipt;
use crate::Verdict;

/// Exact domain-separation header for canonical v2 decision receipts (including trailing NUL).
pub const RECEIPT_V2_DOMAIN: &[u8] = b"HANDFEST-RECEIPT-v2\0";

/// Supported decision receipt format versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReceiptVersion {
    /// Historical unversioned SQLite-projected receipt (`HANDFEST-RECEIPT-v1\0`).
    V1,
    /// Canonical versioned binary receipt (`HANDFEST-RECEIPT-v2\0`).
    V2,
}

/// Closed wire table of v2 refusal codes (`1..=47`).
///
/// A reader from before a code was added rejects a receipt that carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RefusalCode {
    PreGate = 1,
    InvalidMandate = 2,
    EmptyChain = 3,
    InvalidTime = 4,
    InvalidRoot = 5,
    InvalidProof = 6,
    Attenuation = 7,
    ActorMismatch = 8,
    RevokedMandate = 9,
    RevokedKey = 10,
    InvalidAction = 11,
    InvalidResourceKind = 12,
    InvalidResourceId = 13,
    ActionOutsideMandate = 14,
    ResourceOutsideMandate = 15,
    MissingPredicateFact = 16,
    InvalidPredicateFactType = 17,
    InvalidPredicateTimestamp = 18,
    PredicateFailed = 19,
    CallCounterOverflow = 20,
    CallQuotaExhausted = 21,
    InvalidSumLimit = 22,
    MissingSumFact = 23,
    InvalidSumFactType = 24,
    NegativeSumFact = 25,
    NegativePriorSum = 26,
    SumOverflow = 27,
    SumQuotaExceeded = 28,
    TrustPolicy = 29,
    ProfileContextRequired = 30,
    ProfileUndeclaredAction = 31,
    ProfileUndeclaredResourceKind = 32,
    ProfileIncompatibleActionResource = 33,
    ProfileResourceOutOfScope = 34,
    ProfileFactMissing = 35,
    ProfileDuplicateObservation = 36,
    ProfileFactUnverified = 37,
    ProfileFactUnknown = 38,
    ProfileFactProducer = 39,
    ProfileFactProfile = 40,
    ProfileFactResource = 41,
    ProfileFactValue = 42,
    ProfileFactType = 43,
    ProfileFactUnit = 44,
    ProfileFactFuture = 45,
    ProfileFactStale = 46,
    ProfileFactConflict = 47,
}

impl RefusalCode {
    /// Returns the numeric wire byte assigned to this refusal code.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a numeric wire byte into a [`RefusalCode`], returning `None` for unassigned bytes.
    #[must_use]
    pub const fn from_u8(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::PreGate),
            2 => Some(Self::InvalidMandate),
            3 => Some(Self::EmptyChain),
            4 => Some(Self::InvalidTime),
            5 => Some(Self::InvalidRoot),
            6 => Some(Self::InvalidProof),
            7 => Some(Self::Attenuation),
            8 => Some(Self::ActorMismatch),
            9 => Some(Self::RevokedMandate),
            10 => Some(Self::RevokedKey),
            11 => Some(Self::InvalidAction),
            12 => Some(Self::InvalidResourceKind),
            13 => Some(Self::InvalidResourceId),
            14 => Some(Self::ActionOutsideMandate),
            15 => Some(Self::ResourceOutsideMandate),
            16 => Some(Self::MissingPredicateFact),
            17 => Some(Self::InvalidPredicateFactType),
            18 => Some(Self::InvalidPredicateTimestamp),
            19 => Some(Self::PredicateFailed),
            20 => Some(Self::CallCounterOverflow),
            21 => Some(Self::CallQuotaExhausted),
            22 => Some(Self::InvalidSumLimit),
            23 => Some(Self::MissingSumFact),
            24 => Some(Self::InvalidSumFactType),
            25 => Some(Self::NegativeSumFact),
            26 => Some(Self::NegativePriorSum),
            27 => Some(Self::SumOverflow),
            28 => Some(Self::SumQuotaExceeded),
            29 => Some(Self::TrustPolicy),
            30 => Some(Self::ProfileContextRequired),
            31 => Some(Self::ProfileUndeclaredAction),
            32 => Some(Self::ProfileUndeclaredResourceKind),
            33 => Some(Self::ProfileIncompatibleActionResource),
            34 => Some(Self::ProfileResourceOutOfScope),
            35 => Some(Self::ProfileFactMissing),
            36 => Some(Self::ProfileDuplicateObservation),
            37 => Some(Self::ProfileFactUnverified),
            38 => Some(Self::ProfileFactUnknown),
            39 => Some(Self::ProfileFactProducer),
            40 => Some(Self::ProfileFactProfile),
            41 => Some(Self::ProfileFactResource),
            42 => Some(Self::ProfileFactValue),
            43 => Some(Self::ProfileFactType),
            44 => Some(Self::ProfileFactUnit),
            45 => Some(Self::ProfileFactFuture),
            46 => Some(Self::ProfileFactStale),
            47 => Some(Self::ProfileFactConflict),
            _ => None,
        }
    }

    /// Returns the fixed canonical name of this refusal code.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PreGate => "PreGate",
            Self::InvalidMandate => "InvalidMandate",
            Self::EmptyChain => "EmptyChain",
            Self::InvalidTime => "InvalidTime",
            Self::InvalidRoot => "InvalidRoot",
            Self::InvalidProof => "InvalidProof",
            Self::Attenuation => "Attenuation",
            Self::ActorMismatch => "ActorMismatch",
            Self::RevokedMandate => "RevokedMandate",
            Self::RevokedKey => "RevokedKey",
            Self::InvalidAction => "InvalidAction",
            Self::InvalidResourceKind => "InvalidResourceKind",
            Self::InvalidResourceId => "InvalidResourceId",
            Self::ActionOutsideMandate => "ActionOutsideMandate",
            Self::ResourceOutsideMandate => "ResourceOutsideMandate",
            Self::MissingPredicateFact => "MissingPredicateFact",
            Self::InvalidPredicateFactType => "InvalidPredicateFactType",
            Self::InvalidPredicateTimestamp => "InvalidPredicateTimestamp",
            Self::PredicateFailed => "PredicateFailed",
            Self::CallCounterOverflow => "CallCounterOverflow",
            Self::CallQuotaExhausted => "CallQuotaExhausted",
            Self::InvalidSumLimit => "InvalidSumLimit",
            Self::MissingSumFact => "MissingSumFact",
            Self::InvalidSumFactType => "InvalidSumFactType",
            Self::NegativeSumFact => "NegativeSumFact",
            Self::NegativePriorSum => "NegativePriorSum",
            Self::SumOverflow => "SumOverflow",
            Self::SumQuotaExceeded => "SumQuotaExceeded",
            Self::TrustPolicy => "TrustPolicy",
            Self::ProfileContextRequired => "ProfileContextRequired",
            Self::ProfileUndeclaredAction => "ProfileUndeclaredAction",
            Self::ProfileUndeclaredResourceKind => "ProfileUndeclaredResourceKind",
            Self::ProfileIncompatibleActionResource => "ProfileIncompatibleActionResource",
            Self::ProfileResourceOutOfScope => "ProfileResourceOutOfScope",
            Self::ProfileFactMissing => "ProfileFactMissing",
            Self::ProfileDuplicateObservation => "ProfileDuplicateObservation",
            Self::ProfileFactUnverified => "ProfileFactUnverified",
            Self::ProfileFactUnknown => "ProfileFactUnknown",
            Self::ProfileFactProducer => "ProfileFactProducer",
            Self::ProfileFactProfile => "ProfileFactProfile",
            Self::ProfileFactResource => "ProfileFactResource",
            Self::ProfileFactValue => "ProfileFactValue",
            Self::ProfileFactType => "ProfileFactType",
            Self::ProfileFactUnit => "ProfileFactUnit",
            Self::ProfileFactFuture => "ProfileFactFuture",
            Self::ProfileFactStale => "ProfileFactStale",
            Self::ProfileFactConflict => "ProfileFactConflict",
        }
    }
}

impl fmt::Display for RefusalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Closed subset of refusal codes that seal an evaluated ruling (statically excludes `PreGate`).
/// Only a trust policy gives `TrustPolicy`: to a permit of the unprofiled gate, before any
/// observation in the resource gate, or for the collection and before it is opened in the list gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub(crate) enum EvaluatedRefusalCode {
    InvalidMandate = 2,
    EmptyChain = 3,
    InvalidTime = 4,
    InvalidRoot = 5,
    InvalidProof = 6,
    Attenuation = 7,
    ActorMismatch = 8,
    RevokedMandate = 9,
    RevokedKey = 10,
    InvalidAction = 11,
    InvalidResourceKind = 12,
    InvalidResourceId = 13,
    ActionOutsideMandate = 14,
    ResourceOutsideMandate = 15,
    MissingPredicateFact = 16,
    InvalidPredicateFactType = 17,
    InvalidPredicateTimestamp = 18,
    PredicateFailed = 19,
    CallCounterOverflow = 20,
    CallQuotaExhausted = 21,
    InvalidSumLimit = 22,
    MissingSumFact = 23,
    InvalidSumFactType = 24,
    NegativeSumFact = 25,
    NegativePriorSum = 26,
    SumOverflow = 27,
    SumQuotaExceeded = 28,
    TrustPolicy = 29,
    ProfileContextRequired = 30,
    ProfileUndeclaredAction = 31,
    ProfileUndeclaredResourceKind = 32,
    ProfileIncompatibleActionResource = 33,
    ProfileResourceOutOfScope = 34,
    ProfileFactMissing = 35,
    ProfileDuplicateObservation = 36,
    ProfileFactUnverified = 37,
    ProfileFactUnknown = 38,
    ProfileFactProducer = 39,
    ProfileFactProfile = 40,
    ProfileFactResource = 41,
    ProfileFactValue = 42,
    ProfileFactType = 43,
    ProfileFactUnit = 44,
    ProfileFactFuture = 45,
    ProfileFactStale = 46,
    ProfileFactConflict = 47,
}

impl EvaluatedRefusalCode {
    pub(crate) const fn into_refusal_code(self) -> RefusalCode {
        match self {
            Self::InvalidMandate => RefusalCode::InvalidMandate,
            Self::EmptyChain => RefusalCode::EmptyChain,
            Self::InvalidTime => RefusalCode::InvalidTime,
            Self::InvalidRoot => RefusalCode::InvalidRoot,
            Self::InvalidProof => RefusalCode::InvalidProof,
            Self::Attenuation => RefusalCode::Attenuation,
            Self::ActorMismatch => RefusalCode::ActorMismatch,
            Self::RevokedMandate => RefusalCode::RevokedMandate,
            Self::RevokedKey => RefusalCode::RevokedKey,
            Self::InvalidAction => RefusalCode::InvalidAction,
            Self::InvalidResourceKind => RefusalCode::InvalidResourceKind,
            Self::InvalidResourceId => RefusalCode::InvalidResourceId,
            Self::ActionOutsideMandate => RefusalCode::ActionOutsideMandate,
            Self::ResourceOutsideMandate => RefusalCode::ResourceOutsideMandate,
            Self::MissingPredicateFact => RefusalCode::MissingPredicateFact,
            Self::InvalidPredicateFactType => RefusalCode::InvalidPredicateFactType,
            Self::InvalidPredicateTimestamp => RefusalCode::InvalidPredicateTimestamp,
            Self::PredicateFailed => RefusalCode::PredicateFailed,
            Self::CallCounterOverflow => RefusalCode::CallCounterOverflow,
            Self::CallQuotaExhausted => RefusalCode::CallQuotaExhausted,
            Self::InvalidSumLimit => RefusalCode::InvalidSumLimit,
            Self::MissingSumFact => RefusalCode::MissingSumFact,
            Self::InvalidSumFactType => RefusalCode::InvalidSumFactType,
            Self::NegativeSumFact => RefusalCode::NegativeSumFact,
            Self::NegativePriorSum => RefusalCode::NegativePriorSum,
            Self::SumOverflow => RefusalCode::SumOverflow,
            Self::SumQuotaExceeded => RefusalCode::SumQuotaExceeded,
            Self::TrustPolicy => RefusalCode::TrustPolicy,
            Self::ProfileContextRequired => RefusalCode::ProfileContextRequired,
            Self::ProfileUndeclaredAction => RefusalCode::ProfileUndeclaredAction,
            Self::ProfileUndeclaredResourceKind => RefusalCode::ProfileUndeclaredResourceKind,
            Self::ProfileIncompatibleActionResource => {
                RefusalCode::ProfileIncompatibleActionResource
            }
            Self::ProfileResourceOutOfScope => RefusalCode::ProfileResourceOutOfScope,
            Self::ProfileFactMissing => RefusalCode::ProfileFactMissing,
            Self::ProfileDuplicateObservation => RefusalCode::ProfileDuplicateObservation,
            Self::ProfileFactUnverified => RefusalCode::ProfileFactUnverified,
            Self::ProfileFactUnknown => RefusalCode::ProfileFactUnknown,
            Self::ProfileFactProducer => RefusalCode::ProfileFactProducer,
            Self::ProfileFactProfile => RefusalCode::ProfileFactProfile,
            Self::ProfileFactResource => RefusalCode::ProfileFactResource,
            Self::ProfileFactValue => RefusalCode::ProfileFactValue,
            Self::ProfileFactType => RefusalCode::ProfileFactType,
            Self::ProfileFactUnit => RefusalCode::ProfileFactUnit,
            Self::ProfileFactFuture => RefusalCode::ProfileFactFuture,
            Self::ProfileFactStale => RefusalCode::ProfileFactStale,
            Self::ProfileFactConflict => RefusalCode::ProfileFactConflict,
        }
    }
}

/// Typed verdict carried by a v2 decision receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerdictV2 {
    Permit,
    Deny(RefusalCode),
}

/// Exact nonnegative sum delta charged against one `(unit, field)` key on one mandate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SumCharge {
    pub(crate) unit: String,
    pub(crate) field: String,
    pub(crate) amount: Decimal,
}

impl SumCharge {
    #[must_use]
    pub fn unit(&self) -> &str {
        &self.unit
    }

    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    #[must_use]
    pub const fn amount(&self) -> Decimal {
        self.amount
    }
}

/// Canonical per-mandate charge group committed in a v2 permit receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MandateChargeGroup {
    pub(crate) mandate_id: MandateId,
    pub(crate) calls: u64,
    pub(crate) sums: Vec<SumCharge>,
}

impl MandateChargeGroup {
    #[must_use]
    pub const fn mandate_id(&self) -> MandateId {
        self.mandate_id
    }

    #[must_use]
    pub const fn calls(&self) -> u64 {
        self.calls
    }

    #[must_use]
    pub fn sums(&self) -> &[SumCharge] {
        &self.sums
    }
}

// Raw request strings and legacy refusal reasons are part of the typed data only.
// This also hides untrusted frame bytes before decoding, including in alternate Debug.
macro_rules! redacted_debug {
    ($($ty:ty),+) => { $(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($ty), " { .. }"))
            }
        }
    )+ };
}
redacted_debug!(
    ReceiptV2,
    ReceiptResource<'_>,
    VerifiedVerdict<'_>,
    ReceiptInput<'_>,
    VerifiedReceipt
);

/// Immutable, cryptographically sealed v2 decision receipt.
#[derive(Clone, PartialEq, Eq)]
pub struct ReceiptV2 {
    pub(crate) prev_receipt_hash: Option<MandateId>,
    pub(crate) chain_ids: Vec<MandateId>,
    pub(crate) actor_key: KeyId,
    pub(crate) action: String,
    pub(crate) resource_kind: String,
    pub(crate) resource_id: String,
    pub(crate) timestamp: i64,
    pub(crate) verdict: VerdictV2,
    pub(crate) charges: Vec<MandateChargeGroup>,
    pub(crate) evidence: EvidenceState,
    pub(crate) receipt_hash: MandateId,
}

impl ReceiptV2 {
    #[must_use]
    pub const fn prev_receipt_hash(&self) -> Option<MandateId> {
        self.prev_receipt_hash
    }

    #[must_use]
    pub fn chain_ids(&self) -> &[MandateId] {
        &self.chain_ids
    }

    #[must_use]
    pub const fn actor_key(&self) -> &KeyId {
        &self.actor_key
    }

    #[must_use]
    pub fn action(&self) -> &str {
        &self.action
    }

    #[must_use]
    pub fn resource_kind(&self) -> &str {
        &self.resource_kind
    }

    #[must_use]
    pub fn resource_id(&self) -> &str {
        &self.resource_id
    }

    #[must_use]
    pub const fn timestamp(&self) -> i64 {
        self.timestamp
    }

    #[must_use]
    pub const fn verdict(&self) -> VerdictV2 {
        self.verdict
    }

    #[must_use]
    pub fn charges(&self) -> &[MandateChargeGroup] {
        &self.charges
    }

    #[must_use]
    pub const fn evidence(&self) -> EvidenceState {
        self.evidence
    }

    #[must_use]
    pub const fn receipt_hash(&self) -> MandateId {
        self.receipt_hash
    }

    /// Encodes this sealed receipt into its canonical binary v2 frame (body + 32-byte trailer).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        codec::encode_v2(self)
    }

    /// Strictly decodes and verifies an untrusted v2 binary receipt frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, ReceiptError> {
        codec::decode_v2(bytes)
    }
}

/// Discriminator identifying which receipt field failed grammar or range validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiptField {
    ActorScheme,
    ActorValue,
    Action,
    ResourceKind,
    ResourceId,
    Timestamp,
}

impl fmt::Display for ReceiptField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ActorScheme => f.write_str("actor scheme"),
            Self::ActorValue => f.write_str("actor value"),
            Self::Action => f.write_str("action"),
            Self::ResourceKind => f.write_str("resource kind"),
            Self::ResourceId => f.write_str("resource ID"),
            Self::Timestamp => f.write_str("timestamp"),
        }
    }
}

/// Discriminator identifying which sum charge key component failed grammar validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChargeKeyField {
    Unit,
    Field,
}

impl fmt::Display for ChargeKeyField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unit => f.write_str("unit"),
            Self::Field => f.write_str("field"),
        }
    }
}

/// Structured wire-framing error reported when a v2 frame cannot be parsed safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FramingError {
    Truncated,
    TrailingBytes,
    InvalidOptionFlag,
    InvalidVerdictFlag,
    InvalidUtf8,
    LengthOverflow,
}

impl fmt::Display for FramingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated receipt frame"),
            Self::TrailingBytes => f.write_str("trailing bytes in receipt body"),
            Self::InvalidOptionFlag => f.write_str("invalid option presence flag"),
            Self::InvalidVerdictFlag => f.write_str("invalid verdict flag"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 string in receipt frame"),
            Self::LengthOverflow => f.write_str("length or count overflow in receipt frame"),
        }
    }
}

/// Structured, input-redacting error returned by v2 receipt decoding, sealing, and verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiptError {
    MalformedFraming(FramingError),
    InvalidHeader,
    UnsupportedVersion,
    InvalidReceiptField(ReceiptField),
    InvalidRefusalCode,
    InvalidChargeKey(ChargeKeyField),
    InvalidChargeDecimal,
    DuplicateChargeKey,
    NonCanonicalChargeOrder,
    InvalidCallIncrement,
    EmptyPermitChain,
    PermitChargeSetMismatch,
    ChargesOnDenial,
    InvalidEvidencePresence,
    HashMismatch,
    PredecessorMismatch,
    VersionRegression,
    TipMismatch,
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedFraming(err) => write!(f, "malformed receipt framing: {err}"),
            Self::InvalidHeader => f.write_str("invalid receipt header"),
            Self::UnsupportedVersion => f.write_str("unsupported receipt version"),
            Self::InvalidReceiptField(field) => write!(f, "invalid receipt {field}"),
            Self::InvalidRefusalCode => f.write_str("invalid receipt refusal code"),
            Self::InvalidChargeKey(field) => write!(f, "invalid charge {field}"),
            Self::InvalidChargeDecimal => f.write_str("invalid charge decimal"),
            Self::DuplicateChargeKey => f.write_str("duplicate charge key"),
            Self::NonCanonicalChargeOrder => f.write_str("noncanonical charge order"),
            Self::InvalidCallIncrement => f.write_str("invalid call increment"),
            Self::EmptyPermitChain => f.write_str("empty permit chain"),
            Self::PermitChargeSetMismatch => f.write_str("permit charge set mismatch"),
            Self::ChargesOnDenial => f.write_str("charges on denial"),
            Self::InvalidEvidencePresence => f.write_str("invalid evidence presence"),
            Self::HashMismatch => f.write_str("receipt hash mismatch"),
            Self::PredecessorMismatch => f.write_str("receipt predecessor mismatch"),
            Self::VersionRegression => f.write_str("receipt version regression"),
            Self::TipMismatch => f.write_str("receipt tip mismatch"),
        }
    }
}

impl core::error::Error for ReceiptError {}

/// Availability of exact charge commitments on a verified receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChargeKnowledge<'a> {
    /// Historical v1 receipt: per-decision sum deltas were not committed.
    Unavailable,
    /// Authenticated v2 charge groups (explicitly empty for denials).
    Known(&'a [MandateChargeGroup]),
}

/// Version-specific resource representation borrowed from a verified receipt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReceiptResource<'a> {
    /// Historical v1 escaped single-string rendering (`<kind> "<id>"`).
    LegacyRendered(&'a str),
    /// Structured raw UTF-8 v2 resource kind and ID.
    Structured { kind: &'a str, id: &'a str },
}

/// Version-specific verdict representation borrowed from a verified receipt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VerifiedVerdict<'a> {
    V1(&'a Verdict),
    V2(VerdictV2),
}

/// Explicit typed input accepted by the mixed-version receipt reader.
#[derive(Clone, Copy)]
pub enum ReceiptInput<'a> {
    /// Unversioned historical v1 projection reconstructed by an external reader.
    V1(&'a DecisionReceipt),
    /// Untrusted v2 binary receipt frame.
    V2(&'a [u8]),
}
