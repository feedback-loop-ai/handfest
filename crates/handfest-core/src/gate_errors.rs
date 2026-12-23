//! Structured static and runtime error types for mandate chain validation.

use alloc::boxed::Box;
use core::fmt;

use crate::ast::{AstError, KeyId};
use crate::lattice::NarrowError;
use crate::profile::{ProfileRefusalCode, PROFILE_CONTEXT_REQUIRED};
use crate::ActorKind;

/// Structured error returned when a mandate chain violates static structural invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainStructureError {
    EmptyChain,
    RootHasParent,
    InvalidMandateAst {
        hop: usize,
        source: AstError,
    },
    MaxHopsExceeded {
        hop: usize,
        parent_max_hops: u32,
        child_max_hops: u32,
    },
    AttenuationFailed {
        hop: usize,
        source: Box<NarrowError>,
    },
    /// A mandate pins a profile, but this consumer has no trusted profile context.
    ProfileContextRequired {
        hop: usize,
    },
}

impl ChainStructureError {
    /// Returns the stable machine-readable code of this failure.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::AttenuationFailed { source, .. }
                if matches!(**source, NarrowError::ProfileMismatch { .. }) =>
            {
                "profile_mismatch"
            }
            Self::ProfileContextRequired { .. } => PROFILE_CONTEXT_REQUIRED,
            Self::EmptyChain
            | Self::RootHasParent
            | Self::InvalidMandateAst { .. }
            | Self::MaxHopsExceeded { .. }
            | Self::AttenuationFailed { .. } => "attenuation_failed",
        }
    }
}

impl fmt::Display for ChainStructureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyChain => f.write_str("empty mandate chain"),
            Self::RootHasParent => f.write_str("root mandate must not declare a PARENT digest"),
            Self::InvalidMandateAst { hop, source } => {
                write!(f, "hop {hop}: invalid mandate AST: {source}")
            }
            Self::MaxHopsExceeded {
                hop,
                parent_max_hops,
                child_max_hops,
            } => write!(
                f,
                "hop {hop} -> {}: attenuation check failed: delegation hop overflow: parent allows max {parent_max_hops}, child claims {child_max_hops}",
                hop + 1
            ),
            Self::AttenuationFailed { hop, source } => {
                write!(
                    f,
                    "hop {hop} -> {}: attenuation check failed: {source}",
                    hop + 1
                )
            }
            Self::ProfileContextRequired { hop } => {
                write!(f, "hop {hop}: {PROFILE_CONTEXT_REQUIRED}")
            }
        }
    }
}

impl core::error::Error for ChainStructureError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidMandateAst { source, .. } => Some(source),
            Self::AttenuationFailed { source, .. } => Some(source.as_ref()),
            Self::EmptyChain
            | Self::RootHasParent
            | Self::MaxHopsExceeded { .. }
            | Self::ProfileContextRequired { .. } => None,
        }
    }
}

/// Structured error returned when a mandate chain fails runtime validation at an evaluation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeChainError {
    Structure(ChainStructureError),
    InvalidTimestamp {
        timestamp: i64,
    },
    InvalidAnchorId {
        hop: usize,
    },
    ProofSignerMismatch {
        hop: usize,
        proof_key: KeyId,
        mandate_key: KeyId,
    },
    ProofActorKindMismatch {
        hop: usize,
        proof_kind: ActorKind,
        mandate_kind: ActorKind,
    },
    ProofTimestampOutOfRange {
        hop: usize,
        valid_from: i64,
        valid_until: i64,
    },
    InvalidProofValidityWindow {
        hop: usize,
        valid_from: i64,
        valid_until: i64,
    },
    OutsideProofValidityWindow {
        hop: usize,
        now: i64,
        valid_from: i64,
        valid_until: i64,
    },
    ActorKeyMismatch {
        expected: KeyId,
        actual: KeyId,
    },
}

impl fmt::Display for RuntimeChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Structure(err) => write!(f, "{err}"),
            Self::InvalidTimestamp { timestamp } => write!(
                f,
                "timestamp {timestamp} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
            ),
            Self::InvalidAnchorId { hop } => write!(
                f,
                "hop {hop}: invalid anchor proof anchor_id (must be non-empty without control characters)"
            ),
            Self::ProofSignerMismatch {
                hop,
                proof_key,
                mandate_key,
            } => write!(
                f,
                "hop {hop}: proof signer key {proof_key} does not match mandate FROM key {mandate_key}"
            ),
            Self::ProofActorKindMismatch {
                hop,
                proof_kind,
                mandate_kind,
            } => write!(
                f,
                "hop {hop}: proof actor kind {proof_kind:?} does not match mandate FROM kind {mandate_kind:?}"
            ),
            Self::ProofTimestampOutOfRange {
                hop,
                valid_from,
                valid_until,
            } => write!(
                f,
                "hop {hop}: anchor proof validity window [{valid_from}..{valid_until}) outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
            ),
            Self::InvalidProofValidityWindow {
                hop,
                valid_from,
                valid_until,
            } => write!(
                f,
                "hop {hop}: invalid anchor proof validity window [{valid_from}..{valid_until})"
            ),
            Self::OutsideProofValidityWindow {
                hop,
                now,
                valid_from,
                valid_until,
            } => write!(
                f,
                "hop {hop}: timestamp {now} outside anchor proof validity window [{valid_from}..{valid_until})"
            ),
            Self::ActorKeyMismatch { expected, actual } => write!(
                f,
                "request actor key {actual} does not match leaf mandate TO key {expected}"
            ),
        }
    }
}

impl core::error::Error for RuntimeChainError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Structure(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ChainStructureError> for RuntimeChainError {
    fn from(err: ChainStructureError) -> Self {
        Self::Structure(err)
    }
}

/// Structured error returned when an anchor proof's syntax or validity window shape is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofShapeError {
    EmptyAnchorId,
    InvalidAnchorIdChars,
    TimestampOutOfRange(i64),
    InvertedValidityWindow { valid_from: i64, valid_until: i64 },
}

impl fmt::Display for ProofShapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyAnchorId => f.write_str("anchor_id must not be empty"),
            Self::InvalidAnchorIdChars => {
                f.write_str("anchor_id must not contain control characters")
            }
            Self::TimestampOutOfRange(ts) => write!(
                f,
                "timestamp {ts} outside 0000-01-01T00:00:00Z..=9999-12-31T23:59:59Z"
            ),
            Self::InvertedValidityWindow {
                valid_from,
                valid_until,
            } => write!(
                f,
                "invalid validity window [{valid_from}..{valid_until}): valid_from must be <= valid_until"
            ),
        }
    }
}

impl core::error::Error for ProofShapeError {}

/// Shared non-ordering anchor proof metadata errors (`anchor_id` and timestamp bounds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProofMetaError {
    EmptyAnchorId,
    InvalidAnchorIdChars,
    TimestampOutOfRange(i64),
}

impl From<ProofMetaError> for ProofShapeError {
    fn from(err: ProofMetaError) -> Self {
        match err {
            ProofMetaError::EmptyAnchorId => Self::EmptyAnchorId,
            ProofMetaError::InvalidAnchorIdChars => Self::InvalidAnchorIdChars,
            ProofMetaError::TimestampOutOfRange(ts) => Self::TimestampOutOfRange(ts),
        }
    }
}

impl ChainStructureError {
    pub(crate) const fn to_v2_refusal_code(&self) -> crate::receipt::EvaluatedRefusalCode {
        use crate::receipt::EvaluatedRefusalCode;
        match self {
            Self::EmptyChain => EvaluatedRefusalCode::EmptyChain,
            Self::RootHasParent => EvaluatedRefusalCode::InvalidRoot,
            Self::InvalidMandateAst { .. } => EvaluatedRefusalCode::InvalidMandate,
            Self::ProfileContextRequired { .. } => EvaluatedRefusalCode::ProfileContextRequired,
            Self::MaxHopsExceeded { .. } | Self::AttenuationFailed { .. } => {
                EvaluatedRefusalCode::Attenuation
            }
        }
    }
}

impl RuntimeChainError {
    pub(crate) const fn to_v2_refusal_code(&self) -> crate::receipt::EvaluatedRefusalCode {
        use crate::receipt::EvaluatedRefusalCode;
        match self {
            Self::Structure(err) => err.to_v2_refusal_code(),
            Self::InvalidTimestamp { .. } => EvaluatedRefusalCode::InvalidTime,
            Self::InvalidAnchorId { .. }
            | Self::ProofSignerMismatch { .. }
            | Self::ProofActorKindMismatch { .. }
            | Self::ProofTimestampOutOfRange { .. }
            | Self::InvalidProofValidityWindow { .. }
            | Self::OutsideProofValidityWindow { .. } => EvaluatedRefusalCode::InvalidProof,
            Self::ActorKeyMismatch { .. } => EvaluatedRefusalCode::ActorMismatch,
        }
    }
}

impl ProfileRefusalCode {
    /// The version 2 code of the same failure. This is the only mapping between the two.
    pub(crate) const fn to_v2_refusal_code(self) -> crate::receipt::EvaluatedRefusalCode {
        use crate::receipt::EvaluatedRefusalCode as Code;
        match self {
            Self::UndeclaredAction => Code::ProfileUndeclaredAction,
            Self::UndeclaredResourceKind => Code::ProfileUndeclaredResourceKind,
            Self::IncompatibleActionResource => Code::ProfileIncompatibleActionResource,
            Self::ResourceOutOfScope => Code::ProfileResourceOutOfScope,
            Self::FactMissing => Code::ProfileFactMissing,
            Self::DuplicateObservation => Code::ProfileDuplicateObservation,
            Self::FactUnverified => Code::ProfileFactUnverified,
            Self::FactUnknown => Code::ProfileFactUnknown,
            Self::FactProducer => Code::ProfileFactProducer,
            Self::FactProfile => Code::ProfileFactProfile,
            Self::FactResource => Code::ProfileFactResource,
            Self::FactValue => Code::ProfileFactValue,
            Self::FactType => Code::ProfileFactType,
            Self::FactUnit => Code::ProfileFactUnit,
            Self::FactFuture => Code::ProfileFactFuture,
            Self::FactStale => Code::ProfileFactStale,
            Self::FactConflict => Code::ProfileFactConflict,
            Self::ActionNotAllowed => Code::ActionOutsideMandate,
            Self::ResourceNotMatched => Code::ResourceOutsideMandate,
            Self::PredicateFailed => Code::PredicateFailed,
            Self::CallsOverflow => Code::CallCounterOverflow,
            Self::CallsExhausted => Code::CallQuotaExhausted,
            Self::SumNegativeLimit => Code::InvalidSumLimit,
            Self::SumNegativeDelta => Code::NegativeSumFact,
            Self::SumNegativeUsage => Code::NegativePriorSum,
            Self::SumOverflow => Code::SumOverflow,
            Self::SumExceeded => Code::SumQuotaExceeded,
        }
    }
}
