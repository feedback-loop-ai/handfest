//! Typed [`AnchorError`] refusals returned while loading keys, signing, or verifying
//! trust-anchor envelopes.

use std::fmt;

use handfest_core::ast::{MAX_RFC3339_TIMESTAMP, MIN_RFC3339_TIMESTAMP};
use handfest_core::cnl::ParseError;
use handfest_core::evidence::EvidenceBindingError;
use handfest_core::{ActorKind, AssuranceLevel};

use crate::signer::SignerRefusal;

/// Source of the expected identity value when a verifier proof disagrees with its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofIdentitySource {
    Envelope,
    Mandate,
    Revocation,
}

impl ProofIdentitySource {
    const fn label(self) -> &'static str {
        match self {
            Self::Envelope => "envelope",
            Self::Mandate => "mandate FROM",
            Self::Revocation => "revocation BY",
        }
    }
}

/// Errors returned while loading keys, signing, or verifying trust-anchor envelopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorError {
    InvalidSecretKey(String),
    InvalidPublicKey(String),
    InvalidSignature(String),
    InvalidConfig(String),
    NonCanonicalMandate(ParseError),
    NonCanonicalRevocation(ParseError),
    SignerMismatch {
        expected: String,
        actual: String,
    },
    ProofSignerMismatch {
        source: ProofIdentitySource,
        expected: String,
        actual: String,
    },
    ActorKindMismatch {
        expected: ActorKind,
        actual: ActorKind,
    },
    ProofActorKindMismatch {
        source: ProofIdentitySource,
        expected: ActorKind,
        actual: ActorKind,
    },
    InvalidActorKind(String),
    InvalidAssurance(String),
    UnsupportedAssurance {
        expected: AssuranceLevel,
        actual: AssuranceLevel,
    },
    InvalidAnchorId(String),
    InvalidTimestamp(i64),
    InvalidValidityWindow {
        valid_from: i64,
        valid_until: i64,
    },
    ValidityWindowMismatch {
        expected_from: i64,
        expected_until: i64,
        actual_from: i64,
        actual_until: i64,
    },
    KeyIdMismatch {
        expected: String,
        actual: String,
    },
    UnsupportedKeyScheme(String),
    EmptyChain,
    ChainHop {
        hop: usize,
        source: Box<AnchorError>,
    },
    CommandIo {
        program: String,
        detail: String,
    },
    CommandFailed {
        program: String,
        status: Option<i32>,
        stderr: String,
    },
    InvalidCredential(String),
    SignerRefused {
        reason: SignerRefusal,
        detail: String,
    },
    EvidenceBinding(EvidenceBindingError),
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretKey(msg) => write!(f, "invalid anchor secret key: {msg}"),
            Self::InvalidPublicKey(msg) => write!(f, "invalid anchor public key: {msg}"),
            Self::InvalidSignature(msg) => write!(f, "invalid anchor signature: {msg}"),
            Self::InvalidConfig(msg) => write!(f, "invalid anchor configuration: {msg}"),
            Self::NonCanonicalMandate(err) => write!(f, "invalid or non-canonical mandate: {err}"),
            Self::NonCanonicalRevocation(err) => {
                write!(f, "invalid or non-canonical revocation: {err}")
            }
            Self::SignerMismatch { expected, actual } => {
                write!(f, "signer key mismatch: mandate FROM is '{expected}', envelope has '{actual}'")
            }
            Self::ProofSignerMismatch {
                source,
                expected,
                actual,
            } => write!(
                f,
                "signer key mismatch: {} is '{expected}', proof has '{actual}'",
                source.label()
            ),
            Self::ActorKindMismatch { expected, actual } => {
                write!(f, "actor kind mismatch: mandate FROM is {expected:?}, envelope has {actual:?}")
            }
            Self::ProofActorKindMismatch {
                source,
                expected,
                actual,
            } => write!(
                f,
                "actor kind mismatch: {} is {expected:?}, proof has {actual:?}",
                source.label()
            ),
            Self::InvalidActorKind(raw) => write!(f, "unknown actor kind '{raw}'"),
            Self::InvalidAssurance(raw) => write!(f, "unknown assurance level '{raw}'"),
            Self::UnsupportedAssurance { expected, actual } => write!(
                f,
                "unsupported assurance level: expected {expected:?}, got {actual:?}"
            ),
            Self::InvalidAnchorId(msg) => write!(f, "invalid anchor_id: {msg}"),
            Self::InvalidTimestamp(ts) => write!(
                f,
                "timestamp {ts} outside {MIN_RFC3339_TIMESTAMP}..={MAX_RFC3339_TIMESTAMP}"
            ),
            Self::InvalidValidityWindow {
                valid_from,
                valid_until,
            } => write!(
                f,
                "invalid validity window [{valid_from}..{valid_until}): valid_from must be less than or equal to valid_until"
            ),
            Self::ValidityWindowMismatch {
                expected_from,
                expected_until,
                actual_from,
                actual_until,
            } => write!(
                f,
                "validity window mismatch: envelope has [{expected_from}..{expected_until}), proof has [{actual_from}..{actual_until})"
            ),
            Self::KeyIdMismatch { expected, actual } => {
                write!(f, "key_id mismatch in key file: derived '{expected}', file has '{actual}'")
            }
            Self::UnsupportedKeyScheme(scheme) => {
                write!(f, "unsupported anchor key scheme '{scheme}'")
            }
            Self::EmptyChain => f.write_str("mandate chain must contain at least one mandate"),
            Self::ChainHop { hop, source } => write!(f, "chain hop {hop}: {source}"),
            Self::CommandIo { program, detail } => {
                write!(f, "failed to run '{program}': {detail}")
            }
            Self::CommandFailed {
                program,
                status,
                stderr,
            } => match (status, stderr.is_empty()) {
                (Some(code), true) => write!(f, "'{program}' exited with status {code}"),
                (Some(code), false) => write!(f, "'{program}' exited with status {code}: {stderr}"),
                (None, true) => write!(f, "'{program}' terminated by signal"),
                (None, false) => write!(f, "'{program}' terminated by signal: {stderr}"),
            },
            Self::InvalidCredential(msg) => write!(f, "invalid anchor credential: {msg}"),
            Self::SignerRefused { reason, detail } => {
                write!(f, "signer refused ({}): {detail}", reason.code())
            }
            Self::EvidenceBinding(err) => write!(f, "evidence binding error: {err}"),
        }
    }
}

impl std::error::Error for AnchorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NonCanonicalMandate(err) | Self::NonCanonicalRevocation(err) => Some(err),
            Self::ChainHop { source, .. } => Some(source.as_ref()),
            Self::EvidenceBinding(err) => Some(err),
            _ => None,
        }
    }
}
