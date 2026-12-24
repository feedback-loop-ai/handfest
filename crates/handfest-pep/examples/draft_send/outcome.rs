//! How a send ends, as types that keep a refusal, a failure and an unknown outcome apart.

use std::fmt;

use handfest_core::trust::TrustCause;

use crate::draft::DraftRefusal;

/// Why the trust policy refused. It drops the details, which the policy's own denial has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyCause {
    NoApplicableRule,
    UntrustedOwnerRoot,
    UnmetEvidence,
    EvidenceBinding,
}

impl PolicyCause {
    pub(crate) const fn of(cause: &TrustCause) -> Self {
        match cause {
            TrustCause::NoApplicableRule => Self::NoApplicableRule,
            TrustCause::UntrustedOwnerRoot => Self::UntrustedOwnerRoot,
            TrustCause::UnmetEvidence { .. } => Self::UnmetEvidence,
            TrustCause::EvidenceBinding { .. } => Self::EvidenceBinding,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::NoApplicableRule => "no-applicable-rule",
            Self::UntrustedOwnerRoot => "untrusted-owner-root",
            Self::UnmetEvidence => "unmet-evidence",
            Self::EvidenceBinding => "evidence-binding",
        }
    }
}

/// The host does not take this draft or approval. Nothing new is kept, recorded or handed off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Draft(DraftRefusal),
    /// The signed text is not the one that approves this draft.
    NotThisApproval,
    /// The approval does not verify, or its window is empty.
    Signature,
    Policy(PolicyCause),
    /// The policy cannot be read, or its bytes are no policy of single tenancy.
    PolicyUnreadable,
    /// The identity has an intent for another draft.
    OtherDraft,
    /// The review cannot show the start or the end of the window, so there is no screen.
    Window,
}

impl From<DraftRefusal> for Refusal {
    fn from(refusal: DraftRefusal) -> Self {
        Self::Draft(refusal)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Draft(refusal) => refusal.fmt(f),
            Self::NotThisApproval => f.write_str("the signed text does not approve this draft"),
            Self::Signature => f.write_str("the approval does not verify"),
            Self::Policy(cause) => write!(f, "the trust policy refuses: {}", cause.name()),
            Self::PolicyUnreadable => f.write_str("the trust policy cannot be read"),
            Self::OtherDraft => f.write_str("the operation identity has another draft"),
            Self::Window => f.write_str("the validity window cannot be shown"),
        }
    }
}

impl std::error::Error for Refusal {}

/// The host could not do its work. It says nothing about the draft or about a send, and the same
/// call is made again.
#[derive(Debug)]
pub(crate) enum HostFailure {
    /// The outbox cannot be read or written.
    Store,
}

impl fmt::Display for HostFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store => f.write_str("the outbox cannot be read or written"),
        }
    }
}

impl std::error::Error for HostFailure {}

/// What an admission gives instead of an identity.
#[derive(Debug)]
pub(crate) enum AdmitError {
    Refused(Refusal),
    /// An intent may have been published all the same.
    Failed(HostFailure),
}

impl From<Refusal> for AdmitError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl fmt::Display for AdmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => refusal.fmt(f),
            Self::Failed(failure) => failure.fmt(f),
        }
    }
}

impl std::error::Error for AdmitError {}
