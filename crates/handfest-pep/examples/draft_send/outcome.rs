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
            Self::Window => f.write_str("the validity window cannot be shown"),
        }
    }
}

impl std::error::Error for Refusal {}
