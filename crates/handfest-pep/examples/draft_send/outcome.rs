//! How a send ends, as types that keep a refusal, a failure and an unknown outcome apart.

use std::fmt;

use handfest_core::receipt::RefusalCode;
use handfest_core::trust::TrustCause;
use handfest_pep::{FreshAuthorityError, OperationError};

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
    const ALL: [Self; 4] = [
        Self::NoApplicableRule,
        Self::UntrustedOwnerRoot,
        Self::UnmetEvidence,
        Self::EvidenceBinding,
    ];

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
    /// The kept draft holds another identity than its intent.
    IdentityMismatch,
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
            Self::IdentityMismatch => f.write_str("the draft has another operation identity"),
            Self::Window => f.write_str("the validity window cannot be shown"),
        }
    }
}

impl std::error::Error for Refusal {}

/// Which comparison before the handoff did not hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Changed {
    /// The bytes are no draft, or one of another identity.
    Draft,
    /// They do not give the signed text.
    Approval,
    /// They are not the payload of the permit.
    Payload,
    /// An attachment does not have the declared length or digest, or their number differs.
    Attachment,
    Unreadable,
}

impl Changed {
    const ALL: [Self; 5] = [
        Self::Draft,
        Self::Approval,
        Self::Payload,
        Self::Attachment,
        Self::Unreadable,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Approval => "approval",
            Self::Payload => "payload",
            Self::Attachment => "attachment",
            Self::Unreadable => "unreadable",
        }
    }
}

/// Why nothing was handed off although the intent was claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    /// The gate refuses the recorded grant now.
    Refused(RefusalCode),
    Policy(PolicyCause),
    PolicyUnreadable,
    RevocationsUnreadable,
    /// The check could not run, or found no permit to judge. A busy ledger is one case.
    CheckFailed,
    Changed(Changed),
}

impl Cause {
    /// Keeps no reason text of the ledger.
    pub(crate) const fn of(refused: &FreshAuthorityError) -> Self {
        match refused {
            FreshAuthorityError::Refused {
                denial: Some(denial),
                ..
            } => Self::Policy(PolicyCause::of(&denial.cause)),
            FreshAuthorityError::Refused { code, .. } => Self::Refused(*code),
            FreshAuthorityError::Operation(_)
            | FreshAuthorityError::NoRecord
            | FreshAuthorityError::RecordedDenial
            | FreshAuthorityError::OtherRecord
            | FreshAuthorityError::ActorMismatch => Self::CheckFailed,
        }
    }

    fn words(self) -> String {
        match self {
            Self::Refused(code) => format!("refused {}", code.as_u8()),
            Self::Policy(cause) => format!("policy {}", cause.name()),
            Self::PolicyUnreadable => "policy-unreadable".to_string(),
            Self::RevocationsUnreadable => "revocations-unreadable".to_string(),
            Self::CheckFailed => "check-failed".to_string(),
            Self::Changed(changed) => format!("changed {}", changed.name()),
        }
    }
}

impl From<Changed> for Cause {
    fn from(changed: Changed) -> Self {
        Self::Changed(changed)
    }
}

/// The outcomes that end an intent for good, which the outbox keeps as one line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Closed {
    NotHandedOff(Cause),
    Accepted,
    ProviderRefused,
}

impl Closed {
    pub(crate) fn line(self) -> String {
        let cause = match self {
            Self::Accepted => return "accepted\n".to_string(),
            Self::ProviderRefused => return "provider-refused\n".to_string(),
            Self::NotHandedOff(cause) => cause,
        };
        format!("not-handed-off {}\n", cause.words())
    }

    /// Reads only what [`Self::line`] writes. Everything else is no known outcome.
    pub(crate) fn read(line: &str) -> Option<Self> {
        let words: Vec<&str> = line.trim_end().split(' ').collect();
        let read = match words[..] {
            ["accepted"] => Self::Accepted,
            ["provider-refused"] => Self::ProviderRefused,
            ["not-handed-off", cause] => Self::NotHandedOff(match cause {
                "policy-unreadable" => Cause::PolicyUnreadable,
                "revocations-unreadable" => Cause::RevocationsUnreadable,
                "check-failed" => Cause::CheckFailed,
                _ => return None,
            }),
            ["not-handed-off", kind, name] => Self::NotHandedOff(match kind {
                "refused" => Cause::Refused(RefusalCode::from_u8(name.parse().ok()?)?),
                "policy" => {
                    let mut causes = PolicyCause::ALL.into_iter();
                    Cause::Policy(causes.find(|cause| cause.name() == name)?)
                }
                "changed" => {
                    let mut all = Changed::ALL.into_iter();
                    Cause::Changed(all.find(|changed| changed.name() == name)?)
                }
                _ => return None,
            }),
            _ => return None,
        };
        (read.line() == line).then_some(read)
    }
}

/// How a dispatch ended. None of these says that a message was delivered, and a permit is none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The kept intent no longer checks. This run recorded and claimed nothing.
    Refused(Refusal),
    /// The ledger holds a denial, which is final.
    Denied(RefusalCode),
    /// Stopped after the claim. The permit and its charge stand.
    NotHandedOff(Cause),
    /// The provider's answer. It is not delivery to a recipient.
    Accepted,
    ProviderRefused,
    /// Claimed, with neither an answer nor proof that nothing was handed off.
    Unknown,
}

impl From<Closed> for Outcome {
    fn from(closed: Closed) -> Self {
        match closed {
            Closed::NotHandedOff(cause) => Self::NotHandedOff(cause),
            Closed::Accepted => Self::Accepted,
            Closed::ProviderRefused => Self::ProviderRefused,
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(refusal) => write!(f, "refused: {refusal}"),
            Self::Denied(code) => write!(f, "denied: {code}"),
            Self::NotHandedOff(Cause::Refused(code)) => write!(f, "not handed off: {code}"),
            Self::NotHandedOff(cause) => write!(f, "not handed off: {}", cause.words()),
            Self::Accepted => f.write_str("accepted by the provider"),
            Self::ProviderRefused => f.write_str("refused by the provider"),
            Self::Unknown => f.write_str("unknown"),
        }
    }
}

/// The host could not do its work. It says nothing about the draft or about a send, and the same
/// call is made again.
#[derive(Debug)]
pub(crate) enum HostFailure {
    NoIntent,
    /// The outbox cannot be read or written.
    Store,
    /// The trust policy, the revocations or the commitment key cannot be read before the identified
    /// call. Nothing is recorded or claimed.
    Policy,
    Revocations,
    Key,
    /// The identified call gave no decision.
    Undecided(OperationError),
    /// The intent ended and its outcome is not known to be kept. A later attempt reads it if the
    /// outbox took it after all, and is told unknown if not. Neither sends.
    NotRecorded,
}

impl fmt::Display for HostFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoIntent => f.write_str("the operation identity has no intent"),
            Self::Store => f.write_str("the outbox cannot be read or written"),
            Self::Policy => f.write_str("the trust policy cannot be read"),
            Self::Revocations => f.write_str("the revocations cannot be read"),
            Self::Key => f.write_str("the commitment key cannot be read"),
            Self::Undecided(err) => write!(f, "no decision: {err}"),
            Self::NotRecorded => f.write_str("the outcome was not durably recorded"),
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

impl From<HostFailure> for AdmitError {
    fn from(failure: HostFailure) -> Self {
        Self::Failed(failure)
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
