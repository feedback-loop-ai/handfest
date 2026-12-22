//! Typed evidence requirements, origins, claim sources, and subject/actor validation rules.

use alloc::string::String;
use core::fmt;

use crate::ast::{ActorDecl, KeyId};
use crate::envelope::{format_actor_kind, SignatureHexError};
use crate::gate::ProofShapeError;
use crate::ActorKind;

/// Independent evidence property that a consumer can inspect or require on a verified act.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceRequirement {
    /// Independent verification binding the complete declared subject to its signer key.
    Identity,
    /// Natural person's electronic signature on this act (ordinary or qualified).
    HumanSignature,
    /// Natural person's qualified electronic signature (eIDAS QES) on this act.
    QualifiedHumanSignature,
    /// Legal person's organizational electronic seal on this act.
    OrganizationalSeal,
    /// Signed authenticator User Presence (`UP`) flag checked by the selected verifier.
    UserPresence,
    /// Signed authenticator User Verification (`UV`) flag checked by the selected verifier.
    UserVerification,
}

impl fmt::Display for EvidenceRequirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identity => f.write_str("identity"),
            Self::HumanSignature => f.write_str("human_signature"),
            Self::QualifiedHumanSignature => f.write_str("qualified_human_signature"),
            Self::OrganizationalSeal => f.write_str("organizational_seal"),
            Self::UserPresence => f.write_str("user_presence"),
            Self::UserVerification => f.write_str("user_verification"),
        }
    }
}

/// Origin of an evidence entry supplied by the selected verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceOrigin {
    Verified,
    Claimed,
}

impl fmt::Display for EvidenceOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verified => f.write_str("verified"),
            Self::Claimed => f.write_str("claimed"),
        }
    }
}

/// Strength level of a human electronic signature on an act.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SignatureLevel {
    Ordinary,
    Qualified,
}

impl SignatureLevel {
    #[must_use]
    pub(crate) const fn requirement(self) -> EvidenceRequirement {
        match self {
            Self::Ordinary => EvidenceRequirement::HumanSignature,
            Self::Qualified => EvidenceRequirement::QualifiedHumanSignature,
        }
    }
}

/// Closed provenance tag identifying the source of an authenticated positive claim.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimSource {
    /// A signed authenticator flag carried inside the bound assertion itself,
    /// attributable via the attached proof's signer key and anchor ID.
    SignedAuthenticatorFlag {
        signer_key: KeyId,
        anchor_id: String,
    },
    /// An independently authenticated statement issued by an identified issuer key.
    AuthenticatedStatement { issuer: KeyId },
}

/// Three-state result returned by inspecting an [`EvidenceRequirement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceStatus {
    Verified,
    ClaimedOnly { source: ClaimSource },
    Absent,
}

/// Two-state satisfaction decision for an [`EvidenceRequirement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceDecision {
    Satisfied,
    Unsatisfied,
}

/// Verified human signature entry paired with the complete subject established for this act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub subject: ActorDecl,
    pub level: SignatureLevel,
}

/// Verified properties established by the selected verifier for one signed act.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedProperties {
    pub identity: Option<ActorDecl>,
    pub human_signature: Option<VerifiedSignature>,
    pub organizational_seal: Option<ActorDecl>,
    pub user_presence: Option<ActorDecl>,
    pub user_verification: Option<ActorDecl>,
}

impl VerifiedProperties {
    /// Returns `true` when no verified property is present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.identity.is_none()
            && self.human_signature.is_none()
            && self.organizational_seal.is_none()
            && self.user_presence.is_none()
            && self.user_verification.is_none()
    }
}

/// Authenticated claim entry paired with its complete subject and attributable source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedProperty {
    pub subject: ActorDecl,
    pub source: ClaimSource,
}

/// Authenticated human signature claim paired with its subject, level, and attributable source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedSignature {
    pub subject: ActorDecl,
    pub level: SignatureLevel,
    pub source: ClaimSource,
}

/// Authenticated claims reported by the selected verifier for one signed act.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthenticatedClaims {
    pub identity: Option<ClaimedProperty>,
    pub human_signature: Option<ClaimedSignature>,
    pub organizational_seal: Option<ClaimedProperty>,
    pub user_presence: Option<ClaimedProperty>,
    pub user_verification: Option<ClaimedProperty>,
}

impl AuthenticatedClaims {
    /// Returns `true` when no authenticated claim is present.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.identity.is_none()
            && self.human_signature.is_none()
            && self.organizational_seal.is_none()
            && self.user_presence.is_none()
            && self.user_verification.is_none()
    }
}

fn check_subject(
    expected: &ActorDecl,
    actual: &ActorDecl,
    requirement: EvidenceRequirement,
    origin: EvidenceOrigin,
) -> Result<(), EvidenceBindingError> {
    if actual != expected {
        return Err(EvidenceBindingError::InconsistentSubject {
            requirement,
            origin,
        });
    }
    Ok(())
}

fn validate_verified_subjects(
    expected: &ActorDecl,
    verified: &VerifiedProperties,
) -> Result<(), EvidenceBindingError> {
    if let Some(subject) = &verified.identity {
        check_subject(
            expected,
            subject,
            EvidenceRequirement::Identity,
            EvidenceOrigin::Verified,
        )?;
    }
    if let Some(sig) = &verified.human_signature {
        check_subject(
            expected,
            &sig.subject,
            sig.level.requirement(),
            EvidenceOrigin::Verified,
        )?;
    }
    if let Some(subject) = &verified.organizational_seal {
        check_subject(
            expected,
            subject,
            EvidenceRequirement::OrganizationalSeal,
            EvidenceOrigin::Verified,
        )?;
    }
    if let Some(subject) = &verified.user_presence {
        check_subject(
            expected,
            subject,
            EvidenceRequirement::UserPresence,
            EvidenceOrigin::Verified,
        )?;
    }
    if let Some(subject) = &verified.user_verification {
        check_subject(
            expected,
            subject,
            EvidenceRequirement::UserVerification,
            EvidenceOrigin::Verified,
        )?;
    }
    Ok(())
}

fn validate_claimed_subjects(
    expected: &ActorDecl,
    claims: &AuthenticatedClaims,
) -> Result<(), EvidenceBindingError> {
    if let Some(claim) = &claims.identity {
        check_subject(
            expected,
            &claim.subject,
            EvidenceRequirement::Identity,
            EvidenceOrigin::Claimed,
        )?;
    }
    if let Some(sig) = &claims.human_signature {
        check_subject(
            expected,
            &sig.subject,
            sig.level.requirement(),
            EvidenceOrigin::Claimed,
        )?;
    }
    if let Some(claim) = &claims.organizational_seal {
        check_subject(
            expected,
            &claim.subject,
            EvidenceRequirement::OrganizationalSeal,
            EvidenceOrigin::Claimed,
        )?;
    }
    if let Some(claim) = &claims.user_presence {
        check_subject(
            expected,
            &claim.subject,
            EvidenceRequirement::UserPresence,
            EvidenceOrigin::Claimed,
        )?;
    }
    if let Some(claim) = &claims.user_verification {
        check_subject(
            expected,
            &claim.subject,
            EvidenceRequirement::UserVerification,
            EvidenceOrigin::Claimed,
        )?;
    }
    Ok(())
}

/// Validates complete subject agreement, signature-plus-seal mutual exclusion across both sets,
/// and actor-kind constraints with verified-origin precedence.
pub(crate) fn validate_evidence_payload(
    expected_actor: &ActorDecl,
    verified: &VerifiedProperties,
    claims: &AuthenticatedClaims,
) -> Result<(), EvidenceBindingError> {
    validate_verified_subjects(expected_actor, verified)?;
    validate_claimed_subjects(expected_actor, claims)?;

    let has_signature = verified.human_signature.is_some() || claims.human_signature.is_some();
    let has_seal = verified.organizational_seal.is_some() || claims.organizational_seal.is_some();
    if has_signature && has_seal {
        return Err(EvidenceBindingError::SignatureAndSeal);
    }

    let actual = expected_actor.kind();
    if let Some(sig) = &verified.human_signature {
        if actual != ActorKind::Human {
            return Err(EvidenceBindingError::WrongActorKind {
                requirement: sig.level.requirement(),
                origin: EvidenceOrigin::Verified,
                actual,
            });
        }
    }
    if verified.organizational_seal.is_some() && actual != ActorKind::Org {
        return Err(EvidenceBindingError::WrongActorKind {
            requirement: EvidenceRequirement::OrganizationalSeal,
            origin: EvidenceOrigin::Verified,
            actual,
        });
    }
    if let Some(sig) = &claims.human_signature {
        if actual != ActorKind::Human {
            return Err(EvidenceBindingError::WrongActorKind {
                requirement: sig.level.requirement(),
                origin: EvidenceOrigin::Claimed,
                actual,
            });
        }
    }
    if claims.organizational_seal.is_some() && actual != ActorKind::Org {
        return Err(EvidenceBindingError::WrongActorKind {
            requirement: EvidenceRequirement::OrganizationalSeal,
            origin: EvidenceOrigin::Claimed,
            actual,
        });
    }
    Ok(())
}

fn inspect_simple(has_verified: bool, claim: Option<&ClaimedProperty>) -> EvidenceStatus {
    if has_verified {
        EvidenceStatus::Verified
    } else if let Some(entry) = claim {
        EvidenceStatus::ClaimedOnly {
            source: entry.source.clone(),
        }
    } else {
        EvidenceStatus::Absent
    }
}

/// Inspects a single requirement against validated verified properties and authenticated claims.
#[must_use]
pub(crate) fn inspect_payload(
    verified: &VerifiedProperties,
    claims: &AuthenticatedClaims,
    requirement: EvidenceRequirement,
) -> EvidenceStatus {
    match requirement {
        EvidenceRequirement::Identity => {
            inspect_simple(verified.identity.is_some(), claims.identity.as_ref())
        }
        EvidenceRequirement::HumanSignature => {
            if verified.human_signature.is_some() {
                EvidenceStatus::Verified
            } else if let Some(entry) = &claims.human_signature {
                EvidenceStatus::ClaimedOnly {
                    source: entry.source.clone(),
                }
            } else {
                EvidenceStatus::Absent
            }
        }
        EvidenceRequirement::QualifiedHumanSignature => {
            if matches!(
                verified.human_signature,
                Some(VerifiedSignature {
                    level: SignatureLevel::Qualified,
                    ..
                })
            ) {
                EvidenceStatus::Verified
            } else if let Some(entry) = &claims.human_signature {
                if entry.level == SignatureLevel::Qualified {
                    EvidenceStatus::ClaimedOnly {
                        source: entry.source.clone(),
                    }
                } else {
                    EvidenceStatus::Absent
                }
            } else {
                EvidenceStatus::Absent
            }
        }
        EvidenceRequirement::OrganizationalSeal => inspect_simple(
            verified.organizational_seal.is_some(),
            claims.organizational_seal.as_ref(),
        ),
        EvidenceRequirement::UserPresence => inspect_simple(
            verified.user_presence.is_some(),
            claims.user_presence.as_ref(),
        ),
        EvidenceRequirement::UserVerification => inspect_simple(
            verified.user_verification.is_some(),
            claims.user_verification.as_ref(),
        ),
    }
}

/// Maps an [`EvidenceStatus`] to its deterministic satisfaction decision (only `Verified` satisfies).
#[must_use]
pub(crate) const fn status_to_decision(status: &EvidenceStatus) -> EvidenceDecision {
    match status {
        EvidenceStatus::Verified => EvidenceDecision::Satisfied,
        EvidenceStatus::ClaimedOnly { .. } | EvidenceStatus::Absent => {
            EvidenceDecision::Unsatisfied
        }
    }
}

/// Typed error returned by pure evidence view construction, sealing, attachment, binding, or inquiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceBindingError {
    Unattached,
    AlreadyAttached,
    InvalidSignatureHex(SignatureHexError),
    InvalidProofShape(ProofShapeError),
    InvalidEnvelopeWords,
    InconsistentAct,
    InconsistentSigner,
    InconsistentProof,
    InconsistentSubject {
        requirement: EvidenceRequirement,
        origin: EvidenceOrigin,
    },
    SignatureAndSeal,
    WrongActorKind {
        requirement: EvidenceRequirement,
        origin: EvidenceOrigin,
        actual: ActorKind,
    },
    WrongEnvelope,
}

impl fmt::Display for EvidenceBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unattached => f.write_str("verified result carries no evidence attachment"),
            Self::AlreadyAttached => {
                f.write_str("verified result already carries an evidence attachment")
            }
            Self::InvalidSignatureHex(err) => write!(f, "invalid assertion signature hex: {err}"),
            Self::InvalidProofShape(err) => write!(f, "invalid envelope proof shape: {err}"),
            Self::InvalidEnvelopeWords => {
                f.write_str("envelope canonical words are malformed or non-canonical")
            }
            Self::InconsistentAct => {
                f.write_str("verified act does not match envelope or sealed projection")
            }
            Self::InconsistentSigner => {
                f.write_str("signer key does not match envelope, act, or sealed projection")
            }
            Self::InconsistentProof => {
                f.write_str("proof metadata does not match envelope, act, or sealed projection")
            }
            Self::InconsistentSubject {
                requirement,
                origin,
            } => write!(
                f,
                "{origin} evidence subject for '{requirement}' does not match act actor"
            ),
            Self::SignatureAndSeal => {
                f.write_str("cannot combine human signature and organizational seal on one act")
            }
            Self::WrongActorKind {
                requirement,
                origin,
                actual,
            } => write!(
                f,
                "{origin} '{requirement}' is invalid for actor kind '{}'",
                format_actor_kind(*actual)
            ),
            Self::WrongEnvelope => {
                f.write_str("evidence attachment is bound to a different signed assertion")
            }
        }
    }
}

impl core::error::Error for EvidenceBindingError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidSignatureHex(err) => Some(err),
            Self::InvalidProofShape(err) => Some(err),
            Self::Unattached
            | Self::AlreadyAttached
            | Self::InvalidEnvelopeWords
            | Self::InconsistentAct
            | Self::InconsistentSigner
            | Self::InconsistentProof
            | Self::InconsistentSubject { .. }
            | Self::SignatureAndSeal
            | Self::WrongActorKind { .. }
            | Self::WrongEnvelope => None,
        }
    }
}
