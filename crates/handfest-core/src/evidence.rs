//! Pure, act-bound verified-evidence sealing, attachment, binding, and inquiry operations.

mod properties;
#[cfg(test)]
mod tests;

use alloc::string::ToString;
use core::fmt;

use crate::ast::{HandfestAst, KeyId};
use crate::cnl::{parse_canonical, render_canonical};
use crate::envelope::{
    compute_evidence_binding_digest, format_actor_kind, format_assurance, validate_signature_hex,
    RawEnvelopeFields, MANDATE_SIGNING_DOMAIN_PREFIX, REVOCATION_SIGNING_DOMAIN_PREFIX,
};
use crate::gate::{validate_proof_shape, VerifiedAnchorProof, VerifiedMandate};
use crate::revocation::{
    parse_canonical_revocation, render_canonical_revocation, RevocationAst, VerifiedRevocation,
};
use crate::{ActorKind, AssuranceLevel};

pub use properties::{
    AuthenticatedClaims, ClaimSource, ClaimedProperty, ClaimedSignature, EvidenceBindingError,
    EvidenceDecision, EvidenceOrigin, EvidenceRequirement, EvidenceStatus, SignatureLevel,
    VerifiedProperties, VerifiedSignature,
};

/// Borrowed typed proof header fields used to construct a checked envelope view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeProofView<'a> {
    pub anchor_id: &'a str,
    pub assurance: AssuranceLevel,
    pub actor_kind: ActorKind,
    pub signer_key: &'a KeyId,
    pub valid_from: i64,
    pub valid_until: i64,
}

impl<'a> EnvelopeProofView<'a> {
    /// Borrows all six normalized fields from an owned [`VerifiedAnchorProof`].
    #[must_use]
    pub fn from_proof(proof: &'a VerifiedAnchorProof) -> Self {
        Self {
            anchor_id: &proof.anchor_id,
            assurance: proof.assurance,
            actor_kind: proof.actor_kind,
            signer_key: &proof.signer_key,
            valid_from: proof.valid_from,
            valid_until: proof.valid_until,
        }
    }
}

/// Checked borrowed view over a signed `HANDFEST v1` grant envelope.
///
/// Construction validates only `signature_hex` syntax (non-empty, even, lowercase hex).
/// Proof shape and canonical words are validated by consuming sealing, attachment, and
/// binding operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedMandateEnvelopeView<'a> {
    canonical_words: &'a str,
    proof: EnvelopeProofView<'a>,
    signature_hex: &'a str,
}

impl<'a> CheckedMandateEnvelopeView<'a> {
    /// Creates a checked mandate envelope view after verifying assertion hex syntax.
    pub fn new(
        canonical_words: &'a str,
        proof: EnvelopeProofView<'a>,
        signature_hex: &'a str,
    ) -> Result<Self, EvidenceBindingError> {
        validate_signature_hex(signature_hex).map_err(EvidenceBindingError::InvalidSignatureHex)?;
        Ok(Self {
            canonical_words,
            proof,
            signature_hex,
        })
    }

    fn compute_binding_digest(&self) -> [u8; 32] {
        let signer_key = self.proof.signer_key.to_string();
        compute_evidence_binding_digest(
            MANDATE_SIGNING_DOMAIN_PREFIX,
            RawEnvelopeFields {
                anchor_id: self.proof.anchor_id,
                assurance: format_assurance(self.proof.assurance),
                actor_kind: format_actor_kind(self.proof.actor_kind),
                signer_key: &signer_key,
                valid_from: self.proof.valid_from,
                valid_until: self.proof.valid_until,
                canonical_words: self.canonical_words,
            },
            self.signature_hex,
        )
    }
}

/// Checked borrowed view over a signed `HANDFEST REVOKE v1` revocation envelope.
///
/// Construction validates only `signature_hex` syntax (non-empty, even, lowercase hex).
/// Proof shape and canonical words are validated by consuming sealing, attachment, and
/// binding operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedRevocationEnvelopeView<'a> {
    canonical_words: &'a str,
    proof: EnvelopeProofView<'a>,
    signature_hex: &'a str,
}

impl<'a> CheckedRevocationEnvelopeView<'a> {
    /// Creates a checked revocation envelope view after verifying assertion hex syntax.
    pub fn new(
        canonical_words: &'a str,
        proof: EnvelopeProofView<'a>,
        signature_hex: &'a str,
    ) -> Result<Self, EvidenceBindingError> {
        validate_signature_hex(signature_hex).map_err(EvidenceBindingError::InvalidSignatureHex)?;
        Ok(Self {
            canonical_words,
            proof,
            signature_hex,
        })
    }

    fn compute_binding_digest(&self) -> [u8; 32] {
        let signer_key = self.proof.signer_key.to_string();
        compute_evidence_binding_digest(
            REVOCATION_SIGNING_DOMAIN_PREFIX,
            RawEnvelopeFields {
                anchor_id: self.proof.anchor_id,
                assurance: format_assurance(self.proof.assurance),
                actor_kind: format_actor_kind(self.proof.actor_kind),
                signer_key: &signer_key,
                valid_from: self.proof.valid_from,
                valid_until: self.proof.valid_until,
                canonical_words: self.canonical_words,
            },
            self.signature_hex,
        )
    }
}

#[derive(Clone)]
pub(crate) struct EvidenceAttachment<Ast> {
    binding_digest: [u8; 32],
    retained_ast: Ast,
    retained_proof: VerifiedAnchorProof,
    verified: VerifiedProperties,
    claims: AuthenticatedClaims,
}

pub(crate) type MandateEvidenceAttachment = EvidenceAttachment<HandfestAst>;
pub(crate) type RevocationEvidenceAttachment = EvidenceAttachment<RevocationAst>;

/// Opaque sealed evidence token for a `HANDFEST v1` grant, consumed on first attachment.
pub struct MandateEvidenceToken {
    result: VerifiedMandate,
    binding_digest: [u8; 32],
    verified: VerifiedProperties,
    claims: AuthenticatedClaims,
}

impl fmt::Debug for MandateEvidenceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MandateEvidenceToken(<opaque>)")
    }
}

/// Opaque sealed evidence token for a `HANDFEST REVOKE v1` revocation, consumed on first attachment.
pub struct RevocationEvidenceToken {
    result: VerifiedRevocation,
    binding_digest: [u8; 32],
    verified: VerifiedProperties,
    claims: AuthenticatedClaims,
}

impl fmt::Debug for RevocationEvidenceToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RevocationEvidenceToken(<opaque>)")
    }
}

fn check_proof_fields_match_view(
    view: &EnvelopeProofView<'_>,
    proof: &VerifiedAnchorProof,
) -> Result<(), EvidenceBindingError> {
    if view.anchor_id != proof.anchor_id {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    if view.assurance != proof.assurance {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    if view.actor_kind != proof.actor_kind {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    if view.valid_from != proof.valid_from {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    if view.valid_until != proof.valid_until {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    Ok(())
}

fn check_retained_proof_projection(
    visible: &VerifiedAnchorProof,
    retained: &VerifiedAnchorProof,
) -> Result<(), EvidenceBindingError> {
    if visible.signer_key != retained.signer_key {
        return Err(EvidenceBindingError::InconsistentSigner);
    }
    if visible.anchor_id != retained.anchor_id {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    if visible.assurance != retained.assurance {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    if visible.actor_kind != retained.actor_kind {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    if visible.valid_from != retained.valid_from {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    if visible.valid_until != retained.valid_until {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    Ok(())
}

fn check_retained_projection<Ast: PartialEq>(
    visible_ast: &Ast,
    visible_proof: &VerifiedAnchorProof,
    attachment: &EvidenceAttachment<Ast>,
) -> Result<(), EvidenceBindingError> {
    if visible_ast != &attachment.retained_ast {
        return Err(EvidenceBindingError::InconsistentAct);
    }
    check_retained_proof_projection(visible_proof, &attachment.retained_proof)
}

/// Seals authenticated mandate evidence against a checked grant envelope view.
pub fn seal_mandate_evidence(
    view: &CheckedMandateEnvelopeView<'_>,
    result: VerifiedMandate,
    verified: VerifiedProperties,
    claims: AuthenticatedClaims,
) -> Result<MandateEvidenceToken, EvidenceBindingError> {
    if result.evidence.is_some() {
        return Err(EvidenceBindingError::AlreadyAttached);
    }
    validate_proof_shape(
        view.proof.anchor_id,
        view.proof.valid_from,
        view.proof.valid_until,
    )
    .map_err(EvidenceBindingError::InvalidProofShape)?;
    validate_proof_shape(
        &result.proof.anchor_id,
        result.proof.valid_from,
        result.proof.valid_until,
    )
    .map_err(EvidenceBindingError::InvalidProofShape)?;
    let _parsed = parse_canonical(view.canonical_words)
        .map_err(|_| EvidenceBindingError::InvalidEnvelopeWords)?;
    if render_canonical(&result.ast) != view.canonical_words {
        return Err(EvidenceBindingError::InconsistentAct);
    }
    let expected_actor = result.ast.from();
    if view.proof.signer_key != &result.proof.signer_key
        || &result.proof.signer_key != expected_actor.key()
    {
        return Err(EvidenceBindingError::InconsistentSigner);
    }
    check_proof_fields_match_view(&view.proof, &result.proof)?;
    if result.proof.actor_kind != expected_actor.kind() {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    properties::validate_evidence_payload(expected_actor, &verified, &claims)?;

    let binding_digest = view.compute_binding_digest();
    Ok(MandateEvidenceToken {
        result,
        binding_digest,
        verified,
        claims,
    })
}

/// Seals authenticated revocation evidence against a checked revocation envelope view.
pub fn seal_revocation_evidence(
    view: &CheckedRevocationEnvelopeView<'_>,
    result: VerifiedRevocation,
    verified: VerifiedProperties,
    claims: AuthenticatedClaims,
) -> Result<RevocationEvidenceToken, EvidenceBindingError> {
    if result.evidence.is_some() {
        return Err(EvidenceBindingError::AlreadyAttached);
    }
    validate_proof_shape(
        view.proof.anchor_id,
        view.proof.valid_from,
        view.proof.valid_until,
    )
    .map_err(EvidenceBindingError::InvalidProofShape)?;
    validate_proof_shape(
        &result.proof.anchor_id,
        result.proof.valid_from,
        result.proof.valid_until,
    )
    .map_err(EvidenceBindingError::InvalidProofShape)?;
    let _parsed = parse_canonical_revocation(view.canonical_words)
        .map_err(|_| EvidenceBindingError::InvalidEnvelopeWords)?;
    if render_canonical_revocation(&result.ast) != view.canonical_words {
        return Err(EvidenceBindingError::InconsistentAct);
    }
    let expected_actor = result.ast.by();
    if view.proof.signer_key != &result.proof.signer_key
        || &result.proof.signer_key != expected_actor.key()
    {
        return Err(EvidenceBindingError::InconsistentSigner);
    }
    check_proof_fields_match_view(&view.proof, &result.proof)?;
    if result.proof.actor_kind != expected_actor.kind() {
        return Err(EvidenceBindingError::InconsistentProof);
    }
    properties::validate_evidence_payload(expected_actor, &verified, &claims)?;

    let binding_digest = view.compute_binding_digest();
    Ok(RevocationEvidenceToken {
        result,
        binding_digest,
        verified,
        claims,
    })
}

/// Attaches a sealed [`MandateEvidenceToken`] to the matching grant envelope view.
///
/// ```
/// use handfest_core::ast::KeyId;
/// use handfest_core::cnl::parse_canonical;
/// use handfest_core::evidence::{
///     attach_mandate, seal_mandate_evidence, AuthenticatedClaims, CheckedMandateEnvelopeView,
///     EnvelopeProofView, EvidenceRequirement, EvidenceStatus, VerifiedProperties,
/// };
/// use handfest_core::gate::{VerifiedAnchorProof, VerifiedMandate};
/// use handfest_core::{ActorKind, AssuranceLevel};
///
/// let key = KeyId::parse("ed25519:1111111111111111111111111111111111111111111111111111111111111111").unwrap();
/// let to_key = KeyId::parse("ed25519:2222222222222222222222222222222222222222222222222222222222222222").unwrap();
/// let words = format!(
///     "HANDFEST v1\nFROM human \"Alice\" (key: {key})\nTO agent \"Bot\" (key: {to_key})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n"
/// );
/// let ast = parse_canonical(&words).unwrap();
/// let proof = VerifiedAnchorProof {
///     anchor_id: "a1".into(),
///     assurance: AssuranceLevel::Passkey,
///     signer_key: key,
///     actor_kind: ActorKind::Human,
///     valid_from: 100,
///     valid_until: 200,
/// };
/// let view = CheckedMandateEnvelopeView::new(&words, EnvelopeProofView::from_proof(&proof), "aa").unwrap();
/// let mut verified = VerifiedProperties::default();
/// verified.user_presence = Some(ast.from().clone());
/// let token = seal_mandate_evidence(&view, VerifiedMandate::legacy(ast, proof.clone()), verified, AuthenticatedClaims::default()).unwrap();
/// let attached = attach_mandate(&view, token).unwrap();
/// assert_eq!(attached.inspect(EvidenceRequirement::UserPresence).unwrap(), EvidenceStatus::Verified);
/// ```
///
/// Passing a [`RevocationEvidenceToken`] to [`attach_mandate`] is rejected at compile time:
///
/// ```compile_fail,E0308
/// use handfest_core::ast::KeyId;
/// use handfest_core::cnl::parse_canonical;
/// use handfest_core::evidence::{
///     attach_mandate, seal_revocation_evidence, AuthenticatedClaims, CheckedMandateEnvelopeView,
///     CheckedRevocationEnvelopeView, EnvelopeProofView, VerifiedProperties,
/// };
/// use handfest_core::gate::{VerifiedAnchorProof, VerifiedRevocation};
/// use handfest_core::revocation::parse_canonical_revocation;
/// use handfest_core::{ActorKind, AssuranceLevel};
///
/// let key = KeyId::parse("ed25519:1111111111111111111111111111111111111111111111111111111111111111").unwrap();
/// let to_key = KeyId::parse("ed25519:2222222222222222222222222222222222222222222222222222222222222222").unwrap();
/// let m_words = format!(
///     "HANDFEST v1\nFROM human \"Alice\" (key: {key})\nTO agent \"Bot\" (key: {to_key})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n"
/// );
/// let m_ast = parse_canonical(&m_words).unwrap();
/// let r_words = format!(
///     "HANDFEST REVOKE v1\nBY human \"Alice\" (key: {key})\nTARGET mandate {}\nEFFECTIVE 2026-11-24T18:00:00Z\n",
///     m_ast.mandate_id()
/// );
/// let r_ast = parse_canonical_revocation(&r_words).unwrap();
/// let proof = VerifiedAnchorProof {
///     anchor_id: "a1".into(),
///     assurance: AssuranceLevel::Passkey,
///     signer_key: key,
///     actor_kind: ActorKind::Human,
///     valid_from: 100,
///     valid_until: 200,
/// };
/// let m_view = CheckedMandateEnvelopeView::new(&m_words, EnvelopeProofView::from_proof(&proof), "aa").unwrap();
/// let r_view = CheckedRevocationEnvelopeView::new(&r_words, EnvelopeProofView::from_proof(&proof), "bb").unwrap();
/// let r_token = seal_revocation_evidence(
///     &r_view,
///     VerifiedRevocation::legacy(r_ast, proof.clone()),
///     VerifiedProperties::default(),
///     AuthenticatedClaims::default(),
/// ).unwrap();
/// let _ = attach_mandate(&m_view, r_token);
/// ```
pub fn attach_mandate(
    view: &CheckedMandateEnvelopeView<'_>,
    token: MandateEvidenceToken,
) -> Result<VerifiedMandate, EvidenceBindingError> {
    validate_proof_shape(
        view.proof.anchor_id,
        view.proof.valid_from,
        view.proof.valid_until,
    )
    .map_err(EvidenceBindingError::InvalidProofShape)?;
    let _parsed = parse_canonical(view.canonical_words)
        .map_err(|_| EvidenceBindingError::InvalidEnvelopeWords)?;
    if view.compute_binding_digest() != token.binding_digest {
        return Err(EvidenceBindingError::WrongEnvelope);
    }
    let mut result = token.result;
    if !(token.verified.is_empty() && token.claims.is_empty()) {
        result.evidence = Some(EvidenceAttachment {
            binding_digest: token.binding_digest,
            retained_ast: result.ast.clone(),
            retained_proof: result.proof.clone(),
            verified: token.verified,
            claims: token.claims,
        });
    }
    Ok(result)
}

/// Attaches a sealed [`RevocationEvidenceToken`] to the matching revocation envelope view.
///
/// ```
/// use handfest_core::ast::{KeyId, MandateId};
/// use handfest_core::evidence::{
///     attach_revocation, seal_revocation_evidence, AuthenticatedClaims,
///     CheckedRevocationEnvelopeView, EnvelopeProofView, EvidenceRequirement, EvidenceStatus,
///     VerifiedProperties,
/// };
/// use handfest_core::gate::{VerifiedAnchorProof, VerifiedRevocation};
/// use handfest_core::revocation::parse_canonical_revocation;
/// use handfest_core::{ActorKind, AssuranceLevel};
///
/// let key = KeyId::parse("ed25519:1111111111111111111111111111111111111111111111111111111111111111").unwrap();
/// let target = MandateId::sha256(b"m");
/// let words = format!(
///     "HANDFEST REVOKE v1\nBY human \"Alice\" (key: {key})\nTARGET mandate {target}\nEFFECTIVE 2026-11-24T18:00:00Z\n"
/// );
/// let ast = parse_canonical_revocation(&words).unwrap();
/// let proof = VerifiedAnchorProof {
///     anchor_id: "a1".into(),
///     assurance: AssuranceLevel::Passkey,
///     signer_key: key,
///     actor_kind: ActorKind::Human,
///     valid_from: 100,
///     valid_until: 200,
/// };
/// let view = CheckedRevocationEnvelopeView::new(&words, EnvelopeProofView::from_proof(&proof), "bb").unwrap();
/// let mut verified = VerifiedProperties::default();
/// verified.user_presence = Some(ast.by().clone());
/// let token = seal_revocation_evidence(&view, VerifiedRevocation::legacy(ast, proof.clone()), verified, AuthenticatedClaims::default()).unwrap();
/// let attached = attach_revocation(&view, token).unwrap();
/// assert_eq!(attached.inspect(EvidenceRequirement::UserPresence).unwrap(), EvidenceStatus::Verified);
/// ```
///
/// Passing a [`MandateEvidenceToken`] to [`attach_revocation`] is rejected at compile time:
///
/// ```compile_fail,E0308
/// use handfest_core::ast::KeyId;
/// use handfest_core::cnl::parse_canonical;
/// use handfest_core::evidence::{
///     attach_revocation, seal_mandate_evidence, AuthenticatedClaims, CheckedMandateEnvelopeView,
///     CheckedRevocationEnvelopeView, EnvelopeProofView, VerifiedProperties,
/// };
/// use handfest_core::gate::{VerifiedAnchorProof, VerifiedMandate};
/// use handfest_core::{ActorKind, AssuranceLevel};
///
/// let key = KeyId::parse("ed25519:1111111111111111111111111111111111111111111111111111111111111111").unwrap();
/// let to_key = KeyId::parse("ed25519:2222222222222222222222222222222222222222222222222222222222222222").unwrap();
/// let m_words = format!(
///     "HANDFEST v1\nFROM human \"Alice\" (key: {key})\nTO agent \"Bot\" (key: {to_key})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n"
/// );
/// let m_ast = parse_canonical(&m_words).unwrap();
/// let r_words = format!(
///     "HANDFEST REVOKE v1\nBY human \"Alice\" (key: {key})\nTARGET mandate {}\nEFFECTIVE 2026-11-24T18:00:00Z\n",
///     m_ast.mandate_id()
/// );
/// let proof = VerifiedAnchorProof {
///     anchor_id: "a1".into(),
///     assurance: AssuranceLevel::Passkey,
///     signer_key: key,
///     actor_kind: ActorKind::Human,
///     valid_from: 100,
///     valid_until: 200,
/// };
/// let m_view = CheckedMandateEnvelopeView::new(&m_words, EnvelopeProofView::from_proof(&proof), "aa").unwrap();
/// let r_view = CheckedRevocationEnvelopeView::new(&r_words, EnvelopeProofView::from_proof(&proof), "bb").unwrap();
/// let m_token = seal_mandate_evidence(
///     &m_view,
///     VerifiedMandate::legacy(m_ast, proof.clone()),
///     VerifiedProperties::default(),
///     AuthenticatedClaims::default(),
/// ).unwrap();
/// let _ = attach_revocation(&r_view, m_token);
/// ```
pub fn attach_revocation(
    view: &CheckedRevocationEnvelopeView<'_>,
    token: RevocationEvidenceToken,
) -> Result<VerifiedRevocation, EvidenceBindingError> {
    validate_proof_shape(
        view.proof.anchor_id,
        view.proof.valid_from,
        view.proof.valid_until,
    )
    .map_err(EvidenceBindingError::InvalidProofShape)?;
    let _parsed = parse_canonical_revocation(view.canonical_words)
        .map_err(|_| EvidenceBindingError::InvalidEnvelopeWords)?;
    if view.compute_binding_digest() != token.binding_digest {
        return Err(EvidenceBindingError::WrongEnvelope);
    }
    let mut result = token.result;
    if !(token.verified.is_empty() && token.claims.is_empty()) {
        result.evidence = Some(EvidenceAttachment {
            binding_digest: token.binding_digest,
            retained_ast: result.ast.clone(),
            retained_proof: result.proof.clone(),
            verified: token.verified,
            claims: token.claims,
        });
    }
    Ok(result)
}

/// Verifies that an attached [`VerifiedMandate`] is bound to the exact signed grant `view`.
pub fn check_mandate_binding(
    view: &CheckedMandateEnvelopeView<'_>,
    result: &VerifiedMandate,
) -> Result<(), EvidenceBindingError> {
    let Some(att) = &result.evidence else {
        return Err(EvidenceBindingError::Unattached);
    };
    validate_proof_shape(
        view.proof.anchor_id,
        view.proof.valid_from,
        view.proof.valid_until,
    )
    .map_err(EvidenceBindingError::InvalidProofShape)?;
    let _parsed = parse_canonical(view.canonical_words)
        .map_err(|_| EvidenceBindingError::InvalidEnvelopeWords)?;
    check_retained_projection(&result.ast, &result.proof, att)?;
    if render_canonical(&result.ast) != view.canonical_words {
        return Err(EvidenceBindingError::InconsistentAct);
    }
    if view.proof.signer_key != &result.proof.signer_key {
        return Err(EvidenceBindingError::InconsistentSigner);
    }
    check_proof_fields_match_view(&view.proof, &result.proof)?;
    if view.compute_binding_digest() != att.binding_digest {
        return Err(EvidenceBindingError::WrongEnvelope);
    }
    Ok(())
}

/// Verifies that an attached [`VerifiedRevocation`] is bound to the exact signed revocation `view`.
pub fn check_revocation_binding(
    view: &CheckedRevocationEnvelopeView<'_>,
    result: &VerifiedRevocation,
) -> Result<(), EvidenceBindingError> {
    let Some(att) = &result.evidence else {
        return Err(EvidenceBindingError::Unattached);
    };
    validate_proof_shape(
        view.proof.anchor_id,
        view.proof.valid_from,
        view.proof.valid_until,
    )
    .map_err(EvidenceBindingError::InvalidProofShape)?;
    let _parsed = parse_canonical_revocation(view.canonical_words)
        .map_err(|_| EvidenceBindingError::InvalidEnvelopeWords)?;
    check_retained_projection(&result.ast, &result.proof, att)?;
    if render_canonical_revocation(&result.ast) != view.canonical_words {
        return Err(EvidenceBindingError::InconsistentAct);
    }
    if view.proof.signer_key != &result.proof.signer_key {
        return Err(EvidenceBindingError::InconsistentSigner);
    }
    check_proof_fields_match_view(&view.proof, &result.proof)?;
    if view.compute_binding_digest() != att.binding_digest {
        return Err(EvidenceBindingError::WrongEnvelope);
    }
    Ok(())
}

impl VerifiedMandate {
    /// Constructs an evidence-free legacy [`VerifiedMandate`] without an attachment.
    #[must_use]
    pub const fn legacy(ast: HandfestAst, proof: VerifiedAnchorProof) -> Self {
        Self {
            ast,
            proof,
            evidence: None,
        }
    }

    /// Returns `true` when this result carries an evidence attachment.
    #[must_use]
    pub const fn has_evidence_attachment(&self) -> bool {
        self.evidence.is_some()
    }

    /// Inspects an independent evidence property on this verified mandate.
    pub fn inspect(
        &self,
        requirement: EvidenceRequirement,
    ) -> Result<EvidenceStatus, EvidenceBindingError> {
        let Some(att) = &self.evidence else {
            return Ok(EvidenceStatus::Absent);
        };
        check_retained_projection(&self.ast, &self.proof, att)?;
        Ok(properties::inspect_payload(
            &att.verified,
            &att.claims,
            requirement,
        ))
    }

    /// Evaluates whether this verified mandate satisfies `requirement` (only `Verified` satisfies).
    pub fn satisfies(
        &self,
        requirement: EvidenceRequirement,
    ) -> Result<EvidenceDecision, EvidenceBindingError> {
        let status = self.inspect(requirement)?;
        Ok(properties::status_to_decision(&status))
    }
}

impl PartialEq for VerifiedMandate {
    fn eq(&self, other: &Self) -> bool {
        self.ast == other.ast && self.proof == other.proof
    }
}

impl Eq for VerifiedMandate {}

impl fmt::Debug for VerifiedMandate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.evidence.is_some() {
            f.write_str("VerifiedMandate(<opaque>)")
        } else {
            f.debug_struct("VerifiedMandate")
                .field("ast", &self.ast)
                .field("proof", &self.proof)
                .finish()
        }
    }
}

impl VerifiedRevocation {
    /// Constructs an evidence-free legacy [`VerifiedRevocation`] without an attachment.
    #[must_use]
    pub const fn legacy(ast: RevocationAst, proof: VerifiedAnchorProof) -> Self {
        Self {
            ast,
            proof,
            evidence: None,
        }
    }

    /// Returns `true` when this result carries an evidence attachment.
    #[must_use]
    pub const fn has_evidence_attachment(&self) -> bool {
        self.evidence.is_some()
    }

    /// Inspects an independent evidence property on this verified revocation.
    pub fn inspect(
        &self,
        requirement: EvidenceRequirement,
    ) -> Result<EvidenceStatus, EvidenceBindingError> {
        let Some(att) = &self.evidence else {
            return Ok(EvidenceStatus::Absent);
        };
        check_retained_projection(&self.ast, &self.proof, att)?;
        Ok(properties::inspect_payload(
            &att.verified,
            &att.claims,
            requirement,
        ))
    }

    /// Evaluates whether this verified revocation satisfies `requirement` (only `Verified` satisfies).
    pub fn satisfies(
        &self,
        requirement: EvidenceRequirement,
    ) -> Result<EvidenceDecision, EvidenceBindingError> {
        let status = self.inspect(requirement)?;
        Ok(properties::status_to_decision(&status))
    }
}

impl PartialEq for VerifiedRevocation {
    fn eq(&self, other: &Self) -> bool {
        self.ast == other.ast && self.proof == other.proof
    }
}

impl Eq for VerifiedRevocation {}

impl fmt::Debug for VerifiedRevocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.evidence.is_some() {
            f.write_str("VerifiedRevocation(<opaque>)")
        } else {
            f.debug_struct("VerifiedRevocation")
                .field("ast", &self.ast)
                .field("proof", &self.proof)
                .finish()
        }
    }
}
