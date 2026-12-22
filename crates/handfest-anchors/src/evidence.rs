//! Checked signed-envelope evidence authentication, attachment, and binding at the anchors boundary.

use handfest_core::ast::{HandfestAst, KeyId};
use handfest_core::evidence::{
    attach_mandate, attach_revocation, check_mandate_binding, check_revocation_binding,
    seal_mandate_evidence, seal_revocation_evidence, AuthenticatedClaims,
    CheckedMandateEnvelopeView, CheckedRevocationEnvelopeView, ClaimSource, ClaimedProperty,
    EnvelopeProofView, MandateEvidenceToken, RevocationEvidenceToken, VerifiedProperties,
};
use handfest_core::gate::{VerifiedAnchorProof, VerifiedMandate, VerifiedRevocation};
use handfest_core::revocation::RevocationAst;
use handfest_core::{ActorKind, AssuranceLevel};

use crate::revocation::verify_revocation_verifier_postconditions_header;
use crate::{
    parse_actor_kind, parse_assurance, verify_verifier_postconditions_header, AnchorError,
    SignedMandate, SignedRevocation,
};

fn parse_signed_header_fields(
    signer_key: &str,
    actor_kind: &str,
    assurance: &str,
) -> Result<(KeyId, ActorKind, AssuranceLevel), AnchorError> {
    let key = KeyId::parse(signer_key).map_err(|err| {
        AnchorError::InvalidPublicKey(format!("invalid KeyId '{signer_key}': {err}"))
    })?;
    let kind = parse_actor_kind(actor_kind)?;
    let level = parse_assurance(assurance)?;
    Ok((key, kind, level))
}

/// Runs a trusted verifier callback on `signed`, enforces all verifier postconditions (including
/// binding of any existing attachment), and seals the returned verified properties and claims
/// into an opaque [`MandateEvidenceToken`].
pub fn authenticate_mandate_evidence<F>(
    signed: &SignedMandate,
    authenticate: F,
) -> Result<MandateEvidenceToken, AnchorError>
where
    F: FnOnce(
        &SignedMandate,
    )
        -> Result<(VerifiedMandate, VerifiedProperties, AuthenticatedClaims), AnchorError>,
{
    let (result, verified, claims) = authenticate(signed)?;
    let header = verify_verifier_postconditions_header(signed, &result)?;
    let view = CheckedMandateEnvelopeView::new(
        &signed.canonical_words,
        EnvelopeProofView {
            anchor_id: &signed.anchor_id,
            assurance: header.assurance,
            actor_kind: header.actor_kind,
            signer_key: &header.signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        },
        &signed.signature_hex,
    )
    .map_err(AnchorError::EvidenceBinding)?;
    seal_mandate_evidence(&view, result, verified, claims).map_err(AnchorError::EvidenceBinding)
}

/// Runs a trusted verifier callback on `signed`, enforces all revocation verifier postconditions
/// (including binding of any existing attachment), and seals the returned verified properties
/// and claims into an opaque [`RevocationEvidenceToken`].
pub fn authenticate_revocation_evidence<F>(
    signed: &SignedRevocation,
    authenticate: F,
) -> Result<RevocationEvidenceToken, AnchorError>
where
    F: FnOnce(
        &SignedRevocation,
    )
        -> Result<(VerifiedRevocation, VerifiedProperties, AuthenticatedClaims), AnchorError>,
{
    let (result, verified, claims) = authenticate(signed)?;
    let header = verify_revocation_verifier_postconditions_header(signed, &result)?;
    let view = CheckedRevocationEnvelopeView::new(
        &signed.canonical_words,
        EnvelopeProofView {
            anchor_id: &signed.anchor_id,
            assurance: header.assurance,
            actor_kind: header.actor_kind,
            signer_key: &header.signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        },
        &signed.signature_hex,
    )
    .map_err(AnchorError::EvidenceBinding)?;
    seal_revocation_evidence(&view, result, verified, claims).map_err(AnchorError::EvidenceBinding)
}

/// Consumes a sealed [`MandateEvidenceToken`] and attaches it to `signed` after validating
/// envelope syntax, proof shape, canonical words, and exact assertion binding.
pub fn attach_mandate_evidence(
    signed: &SignedMandate,
    token: MandateEvidenceToken,
) -> Result<VerifiedMandate, AnchorError> {
    let (signer_key, actor_kind, assurance) =
        parse_signed_header_fields(&signed.signer_key, &signed.actor_kind, &signed.assurance)?;
    let view = CheckedMandateEnvelopeView::new(
        &signed.canonical_words,
        EnvelopeProofView {
            anchor_id: &signed.anchor_id,
            assurance,
            actor_kind,
            signer_key: &signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        },
        &signed.signature_hex,
    )
    .map_err(AnchorError::EvidenceBinding)?;
    attach_mandate(&view, token).map_err(AnchorError::EvidenceBinding)
}

/// Consumes a sealed [`RevocationEvidenceToken`] and attaches it to `signed` after validating
/// envelope syntax, proof shape, canonical words, and exact assertion binding.
pub fn attach_revocation_evidence(
    signed: &SignedRevocation,
    token: RevocationEvidenceToken,
) -> Result<VerifiedRevocation, AnchorError> {
    let (signer_key, actor_kind, assurance) =
        parse_signed_header_fields(&signed.signer_key, &signed.actor_kind, &signed.assurance)?;
    let view = CheckedRevocationEnvelopeView::new(
        &signed.canonical_words,
        EnvelopeProofView {
            anchor_id: &signed.anchor_id,
            assurance,
            actor_kind,
            signer_key: &signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        },
        &signed.signature_hex,
    )
    .map_err(AnchorError::EvidenceBinding)?;
    attach_revocation(&view, token).map_err(AnchorError::EvidenceBinding)
}

pub(crate) fn verify_attached_mandate_binding(
    signed: &SignedMandate,
    signer_key: &KeyId,
    actor_kind: ActorKind,
    assurance: AssuranceLevel,
    vm: &VerifiedMandate,
) -> Result<(), AnchorError> {
    let view = CheckedMandateEnvelopeView::new(
        &signed.canonical_words,
        EnvelopeProofView {
            anchor_id: &signed.anchor_id,
            assurance,
            actor_kind,
            signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        },
        &signed.signature_hex,
    )
    .map_err(AnchorError::EvidenceBinding)?;
    check_mandate_binding(&view, vm).map_err(AnchorError::EvidenceBinding)
}

pub(crate) fn verify_attached_revocation_binding(
    signed: &SignedRevocation,
    signer_key: &KeyId,
    actor_kind: ActorKind,
    assurance: AssuranceLevel,
    vr: &VerifiedRevocation,
) -> Result<(), AnchorError> {
    let view = CheckedRevocationEnvelopeView::new(
        &signed.canonical_words,
        EnvelopeProofView {
            anchor_id: &signed.anchor_id,
            assurance,
            actor_kind,
            signer_key,
            valid_from: signed.valid_from,
            valid_until: signed.valid_until,
        },
        &signed.signature_hex,
    )
    .map_err(AnchorError::EvidenceBinding)?;
    check_revocation_binding(&view, vr).map_err(AnchorError::EvidenceBinding)
}

fn build_authenticator_flag_evidence(
    subject: &handfest_core::ast::ActorDecl,
    proof: &VerifiedAnchorProof,
    uv_verified: bool,
    uv_claimed: bool,
) -> (VerifiedProperties, AuthenticatedClaims) {
    let verified = VerifiedProperties {
        user_presence: Some(subject.clone()),
        user_verification: uv_verified.then(|| subject.clone()),
        ..VerifiedProperties::default()
    };
    let claims = AuthenticatedClaims {
        user_verification: uv_claimed.then(|| ClaimedProperty {
            subject: subject.clone(),
            source: ClaimSource::SignedAuthenticatorFlag {
                signer_key: proof.signer_key.clone(),
                anchor_id: proof.anchor_id.clone(),
            },
        }),
        ..AuthenticatedClaims::default()
    };
    (verified, claims)
}

pub(crate) fn attach_authenticator_flags_mandate(
    signed: &SignedMandate,
    ast: HandfestAst,
    proof: VerifiedAnchorProof,
    uv_verified: bool,
    uv_claimed: bool,
) -> Result<VerifiedMandate, AnchorError> {
    let token = authenticate_mandate_evidence(signed, |_| {
        let (verified, claims) =
            build_authenticator_flag_evidence(ast.from(), &proof, uv_verified, uv_claimed);
        Ok((VerifiedMandate::legacy(ast, proof), verified, claims))
    })?;
    attach_mandate_evidence(signed, token)
}

pub(crate) fn attach_authenticator_flags_revocation(
    signed: &SignedRevocation,
    ast: RevocationAst,
    proof: VerifiedAnchorProof,
    uv_verified: bool,
    uv_claimed: bool,
) -> Result<VerifiedRevocation, AnchorError> {
    let token = authenticate_revocation_evidence(signed, |_| {
        let (verified, claims) =
            build_authenticator_flag_evidence(ast.by(), &proof, uv_verified, uv_claimed);
        Ok((VerifiedRevocation::legacy(ast, proof), verified, claims))
    })?;
    attach_revocation_evidence(signed, token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use handfest_core::ast::MandateId;
    use handfest_core::envelope::SignatureHexError;
    use handfest_core::evidence::EvidenceBindingError;
    use handfest_core::gate::VerifiedAnchorProof;

    fn flag_helper_fixtures() -> (
        SignedMandate,
        HandfestAst,
        SignedRevocation,
        RevocationAst,
        VerifiedAnchorProof,
    ) {
        let sk = crate::Ed25519Keypair::from_secret_bytes([0x11; 32]);
        let to = crate::Ed25519Keypair::from_secret_bytes([0x99; 32]).key_id();
        let words = format!(
            "HANDFEST v1\nFROM human \"Alice\" (key: {})\nTO agent \"Bot\" (key: {})\nDELEGATION max 0 hops\nALLOW git.read\nON repo \"org/app\"\n",
            sk.key_id(),
            to
        );
        let ast = handfest_core::cnl::parse_canonical(&words).unwrap();
        let rev_words = format!(
            "HANDFEST REVOKE v1\nBY human \"Alice\" (key: {})\nTARGET mandate {}\nEFFECTIVE 2026-11-24T18:00:00Z\n",
            sk.key_id(),
            MandateId::sha256(b"m")
        );
        let rast = handfest_core::revocation::parse_canonical_revocation(&rev_words).unwrap();
        let proof = VerifiedAnchorProof {
            anchor_id: "a".into(),
            assurance: AssuranceLevel::LocalKey,
            signer_key: sk.key_id(),
            actor_kind: ActorKind::Human,
            valid_from: 100,
            valid_until: 200,
        };
        let signed_g = SignedMandate {
            canonical_words: words,
            anchor_id: "a".into(),
            assurance: "local_key".into(),
            actor_kind: "human".into(),
            signer_key: sk.key_id().to_string(),
            valid_from: 100,
            valid_until: 200,
            signature_hex: String::new(),
        };
        let signed_r = SignedRevocation {
            canonical_words: rev_words,
            anchor_id: "a".into(),
            assurance: "local_key".into(),
            actor_kind: "human".into(),
            signer_key: sk.key_id().to_string(),
            valid_from: 100,
            valid_until: 200,
            signature_hex: String::new(),
        };
        (signed_g, ast, signed_r, rast, proof)
    }

    #[test]
    fn hf107_authenticator_flag_helpers_propagate_checked_view_refusal() {
        let (signed_g, ast, signed_r, rast, proof) = flag_helper_fixtures();
        let expected = AnchorError::EvidenceBinding(EvidenceBindingError::InvalidSignatureHex(
            SignatureHexError::Empty,
        ));
        assert_eq!(
            attach_authenticator_flags_mandate(&signed_g, ast, proof.clone(), true, false)
                .unwrap_err(),
            expected
        );
        assert_eq!(
            attach_authenticator_flags_revocation(&signed_r, rast, proof, false, false)
                .unwrap_err(),
            expected
        );
    }
}
