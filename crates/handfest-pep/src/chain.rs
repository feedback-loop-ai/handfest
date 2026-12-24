//! Mandate-chain and revocation-envelope loading and verification helpers shared across PEPs.

use std::fs;
use std::io;
use std::path::PathBuf;

use handfest_anchors::{
    verify_revocations_with as verify_anchor_revocations_with, verify_verifier_postconditions,
    AnchorError, AnchorRegistry, AnchorVerifier, SignedMandate, SignedRevocation,
};
use handfest_core::ast::MandateId;
use handfest_core::gate::{
    verify_chain_structure, verify_legacy_chain_structure, RevocationSnapshot, VerifiedMandate,
};

use crate::error::PepError;

/// Verifies every mandate in `signed` using a pluggable [`AnchorVerifier`] AND checks root parent
/// absence plus monotonic lattice narrowing (`subsumes`) across every hop.
pub fn verify_mandate_chain_with<V: AnchorVerifier + ?Sized>(
    verifier: &V,
    signed: &[SignedMandate],
) -> Result<Vec<VerifiedMandate>, PepError> {
    let verified = verify_mandate_envelopes_with(verifier, signed)?;
    let _ = validate_verified_chain(&verified)?;
    Ok(verified)
}

/// Verifies every mandate in `signed` and the chain structure as [`verify_mandate_chain_with`] does,
/// but also accepts a chain whose every grant pins one domain profile.
///
/// The result authorizes nothing yet. Resolve it with
/// [`resolve_profiled_chain`](handfest_core::profile::resolve_profiled_chain) and your trusted
/// registry, which also refuses a chain that pins no profile. This call does not judge who may
/// own the resource: pass only chains whose root signers you trust.
pub fn verify_profiled_mandate_chain_with<V: AnchorVerifier + ?Sized>(
    verifier: &V,
    signed: &[SignedMandate],
) -> Result<Vec<VerifiedMandate>, PepError> {
    let verified = verify_mandate_envelopes_with(verifier, signed)?;
    let _ = verify_chain_structure(&verified).map_err(PepError::ChainStructure)?;
    Ok(verified)
}

/// Convenience wrapper verifying a profiled chain via [`AnchorRegistry::default_registry`].
pub fn verify_profiled_mandate_chain(
    signed: &[SignedMandate],
) -> Result<Vec<VerifiedMandate>, PepError> {
    verify_profiled_mandate_chain_with(&AnchorRegistry::default_registry(), signed)
}

/// Verifies each envelope of a non-empty chain and what its verifier returned for it, and **not**
/// the structure of the chain: parents, delegation and narrowing are unchecked, and so is who may
/// own the resource.
///
/// Give the result to a [`ResourceGate`](crate::ResourceGate) or a [`ListGate`](crate::ListGate),
/// which judge the structure themselves and record a chain that does not hold. Every other use must check it, as
/// [`verify_mandate_chain_with`] and [`verify_profiled_mandate_chain_with`] do.
pub fn verify_mandate_envelopes_with<V: AnchorVerifier + ?Sized>(
    verifier: &V,
    signed: &[SignedMandate],
) -> Result<Vec<VerifiedMandate>, PepError> {
    if signed.is_empty() {
        return Err(PepError::Anchor(AnchorError::EmptyChain));
    }
    let mut verified = Vec::with_capacity(signed.len());
    for (hop, item) in signed.iter().enumerate() {
        let vm = verifier
            .verify(item)
            .and_then(|vm| {
                verify_verifier_postconditions(item, &vm)?;
                Ok(vm)
            })
            .map_err(|source| {
                PepError::Anchor(AnchorError::ChainHop {
                    hop,
                    source: Box::new(source),
                })
            })?;
        verified.push(vm);
    }
    Ok(verified)
}

/// Convenience wrapper verifying envelopes alone via [`AnchorRegistry::default_registry`].
pub fn verify_mandate_envelopes(
    signed: &[SignedMandate],
) -> Result<Vec<VerifiedMandate>, PepError> {
    verify_mandate_envelopes_with(&AnchorRegistry::default_registry(), signed)
}

/// Convenience wrapper verifying a mandate chain via [`AnchorRegistry::default_registry`].
pub fn verify_mandate_chain(signed: &[SignedMandate]) -> Result<Vec<VerifiedMandate>, PepError> {
    verify_mandate_chain_with(&AnchorRegistry::default_registry(), signed)
}

/// Verifies a slice of [`SignedRevocation`] envelopes using a pluggable [`AnchorVerifier`] into a
/// [`RevocationSnapshot`].
pub fn verify_revocations_with<V: AnchorVerifier + ?Sized>(
    verifier: &V,
    signed: &[SignedRevocation],
) -> Result<RevocationSnapshot, PepError> {
    verify_anchor_revocations_with(verifier, signed).map_err(PepError::Anchor)
}

/// Convenience wrapper verifying [`SignedRevocation`] envelopes via
/// [`AnchorRegistry::default_registry`].
pub fn verify_revocations(signed: &[SignedRevocation]) -> Result<RevocationSnapshot, PepError> {
    verify_revocations_with(&AnchorRegistry::default_registry(), signed)
}

/// Validates structural chain invariants (root parent absence, parent digest linking, and
/// monotonic lattice narrowing) and returns the ordered [`MandateId`] list.
///
/// The shipped enforcement points have no trusted profile definitions, so an otherwise valid chain
/// that pins a profile is refused at its first profiled hop. A [`ResourceGate`](crate::ResourceGate)
/// and a [`ListGate`](crate::ListGate) are given one, and their chain comes from
/// [`verify_mandate_envelopes_with`] instead.
pub fn validate_verified_chain(verified: &[VerifiedMandate]) -> Result<Vec<MandateId>, PepError> {
    verify_legacy_chain_structure(verified).map_err(PepError::ChainStructure)
}

/// Reads and deserializes ordered [`SignedMandate`] JSON envelope files from disk.
pub fn load_signed_mandates_files(paths: &[PathBuf]) -> Result<Vec<SignedMandate>, PepError> {
    load_signed_envelope_files(paths, "SignedMandate")
}

/// Reads and deserializes [`SignedRevocation`] JSON envelope files from disk.
pub fn load_signed_revocations_files(paths: &[PathBuf]) -> Result<Vec<SignedRevocation>, PepError> {
    load_signed_envelope_files(paths, "SignedRevocation")
}

/// Deserializes a single [`SignedMandate`] JSON envelope from raw UTF-8 bytes.
pub fn parse_signed_mandate_json(
    bytes: &[u8],
    source_label: &str,
) -> Result<SignedMandate, PepError> {
    parse_signed_envelope_json(bytes, "SignedMandate", source_label)
}

fn parse_signed_envelope_json<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    kind_label: &str,
    source_label: &str,
) -> Result<T, PepError> {
    serde_json::from_slice(bytes).map_err(|err| {
        PepError::InvalidChain(format!(
            "invalid {kind_label} JSON in '{source_label}': {err}"
        ))
    })
}

fn load_signed_envelope_files<T: serde::de::DeserializeOwned>(
    paths: &[PathBuf],
    kind_label: &str,
) -> Result<Vec<T>, PepError> {
    let mut envelopes = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = fs::read(path).map_err(|err| {
            PepError::Io(io::Error::new(
                err.kind(),
                format!("failed to read '{}': {err}", path.display()),
            ))
        })?;
        let source_label = path.display().to_string();
        envelopes.push(parse_signed_envelope_json(&raw, kind_label, &source_label)?);
    }
    Ok(envelopes)
}
