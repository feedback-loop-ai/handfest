//! The one adapter from stored revocation fields to an [`AnchorVerifier`].

use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::revocation::VerifiedRevocation;
use handfest_core::revocation_auth::{RevocationAuthError, RevocationAuthenticator};

use crate::{
    verify_revocation_with, AnchorError, AnchorRegistry, AnchorVerifier, SignedRevocation,
};

/// Authenticates stored revocation envelopes with one selected [`AnchorVerifier`].
///
/// Uses the verifier it was given and nothing else: there is no fallback to the default registry,
/// and a verifier that does not implement [`AnchorVerifier::verify_revocation`] refuses every
/// envelope as an unsupported scheme.
#[derive(Debug)]
pub struct AnchorRevocationAuthenticator<V: AnchorVerifier = AnchorRegistry> {
    verifier: V,
}

impl AnchorRevocationAuthenticator<AnchorRegistry> {
    /// Authenticates with [`AnchorRegistry::default_registry`], as every shipped program does.
    #[must_use]
    pub fn default_registry() -> Self {
        Self::new(AnchorRegistry::default_registry())
    }
}

impl<V: AnchorVerifier> AnchorRevocationAuthenticator<V> {
    /// Authenticates with `verifier` alone.
    #[must_use]
    pub const fn new(verifier: V) -> Self {
        Self { verifier }
    }

    /// Performs the same verification as [`RevocationAuthenticator::authenticate_revocation`],
    /// keeping the typed [`AnchorError`].
    pub fn verify_fields(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, AnchorError> {
        let signed = SignedRevocation {
            canonical_words: fields.canonical_words.to_string(),
            anchor_id: fields.anchor_id.to_string(),
            assurance: fields.assurance.to_string(),
            actor_kind: fields.actor_kind.to_string(),
            signer_key: fields.signer_key.to_string(),
            valid_from: fields.valid_from,
            valid_until: fields.valid_until,
            signature_hex: signature_hex.to_string(),
        };
        verify_revocation_with(&self.verifier, &signed)
    }
}

impl<V: AnchorVerifier> RevocationAuthenticator for AnchorRevocationAuthenticator<V> {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        self.verify_fields(fields, signature_hex)
            .map_err(|err| match err {
                AnchorError::UnsupportedKeyScheme(_) => {
                    RevocationAuthError::UnsupportedScheme(Box::new(err))
                }
                other => RevocationAuthError::Refused(Box::new(other)),
            })
    }
}
