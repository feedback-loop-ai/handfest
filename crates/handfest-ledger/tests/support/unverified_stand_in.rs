//! Test-only stand-in authenticator that verifies NO signature: it returns the row's own statement
//! and proof. It lets tests with placeholder signatures keep deciding and proves no refusal.
//!
//! Imports `handfest_core` alone, so the ledger's unit tests can include this file by path too.

use handfest_core::ast::KeyId;
use handfest_core::envelope::{parse_actor_kind, parse_assurance, RawEnvelopeFields};
use handfest_core::gate::VerifiedAnchorProof;
use handfest_core::revocation::{parse_canonical_revocation, VerifiedRevocation};
use handfest_core::revocation_auth::{RevocationAuthError, RevocationAuthenticator};

pub(crate) struct UnverifiedStandIn;

impl RevocationAuthenticator for UnverifiedStandIn {
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        _signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        Ok(VerifiedRevocation::legacy(
            parse_canonical_revocation(fields.canonical_words).unwrap(),
            VerifiedAnchorProof {
                anchor_id: fields.anchor_id.to_string(),
                assurance: parse_assurance(fields.assurance).unwrap(),
                signer_key: KeyId::parse(fields.signer_key).unwrap(),
                actor_kind: parse_actor_kind(fields.actor_kind).unwrap(),
                valid_from: fields.valid_from,
                valid_until: fields.valid_until,
            },
        ))
    }
}
