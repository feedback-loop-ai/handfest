//! Caller-supplied contract for authenticating one signed revocation envelope.
//!
//! A ledger row that passes structural checks proves only that its columns are well formed and
//! hash-chained. This contract is how a consumer obtains a [`VerifiedRevocation`] whose signature
//! was verified, by a verifier the consumer's owner selected. The trait performs no I/O of its own
//! and names no key scheme, so ledgers depend on it without depending on any trust anchor.

use alloc::boxed::Box;
use core::error::Error;
use core::fmt;

use crate::envelope::RawEnvelopeFields;
use crate::revocation::VerifiedRevocation;

/// Verifies the signature of one stored or supplied revocation envelope.
///
/// Every implementation must uphold the same fail-closed contract:
/// - return `Ok` only after verifying `signature_hex` over every field in `fields`;
/// - return the statement and proof those fields describe, unchanged;
/// - not access the ledger that is asking, because it runs while that ledger holds its lock;
/// - not depend on the current time: the gate decides when a revocation takes effect.
pub trait RevocationAuthenticator {
    /// Verifies one envelope and returns the revocation it signs.
    fn authenticate_revocation(
        &self,
        fields: RawEnvelopeFields<'_>,
        signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError>;
}

/// Typed reason a revocation envelope could not be authenticated.
#[derive(Debug)]
pub enum RevocationAuthError {
    /// The caller supplied no authenticator.
    NoAuthenticator,
    /// The selected verifier does not support the signer's key scheme.
    UnsupportedScheme(Box<dyn Error + Send + Sync>),
    /// The selected verifier refused the envelope.
    Refused(Box<dyn Error + Send + Sync>),
    /// The authenticator accepted, but returned something other than the envelope it was given.
    ResultMismatch,
}

impl fmt::Display for RevocationAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoAuthenticator => f.write_str("no revocation authenticator is configured"),
            Self::UnsupportedScheme(err) | Self::Refused(err) => write!(f, "{err}"),
            Self::ResultMismatch => {
                f.write_str("authenticator result does not match the stored revocation")
            }
        }
    }
}

impl Error for RevocationAuthError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::UnsupportedScheme(err) | Self::Refused(err) => Some(err.as_ref()),
            Self::NoAuthenticator | Self::ResultMismatch => None,
        }
    }
}

/// The absence of a verifier, as a type: refuses every envelope with
/// [`RevocationAuthError::NoAuthenticator`].
#[derive(Debug, Clone, Copy)]
pub struct NoRevocationAuthenticator;

impl RevocationAuthenticator for NoRevocationAuthenticator {
    fn authenticate_revocation(
        &self,
        _fields: RawEnvelopeFields<'_>,
        _signature_hex: &str,
    ) -> Result<VerifiedRevocation, RevocationAuthError> {
        Err(RevocationAuthError::NoAuthenticator)
    }
}
