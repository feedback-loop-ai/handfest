//! HF-903: the caller-supplied revocation authentication contract and its refusing default.

use std::error::Error;
use std::fmt;

use handfest_core::envelope::RawEnvelopeFields;
use handfest_core::revocation_auth::{
    NoRevocationAuthenticator, RevocationAuthError, RevocationAuthenticator,
};

#[derive(Debug, PartialEq)]
struct ProbeError(u8);

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "probe {}", self.0)
    }
}

impl Error for ProbeError {}

const WELL_FORMED: RawEnvelopeFields<'static> = RawEnvelopeFields {
    anchor_id: "anchor",
    assurance: "local_key",
    actor_kind: "human",
    signer_key: "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    valid_from: 1,
    valid_until: 2,
    canonical_words: "HANDFEST REVOKE v1\n",
};

#[test]
fn absent_authenticator_refuses_well_formed_and_malformed_input() {
    let malformed = RawEnvelopeFields {
        signer_key: "",
        valid_from: 2,
        valid_until: 1,
        canonical_words: "",
        ..WELL_FORMED
    };
    for (fields, signature) in [(WELL_FORMED, "aa"), (malformed, "not hex")] {
        let refused = NoRevocationAuthenticator
            .authenticate_revocation(fields, signature)
            .unwrap_err();
        assert!(matches!(refused, RevocationAuthError::NoAuthenticator));
    }
}

#[test]
fn unwrapped_reasons_have_fixed_text_and_no_source() {
    for (reason, text) in [
        (
            RevocationAuthError::NoAuthenticator,
            "no revocation authenticator is configured",
        ),
        (
            RevocationAuthError::ResultMismatch,
            "authenticator result does not match the stored revocation",
        ),
    ] {
        assert_eq!(reason.to_string(), text);
        assert!(reason.source().is_none());
    }
}

#[test]
fn wrapped_reasons_show_and_return_the_verifier_error_unchanged() {
    for (reason, expected) in [
        (
            RevocationAuthError::UnsupportedScheme(Box::new(ProbeError(1))),
            ProbeError(1),
        ),
        (
            RevocationAuthError::Refused(Box::new(ProbeError(2))),
            ProbeError(2),
        ),
    ] {
        assert_eq!(reason.to_string(), expected.to_string());
        let source = reason.source().expect("a wrapped error is the source");
        assert_eq!(source.downcast_ref::<ProbeError>(), Some(&expected));
    }
}
