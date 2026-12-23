//! HF-903: no shipped command reaches these arms, because opening a ledger and the witness audit
//! never authenticate, so the exact codes are proven here.

use handfest_core::revocation::RevocationId;
use handfest_ledger::{LedgerError, RevocationAuthError};

use super::{classify_ledger_open_audit_error, classify_witness_audit_error};

#[test]
fn hf903_classifier_codes_treat_failed_authentication_as_an_integrity_failure() {
    let err = LedgerError::RevocationAuthentication {
        revocation_id: RevocationId::parse(&format!("sha256:{}", "ab".repeat(32))).unwrap(),
        seq: 1,
        source: RevocationAuthError::NoAuthenticator,
    };
    assert_eq!(
        crate::check::classify_existing_ledger_open_error(&err),
        "invalid_ledger"
    );
    assert_eq!(
        classify_witness_audit_error(&err),
        "integrity_or_rollback_mismatch"
    );
    assert_eq!(
        classify_ledger_open_audit_error(&err),
        "invalid_or_corrupt_ledger"
    );
}
