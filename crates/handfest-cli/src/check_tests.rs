use super::*;

#[test]
fn classify_existing_ledger_open_error_maps_all_variants() {
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::NotFound("missing".into())),
        "missing_ledger"
    );
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::Integrity("bad".into())),
        "invalid_ledger"
    );
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::Storage("cantopen".into())),
        "storage_error"
    );
    let json_err = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::Json(json_err)),
        "storage_error"
    );
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::QuotaAccounting("overflow".into())),
        "storage_error"
    );
    assert_eq!(
        classify_existing_ledger_open_error(&LedgerError::Witness(
            handfest_ledger::WitnessError::Backend("offline".into())
        )),
        "witness_error"
    );
}
