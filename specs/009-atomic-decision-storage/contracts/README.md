# Contract · Atomic SQLite receipts and quota charges

## Inputs, outputs and failures

`ReceiptLedger::evaluate_and_record` accepts the chain, request, facts and UTC time. It returns `Result<(Verdict, DecisionReceipt), LedgerError>`. A denial is a recorded verdict. Storage and accounting errors abort the transaction.

## Implementation entry points

[`evaluate_and_record_atomic`](../../../crates/handfest-ledger/src/sqlite.rs#L225) · [`compute_quota_updates`](../../../crates/handfest-ledger/src/quotas.rs#L63)

## Compatibility

The `ReceiptLedger` interface preserves the evaluation path and adds `record_denial` for attempts that fail before the gate. The SQLite implementation also supports transactional hooks.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
