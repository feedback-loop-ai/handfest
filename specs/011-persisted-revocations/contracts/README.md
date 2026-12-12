# Contract · Durable revocation records and enforcement

## Inputs, outputs and failures

`record_revocation` accepts a verified statement and signature hex, returning its ID or `LedgerError`. Exact duplicates are idempotent. Conflicting stored envelopes for one ID fail. `load_revocations` returns the validated snapshot.

## Implementation entry points

[`record_revocation_tx`](../../../crates/handfest-ledger/src/revocations.rs#L136) · [`verify_and_load_revocations`](../../../crates/handfest-ledger/src/revocations.rs#L259)

## Compatibility

The revocation table adds an independent history to the required schema. Existing schema checks require this table even when it has zero rows.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
