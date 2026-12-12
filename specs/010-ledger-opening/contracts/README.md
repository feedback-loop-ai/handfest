# Contract · SQLite ledger creation, access modes and schema checks

## Inputs, outputs and failures

Each path-based constructor returns `Result<SqliteLedger, LedgerError>` with storage or integrity failures. `open_in_memory` provides a separate ephemeral constructor.

## Implementation entry points

[`open_existing`](../../../crates/handfest-ledger/src/sqlite.rs#L79) · [`open_read_only`](../../../crates/handfest-ledger/src/sqlite.rs#L96) · [`open_in_memory`](../../../crates/handfest-ledger/src/sqlite.rs#L131)

## Compatibility

The dedicated existing-only path complements the creation path. A writable open can transition a WAL database to DELETE mode. The strict reader requires rollback-journal format.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
