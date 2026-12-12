# Design record · SQLite ledger creation, access modes and schema checks

## Observed decision

`SqliteLedger::open` allows creation and `open_existing` omits SQLite's create flag. Writable initialization checks the journal mode and canonical schema. `open_read_only` resolves the path, examines the header and sidecars under the handle registry and opens a query-only connection.

## Inferred rationale

An explicit access mode makes provisioning deliberate. Guarding probe descriptors adds bookkeeping to preserve POSIX lock semantics.

## Alternative and tradeoff

Using a create-capable connection for every startup could silently initialize the wrong path.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
