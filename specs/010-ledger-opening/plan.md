# Implementation plan · SQLite ledger creation, access modes and schema checks

**Handfest** · Rust 2021 · `handfest-ledger` · [Repository pin](repos.yaml)

## Technical approach

`SqliteLedger::open` allows creation and `open_existing` omits SQLite's create flag. Writable initialization checks the journal mode and canonical schema. `open_read_only` resolves the path, examines the header and sidecars under the handle registry and opens a query-only connection.

## Project structure

- [`crates/handfest-ledger/src/sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs)
- [`crates/handfest-ledger/src/preflight.rs`](../../crates/handfest-ledger/src/preflight.rs)
- [`crates/handfest-ledger/src/preflight_open.rs`](../../crates/handfest-ledger/src/preflight_open.rs)
- [`crates/handfest-ledger/src/schema.rs`](../../crates/handfest-ledger/src/schema.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [009 · Atomic SQLite receipts and quota charges](../009-atomic-decision-storage/spec.md)
- [012 · Verified ledger replay and actor track records](../012-ledger-audit/spec.md)
- [031 · Evaluate a direct action or mapped tool call](../031-request-check/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Let operators distinguish provisioning, use of an initialized ledger and inspection of an existing database. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`631936b` · feat(plugins,ledger,cli,core): harness integrations, atomic open_existing, and pure no_std core::policy

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
