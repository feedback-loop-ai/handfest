# Implementation plan · Verified ledger replay and actor track records

**Handfest** · Rust 2021 · `handfest-ledger` · [Repository pin](repos.yaml)

## Technical approach

`verify_and_project_in_conn` reconstructs receipts in sequence, validates hashes and collects expected usage while building a requested actor projection. Audit checks the schema, revocations and accounting rows before releasing results.

## Project structure

- [`crates/handfest-ledger/src/audit.rs`](../../crates/handfest-ledger/src/audit.rs)
- [`crates/handfest-ledger/src/codec.rs`](../../crates/handfest-ledger/src/codec.rs)
- [`crates/handfest-ledger/src/sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs)
- [`crates/handfest-ledger/src/lib.rs`](../../crates/handfest-ledger/src/lib.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [008 · Reproducible hashes for decision receipts](../008-decision-receipts/spec.md)
- [011 · Durable revocation records and enforcement](../011-persisted-revocations/spec.md)
- [013 · Checkpoint policies and verification of ledger history](../013-witness-checkpoints/spec.md)
- [033 · Audit retained history from the CLI](../033-audit-cli/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give auditors a consistent verified receipt count and an optional history for one actor. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`04f08b8` · feat(slice-2): handfest-anchors

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
