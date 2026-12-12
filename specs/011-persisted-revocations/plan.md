# Implementation plan · Durable revocation records and enforcement

**Handfest** · Rust 2021 · `handfest-ledger` · [Repository pin](repos.yaml)

## Technical approach

`record_revocation_tx` checks the proof and signature text and appends a separately chained entry. `verify_and_load_revocations` reconstructs entries and the snapshot. Evaluation then extends the stored snapshot with caller entries, giving the supplied entry precedence for a repeated ID.

## Project structure

- [`crates/handfest-ledger/src/revocations.rs`](../../crates/handfest-ledger/src/revocations.rs)
- [`crates/handfest-ledger/src/sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs)
- [`crates/handfest-ledger/src/lib.rs`](../../crates/handfest-ledger/src/lib.rs)
- [`crates/handfest-ledger/src/schema.rs`](../../crates/handfest-ledger/src/schema.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [007 · Authority and timing for mandate and key revocation](../007-revocation-authority/spec.md)
- [009 · Atomic SQLite receipts and quota charges](../009-atomic-decision-storage/spec.md)
- [032 · Issue and record a signed withdrawal from the CLI](../032-revoke-cli/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Make previously recorded withdrawals apply to subsequent decisions without having to resupply every statement. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`ea58445` · feat(protocol,cli,mcp): implement HANDFEST REVOKE v1 cryptographic grant revocation

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
