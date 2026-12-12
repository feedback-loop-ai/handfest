# Implementation plan · Atomic SQLite receipts and quota charges

**Handfest** · Rust 2021 · `handfest-ledger` · [Repository pin](repos.yaml)

## Technical approach

`SqliteLedger::evaluate_and_record_atomic` opens an exclusive transaction, verifies the schema and loads the latest hash, quota usage and revocations. It calls the core gate, inserts the receipt and applies `compute_quota_updates` on permission. Commit follows the optional checkpoint hooks.

## Project structure

- [`crates/handfest-ledger/src/sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs)
- [`crates/handfest-ledger/src/lib.rs`](../../crates/handfest-ledger/src/lib.rs)
- [`crates/handfest-ledger/src/quotas.rs`](../../crates/handfest-ledger/src/quotas.rs)
- [`crates/handfest-ledger/Cargo.toml`](../../crates/handfest-ledger/Cargo.toml)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [005 · Call and amount limits across a chain](../005-quota-evaluation/spec.md)
- [008 · Reproducible hashes for decision receipts](../008-decision-receipts/spec.md)
- [010 · SQLite ledger creation, access modes and schema checks](../010-ledger-opening/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Keep each recorded decision and its budget impact consistent when several callers share a ledger. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`60f105e` · refactor(ledger,core): ReceiptLedger trait seam, rollback-journal SQLite, and record_denial

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
