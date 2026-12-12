# Implementation plan · Call and amount limits across a chain

**Handfest** · Rust 2021 · `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`evaluate_quota` reads usage by mandate ID for each declared limit. It uses checked increment for calls and checked decimal addition for amounts from verified facts. A failing check includes hop context in the denial.

## Project structure

- [`crates/handfest-core/src/gate.rs`](../../crates/handfest-core/src/gate.rs)
- [`crates/handfest-core/src/ast/decimal.rs`](../../crates/handfest-core/src/ast/decimal.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [004 · Authorization of a concrete action](../004-runtime-authorization/spec.md)
- [009 · Atomic SQLite receipts and quota charges](../009-atomic-decision-storage/spec.md)
- [012 · Verified ledger replay and actor track records](../012-ledger-audit/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Ensure descendants share every inherited budget and allow the last operation that fits exactly. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`e473738` · feat(core): Slice 1 — handfest-core

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
