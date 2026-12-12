# Implementation plan · Limits on delegated authority

**Handfest** · Rust 2021 · `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`subsumes` checks two adjacent mandates, then compares their actions, resources, predicate domains and limits. `FieldDomain` accumulates constraints per field and handles discrete bounds when proving inclusion in a finite set.

## Project structure

- [`crates/handfest-core/src/lattice/mod.rs`](../../crates/handfest-core/src/lattice/mod.rs)
- [`crates/handfest-core/src/lattice/domain.rs`](../../crates/handfest-core/src/lattice/domain.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [001 · Canonical mandate text and identifiers](../001-mandate-language/spec.md)
- [004 · Authorization of a concrete action](../004-runtime-authorization/spec.md)
- [030 · Verify an ordered delegation from the CLI](../030-verify-chain/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Let a principal delegate a narrower set of operations while preserving each restriction inherited from the parent grant. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`f63caea` · fix(core): close remaining PR #1 timestamp, discrete IN, and cloning residuals

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
