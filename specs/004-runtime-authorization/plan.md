# Implementation plan · Authorization of a concrete action

**Handfest** · Rust 2021 · `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`authorize_with_revocations` derives the ordered mandate IDs and calls `evaluate_chain`. Runtime checks require a nonempty chain beginning at a root without a parent. Revocations precede request shape checks, then `evaluate_mandate` checks each hop including its quotas.

## Project structure

- [`crates/handfest-core/src/gate.rs`](../../crates/handfest-core/src/gate.rs)
- [`crates/handfest-core/src/gate_errors.rs`](../../crates/handfest-core/src/gate_errors.rs)
- [`crates/handfest-core/src/gate_format.rs`](../../crates/handfest-core/src/gate_format.rs)
- [`crates/handfest-core/src/lib.rs`](../../crates/handfest-core/src/lib.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [003 · Limits on delegated authority](../003-delegation-attenuation/spec.md)
- [005 · Call and amount limits across a chain](../005-quota-evaluation/spec.md)
- [007 · Authority and timing for mandate and key revocation](../007-revocation-authority/spec.md)
- [008 · Reproducible hashes for decision receipts](../008-decision-receipts/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give the enforcement point a reproducible decision for one actor attempting one operation through a delegation chain. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`e473738` · feat(core): Slice 1 — handfest-core

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
