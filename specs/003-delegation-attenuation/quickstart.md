# Quickstart · Limits on delegated authority

## Setup

Use parent and child fixtures in `lattice_tests.rs`. Recompute the parent digest before changing the child reference in a fixture.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-core --test lattice_tests lattice_valid_narrowing_all_five_laws
```

## Expected results

- A valid narrowing across all five delegation laws returns success.
- Every widening fixture fails even when the remaining restrictions are valid.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-core/src/lattice/mod.rs`](../../crates/handfest-core/src/lattice/mod.rs) | Implementation | `344df89` |
| [`crates/handfest-core/src/lattice/domain.rs`](../../crates/handfest-core/src/lattice/domain.rs) | Implementation | `344df89` |
| [`crates/handfest-core/tests/lattice_tests.rs`](../../crates/handfest-core/tests/lattice_tests.rs) | Verification | `f63caea` |
