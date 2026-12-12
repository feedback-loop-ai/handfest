# Quickstart · Shared authorization for a verified mandate chain

## Setup

Use the PEP tests with a generated mandate, a local test ledger and a fixed timestamp inside the validity window.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-pep --test pep_tests gate_engine_
```

## Expected results

- Two consecutive evaluations consume exactly one use and produce two receipts.
- A mismatched actor receives zero permits even when writing the denial fails.

The selected local command passed (9 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-pep/src/engine.rs`](../../crates/handfest-pep/src/engine.rs) | Implementation | `38cb248` |
| [`crates/handfest-pep/src/chain.rs`](../../crates/handfest-pep/src/chain.rs) | Implementation | `38cb248` |
| [`crates/handfest-pep/src/clock.rs`](../../crates/handfest-pep/src/clock.rs) | Implementation and checks | `4400ae3` |
| [`crates/handfest-pep/src/error.rs`](../../crates/handfest-pep/src/error.rs) | Implementation | `4400ae3` |
| [`crates/handfest-pep/src/lib.rs`](../../crates/handfest-pep/src/lib.rs) | Implementation | `38cb248` |
| [`crates/handfest-pep/Cargo.toml`](../../crates/handfest-pep/Cargo.toml) | Configuration | `4400ae3` |
| [`ARCHITECTURE.md`](../../ARCHITECTURE.md) | Reference | `bf60f45` |
| [`crates/handfest-pep/tests/pep_tests.rs`](../../crates/handfest-pep/tests/pep_tests.rs) | Verification | `38cb248` |
