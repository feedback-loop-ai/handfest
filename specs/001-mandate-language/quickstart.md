# Quickstart · Canonical mandate text and identifiers

## Setup

Use the inline mandate fixtures in `core_tests.rs` with LF line endings. The core library needs no signer or clock.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-core --test core_tests canonical_round_trip_and_idempotence
```

## Expected results

- Parsing and rendering a canonical mandate a second time preserves every byte.
- Every fixture with a missing final line feed fails parsing.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-core/src/cnl.rs`](../../crates/handfest-core/src/cnl.rs) | Implementation | `ea58445` |
| [`crates/handfest-core/src/ast/mod.rs`](../../crates/handfest-core/src/ast/mod.rs) | Implementation | `a34c665` |
| [`crates/handfest-core/src/ast/mandate.rs`](../../crates/handfest-core/src/ast/mandate.rs) | Implementation | `344df89` |
| [`crates/handfest-core/src/ast/time.rs`](../../crates/handfest-core/src/ast/time.rs) | Implementation | `344df89` |
| [`crates/handfest-core/src/lib.rs`](../../crates/handfest-core/src/lib.rs) | Implementation | `a34c665` |
| [`crates/handfest-core/Cargo.toml`](../../crates/handfest-core/Cargo.toml) | Configuration | `631936b` |
| [`specs/grammar.ebnf`](../../specs/grammar.ebnf) | Implementation | `ea58445` |
| [`specs/architecture.md`](../../specs/architecture.md) | Reference | `ea58445` |
| [`crates/handfest-core/tests/core_tests.rs`](../../crates/handfest-core/tests/core_tests.rs) | Verification | `e473738` |
