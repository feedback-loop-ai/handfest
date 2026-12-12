# Quickstart · Authority and timing for mandate and key revocation

## Setup

Use the three-hop fixture and explicit proof times in `revocation_tests.rs`. These tests construct verified metadata locally.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-core --test revocation_tests mandate_revocation_authority_cascade_and_effective_time
```

## Expected results

- The timing fixture allows the chain before activation and denies descendants at activation.
- An unrelated signer cannot revoke the targeted mandate or key in the chain fixtures.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-core/src/revocation.rs`](../../crates/handfest-core/src/revocation.rs) | Implementation | `ea58445` |
| [`crates/handfest-core/src/gate.rs`](../../crates/handfest-core/src/gate.rs) | Implementation | `ea58445` |
| [`specs/grammar.ebnf`](../../specs/grammar.ebnf) | Implementation | `ea58445` |
| [`crates/handfest-core/tests/revocation_tests.rs`](../../crates/handfest-core/tests/revocation_tests.rs) | Verification | `ea58445` |
