# Quickstart · Evaluate a direct action or mapped tool call

## Setup

Both fact and tool input default to an empty object. Use `--tool-input -` to read JSON from standard input. The tests use temporary ledgers.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-cli --test cli_tests
```

## Expected results

- Equivalent decimal spellings yield the same fact value.
- A rejected request cannot restore previously consumed quota by creating a fresh ledger.

The selected local command passed (15 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/src/facts.rs`](../../crates/handfest-cli/src/facts.rs) | Implementation and checks | `344df89` |
| [`crates/handfest-cli/src/policy_check.rs`](../../crates/handfest-cli/src/policy_check.rs) | Implementation and checks | `631936b` |
| [`crates/handfest-cli/src/witness.rs`](../../crates/handfest-cli/src/witness.rs) | Implementation | `a34c665` |
| [`docs/reference/cli.md`](../../docs/reference/cli.md) | Reference | `bf60f45` |
| [`crates/handfest-cli/tests/cli_tests.rs`](../../crates/handfest-cli/tests/cli_tests.rs) | Verification | `a3698af` |
| [`crates/handfest-cli/src/main_tests.rs`](../../crates/handfest-cli/src/main_tests.rs) | Verification | `bf60f45` |
