# Quickstart · Map command flags to actions and facts

## Setup

Use the `gh-pr-merge` policy fixture and place user arguments after the CLI separator `--`.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-exec --test policy_and_argv_tests argv_parsing_
```

## Expected results

- Each valued argument occupies one normalized token and each colliding fact retains its policy value.
- Every malformed policy or argument fixture fails before a command can be dispatched.

The selected local command passed (4 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-exec/src/argv.rs`](../../crates/handfest-exec/src/argv.rs) | Implementation | `4400ae3` |
| [`crates/handfest-exec/src/policy.rs`](../../crates/handfest-exec/src/policy.rs) | Implementation | `4400ae3` |
| [`crates/handfest-exec/src/policy_decode.rs`](../../crates/handfest-exec/src/policy_decode.rs) | Implementation | `4400ae3` |
| [`crates/handfest-exec/src/lib.rs`](../../crates/handfest-exec/src/lib.rs) | Implementation | `4400ae3` |
| [`crates/handfest-exec/Cargo.toml`](../../crates/handfest-exec/Cargo.toml) | Configuration | `4400ae3` |
| [`crates/handfest-exec/tests/policy_and_argv_tests.rs`](../../crates/handfest-exec/tests/policy_and_argv_tests.rs) | Verification | `4400ae3` |
