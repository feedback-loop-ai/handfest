# Quickstart · Audit retained history from the CLI

## Setup

Use `--features witness-ots` on Unix for the test suite’s simulated OpenTimestamps command. The fixtures include independently retained pins.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-cli --features witness-ots --test witness_cli_tests
```

## Expected results

- The successful report can be read from a read-only directory and a failed lookup creates zero ledgers.
- A jointly rolled-back pair cannot pass with the newer retained checkpoint.

The selected local command passed (14 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-cli/src/witness.rs`](../../crates/handfest-cli/src/witness.rs) | Implementation | `a34c665` |
| [`crates/handfest-cli/src/revoke.rs`](../../crates/handfest-cli/src/revoke.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/Cargo.toml`](../../crates/handfest-cli/Cargo.toml) | Configuration | `044f72c` |
| [`docs/reference/cli.md`](../../docs/reference/cli.md) | Reference | `bf60f45` |
| [`crates/handfest-cli/tests/witness_cli_tests.rs`](../../crates/handfest-cli/tests/witness_cli_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-cli/tests/cli_tests.rs`](../../crates/handfest-cli/tests/cli_tests.rs) | Verification | `a3698af` |
| [`crates/handfest-cli/src/main_tests.rs`](../../crates/handfest-cli/src/main_tests.rs) | Verification | `bf60f45` |
