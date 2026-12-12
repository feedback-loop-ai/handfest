# Quickstart · Issue and record a signed withdrawal from the CLI

## Setup

Use the local CLI fixtures to check target selection and effective time with disposable identities and a temporary ledger.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-cli --test revocation_cli_tests
```

## Expected results

- A recorded, applicable and effective withdrawal prevents a successful check of the target.
- Each protected destination in the fixture retains its original contents.

The selected local command passed (3 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-cli/src/revoke.rs`](../../crates/handfest-cli/src/revoke.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/src/witness.rs`](../../crates/handfest-cli/src/witness.rs) | Implementation | `a34c665` |
| [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/Cargo.toml`](../../crates/handfest-cli/Cargo.toml) | Configuration | `044f72c` |
| [`docs/reference/cli.md`](../../docs/reference/cli.md) | Reference | `bf60f45` |
| [`crates/handfest-cli/tests/revocation_cli_tests.rs`](../../crates/handfest-cli/tests/revocation_cli_tests.rs) | Verification | `ea58445` |
| [`crates/handfest-cli/tests/witness_cli_tests.rs`](../../crates/handfest-cli/tests/witness_cli_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-cli/tests/cli_tests.rs`](../../crates/handfest-cli/tests/cli_tests.rs) | Verification | `a3698af` |
| [`crates/handfest-cli/src/main_tests.rs`](../../crates/handfest-cli/src/main_tests.rs) | Verification | `bf60f45` |
