# Quickstart · Verify an ordered delegation from the CLI

## Setup

Run the widened-child fixture. The command should pass the test because the CLI refuses the invalid delegation.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-cli --test cli_tests verify_rejects_widened_child_and_audit_without_actor_key_succeeds
```

## Expected results

- A valid chain of N grants returns N identifiers and verification fails at the relevant withdrawal time.
- A widened child yields zero successful chain results.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs) | Implementation | `bf60f45` |
| [`crates/handfest-cli/src/revoke.rs`](../../crates/handfest-cli/src/revoke.rs) | Implementation | `bf60f45` |
| [`docs/reference/cli.md`](../../docs/reference/cli.md) | Reference | `bf60f45` |
| [`crates/handfest-cli/tests/cli_tests.rs`](../../crates/handfest-cli/tests/cli_tests.rs) | Verification | `a3698af` |
| [`crates/handfest-cli/tests/revocation_cli_tests.rs`](../../crates/handfest-cli/tests/revocation_cli_tests.rs) | Verification | `ea58445` |
