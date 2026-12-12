# Quickstart · Load operator credentials after authorization

## Setup

Use the PEP temporary file and environment fixtures. Unix tests create their own files with controlled modes.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-pep --test pep_tests credential_source_
```

## Expected results

- A valid fixture value reaches its destination unchanged after the single file line ending is removed.
- No child launches in the denial or failed credential fixtures.

The selected local command passed (4 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-pep/src/secret.rs`](../../crates/handfest-pep/src/secret.rs) | Implementation and checks | `38cb248` |
| [`crates/handfest-exec/src/executor.rs`](../../crates/handfest-exec/src/executor.rs) | Implementation | `4400ae3` |
| [`crates/handfest-http/src/proxy.rs`](../../crates/handfest-http/src/proxy.rs) | Implementation | `4400ae3` |
| [`crates/handfest-pep/tests/pep_tests.rs`](../../crates/handfest-pep/tests/pep_tests.rs) | Verification | `38cb248` |
| [`crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs`](../../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs) | Verification | `4400ae3` |
