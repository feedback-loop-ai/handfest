# Quickstart · OpenTimestamps checkpoint adapter

## Setup

Enable `witness-ots`. The default program is `ots` and `with_program` overrides it. The fixture injects a local runner so no live calendar is required.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-ledger --features witness-ots --test ots_witness_tests ots_witness_stamps_only_32_byte_digest_verifies_and_cleans_up_temp_files
```

## Expected results

- The fixture observes exactly 32 digest bytes and no remaining temporary directory.
- Every malformed proof and command failure fixture returns an error.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-ledger/src/ots.rs`](../../crates/handfest-ledger/src/ots.rs) | Implementation and checks | `a34c665` |
| [`crates/handfest-ledger/src/witness.rs`](../../crates/handfest-ledger/src/witness.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/preflight_open.rs`](../../crates/handfest-ledger/src/preflight_open.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/Cargo.toml`](../../crates/handfest-ledger/Cargo.toml) | Configuration | `a34c665` |
| [`crates/handfest-core/src/base64.rs`](../../crates/handfest-core/src/base64.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/tests/ots_witness_tests.rs`](../../crates/handfest-ledger/tests/ots_witness_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-ledger/tests/witness_tests.rs`](../../crates/handfest-ledger/tests/witness_tests.rs) | Verification | `a34c665` |
