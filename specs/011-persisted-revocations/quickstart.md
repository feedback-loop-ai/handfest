# Quickstart · Durable revocation records and enforcement

## Setup

Use the ledger revocation integration fixtures with inline proof metadata, signature hex and a temporary database.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-ledger --test revocation_tests persisted_revocation_enforces_atomically_without_consuming_quota
```

## Expected results

- An effective stored revocation prevents a permit even when the caller provides no copy of it.
- The affected fixtures reject both audit and subsequent authorization after record tampering.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-ledger/src/revocations.rs`](../../crates/handfest-ledger/src/revocations.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/lib.rs`](../../crates/handfest-ledger/src/lib.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/schema.rs`](../../crates/handfest-ledger/src/schema.rs) | Implementation | `ea58445` |
| [`crates/handfest-ledger/tests/revocation_tests.rs`](../../crates/handfest-ledger/tests/revocation_tests.rs) | Verification | `4400ae3` |
