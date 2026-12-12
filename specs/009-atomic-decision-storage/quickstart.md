# Quickstart · Atomic SQLite receipts and quota charges

## Setup

Use two connections to one temporary on-disk database for the contention fixture. The file-backed ledger uses rollback journaling.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-ledger --test ledger_tests concurrent_connections_enforce_delete_journal_and_atomic_quota_without_race
```

## Expected results

- Concurrent writers respect the shared cap and the persisted parent and child balances agree with their declared limits.
- The refusal adds one decision to the actor's history and consumes zero quota.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-ledger/src/sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/lib.rs`](../../crates/handfest-ledger/src/lib.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/quotas.rs`](../../crates/handfest-ledger/src/quotas.rs) | Implementation and checks | `60f105e` |
| [`crates/handfest-ledger/Cargo.toml`](../../crates/handfest-ledger/Cargo.toml) | Configuration | `a34c665` |
| [`crates/handfest-ledger/tests/ledger_tests.rs`](../../crates/handfest-ledger/tests/ledger_tests.rs) | Verification | `631936b` |
| [`crates/handfest-ledger/tests/hardening_and_denial_tests.rs`](../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs) | Verification | `631936b` |
