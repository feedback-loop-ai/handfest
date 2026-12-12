# Quickstart · Verified ledger replay and actor track records

## Setup

Use the integration fixtures with concurrent connections to a temporary SQLite file. Pass an actor key to exercise the optional projection.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-ledger --test ledger_tests audit_snapshot_stays_consistent_under_concurrent_writes
```

## Expected results

- The actor's permit and denial counts sum to its decision count even during concurrent writes.
- A tampered denial prevents a track record and inconsistent quota fixtures fail verification.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-ledger/src/audit.rs`](../../crates/handfest-ledger/src/audit.rs) | Implementation and checks | `a34c665` |
| [`crates/handfest-ledger/src/codec.rs`](../../crates/handfest-ledger/src/codec.rs) | Implementation | `60f105e` |
| [`crates/handfest-ledger/src/sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/lib.rs`](../../crates/handfest-ledger/src/lib.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/tests/ledger_tests.rs`](../../crates/handfest-ledger/tests/ledger_tests.rs) | Verification | `631936b` |
| [`crates/handfest-ledger/tests/hardening_and_denial_tests.rs`](../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs) | Verification | `631936b` |
