# Quickstart · SQLite ledger creation, access modes and schema checks

## Setup

File-backed writers configure DELETE journaling, FULL synchronization and a five-second busy timeout. Use temporary database files for path and lock fixtures.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-ledger --test hardening_and_denial_tests open_existing_rejects_missing_truncated_non_sqlite_and_empty_schema
```

## Expected results

- Only the initialized ledger in the opening fixtures accepts a subsequent receipt through existing-only access.
- The read-only refusal fixtures create zero sidecars and the active lock remains effective.

The selected local command passed (1 test). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-ledger/src/sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/preflight.rs`](../../crates/handfest-ledger/src/preflight.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/preflight_open.rs`](../../crates/handfest-ledger/src/preflight_open.rs) | Implementation | `a34c665` |
| [`crates/handfest-ledger/src/schema.rs`](../../crates/handfest-ledger/src/schema.rs) | Implementation and checks | `ea58445` |
| [`crates/handfest-ledger/tests/hardening_and_denial_tests.rs`](../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs) | Verification | `631936b` |
| [`crates/handfest-ledger/tests/ledger_tests.rs`](../../crates/handfest-ledger/tests/ledger_tests.rs) | Verification | `631936b` |
| [`crates/handfest-ledger/src/lock_probe_test_util.rs`](../../crates/handfest-ledger/src/lock_probe_test_util.rs) | Verification | `631936b` |
| [`crates/handfest-ledger/src/preflight_tests.rs`](../../crates/handfest-ledger/src/preflight_tests.rs) | Verification | `a34c665` |
| [`crates/handfest-ledger/src/sqlite_tests.rs`](../../crates/handfest-ledger/src/sqlite_tests.rs) | Verification | `a34c665` |
