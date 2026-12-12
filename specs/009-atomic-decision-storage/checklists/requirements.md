# Requirements checklist · Atomic SQLite receipts and quota charges

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Serialize concurrent spending

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Concurrent writers respect the shared cap and the persisted parent and child balances agree with their declared limits.

- [`concurrent_connections_enforce_delete_journal_and_atomic_quota_without_race`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L436)
- [`sum_quota_atomic_accumulation_across_parent_and_children`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L189)
- [`undeclared_descendant_sum_keys_not_charged_on_unconstrained_root`](../../../crates/handfest-ledger/tests/ledger_tests.rs#L562)

## US2 · Keep denied attempts visible

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The refusal adds one decision to the actor's history and consumes zero quota.

- [`record_denial_chains_with_evaluate_and_record_preserves_quotas_and_updates_track_record`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs#L461)
- [`record_denial_preserves_existing_quota_sums_totals`](../../../crates/handfest-ledger/tests/hardening_and_denial_tests.rs#L642)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
