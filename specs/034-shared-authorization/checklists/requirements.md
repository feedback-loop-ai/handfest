# Requirements checklist · Shared authorization for a verified mandate chain

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Enforce a shared allowance

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Two consecutive evaluations consume exactly one use and produce two receipts.

- [`gate_engine_authorizes_enforces_quotas_and_records_pre_gate_denial`](../../../crates/handfest-pep/tests/pep_tests.rs#L53)
- [`fixed_and_system_clocks_return_timestamps`](../../../crates/handfest-pep/src/clock.rs#L150)

## US2 · Attribute refused requests

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A mismatched actor receives zero permits even when writing the denial fails.

- [`gate_engine_authorize_at_rejects_mismatched_request_actor_key_on_valid_chain_without_consuming_quota`](../../../crates/handfest-pep/tests/pep_tests.rs#L822)
- [`gate_engine_enforces_revocations_and_precedence`](../../../crates/handfest-pep/tests/pep_tests.rs#L99)
- [`authorize_at_mismatched_actor_propagates_ledger_integrity_error`](../../../crates/handfest-pep/tests/pep_tests.rs#L896)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
