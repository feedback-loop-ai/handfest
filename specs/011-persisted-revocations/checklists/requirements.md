# Requirements checklist · Durable revocation records and enforcement

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Apply stored withdrawals

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] An effective stored revocation prevents a permit even when the caller provides no copy of it.

- [`persisted_revocation_enforces_atomically_without_consuming_quota`](../../../crates/handfest-ledger/tests/revocation_tests.rs#L84)
- [`extra_revocations_merge_with_persisted_revocations`](../../../crates/handfest-ledger/tests/revocation_tests.rs#L159)

## US2 · Reject inconsistent history

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The affected fixtures reject both audit and subsequent authorization after record tampering.

- [`deleting_or_tampering_revocations_fails_audit_and_subsequent_authorization`](../../../crates/handfest-ledger/tests/revocation_tests.rs#L180)
- [`record_denial_with_revocations_enforces_precedence_and_tamper`](../../../crates/handfest-ledger/tests/revocation_tests.rs#L299)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
