# Requirements checklist · Frame and deliver a task through the starter bundle

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Policy rules and configuration markers below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Capture the intended change

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The charter names one run-local file per slug and the intake rule enters implementation.

- [`INTAKE-OK`](../../../.brokkr/policy.json#L9)
- [`non-goals`](../../../.brokkr/agents/charters/intake.md#L5)

## US2 · Require a reviewed change

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Both terminal rules lead to stop and only review can admit work to shipping.

- [`VERIFY-FAIL`](../../../.brokkr/policy.json#L20)
- [`REVIEW-SECURITY-HOLD`](../../../.brokkr/policy.json#L24)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
