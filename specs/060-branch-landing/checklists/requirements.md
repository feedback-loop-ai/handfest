# Requirements checklist · Classify an existing branch for landing

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Policy rules and configuration markers below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Recognize documentation-only work

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The docs result enters review without an initial implementation or build.

- [`CLASSIFY-DOCS`](../../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json#L9)

## US2 · Verify uncertain changes

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A checkout without the class file follows the code transition to verify.

- [`CLASSIFY-CODE`](../../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/policy.json#L16)
- [`delivery-classes.json`](../../../.brokkr/recipes/landing-story-astrachief-advcarbon-v2h-keep/scripts/classify-seat.sh#L4)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
