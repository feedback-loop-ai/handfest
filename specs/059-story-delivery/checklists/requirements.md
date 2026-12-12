# Requirements checklist · Deliver a prepared story with independent reviews

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Policy rules and configuration markers below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Select an implementation team

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The composed recipe supplies one Sol implementer and the parent’s three review roles.

- [`story-implementer-sol`](../../../.brokkr/recipes/story-codex-heavy/bundle.json#L12)
- [`story-astrachief-neon-advcarbon-v2h-keep`](../../../.brokkr/recipes/story-codex-heavy/bundle.json#L4)

## US2 · Bound remediation

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] All three exceptional transitions resolve to their declared destinations.

- [`VERIFY-FAIL-EXHAUSTED`](../../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json#L65)
- [`REVIEW-SECURITY-HOLD`](../../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json#L91)
- [`SHIP-DRIFT`](../../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json#L175)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
