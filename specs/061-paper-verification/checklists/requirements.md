# Requirements checklist · Review manuscript evidence through publication gates

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Policy rules and configuration markers below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Check one selected manuscript

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The default paths refer to Paper 2 and a successful reproduction check admits the revision to review.

- [`PAPER_TEX`](../../../.brokkr/recipes/arxiv-paper-verify/paper-target.env#L2)
- [`VERIFY-REPRO-PASS`](../../../.brokkr/recipes/arxiv-paper-verify/policy.json#L170)

## US2 · Require a clean panel result

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] Only a clean review can enter ship from the panel.

- [`REVIEW-INTEGRITY-HOLD`](../../../.brokkr/recipes/arxiv-paper-verify/policy.json#L177)
- [`REVIEW-RESIDUAL-EXHAUSTED`](../../../.brokkr/recipes/arxiv-paper-verify/policy.json#L185)
- [`REVIEW-CLEAN`](../../../.brokkr/recipes/arxiv-paper-verify/policy.json#L201)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
