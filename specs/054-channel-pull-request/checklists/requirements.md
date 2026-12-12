# Requirements checklist · Prepare a reviewable downstream channel update

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Target the selected channel

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Fixture comparisons show only the expected destination changed in the proposal.

- [`run_open_pr`](../../../scripts/test-packaging.sh#L1621)
- [`pathspec`](../../../scripts/test-packaging.sh#L1705)

## US2 · Retry after interruption

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The fixture covers same-branch retries and leaves the unrelated fork request unchanged.

- [`fork`](../../../scripts/test-packaging.sh#L1720)
- [`closed`](../../../scripts/test-packaging.sh#L706)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
