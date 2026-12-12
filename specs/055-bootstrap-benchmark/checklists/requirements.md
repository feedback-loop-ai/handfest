# Requirements checklist · Verify a first run against a time budget

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Complete the first approval loop

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] The integration run passes all six steps with a 59 second ceiling.

- [`bootstrap-bench.sh`](../../../scripts/test-packaging.sh#L1855)
- [`HANDFEST_BENCH_BUDGET_SECS=59`](../../../scripts/test-packaging.sh#L1955)

## US2 · Reject an invalid public profile

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] All nine malformed profiles are rejected without echoing their test values.

- [`LEAK_MODE`](../../../scripts/test-packaging.sh#L1875)
- [`profile.json`](../../../scripts/test-packaging.sh#L1878)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
