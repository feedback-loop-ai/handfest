# Requirements checklist · Install a verified release archive

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Choose an installation source

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A successful fixture installs five executable files with mode 0755.

- [`--tarball`](../../../scripts/test-packaging.sh#L1965)
- [`--sums`](../../../scripts/test-packaging.sh#L727)

## US2 · Recover a partial update

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The rename failure fixture restores the original contents of previously replaced binaries.

- [`rollback`](../../../scripts/test-packaging.sh#L986)
- [`symlinked`](../../../scripts/test-packaging.sh#L998)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
