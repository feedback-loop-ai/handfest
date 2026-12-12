# Requirements checklist · Prepare signed Linux package indexes

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Build consumable indexes

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Fixtures verify the APT release signature and the signed RPM metadata whenever the respective tools are available.

- [`InRelease`](../../../scripts/test-repo-builders.sh#L258)
- [`repomd.xml.asc`](../../../scripts/test-repo-builders.sh#L1293)

## US2 · Keep publication paths separate

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The overlap and failed-export fixtures preserve existing files byte for byte.

- [`--keyring-out`](../../../scripts/test-repo-builders.sh#L239)
- [`overlap`](../../../scripts/test-repo-builders.sh#L45)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
