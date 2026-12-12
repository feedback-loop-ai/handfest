# Requirements checklist · Install the review skills and local templates

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Prepare a private configuration area

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] All three skill copies match their sources and both private directories have mode 0700.

- [`INSTALL_HF_HOME`](../../../plugins/tests/test-hooks.sh#L1789)

## US2 · Keep local policy on upgrade

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The active policy is byte-identical across reinstall and the service command retains the intended path.

- [`INSTALL_DOLLAR_HOME`](../../../plugins/tests/test-hooks.sh#L1838)
- [`policy-map.json`](../../../plugins/tests/test-hooks.sh#L290)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
