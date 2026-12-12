# Requirements checklist · Check non-MCP tool calls before execution

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Honor a recorded permit

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] A permitted fixture exits 0 and an empty successful checker response exits 2.

- [`SPOOF_PAYLOAD`](../../../plugins/tests/test-hooks.sh#L379)
- [`invalid_gate_output`](../../../plugins/tests/test-hooks.sh#L934)

## US2 · Refuse incomplete setup

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A deleted ledger remains absent after the blocked request and the hook exits 2.

- [`missing_ledger`](../../../plugins/tests/test-hooks.sh#L953)
- [`invalid_input`](../../../plugins/tests/test-hooks.sh#L242)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
