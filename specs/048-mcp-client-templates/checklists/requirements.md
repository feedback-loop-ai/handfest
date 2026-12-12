# Requirements checklist · Route harness tool calls through Handfest

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Literal markers in local fixture checks below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Use a consistent upstream

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] All four checked-in client examples decode and meet the launch assertions.

- [`assert_mcp_args_safe`](../../../plugins/tests/test-hooks.sh#L594)

## US2 · Keep policy inputs distinct

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] The merge mapping accepts the named request fields and defines no fixed live CI verdict.

- [`pullNumber`](../../../plugins/tests/test-hooks.sh#L219)
- [`resource.ci_status`](../../../plugins/tests/test-hooks.sh#L459)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
