# Handfest tasks · Route harness tool calls through Handfest

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Use a consistent upstream

- [X] T001 [US1] Use a consistent upstream in [`plugins/agy/mcp.example.json`](../../../plugins/agy/mcp.example.json) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`plugins/tests/test-hooks.sh`](../../../plugins/tests/test-hooks.sh) with `assert_mcp_args_safe`.

## US2 · Keep policy inputs distinct

- [X] T003 [US2] Keep policy inputs distinct in [`plugins/agy/mcp.example.json`](../../../plugins/agy/mcp.example.json) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`plugins/tests/test-hooks.sh`](../../../plugins/tests/test-hooks.sh) with `pullNumber`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
