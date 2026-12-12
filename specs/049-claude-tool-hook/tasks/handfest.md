# Handfest tasks · Check non-MCP tool calls before execution

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Honor a recorded permit

- [X] T001 [US1] Honor a recorded permit in [`plugins/claude-code/hooks/pre-tool-use.sh`](../../../plugins/claude-code/hooks/pre-tool-use.sh) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`plugins/tests/test-hooks.sh`](../../../plugins/tests/test-hooks.sh) with `SPOOF_PAYLOAD`.

## US2 · Refuse incomplete setup

- [X] T003 [US2] Refuse incomplete setup in [`plugins/claude-code/hooks/pre-tool-use.sh`](../../../plugins/claude-code/hooks/pre-tool-use.sh) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`plugins/tests/test-hooks.sh`](../../../plugins/tests/test-hooks.sh) with `missing_ledger`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
