# Quickstart · Check non-MCP tool calls before execution

## Setup

The test suite needs Bash, Python 3.11 or later and the Rust toolchain. It supplies throwaway fixtures and emulates checker failures.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash plugins/tests/test-hooks.sh
```

## Expected results

- A permitted fixture exits 0 and an empty successful checker response exits 2.
- A deleted ledger remains absent after the blocked request and the hook exits 2.

The selected local command passed. The hook suite reported 34 checks.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`plugins/claude-code/hooks/pre-tool-use.sh`](../../plugins/claude-code/hooks/pre-tool-use.sh) | Implementation | `631936b` |
| [`plugins/claude-code/settings.example.json`](../../plugins/claude-code/settings.example.json) | Configuration | `631936b` |
| [`plugins/tests/test-hooks.sh`](../../plugins/tests/test-hooks.sh) | Verification | `38cb248` |
