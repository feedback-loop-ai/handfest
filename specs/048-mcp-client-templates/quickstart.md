# Quickstart · Route harness tool calls through Handfest

## Setup

The hook suite parses all client templates with standard-library JSON and TOML readers. No live GitHub session is required.

Run from the root of the [recorded revision](repos.yaml).

```bash
bash plugins/tests/test-hooks.sh
```

## Expected results

- All four checked-in client examples decode and meet the launch assertions.
- The merge mapping accepts the named request fields and defines no fixed live CI verdict.

The selected local command passed. The hook suite reported 34 checks.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`plugins/agy/mcp.example.json`](../../plugins/agy/mcp.example.json) | Configuration | `631936b` |
| [`plugins/claude-code/mcp.example.json`](../../plugins/claude-code/mcp.example.json) | Configuration | `631936b` |
| [`plugins/codex/config.example.toml`](../../plugins/codex/config.example.toml) | Configuration | `631936b` |
| [`plugins/dsh/mcp.example.json`](../../plugins/dsh/mcp.example.json) | Configuration | `631936b` |
| [`plugins/codex/README.md`](../../plugins/codex/README.md) | Reference | `fe3438c` |
| [`plugins/dsh/README.md`](../../plugins/dsh/README.md) | Reference | `fe3438c` |
| [`plugins/policy-map.example.json`](../../plugins/policy-map.example.json) | Configuration | `631936b` |
| [`docs/guides/README.md`](../../docs/guides/README.md) | Reference | `e87afed` |
| [`docs/guides/quickstart.md`](../../docs/guides/quickstart.md) | Reference | `bf60f45` |
| [`plugins/tests/test-hooks.sh`](../../plugins/tests/test-hooks.sh) | Verification | `38cb248` |
