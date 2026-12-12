# Implementation plan · Check non-MCP tool calls before execution

**Handfest** · Shell hook and Claude Code settings · [Repository pin](repos.yaml)

## Technical approach

The Bash wrapper starts isolated Python, decodes the event strictly and calls `handfest check --policy-map`. It validates the returned verdict and receipt before returning success. The sample matcher scopes the hook to Bash, Write and Edit.

## Project structure

- [`plugins/claude-code/hooks/pre-tool-use.sh`](../../plugins/claude-code/hooks/pre-tool-use.sh)
- [`plugins/claude-code/settings.example.json`](../../plugins/claude-code/settings.example.json)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [031 · Evaluate a direct action or mapped tool call](../031-request-check/spec.md)
- [047 · Install the review skills and local templates](../047-install-harness-skills/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Apply a signed policy to selected local Claude Code tools and return a machine-readable refusal when the decision cannot be confirmed. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`631936b` · feat(plugins,ledger,cli,core): harness integrations, atomic open_existing, and pure no_std core::policy

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
