# Implementation plan · Route harness tool calls through Handfest

**Handfest** · JSON and TOML client templates · [Repository pin](repos.yaml)

## Technical approach

The JSON client files use MCP server entries. Codex uses a TOML server table. The server command is `handfest-mcp`, its arguments precede `--` and the remaining vector launches the upstream. The example policy describes a repository merge.

## Project structure

- [`plugins/agy/mcp.example.json`](../../plugins/agy/mcp.example.json)
- [`plugins/claude-code/mcp.example.json`](../../plugins/claude-code/mcp.example.json)
- [`plugins/codex/config.example.toml`](../../plugins/codex/config.example.toml)
- [`plugins/dsh/mcp.example.json`](../../plugins/dsh/mcp.example.json)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [042 · Frame and correlate MCP requests over stdio](../042-mcp-session/spec.md)
- [045 · Refresh MCP mandate files during a session](../045-mcp-chain-reload/spec.md)
- [047 · Install the review skills and local templates](../047-install-harness-skills/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Let operators route the same delegated tool through four clients while keeping policy and signing authority under operator control. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`631936b` · feat(plugins,ledger,cli,core): harness integrations, atomic open_existing, and pure no_std core::policy

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
