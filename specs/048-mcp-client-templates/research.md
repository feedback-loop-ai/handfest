# Design record · Route harness tool calls through Handfest

## Observed decision

The JSON client files use MCP server entries. Codex uses a TOML server table. The server command is `handfest-mcp`, its arguments precede `--` and the remaining vector launches the upstream. The example policy describes a repository merge.

## Inferred rationale

Declarative examples keep client-specific syntax out of the authorization evaluator.

## Alternative and tradeoff

Per-client implementations of authorization would need separate parity tests for every policy rule.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
