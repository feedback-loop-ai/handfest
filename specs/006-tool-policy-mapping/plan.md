# Implementation plan · Mapping tool calls to requests and typed facts

**Handfest** · Rust 2021 · `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`ToolPolicyMap::from_json_str` decodes the rules with `ExactJson` and rejects duplicate keys. `compile` validates and caches static facts. `map_policy_call` resolves the resource and derives argument facts before applying operator facts with precedence over collisions.

## Project structure

- [`crates/handfest-core/src/policy.rs`](../../crates/handfest-core/src/policy.rs)
- [`crates/handfest-core/src/policy_decode.rs`](../../crates/handfest-core/src/policy_decode.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [002 · Exact JSON values for policy facts](../002-exact-json/spec.md)
- [031 · Evaluate a direct action or mapped tool call](../031-request-check/spec.md)
- [044 · Authorize MCP tool calls and record refusals](../044-mcp-invocation/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Turn each configured tool invocation into a concrete operation with predictable resource and fact values. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`631936b` · feat(plugins,ledger,cli,core): harness integrations, atomic open_existing, and pure no_std core::policy

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
