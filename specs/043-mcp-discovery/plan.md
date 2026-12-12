# Implementation plan · Filter MCP tool discovery by the active chain

**Handfest** · Rust 2021 · `handfest-mcp` · [Repository pin](repos.yaml)

## Technical approach

`relay_filtered_tools_list` passes through valid upstream errors and validates successful results. It refreshes the chain and samples time at response handling before checking `is_chain_active`. `is_tool_permitted` evaluates each candidate against every mandate with `evaluate_predicate_if_known`.

## Project structure

- [`crates/handfest-mcp/src/proxy.rs`](../../crates/handfest-mcp/src/proxy.rs)
- [`crates/handfest-mcp/src/session.rs`](../../crates/handfest-mcp/src/session.rs)
- [`crates/handfest-mcp/src/mapping.rs`](../../crates/handfest-mcp/src/mapping.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [006 · Mapping tool calls to requests and typed facts](../006-tool-policy-mapping/spec.md)
- [042 · Frame and correlate MCP requests over stdio](../042-mcp-session/spec.md)
- [045 · Refresh MCP mandate files during a session](../045-mcp-chain-reload/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Show clients the mapped upstream tools compatible with the current chain and known facts. |
| 6 · Size | FAIL · See complexity tracking below. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## Complexity tracking

- [`crates/handfest-mcp/tests/mcp_tests.rs`](../../crates/handfest-mcp/tests/mcp_tests.rs) has 2,011 lines against the 2,000 line guideline.

The exception predates this reconstruction. Its size increases the review surface for changes to this behavior.

## History

`344df89` · feat(mcp): add fail-closed handfest-mcp stdio proxy and shared core/anchors/cli codecs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
