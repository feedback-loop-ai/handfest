# Implementation plan · Authorize MCP tool calls and record refusals

**Handfest** · Rust 2021 · `handfest-mcp` · [Repository pin](repos.yaml)

## Technical approach

`handle_tools_call` refreshes the chain, samples time and validates call parameters. `map_call_exact` produces the request and facts or a mapping error for `record_pre_gate_denial`. The proxy checks upstream liveness before `authorize_at` and dispatches only after a permit.

## Project structure

- [`crates/handfest-mcp/src/proxy.rs`](../../crates/handfest-mcp/src/proxy.rs)
- [`crates/handfest-mcp/src/mapping.rs`](../../crates/handfest-mcp/src/mapping.rs)
- [`crates/handfest-mcp/src/adapters.rs`](../../crates/handfest-mcp/src/adapters.rs)
- [`crates/handfest-mcp/src/framing.rs`](../../crates/handfest-mcp/src/framing.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [006 · Mapping tool calls to requests and typed facts](../006-tool-policy-mapping/spec.md)
- [034 · Shared authorization for a verified mandate chain](../034-shared-authorization/spec.md)
- [042 · Frame and correlate MCP requests over stdio](../042-mcp-session/spec.md)
- [045 · Refresh MCP mandate files during a session](../045-mcp-chain-reload/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Authorize an MCP tool invocation against its exact arguments and let the caller trace a refusal to a ledger receipt. |
| 6 · Size | FAIL · See complexity tracking below. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## Complexity tracking

- [`crates/handfest-mcp/tests/mcp_tests.rs`](../../crates/handfest-mcp/tests/mcp_tests.rs) has 2,011 lines against the 2,000 line guideline.

The exception predates this reconstruction. Its size increases the review surface for changes to this behavior.

## History

`344df89` · feat(mcp): add fail-closed handfest-mcp stdio proxy and shared core/anchors/cli codecs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
