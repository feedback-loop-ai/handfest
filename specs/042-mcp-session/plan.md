# Implementation plan · Frame and correlate MCP requests over stdio

**Handfest** · Rust 2021 · `handfest-mcp` · [Repository pin](repos.yaml)

## Technical approach

`read_bounded_line` accepts UTF-8 lines terminated by LF or CRLF and rejects bare CR. `McpProxy::run` uses exact JSON, classifies envelopes and admits frames into `SessionState`. It routes `initialize`, `ping`, `tools/list` and `tools/call` and tracks the expected response kind.

## Project structure

- [`crates/handfest-mcp/src/session.rs`](../../crates/handfest-mcp/src/session.rs)
- [`crates/handfest-mcp/src/framing.rs`](../../crates/handfest-mcp/src/framing.rs)
- [`crates/handfest-mcp/src/exact_json.rs`](../../crates/handfest-mcp/src/exact_json.rs)
- [`crates/handfest-mcp/src/lib.rs`](../../crates/handfest-mcp/src/lib.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [043 · Filter MCP tool discovery by the active chain](../043-mcp-discovery/spec.md)
- [044 · Authorize MCP tool calls and record refusals](../044-mcp-invocation/spec.md)
- [046 · Manage the upstream MCP process and its streams](../046-mcp-upstream/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give an MCP client a bounded JSON-RPC session in which requests, cancellations and replies retain their identities. |
| 6 · Size | FAIL · See complexity tracking below. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## Complexity tracking

- [`crates/handfest-mcp/tests/mcp_tests.rs`](../../crates/handfest-mcp/tests/mcp_tests.rs) has 2,011 lines against the 2,000 line guideline.

The exception predates this reconstruction. Its size increases the review surface for changes to this behavior.

## History

`344df89` · feat(mcp): add fail-closed handfest-mcp stdio proxy and shared core/anchors/cli codecs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
