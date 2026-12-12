# Contract · Frame and correlate MCP requests over stdio

## Inputs, outputs and failures

`McpProxy::run` accepts client and upstream readers and writers for JSON-RPC 2.0. Parse errors use `-32700`, invalid requests `-32600` and disallowed request methods `-32001`. A `tools/call` notification is dropped.

## Implementation entry points

[`read_bounded_line`](../../../crates/handfest-mcp/src/framing.rs#L474) · [`run`](../../../crates/handfest-mcp/src/session.rs#L156)

## Compatibility

The stdio proxy established strict envelope and identifier rules. Preserve original integer spellings and the explicit method allowlist for existing clients.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
