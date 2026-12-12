# Contract · Authorize MCP tool calls and record refusals

## Inputs, outputs and failures

A denied JSON-RPC 2.0 `tools/call` returns `-32001` with `error.data.reason` and `error.data.receipt_hash`. A ledger failure reports `-32603` and propagates `ProxyError::Ledger`.

## Implementation entry points

[`handle_tools_call`](../../../crates/handfest-mcp/src/proxy.rs#L193)

## Compatibility

The original proxy gained shared core mapping and PEP evaluation while retaining the MCP mapping exports and wire error shape.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
