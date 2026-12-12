# Contract · Refresh MCP mandate files during a session

## Inputs, outputs and failures

`McpProxy::from_chain_files` validates startup files. A live refresh failure returns `-32001` on a new list or call request. A call adds the denial receipt hash with empty `chain_ids` in the ledger.

## Implementation entry points

[`load_initial`](../../../crates/handfest-mcp/src/reloader.rs#L344) · [`reload_if_changed`](../../../crates/handfest-mcp/src/reloader.rs#L379)

## Compatibility

File-backed construction added refresh to the CLI. `McpProxy::new` retains the in-memory construction path for callers supplying an already verified chain.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
