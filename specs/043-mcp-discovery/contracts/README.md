# Contract · Filter MCP tool discovery by the active chain

## Inputs, outputs and failures

JSON-RPC 2.0 `tools/list` returns a filtered result with eligible tool descriptions, cursor and metadata preserved. Invalid results and ledger integrity failures produce `-32603`.

## Implementation entry points

[`relay_filtered_tools_list`](../../../crates/handfest-mcp/src/proxy.rs#L288) · [`is_tool_permitted`](../../../crates/handfest-mcp/src/proxy.rs#L436)

## Compatibility

Discovery began with chain intersection and later gained revocation and file refresh checks. Preserve filtering on delayed and cancelled responses.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
