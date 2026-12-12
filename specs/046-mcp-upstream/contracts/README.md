# Contract · Manage the upstream MCP process and its streams

## Inputs, outputs and failures

`handfest-mcp` takes an upstream command and arguments after `--`. CLI errors use structured stderr JSON with codes including `upstream_spawn` and `runtime_error`. Premature upstream EOF during a request reports `-32603`.

## Implementation entry points

[`DuplexTransport`](../../../crates/handfest-mcp/src/transport.rs#L35) · [`build_proxy`](../../../crates/handfest-mcp/src/main.rs#L227)

## Compatibility

The original stdio integration introduced direct child management. Preserve separate stderr diagnostics and the library stream interface for embedded clients.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
