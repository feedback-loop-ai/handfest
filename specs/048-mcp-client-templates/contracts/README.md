# Contract · Route harness tool calls through Handfest

## Inputs, outputs and failures

Launch arguments include `--chain`, `--ledger`, `--actor-key` and `--policy-map`. The sample upstream is the GitHub MCP server. The examples describe stdio connections, with the proxy mediating discovery and invocation.

## Examples

- **Use a consistent upstream** · Given a public agent identifier, signed chain, ledger and map, when the client launches the configured tool service, then Handfest starts first and receives the upstream program separately.
- **Keep policy inputs distinct** · Given the supplied merge example, when I inspect its configuration, then the resource comes from the requested repository and the example contains no signing material.

## Compatibility

The upstream server keeps its ordinary command interface. Clients already supporting stdio can wrap the launch while retaining their own configuration format.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
