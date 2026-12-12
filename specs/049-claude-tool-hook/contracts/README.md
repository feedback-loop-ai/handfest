# Contract · Check non-MCP tool calls before execution

## Inputs, outputs and failures

Input arrives on stdin. The hook consumes `HANDFEST_POLICY_MAP`, `HANDFEST_LEDGER`, `HANDFEST_CHAIN` and `HANDFEST_ACTOR_KEY`. It returns 0 for confirmed success and 2 for refusal or setup failure. Structured denial information goes to stderr.

## Examples

- **Honor a recorded permit** · Given a mapped request that fits a valid grant, when the pre-tool hook checks the request, then the client receives success backed by a recorded decision.
- **Refuse incomplete setup** · Given a previously initialized ledger is missing, when the hook receives another operation without initial-creation permission, then the hook blocks the operation and identifies the missing ledger.

## Compatibility

Clients using direct MCP calls keep their separate proxy. The dedicated hook contract covers selected local events and requires a working checker binary.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
