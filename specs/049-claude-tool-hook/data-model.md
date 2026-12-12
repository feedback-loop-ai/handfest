# Data model · Check non-MCP tool calls before execution

## State and constraints

- A hook event carries a string `tool_name` and an object `tool_input`. The parser rejects duplicate or case-colliding keys and excessive depth.
- The root-first chain is a colon-separated path list. A configured ledger must already exist unless the initial-creation flag is enabled.

## Observable transitions

- **US1** · Given a mapped request that fits a valid grant, when the pre-tool hook checks the request, then the client receives success backed by a recorded decision.
- **US2** · Given a previously initialized ledger is missing, when the hook receives another operation without initial-creation permission, then the hook blocks the operation and identifies the missing ledger.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
