# Data model · Authorize MCP tool calls and record refusals

## State and constraints

- Call parameters allow a nonempty string `name`, optional `arguments` and validated optional `_meta`. Other parameter keys are refused.
- The mapping layer re-exports core `ToolPolicyMap` and `CompiledPolicyMap`. Denial attribution uses an empty identifier for an unavailable mapped resource.

## Type definitions

[`ClientEnvelope`](../../crates/handfest-mcp/src/framing.rs#L75) · [`ProxyError`](../../crates/handfest-mcp/src/adapters.rs#L21)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
