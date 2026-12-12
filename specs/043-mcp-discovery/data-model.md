# Data model · Filter MCP tool discovery by the active chain

## State and constraints

- A successful result has a `tools` array of objects with nonempty string names, an optional string `nextCursor` and optional object `_meta`.
- A `CompiledPolicyMap` supplies per-tool action, resource kind, optional fixed identifier and precompiled static facts.

## Type definitions

[`PendingRequest`](../../crates/handfest-mcp/src/session.rs#L38) · [`SessionState`](../../crates/handfest-mcp/src/session.rs#L71)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
