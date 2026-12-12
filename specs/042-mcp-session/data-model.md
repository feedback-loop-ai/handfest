# Data model · Frame and correlate MCP requests over stdio

## State and constraints

- `JsonRpcId` stores a string or the raw numeric spelling and an integer with absolute value at most 9,007,199,254,740,991.
- The default frame limit is 1 MiB. Separate caps of 1,024 apply to queued client frames, cancelled requests in flight and interleaved upstream messages.

## Type definitions

[`PendingRequest`](../../crates/handfest-mcp/src/session.rs#L38) · [`SessionState`](../../crates/handfest-mcp/src/session.rs#L71) · [`JsonRpcId`](../../crates/handfest-mcp/src/framing.rs#L21)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
