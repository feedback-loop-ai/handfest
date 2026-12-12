# Data model · Manage the upstream MCP process and its streams

## State and constraints

- The event channel holds 64 `IoEvent` values. The writer channel holds 1,024 frames and pending writes use a bounded FIFO.
- The client EOF drain defaults to 500 ms. A separate child exit check permits up to 20 polls spaced 10 ms apart.

## Type definitions

[`IoEvent`](../../crates/handfest-mcp/src/transport.rs#L20) · [`RecvOutcome`](../../crates/handfest-mcp/src/transport.rs#L29) · [`ChildGuard`](../../crates/handfest-mcp/src/main.rs#L116)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
