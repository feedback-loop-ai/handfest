# 046 · Manage the upstream MCP process and its streams

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Keep an upstream MCP subprocess responsive to replies and shutdown while either stream is busy.

## User scenarios and testing

### US1 · Relay through busy pipes (P1)

As an MCP client, I want responses delivered even when upstream writes stall so that a busy pipe cannot block the entire session.

**Given** the upstream writer queue is full, **when** a reply arrives while another frame awaits delivery, **then** the event loop can handle the reply and resume writes after capacity returns.

### US2 · End a broken session (P2)

As an operator, I want the proxy to notice a stopped server so that queued operations cannot spend quota against a known closed connection.

**Given** a tool request waits in the queue, **when** the proxy observes upstream EOF before dispatch, **then** it aborts the request and the allowance remains available.

## Functional requirements

- **FR-001** (US1) The transport must queue pending writes without blocking the event loop.
- **FR-002** (US1) It must signal readiness when the writer drains and fail on pending queue overflow.
- **FR-003** (US2) The transport must expose terminal events even when notifications fill the event queue.
- **FR-004** (US2) The CLI must clean up a blocked child on client EOF or fatal proxy error.

## Success criteria

- **SC-001** (US1) The saturated writer fixture delivers a response or reaches its shutdown deadline without deadlocking.
- **SC-002** (US2) The queued request fixture consumes zero quota and the blocked child fixture terminates.

## Assumptions and edge cases

The binary owns the direct child and inherits its stderr. The drain deadline applies only after client EOF. An active session can wait indefinitely for a reply.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
