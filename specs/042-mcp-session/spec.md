# 042 · Frame and correlate MCP requests over stdio

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give an MCP client a bounded JSON-RPC session in which requests, cancellations and replies retain their identities.

## User scenarios and testing

### US1 · Correlate a reply (P1)

As an MCP client author, I want replies to carry my original identifier so that numeric formatting differences do not break request matching.

**Given** a request uses a safe integer identifier, **when** the upstream replies with the same exact number in decimal notation, **then** the response uses the original client integer spelling.

### US2 · Keep requests separate (P2)

As a client, I want malformed frames and unrelated cancellations isolated so that they cannot replace my pending operation.

**Given** one request is active, **when** a malformed cancellation or duplicate active identifier arrives, **then** the proxy preserves the original request.

## Functional requirements

- **FR-001** (US1) Client identifiers must be strings or plain integers within the safe range and exclude negative zero.
- **FR-002** (US1) The proxy must correlate exact integer equivalents from upstream while preserving identifier type.
- **FR-003** (US2) Admission must reject duplicate outstanding request identifiers and ambiguous envelope keys.
- **FR-004** (US2) The proxy must forward a valid cancellation for the active request and drop a malformed cancellation.

## Success criteria

- **SC-001** (US1) A numeric client identifier of `1` survives an upstream `1.0` and remains distinct from a string identifier with the same digit.
- **SC-002** (US2) One valid cancellation reaches its active target and malformed cancellation fixtures produce zero forwarded cancellations.

## Assumptions and edge cases

The proxy supports a subset of MCP over newline-delimited stdio. One request is active at a time and cancelled requests can still receive late responses.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
