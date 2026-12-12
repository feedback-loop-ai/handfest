# 039 · Receive bounded HTTP requests on loopback

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Accept a single unambiguous HTTP/1.1 request per local connection for policy evaluation.

## User scenarios and testing

### US1 · Serve a local request (P1)

As a local client, I want a standard HTTP endpoint so that I can call a protected route with a normal HTTP library.

**Given** the proxy has bound a loopback socket, **when** I send a well-formed HTTP/1.1 request with one Host header, **then** the proxy handles one request and closes the connection after responding.

### US2 · Refuse invalid framing (P2)

As an operator, I want the proxy to reject ambiguous wire messages so that malformed input cannot reach the upstream service.

**Given** a request presents conflicting body length indicators, **when** the proxy reads the headers, **then** the client receives a framing error and the upstream sees no request.

## Functional requirements

- **FR-001** (US1) The reader must support bounded fixed-length and chunked request bodies.
- **FR-002** (US1) The writer must derive response framing from the relayed body and close the connection.
- **FR-003** (US2) The server must refuse a non-loopback listener.
- **FR-004** (US2) The parser must reject conflicting framing, repeated Host headers and messages beyond its configured limits.

## Success criteria

- **SC-001** (US1) A valid fixture completes one request and response exchange per accepted connection.
- **SC-002** (US2) All invalid framing fixtures stop before forwarding and non-loopback startup fails.

## Assumptions and edge cases

The CLI serves connections sequentially on loopback. Wire errors occur before the gate and have no decision receipt.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
