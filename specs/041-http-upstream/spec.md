# 041 · Send HTTP and HTTPS requests and validate responses

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Send a validated request to its configured origin and return one complete, bounded upstream response.

## User scenarios and testing

### US1 · Deliver an HTTPS request (P1)

As an operator, I want sensitive request details kept out of the curl command line so that ordinary process listings omit them.

**Given** an HTTPS request has an injected header and a body, **when** the transport invokes curl, **then** the request configuration travels on stdin and a temporary body file is removed after use.

### US2 · Reject incomplete responses (P2)

As a client, I want malformed replies identified as upstream errors so that I can distinguish a bad response from a successful operation.

**Given** a transport returns an invalid status or inconsistent body framing, **when** the proxy validates the result, **then** the connection handler returns an upstream error.

## Functional requirements

- **FR-001** (US1) The HTTPS transport must restrict curl to HTTPS with a minimum TLS version of 1.2.
- **FR-002** (US1) The transport must use a private temporary file for a nonempty body and clean it up even on runner failure.
- **FR-003** (US2) Both transports must reject inconsistent origin, target and Host values.
- **FR-004** (US2) The response parser must reject protocol switches, more than four interim responses and inconsistent declared lengths.

## Success criteria

- **SC-001** (US1) The runner fixture observes zero credential values in arguments and zero leftover body files.
- **SC-002** (US2) A response failing the proxy checks reaches the client as HTTP 502.

## Assumptions and edge cases

HTTPS requires system curl and temporary storage. The curl response size check applies to captured output, so the accepted body limit alone does not bound process memory.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
