# 026 · Request a verified signature through a Unix socket

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

An agent can submit a draft to a separate local approver and receive the approved signed terms without operating the principal’s signer directly.

## User scenarios and testing

### US1 · Receive the approved terms (P1)

As an agent, I want an approved draft returned as a verified grant I can present.

**Given** a valid draft for the configured signer and an approving operator, **when** the agent requests a signature, **then** the client verifies the exact canonical terms and window before returning the grant.

### US2 · Handle denied or incomplete requests (P2)

As a principal, I want an incomplete, altered or denied request to leave no usable output.

**Given** a denial, altered response, malformed frame or stalled connection, **when** the client or daemon processes the exchange, **then** the request fails without publishing a grant.

## Functional requirements

- **FR-001** (US1) The daemon must serialize requests and invoke its signer only after approval.
- **FR-002** (US1) The client must independently verify the signed result and match it to the request.
- **FR-003** (US2) The protocol must reject oversized, malformed and incomplete frames.
- **FR-004** (US2) The client must enforce a shared deadline and withhold output on refusal or response mismatch.

## Success criteria

- **SC-001** (US1) One approved request yields one verified envelope at the selected output.
- **SC-002** (US2) A denied request exits unsuccessfully and creates zero output files.

## Assumptions and edge cases

The client and daemon require Unix sockets. Endpoint ownership and access depend on host permissions. The supplied user service is a configuration example.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
