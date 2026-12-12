# 040 · Authorize and forward an HTTP request

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Forward permitted requests under the configured upstream identity and return a traceable refusal for denied actions.

## User scenarios and testing

### US1 · Use the operator identity (P1)

As an API operator, I want only the configured identity presented upstream so that clients cannot substitute their own authorization header.

**Given** the route is permitted and the caller supplies an Authorization header, **when** the proxy forwards the request, **then** the configured credential replaces the client authorization and hop-by-hop fields are removed.

### US2 · Return an audited denial (P2)

As a caller, I want the reason and receipt identifier for refusals so that I can reconcile them with the operator.

**Given** the route has exhausted its quota or its chain is revoked, **when** I submit a request, **then** the response is HTTP 403 with a reason and receipt hash.

## Functional requirements

- **FR-001** (US1) The proxy must strip client authorization, the configured credential header and connection-specific fields.
- **FR-002** (US1) It must validate the injected credential header before sending.
- **FR-003** (US2) A denial must skip credential retrieval and transport dispatch.
- **FR-004** (US2) A JSON-dependent route must reject content encoding and require a single surviving JSON content type with UTF-8 if a charset is specified.

## Success criteria

- **SC-001** (US1) The permit fixture records one receipt and the upstream receives one request with the operator credential.
- **SC-002** (US2) The refusal fixtures produce zero upstream hits, including when a client removes a required header through Connection.

## Assumptions and edge cases

The permit accounts for authorization. A later credential error, transport error or upstream rejection can still prevent the operation from succeeding.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
