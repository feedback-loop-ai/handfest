# 043 · Filter MCP tool discovery by the active chain

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Show clients the mapped upstream tools compatible with the current chain and known facts.

## User scenarios and testing

### US1 · List eligible tools (P1)

As an agent operator, I want discovery scoped to my delegation so that the client can select relevant tools.

**Given** upstream advertises tools with different resource kinds and actions, **when** I request `tools/list`, **then** the proxy retains mapped entries compatible with every mandate.

### US2 · Hide unavailable tools (P2)

As a delegator, I want discovery to reflect current validity so that a revoked grant stops advertising operations.

**Given** a revocation has been persisted while the session is running, **when** the next valid discovery result arrives, **then** the tools array is empty.

## Functional requirements

- **FR-001** (US1) The filter must check the mapped action and resource kind at every hop and match a fixed resource identifier when configured.
- **FR-002** (US1) It must exclude entries with a predicate known to be false from static facts or the clock.
- **FR-003** (US2) A revoked, expired or unbound chain must yield zero entries.
- **FR-004** (US2) Malformed tool entries and invalid pagination metadata must cause a protocol error.

## Success criteria

- **SC-001** (US1) The response contains exactly the eligible intersection in upstream order.
- **SC-002** (US2) A valid reply under an inactive chain has zero tools and a malformed tool name returns error `-32603`.

## Assumptions and edge cases

Discovery leaves predicates with unknown argument facts for invocation. A listed tool can still be denied on resource, quota or runtime checks.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
