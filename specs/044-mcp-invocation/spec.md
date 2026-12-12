# 044 · Authorize MCP tool calls and record refusals

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Authorize an MCP tool invocation against its exact arguments and let the caller trace a refusal to a ledger receipt.

## User scenarios and testing

### US1 · Dispatch an approved tool (P1)

As an agent, I want a permitted request relayed unchanged so that the tool receives exactly the arguments I supplied.

**Given** the tool is mapped and its typed arguments satisfy the chain, **when** I call it with a request identifier, **then** the proxy records the permit, sends the original frame and relays the reply.

### US2 · Audit a rejected invocation (P2)

As an auditor, I want failed mappings included in the decision history so that I can trace why a tool was blocked.

**Given** a mapped tool lacks its required repository argument, **when** the client submits the request, **then** the denial identifies its action and receipt and leaves the allowance available.

## Functional requirements

- **FR-001** (US1) Fact mapping must preserve exact decimals and give operator facts and gate time precedence.
- **FR-002** (US1) A permitted call must dispatch the original request frame once.
- **FR-003** (US2) Mapping failures must preserve the configured action and any recoverable resource identifier.
- **FR-004** (US2) Failure to persist a denial must return an internal error and suppress forwarding.

## Success criteria

- **SC-001** (US1) One permit produces one upstream invocation with identical request content and a persisted receipt.
- **SC-002** (US2) The missing repository fixture has one recorded refusal, zero upstream calls and no quota consumption.

## Assumptions and edge cases

This applies to admitted `tools/call` requests. Invalid RPC envelopes and unrelated methods have separate handling. A permit records authorization before the upstream operation finishes.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
