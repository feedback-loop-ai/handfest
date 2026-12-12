# 049 · Check non-MCP tool calls before execution

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Apply a signed policy to selected local Claude Code tools and return a machine-readable refusal when the decision cannot be confirmed.

## User scenarios and testing

### US1 · Honor a recorded permit (P1)

As a principal, I want a local tool call to proceed only after an attributable permission check.

**Given** a mapped request that fits a valid grant, **when** the pre-tool hook checks the request, **then** the client receives success backed by a recorded decision.

### US2 · Refuse incomplete setup (P2)

As an operator, I want missing transaction history to stop a tool call so a restart preserves spending limits.

**Given** a previously initialized ledger is missing, **when** the hook receives another operation without initial-creation permission, **then** the hook blocks the operation and identifies the missing ledger.

## Functional requirements

- **FR-001** (US1) The hook must use the configured actor, ordered grant chain, ledger and policy map.
- **FR-002** (US1) A successful check must carry a valid permit receipt before the hook signals success.
- **FR-003** (US2) Creation must require an explicit initial setup option.
- **FR-004** (US2) Malformed input and invalid checker output must fail with a denial response.

## Success criteria

- **SC-001** (US1) A permitted fixture exits 0 and an empty successful checker response exits 2.
- **SC-002** (US2) A deleted ledger remains absent after the blocked request and the hook exits 2.

## Assumptions and edge cases

Only tools matched by the installed hook cross this boundary. Host isolation and filesystem confinement remain deployment responsibilities.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
