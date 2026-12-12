# 035 · Load operator credentials after authorization

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Allow an approved operation to use an operator credential without requiring the caller to supply its value.

## User scenarios and testing

### US1 · Supply a credential on permit (P1)

As an operator, I want to configure a source by reference so that values stay out of command policy and debug output.

**Given** a command has an environment credential binding, **when** the gate permits execution, **then** the child receives the configured value and debug output conceals it.

### US2 · Stop unsafe delivery (P2)

As an operator, I want refusals and unsafe credential files to prevent execution so that only intended operations receive credentials.

**Given** a binding points to an unreadable or unsafe file, **when** a command is denied or its permitted credential load fails, **then** the child never starts.

## Functional requirements

- **FR-001** (US1) Environment sources must use a valid variable name.
- **FR-002** (US1) A file source must strip at most one final LF or CRLF and reject empty values or remaining control characters.
- **FR-003** (US2) Denied requests must skip credential loading.
- **FR-004** (US2) Unix file loading must reject symbolic links, changed file identity and permissions outside the accepted modes.

## Success criteria

- **SC-001** (US1) A valid fixture value reaches its destination unchanged after the single file line ending is removed.
- **SC-002** (US2) No child launches in the denial or failed credential fixtures.

## Assumptions and edge cases

The process and HTTP adapters enforce loading order. A recipient can still disclose the value through its output.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
