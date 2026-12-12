# 006 · Mapping tool calls to requests and typed facts

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Turn each configured tool invocation into a concrete operation with predictable resource and fact values.

## User scenarios and testing

### US1 · Map arguments losslessly (P1)

As an adapter developer, I want a shared policy decoder so adapters agree on the operation a tool call represents.

**Given** a tool configured with a resource source and typed facts, **when** I map valid JSON arguments for an actor, **then** I receive a concrete request and typed values.

### US2 · Reject incomplete mappings (P2)

As an operator, I want a malformed policy or missing input to stop a tool call before authorization.

**Given** a policy that requires a count from the caller, **when** I omit that argument or supply the wrong type, **then** mapping returns an error.

## Functional requirements

- **FR-001** (US1) The mapper must resolve one configured static ID or string argument for the resource.
- **FR-002** (US1) Configured argument facts must be decoded according to their declared scalar types without losing decimal precision.
- **FR-003** (US2) Compilation must validate each tool name, concrete action, resource kind, resource source and fact configuration.
- **FR-004** (US2) Unmapped tools and missing or wrongly typed required arguments must yield a mapping error.

## Success criteria

- **SC-001** (US1) The lossless conversion fixtures preserve the exact typed values.
- **SC-002** (US2) The invalid policy fixture cannot produce a compiled mapping.

## Assumptions and edge cases

Mapping relies on an operator-supplied policy and actor key. The host decides whether to trust the arguments and whether to forward the resulting operation.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
