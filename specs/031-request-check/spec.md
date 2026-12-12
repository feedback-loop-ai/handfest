# 031 · Evaluate a direct action or mapped tool call

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

A calling script can evaluate a specific action or a mapped tool invocation and receive an auditable decision.

## User scenarios and testing

### US1 · Evaluate exact request facts (P1)

As an operator, I want numeric limits evaluated consistently whether the request comes from a script or a mapped tool.

**Given** a signed chain, requesting actor and exact decimal input, **when** the operator checks the action or its mapped tool invocation, **then** the CLI returns a verdict and receipt hash.

### US2 · Protect the usage history (P2)

As an operator, I want an invalid tool call or missing required ledger to stop evaluation before a new history is created.

**Given** a malformed mapped input or an absent required ledger, **when** the CLI resolves the request, **then** the caller receives a failure and no permit.

## Functional requirements

- **FR-001** (US1) Direct values and mapped inputs must preserve exact supported decimal values.
- **FR-002** (US1) Each completed ledger evaluation must return a verdict and receipt reference, including denials.
- **FR-003** (US2) The CLI must reject conflicting direct and mapped inputs and invalid mapped text before opening the ledger.
- **FR-004** (US2) Existing-ledger mode must refuse missing or uninitialized storage.

## Success criteria

- **SC-001** (US1) Equivalent decimal spellings yield the same fact value.
- **SC-002** (US2) A rejected request cannot restore previously consumed quota by creating a fresh ledger.

## Assumptions and edge cases

The caller supplies the actor, time and facts. Their provenance belongs to the calling integration. The command records decisions and leaves execution to the caller.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
