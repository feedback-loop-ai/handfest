# 025 · Initialize a Handfest profile and identify principals

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Operators can prepare a reusable configuration directory and give agents the public identifiers needed to draft grants.

## User scenarios and testing

### US1 · Publish the principal and agent identities (P1)

As an operator, I want my agent to find the correct public names and key identifiers for a new grant.

**Given** a principal name and one supported key selection, **when** the operator initializes a new configuration directory, **then** a public profile and a summary identify the participants and paths.

### US2 · Preserve existing grants and usage (P2)

As a returning operator, I want to rerun setup without invalidating the agent identity or restoring spent quota.

**Given** an existing agent key and a ledger with recorded usage, **when** the operator repeats initialization, **then** the same agent identity and consumed quota survive.

## Functional requirements

- **FR-001** (US1) Key identification and initialization must resolve the same principal identifier.
- **FR-002** (US1) The profile must contain only public metadata and keep agent signing material in a separate file.
- **FR-003** (US2) Initialization must validate and reuse an existing agent key and initialized ledger.
- **FR-004** (US2) Initialization must reject a corrupt ledger and refuse a Git worktree unless the operator opts in.

## Success criteria

- **SC-001** (US1) The profile supplies both public identities and contains zero private key fields.
- **SC-002** (US2) Repeating initialization changes neither the existing agent identifier nor the recorded usage.

## Assumptions and edge cases

The configuration belongs outside a source checkout by default. Published key IDs identify the participants but confer no authority on their own.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
