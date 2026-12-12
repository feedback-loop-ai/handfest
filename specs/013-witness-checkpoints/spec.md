# 013 · Checkpoint policies and verification of ledger history

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Bind receipt and revocation history to witness proofs and detect divergence from retained checkpoints.

## User scenarios and testing

### US1 · Choose when to witness (P1)

As an operator, I want to choose between synchronous witnessing and batching so I can control the interval between proofs.

**Given** a batch threshold and a valid earlier checkpoint, **when** I record a permit after enough receipts have accumulated, **then** the ledger requests a checkpoint for the current state.

### US2 · Check the retained history (P2)

As an auditor, I want a rolled-back database or truncated checkpoint file detected so I can reject an incomplete history.

**Given** a retained checkpoint that references a later ledger state, **when** I verify it against the current database, **then** the mismatch fails verification.

## Functional requirements

- **FR-001** (US1) Disabled mode must avoid witness calls and sidecar I/O. Strict mode must anchor every permit and new revocation.
- **FR-002** (US1) Batch mode must count receipt sequence distance at a permit and support independent synchronous witnessing of revocations.
- **FR-003** (US2) Verification must compare record links, proofs, both ledger tips and the required coverage of recent entries.
- **FR-004** (US2) A failed required witness call must abort the database write and a failed commit must roll back a staged sidecar append.

## Success criteria

- **SC-001** (US1) The batch fixture retains its checkpoint cadence after reopening and disabled mode performs zero witness calls.
- **SC-002** (US2) Rollback fixtures detect missing covered entries and a failed commit leaves no orphan checkpoint.

## Assumptions and edge cases

Trailing denials alone do not trigger witnessing. Detecting a joint rollback to an older consistent ledger and sidecar requires an independently retained expected head.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
