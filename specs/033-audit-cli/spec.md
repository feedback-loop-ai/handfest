# 033 · Audit retained history from the CLI

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Operators can verify the ledger and actor history against local records and optionally an independently retained checkpoint.

## User scenarios and testing

### US1 · Inspect recorded activity (P1)

As an auditor, I want a report that leaves the ledger intact even when inspection fails.

**Given** an existing ledger and an optional actor identifier, **when** the auditor requests a report, **then** the CLI checks recorded history and includes the selected actor’s track record when requested.

### US2 · Verify retained history (P2)

As an auditor, I want a read-only audit to compare the recorded history with a checkpoint I retained independently.

**Given** a witnessed ledger, its sidecar and a later independently retained checkpoint, **when** the auditor verifies an older restored pair against that checkpoint, **then** the audit reports a structured verification failure.

## Functional requirements

- **FR-001** (US1) The report must support inspection with or without an actor filter.
- **FR-002** (US1) Inspection of a missing ledger must fail without creating it.
- **FR-003** (US2) Audit must inspect ledger integrity and stored revocation signatures without creating a missing ledger.
- **FR-004** (US2) Witness verification must compare the ledger snapshot and proof records with the supplied checkpoint pin.

## Success criteria

- **SC-001** (US1) The successful report can be read from a read-only directory and a failed lookup creates zero ledgers.
- **SC-002** (US2) A jointly rolled-back pair cannot pass with the newer retained checkpoint.

## Assumptions and edge cases

A checkpoint retained independently is needed to detect a coordinated rollback of both the ledger and its sidecar. Witnessing is opt-in and depends on a compiled backend.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
