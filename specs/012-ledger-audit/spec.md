# 012 · Verified ledger replay and actor track records

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give auditors a consistent verified receipt count and an optional history for one actor.

## User scenarios and testing

### US1 · Summarize an actor's decisions (P1)

As a reviewer, I want the actor history and total receipt count from the same instant so a concurrent writer cannot skew the report.

**Given** a database receiving new decisions for an actor, **when** I request an audit snapshot with that key, **then** the verified count and actor summary describe one consistent history.

### US2 · Withhold a report on corruption (P2)

As an auditor, I want damaged decisions and inconsistent counters detected before I rely on a summary.

**Given** a modified denial or a gap in the receipt sequence, **when** I request a verified projection, **then** the projection fails with an integrity error.

## Functional requirements

- **FR-001** (US1) The audit must verify receipts and compute the requested projection within one read transaction.
- **FR-002** (US1) The track record must count both verdicts, distinct leaf mandates and the minimum and maximum timestamps for matching decisions.
- **FR-003** (US2) Replay must check sequence continuity, the high-water mark, predecessor links and each recomputed decision hash.
- **FR-004** (US2) The verifier must reconcile stored calls against permits and require unique, valid sum keys with canonical nonnegative totals for mandates with permits.

## Success criteria

- **SC-001** (US1) The actor's permit and denial counts sum to its decision count even during concurrent writes.
- **SC-002** (US2) A tampered denial prevents a track record and inconsistent quota fixtures fail verification.

## Assumptions and edge cases

Receipts omit the charged amount for each operation. Audit can reconstruct call counts and validate the structure of amount totals, leaving precise amount replay outside its evidence.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
