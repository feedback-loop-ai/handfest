# 005 · Call and amount limits across a chain

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Ensure descendants share every inherited budget and allow the last operation that fits exactly.

## User scenarios and testing

### US1 · Share an ancestor budget (P1)

As a grantor, I want all delegates to draw from my call limit so creating another child cannot restore spent calls.

**Given** an exhausted parent and a child with remaining calls, **when** I request an otherwise covered operation through that child, **then** the exhausted parent causes denial.

### US2 · Use an exact sum boundary (P2)

As an operator, I want exact totals so rounding never changes whether the final amount fits.

**Given** a representable decimal increment that brings usage exactly to the cap, **when** I submit the increment, **then** the sum check permits equality.

## Functional requirements

- **FR-001** (US1) Each declared call limit must compare prior calls plus one against that mandate's cap using checked arithmetic.
- **FR-002** (US1) A sum limit must check the proposed increase against the usage for the same mandate, unit and field.
- **FR-003** (US2) The amount must be a nonnegative decimal and its addition to prior usage must be representable.
- **FR-004** (US2) Missing amounts, negative prior sums and arithmetic overflow must cause denial.

## Success criteria

- **SC-001** (US1) A request that exceeds any ancestor budget is denied even when it fits the leaf.
- **SC-002** (US2) The boundary fixture passes at equality and negative prior usage fails.

## Assumptions and edge cases

The core reads a usage snapshot. Durable charging and protection from simultaneous requests require coordination by the caller.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
