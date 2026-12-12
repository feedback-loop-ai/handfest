# 034 · Shared authorization for a verified mandate chain

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give each adapter the same durable decision for a request under one actor and mandate chain.

## User scenarios and testing

### US1 · Enforce a shared allowance (P1)

As a delegator, I want every action checked against the remaining allowance so that a caller cannot spend it twice.

**Given** an active chain allows one use, **when** the actor submits the same allowed action twice, **then** the first request receives a permit and the second a recorded denial.

### US2 · Attribute refused requests (P2)

As an auditor, I want failed requests attributed to the configured actor so that a supplied identity cannot misdirect the audit.

**Given** the caller supplies a different actor key, **when** the adapter requests authorization, **then** the gate records a denial against the configured actor or returns a ledger error.

## Functional requirements

- **FR-001** (US1) The gate must record a receipt for each completed decision.
- **FR-002** (US1) The gate must increment chain usage only for permits.
- **FR-003** (US2) An actor mismatch must leave the quota untouched.
- **FR-004** (US2) A runtime chain failure must take precedence over revocation, which takes precedence over a mapping failure.

## Success criteria

- **SC-001** (US1) Two consecutive evaluations consume exactly one use and produce two receipts.
- **SC-002** (US2) A mismatched actor receives zero permits even when writing the denial fails.

## Assumptions and edge cases

Operators supply the root of trust, verified facts and clock. Each engine has one configured actor and one active chain.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
