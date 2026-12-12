# 009 · Atomic SQLite receipts and quota charges

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Keep each recorded decision and its budget impact consistent when several callers share a ledger.

## User scenarios and testing

### US1 · Serialize concurrent spending (P1)

As an operator, I want one remaining call to admit only one competing request so a shared grant cannot be overspent.

**Given** two connections and a single remaining call, **when** both submit a covered request, **then** only one consumes that call and the other sees the updated balance.

### US2 · Keep denied attempts visible (P2)

As an auditor, I want denied attempts in sequence so I can account for refusals without reducing the available budget.

**Given** an existing permit with stored amount usage, **when** I record a refusal before evaluation, **then** the new receipt follows the prior receipt and spent amounts are unchanged.

## Functional requirements

- **FR-001** (US1) A writer must read the predecessor and usage, evaluate the request and persist its result under one exclusive transaction.
- **FR-002** (US1) On a permit the writer must increment calls once per distinct mandate and charge only the sum keys declared by that mandate.
- **FR-003** (US2) The ledger must append a hash-linked denial for a valid early refusal.
- **FR-004** (US2) Denied decisions must leave both call counts and accumulated sums unchanged.

## Success criteria

- **SC-001** (US1) Concurrent writers respect the shared cap and the persisted parent and child balances agree with their declared limits.
- **SC-002** (US2) The refusal adds one decision to the actor's history and consumes zero quota.

## Assumptions and edge cases

The transaction ends at the committed decision. A later external operation and its outcome are outside that transaction.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
