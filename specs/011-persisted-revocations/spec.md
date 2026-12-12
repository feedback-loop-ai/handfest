# 011 · Durable revocation records and enforcement

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Make previously recorded withdrawals apply to subsequent decisions without having to resupply every statement.

## User scenarios and testing

### US1 · Apply stored withdrawals (P1)

As an operator, I want both persistent and request-specific withdrawals considered before a decision can consume quota.

**Given** a stored withdrawal affecting the chain, **when** I evaluate the operation with additional verified withdrawals, **then** the gate checks the merged state and denies the revoked grant.

### US2 · Reject inconsistent history (P2)

As an auditor, I want a damaged revocation history to halt processing so a missing entry cannot silently restore a grant.

**Given** a ledger containing a changed or deleted revocation row, **when** I audit it or submit another request, **then** the ledger reports an integrity failure.

## Functional requirements

- **FR-001** (US1) The ledger must load and validate the stored revocation chain inside the decision transaction.
- **FR-002** (US1) A revocation-based denial must leave existing call and amount usage intact.
- **FR-003** (US2) Replay must check sequence continuity, the sequence high-water mark, canonical statements, proof bindings and linked entry hashes.
- **FR-004** (US2) An early denial with revocations must check runtime chain errors before revocations and use the fallback reason only when both checks pass.

## Success criteria

- **SC-001** (US1) An effective stored revocation prevents a permit even when the caller provides no copy of it.
- **SC-002** (US2) The affected fixtures reject both audit and subsequent authorization after record tampering.

## Assumptions and edge cases

The ledger accepts externally verified proof metadata and checks the signature encoding. Cryptographic verification of the signed envelope remains the host's responsibility.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
