# 007 · Authority and timing for mandate and key revocation

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Let principals withdraw a grant or key across its descendants while ignoring withdrawals from unrelated parties.

## User scenarios and testing

### US1 · Withdraw a grant (P1)

As a grantor, I want a scheduled withdrawal to stop descendant operations once it takes effect.

**Given** a verified withdrawal covering an ancestor in a chain, **when** I evaluate the chain at or after both the effective time and proof start, **then** the chain is refused at that ancestor.

### US2 · Check who can revoke (P2)

As a delegate, I want unauthorized withdrawals ignored so an unrelated signer cannot disable my grant.

**Given** a validly proven statement targeting a mandate outside the signer's authority, **when** I check the chain, **then** that statement leaves the chain usable.

## Functional requirements

- **FR-001** (US1) The system must distinguish canonical mandate and key targets and derive the statement ID from the canonical bytes.
- **FR-002** (US1) The checker must honor a withdrawal by that mandate's grantee or any grantor up to and including that hop.
- **FR-003** (US2) Snapshot insertion must validate the proof shape, a positive validity window and the signer's key and kind against `BY`.
- **FR-004** (US2) A key withdrawal must come from the key itself or a grantor in the chain prefix through the checked hop.

## Success criteria

- **SC-001** (US1) The timing fixture allows the chain before activation and denies descendants at activation.
- **SC-002** (US2) An unrelated signer cannot revoke the targeted mandate or key in the chain fixtures.

## Assumptions and edge cases

The host verifies signatures and supplies the snapshot. A proof's end time does not reinstate an effective revocation.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
