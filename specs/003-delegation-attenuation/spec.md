# 003 · Limits on delegated authority

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Let a principal delegate a narrower set of operations while preserving each restriction inherited from the parent grant.

## User scenarios and testing

### US1 · Delegate a narrower operation (P1)

As a grant holder, I want a child mandate with tighter bounds to pass so a delegate can work within my grant.

**Given** a child that names its parent and restricts a field to a bounded range of integers allowed by the parent set, **when** I check the delegation, **then** the checker accepts the contained range.

### US2 · Prevent a grant from growing (P2)

As a grantor, I want an invalid handoff or relaxed limit rejected so descendants remain bound by my terms.

**Given** a child using its parent's grantee key under a different actor kind, **when** I check the handoff, **then** delegation fails.

## Functional requirements

- **FR-001** (US1) Each child action and resource selector must have a covering parent pattern.
- **FR-002** (US1) The intersection of child constraints on a field must imply every inherited predicate, including finite integer and timestamp sets.
- **FR-003** (US2) The child must reference the parent digest, preserve the grantee key and kind as its grantor and spend at least one hop.
- **FR-004** (US2) The checker must reject contradictory child domains and missing or wider inherited quotas.

## Success criteria

- **SC-001** (US1) A valid narrowing across all five delegation laws returns success.
- **SC-002** (US2) Every widening fixture fails even when the remaining restrictions are valid.

## Assumptions and edge cases

Selector containment is lexical. The application owns the meaning of resource names, including filesystem aliases.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
