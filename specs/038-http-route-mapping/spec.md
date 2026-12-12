# 038 · Resolve HTTP routes and extract policy facts

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Resolve one action, resource and set of typed facts from a REST request regardless of route declaration order.

## User scenarios and testing

### US1 · Map a transfer (P1)

As an API operator, I want account identifiers and exact amounts checked together so that the gate can apply the intended transfer limits.

**Given** a POST route names an account in its path and an amount in its JSON body, **when** a caller supplies a decimal amount and query flags, **then** the mapper produces an account action with a lossless amount and typed query facts.

### US2 · Exclude ambiguous matches (P2)

As a policy author, I want conflicting routes and input keys rejected so that reordering a map cannot change a decision.

**Given** a literal route overlaps a more general template, **when** the caller addresses the literal route, **then** the more specific route wins in either order.

## Functional requirements

- **FR-001** (US1) The mapper must preserve decimal precision across policy extraction.
- **FR-002** (US1) Static facts must override request values and the mapper must leave `context.time` to the gate.
- **FR-003** (US2) Compilation must reject duplicate templates and overlaps with incomparable specificity.
- **FR-004** (US2) Extraction must reject duplicate or case-colliding JSON keys and case mismatches with configured query keys.

## Success criteria

- **SC-001** (US1) The fixture preserves all nine fractional digits and resolves the resource as `acct-42`.
- **SC-002** (US2) Reversing the valid fixture yields one identical match and every ambiguous fixture fails.

## Assumptions and edge cases

One map covers one HTTP or HTTPS origin. Operators select the relevant fields and must keep the route semantics aligned with the upstream API.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
