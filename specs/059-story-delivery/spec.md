# 059 · Deliver a prepared story with independent reviews

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Let an operator switch the implementation model while preserving verification and independent review for a prepared story.

## User scenarios and testing

### US1 · Select an implementation team (P1)

As an operator, I want the Codex-heavy option to reuse our existing story gates.

**Given** a story with acceptance criteria, **when** I select the Codex-heavy recipe, **then** Sol implements and another Sol session checks correctness alongside Carbon, with Astra judging.

### US2 · Bound remediation (P2)

As a reviewer, I want repeated failures and changed revisions handled explicitly.

**Given** work returning from verification or protected review, **when** the retry allowance is consumed or the reviewed revision moves, **then** the recipe stops, requests a ruling or repeats review according to the applicable rule.

## Functional requirements

- **FR-001** (US1) The Codex-heavy variant must inherit the Neon parent and override the implementation seat.
- **FR-002** (US1) Verification, review and shipping must remain shared across variants.
- **FR-003** (US2) A verification failure on the third implementation visit must stop.
- **FR-004** (US2) A security hold must stop and a changed head at shipping must return for review.

## Success criteria

- **SC-001** (US1) The composed recipe supplies one Sol implementer and the parent’s three review roles.
- **SC-002** (US2) All three exceptional transitions resolve to their declared destinations.

## Assumptions and edge cases

The input story supplies its own scope. The three committed variants contain no dedicated intake, specification, design or analysis phase. Recipe availability alone does not migrate queued work.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
