# 062 · Plan a Handfest change before implementation

## Scope

The operator requested a specification and design workflow for Handfest's Brokkr recipes. Cover new starter and story runs and offer an artifact-only route. Preserve the purpose of prepared-branch landing and paper review. Keep earlier capability records intact. No repository publication or live worker dispatch is part of this change.

## User scenarios

### US1 Plan a scoped change (P1)

As a product owner, I want one reviewable plan and a decision record before code is written.

Given a brief with acceptance criteria, when planning succeeds, then the developer receives a consistent set of nine artifacts. Given an unresolved material choice, when clarification ends, then the run waits for a decision.

### US2 Hold implementation to the plan (P1)

As a reviewer, I want to compare the delivered change with the exact terms that passed analysis.

Given a proposed change, when analysis finds a contradiction, then it returns to the responsible author. Given an approved plan, when a developer changes the plan or leaves tasks unfinished, then verification refuses the delivery.

## Functional requirements

- **FR-001** (US1) Starter and story runs must go through specification, clarification, design, tasks and independent analysis. The spec-only route must conclude without implementation.
- **FR-002** (US1) Unresolved choices must park and incomplete or contradictory artifacts must prevent entry into implementation.
- **FR-003** (US2) Analysis must identify the earliest responsible phase and bound repeated corrections.
- **FR-004** (US2) Verification must check planned paths, stable requirements and completed tasks before a reviewed story can ship.

## Success criteria

- **SC-001** (US1) All seven committed configurations compile with zero unruled cases. A complete nine-artifact example passes the planning gates and an unanswered choice fails clarification.
- **SC-002** (US2) The checker rejects an undeclared file, a changed plan, a missing proof task and a contradictory analysis verdict.

## Clarifications

The requested workflow applies to new work. The separate spec-only option follows agents-hq. Delivery uses the existing recipe names so waiting entries can keep their identities. An analysis pass is a machine and model judgment. Operator decisions remain explicit.
