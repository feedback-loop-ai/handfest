# 058 · Frame and deliver a task through the starter bundle

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Take a feature description through a recorded framing step, implementation, automated verification and protected review.

## User scenarios and testing

### US1 · Capture the intended change (P1)

As a maintainer, I want a framed goal and proof expectations before work begins.

**Given** the default bundle and a feature description, **when** the intake worker resolves the task, **then** the implementation worker can read the brief.

### US2 · Require a reviewed change (P2)

As a maintainer, I want a failed check or unresolved security concern to stop routine delivery.

**Given** an implementation submitted for verification, **when** a required check fails or the reviewer issues a security hold, **then** delivery stops.

## Functional requirements

- **FR-001** (US1) Intake must identify the goal, likely files, tests and exclusions.
- **FR-002** (US1) The resolved result must lead to implementation.
- **FR-003** (US2) A verification failure must terminate this route.
- **FR-004** (US2) A security hold must stop delivery without taking the tracked-debt route.

## Success criteria

- **SC-001** (US1) The charter names one run-local file per slug and the intake rule enters implementation.
- **SC-002** (US2) Both terminal rules lead to stop and only review can admit work to shipping.

## Assumptions and edge cases

The intake produces a short run-local brief. Formal specification, design, task decomposition and consistency analysis are outside this phase machine.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
