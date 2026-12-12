# 060 · Classify an existing branch for landing

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Bring a prepared branch into the shared delivery process without asking a worker to implement it again.

## User scenarios and testing

### US1 · Recognize documentation-only work (P1)

As a maintainer, I want a branch confined to an established documentation class to go directly to review.

**Given** a usable base, a class definition and a nonempty diff entirely in that class, **when** the classifier evaluates the paths, **then** the branch enters protected review.

### US2 · Verify uncertain changes (P2)

As a reviewer, I want mixed or unclassifiable changes to receive the regular build checks.

**Given** the base or class is missing, the diff is empty or some path falls outside the class, **when** the branch enters landing, **then** verification precedes review.

## Functional requirements

- **FR-001** (US1) Every changed path must match the documentation class to qualify.
- **FR-002** (US1) A qualifying branch must still pass review.
- **FR-003** (US2) An uncertain classification must produce the code result.
- **FR-004** (US2) The code result must enter verification.

## Success criteria

- **SC-001** (US1) The docs result enters review without an initial implementation or build.
- **SC-002** (US2) A checkout without the class file follows the code transition to verify.

## Assumptions and edge cases

The shorter documentation path depends on a repository-owned class definition. It is absent from the pinned Handfest tree, so this checkout takes the code path.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
