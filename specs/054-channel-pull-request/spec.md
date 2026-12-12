# 054 · Prepare a reviewable downstream channel update

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Allow a release maintainer to propose a single channel file change and retry the proposal without duplicating open requests.

## User scenarios and testing

### US1 · Target the selected channel (P1)

As a release maintainer, I want a proposed manifest update to contain only the intended file.

**Given** a repository, branch and channel file, **when** the proposal is prepared, **then** the change is scoped to the selected destination.

### US2 · Retry after interruption (P2)

As a reviewer, I want a retry to identify an existing proposal for the same repository.

**Given** an open request for the selected base and head, **when** the job retries, **then** the matching request is reused while unrelated requests remain untouched.

## Functional requirements

- **FR-001** (US1) The helper must validate repository, reference and destination inputs.
- **FR-002** (US1) The proposed change must treat the destination as a literal file path.
- **FR-003** (US2) The helper must distinguish same-repository requests from fork requests.
- **FR-004** (US2) Retries must account for already closed requests.

## Success criteria

- **SC-001** (US1) Fixture comparisons show only the expected destination changed in the proposal.
- **SC-002** (US2) The fixture covers same-branch retries and leaves the unrelated fork request unchanged.

## Assumptions and edge cases

The release integration needs an authorized downstream account. Acceptance evidence uses local fixtures and a simulated service.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
