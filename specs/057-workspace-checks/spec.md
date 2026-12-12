# 057 · Check the locked workspace and embedded core

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Tell contributors whether a proposed change builds and passes the common checks, including the portable policy core.

## User scenarios and testing

### US1 · Preserve a portable core (P1)

As an embedded consumer, I want the policy core to remain usable on a target without the host runtime.

**Given** a change to the workspace, **when** continuous integration checks the core, **then** the core builds with default features disabled for both host and embedded targets.

### US2 · Reject inconsistent changes (P2)

As a maintainer, I want the same locked dependency set used when checking a contribution.

**Given** a pull request or push to the main branch, **when** the workspace job runs, **then** formatting, lints, tests and integration checks must succeed.

## Functional requirements

- **FR-001** (US1) The job must check the core with default features disabled.
- **FR-002** (US1) It must also test the reduced feature set on the host.
- **FR-003** (US2) Lint warnings must break the workspace job.
- **FR-004** (US2) Workspace tests must require the committed dependency resolution.

## Success criteria

- **SC-001** (US1) The job includes two reduced-feature build checks and a reduced-feature host test.
- **SC-002** (US2) The job includes a warning-denying workspace lint, a locked test run and the hook suite.

## Assumptions and edge cases

The checked-in CI job describes its normal feature set. Optional witnesses, release signing and physical device exercises have independent prerequisites.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
