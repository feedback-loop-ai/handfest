# 050 · Install a verified release archive

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Give an operator the full set of executables for the current host with a recoverable update path.

## User scenarios and testing

### US1 · Choose an installation source (P1)

As an operator, I want to install a local or published build that matches my machine.

**Given** a supported host and a release archive with matching sums, **when** I install to a private destination, **then** all five commands become executable.

### US2 · Recover a partial update (P2)

As an operator, I want an interrupted replacement to leave the prior tools usable.

**Given** existing tools in the target directory, **when** a simulated rename fails partway through replacement, **then** the installer reports failure and restores earlier replacements.

## Functional requirements

- **FR-001** (US1) The installer must accept a local archive with its sums or a single release version.
- **FR-002** (US1) The installer must check the archive digest before extracting binaries.
- **FR-003** (US2) The installer must reject unsafe archive layouts and missing or linked binaries.
- **FR-004** (US2) A failed replacement must trigger rollback of earlier moves.

## Success criteria

- **SC-001** (US1) A successful fixture installs five executable files with mode 0755.
- **SC-002** (US2) The rename failure fixture restores the original contents of previously replaced binaries.

## Assumptions and edge cases

The operator trusts the source of the checksum manifest. Release publication and provenance verification are separate operations.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
