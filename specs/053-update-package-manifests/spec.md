# 053 · Bind package channels to stable release checksums

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Let a maintainer advance Homebrew, AUR and Nix manifests to the same verified release.

## User scenarios and testing

### US1 · Update platform checksums (P1)

As a channel maintainer, I want the checksum for each platform applied to its matching package block.

**Given** a stable version and one release digest per required platform, **when** I render the three channel definitions, **then** each architecture selects its own archive digest.

### US2 · Retain a usable previous revision (P2)

As a maintainer, I want invalid input to leave the checked-in definitions unchanged.

**Given** duplicate or missing checksum entries, **when** I attempt to update the manifests, **then** the update fails and preserves their previous contents.

## Functional requirements

- **FR-001** (US1) The update must map release names to the correct architecture and OS.
- **FR-002** (US1) All active definitions must refer to the selected version.
- **FR-003** (US2) The updater must refuse ambiguous checksum entries.
- **FR-004** (US2) A failed replacement must preserve original manifest modes and contents.

## Success criteria

- **SC-001** (US1) Four platform archive digests are matched to the applicable channel blocks by the fixture checks.
- **SC-002** (US2) Failure fixtures show no partial manifest change and preserve the tested 0600 mode.

## Assumptions and edge cases

Checked-in placeholders precede the first stable release. The availability of a published package cannot be inferred from these definitions.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
