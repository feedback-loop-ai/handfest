# 052 · Prepare signed Linux package indexes

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Allow Linux administrators to verify repository metadata before installing a Debian or RPM package.

## User scenarios and testing

### US1 · Build consumable indexes (P1)

As a distribution operator, I want to expose existing packages in their native index format.

**Given** a package input directory and a separate output location, **when** the matching builder finishes, **then** the output includes index metadata and a signature for the repository.

### US2 · Keep publication paths separate (P2)

As a maintainer, I want the builder to reject overlapping source, output and export locations.

**Given** a destination that overlaps a protected input, **when** I start a repository build, **then** the conflicting operation fails without replacing the input.

## Functional requirements

- **FR-001** (US1) Each builder must accept its declared package format and preserve the package inputs.
- **FR-002** (US1) A completed signed repository must expose the expected metadata and verification files.
- **FR-003** (US2) Builders must validate output locations before destructive preparation.
- **FR-004** (US2) A failed public key export must leave a prior destination intact.

## Success criteria

- **SC-001** (US1) Fixtures verify the APT release signature and the signed RPM metadata whenever the respective tools are available.
- **SC-002** (US2) The overlap and failed-export fixtures preserve existing files byte for byte.

## Assumptions and edge cases

These builders generate local repository contents. The release service owns deployment and operators establish the signing trust relationship separately.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
