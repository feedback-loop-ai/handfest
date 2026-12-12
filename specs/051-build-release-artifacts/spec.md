# 051 · Build and attest versioned distribution artifacts

**Implemented** · Reconstructed 2026-12-12 · [Snapshot `8c38fc6`](repos.yaml) · [Catalog](../README.md)

Let a release maintainer trace each downloadable package to a tested version and the same platform build.

## User scenarios and testing

### US1 · Match the intended version (P1)

As a release maintainer, I want incompatible tags to fail before distribution.

**Given** a candidate version and workspace manifest, **when** the release job checks the tag, **then** only a matching supported version reaches packaging.

### US2 · Reuse the verified build (P2)

As a downstream packager, I want all package formats to use the same platform executables.

**Given** a verified platform build, **when** the distribution job creates an archive and supported native packages, **then** the formats use the same five binaries.

## Functional requirements

- **FR-001** (US1) The release must compare the version after the leading v with the workspace version.
- **FR-002** (US1) Builds must wait for the cold-tree verification job.
- **FR-003** (US2) Every supported platform archive must contain the complete tool set.
- **FR-004** (US2) Linux packages must install the executables and the declared documentation with the expected modes.

## Success criteria

- **SC-001** (US1) A mismatched tag cannot satisfy the version check and a prerelease cannot select either stable-only channel job.
- **SC-002** (US2) The rendered package contains five mode-0755 programs and three mode-0644 supporting files.

## Assumptions and edge cases

The repository contains the automation. An actual published release and its hosted attestations require separate evidence.

[Plan](plan.md) · [Contract](contracts/README.md) · [Model](data-model.md) · [Research](research.md) · [Tasks](tasks/handfest.md) · [Quickstart](quickstart.md) · [Evidence](checklists/requirements.md)
