# Data model · Build and attest versioned distribution artifacts

## State and constraints

- A release tag starts with v and contains three numeric components with an optional prerelease suffix. The verify job exports a stable flag.
- A platform produces a tar archive, digest lines and build provenance. Linux adds Debian and RPM packages using the pinned packaging tool.

## Observable transitions

- **US1** · Given a candidate version and workspace manifest, when the release job checks the tag, then only a matching supported version reaches packaging.
- **US2** · Given a verified platform build, when the distribution job creates an archive and supported native packages, then the formats use the same five binaries.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
