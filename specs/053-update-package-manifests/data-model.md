# Data model · Bind package channels to stable release checksums

## State and constraints

- A release identity combines a stable semantic version with the platform filename and SHA-256 value.
- Each consumer stores a format-specific architecture mapping. Linux and macOS have different archive names and the AUR package targets Linux.

## Observable transitions

- **US1** · Given a stable version and one release digest per required platform, when I render the three channel definitions, then each architecture selects its own archive digest.
- **US2** · Given duplicate or missing checksum entries, when I attempt to update the manifests, then the update fails and preserves their previous contents.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
