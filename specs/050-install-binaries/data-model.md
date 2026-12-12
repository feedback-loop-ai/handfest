# Data model · Install a verified release archive

## State and constraints

- The input is one version or two local paths. A checksum line binds a release filename to a SHA-256 digest.
- A staging area contains the CLI, approver, MCP, process and HTTP programs. Recovery state records earlier replacements until the update succeeds.

## Observable transitions

- **US1** · Given a supported host and a release archive with matching sums, when I install to a private destination, then all five commands become executable.
- **US2** · Given existing tools in the target directory, when a simulated rename fails partway through replacement, then the installer reports failure and restores earlier replacements.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
