# Data model · Prepare signed Linux package indexes

## State and constraints

- Input, output and optional keyring paths have distinct roles. The builders validate their relationships before and during preparation.
- The APT tree contains Release, InRelease and Release.gpg. The RPM metadata path is repodata/repomd.xml with its associated signature.

## Observable transitions

- **US1** · Given a package input directory and a separate output location, when the matching builder finishes, then the output includes index metadata and a signature for the repository.
- **US2** · Given a destination that overlaps a protected input, when I start a repository build, then the conflicting operation fails without replacing the input.

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
