# Contract · Prepare signed Linux package indexes

## Inputs, outputs and failures

Both scripts take `--out-dir` and `--gpg-key`. Input is selected with `--deb-dir` or `--rpm-dir`. An optional `--keyring-out` requests a public export. A nonzero result prevents a successful build from being reported.

## Examples

- **Build consumable indexes** · Given a package input directory and a separate output location, when the matching builder finishes, then the output includes index metadata and a signature for the repository.
- **Keep publication paths separate** · Given a destination that overlaps a protected input, when I start a repository build, then the conflicting operation fails without replacing the input.

## Compatibility

Existing package payloads remain unchanged. Clients use the appropriate repository metadata for their package manager and must independently trust the public key.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
