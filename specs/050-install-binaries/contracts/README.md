# Contract · Install a verified release archive

## Inputs, outputs and failures

`packaging/install-release.sh --check-only` reports host readiness. Installation accepts `--tarball PATH --sums PATH` or `--version VERSION` with optional `--bin-dir` and `--handfest-home`. Unsupported layouts and failed checks return an error.

## Examples

- **Choose an installation source** · Given a supported host and a release archive with matching sums, when I install to a private destination, then all five commands become executable.
- **Recover a partial update** · Given existing tools in the target directory, when a simulated rename fails partway through replacement, then the installer reports failure and restores earlier replacements.

## Compatibility

Source installations remain available. Release installation expects the release archive naming scheme and all five programs. A set of renames does not provide whole-directory crash atomicity.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
