# Implementation plan · Build and attest versioned distribution artifacts

**Handfest** · GitHub Actions and nFPM · [Repository pin](repos.yaml)

## Technical approach

The tag workflow verifies the version, runs formatting, Clippy, tests, hooks and packaging checks, then builds locked all-feature binaries in a platform matrix. Linux jobs feed the existing files to pinned nFPM. Attestation, checksum aggregation and publication follow the build.

## Project structure

- [`.github/workflows/release.yml`](../../.github/workflows/release.yml)
- [`packaging/nfpm.yaml`](../../packaging/nfpm.yaml)
- [`packaging/nfpm-version.txt`](../../packaging/nfpm-version.txt)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [050 · Install a verified release archive](../050-install-binaries/spec.md)
- [052 · Prepare signed Linux package indexes](../052-publish-linux-indexes/spec.md)
- [053 · Bind package channels to stable release checksums](../053-update-package-manifests/spec.md)
- [057 · Check the locked workspace and embedded core](../057-workspace-checks/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Let a release maintainer trace each downloadable package to a tested version and the same platform build. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`1208316` · feat(packaging,scripts): 60-second bootstrap, guardrailed installer, and native Linux/macOS packaging

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
