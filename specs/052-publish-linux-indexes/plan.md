# Implementation plan · Prepare signed Linux package indexes

**Handfest** · APT and RPM repository scripts · [Repository pin](repos.yaml)

## Technical approach

The Debian builder creates package lists and signed Release metadata. The RPM builder prepares repository metadata and a detached signature. Both source shared path checks and can export an ASCII-armored public key for distribution.

## Project structure

- [`packaging/apt/build-repo.sh`](../../packaging/apt/build-repo.sh)
- [`packaging/rpm/build-repo.sh`](../../packaging/rpm/build-repo.sh)
- [`packaging/lib/repo-path-guard.sh`](../../packaging/lib/repo-path-guard.sh)
- [`packaging/pages/index.html`](../../packaging/pages/index.html)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [051 · Build and attest versioned distribution artifacts](../051-build-release-artifacts/spec.md)
- [053 · Bind package channels to stable release checksums](../053-update-package-manifests/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Allow Linux administrators to verify repository metadata before installing a Debian or RPM package. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`1208316` · feat(packaging,scripts): 60-second bootstrap, guardrailed installer, and native Linux/macOS packaging

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
