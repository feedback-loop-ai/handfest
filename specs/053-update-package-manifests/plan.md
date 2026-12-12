# Implementation plan · Bind package channels to stable release checksums

**Handfest** · Shell, Homebrew, AUR and Nix · [Repository pin](repos.yaml)

## Technical approach

The update script consumes a stable version and release sums, resolves each target digest, stages the edited files and replaces the manifests with recovery on error. Tests parse active platform definitions independently for all three formats.

## Project structure

- [`packaging/bump-from-sums.sh`](../../packaging/bump-from-sums.sh)
- [`packaging/lib/checksums.sh`](../../packaging/lib/checksums.sh)
- [`packaging/homebrew/handfest.rb`](../../packaging/homebrew/handfest.rb)
- [`packaging/aur/PKGBUILD`](../../packaging/aur/PKGBUILD)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [051 · Build and attest versioned distribution artifacts](../051-build-release-artifacts/spec.md)
- [054 · Prepare a reviewable downstream channel update](../054-channel-pull-request/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Let a maintainer advance Homebrew, AUR and Nix manifests to the same verified release. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`1208316` · feat(packaging,scripts): 60-second bootstrap, guardrailed installer, and native Linux/macOS packaging

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
