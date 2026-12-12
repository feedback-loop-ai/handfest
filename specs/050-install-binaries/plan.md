# Implementation plan · Install a verified release archive

**Handfest** · Shell release installer · [Repository pin](repos.yaml)

## Technical approach

The Bash installer detects Linux or macOS and processor type, copies the archive and sums to private staging, verifies and inspects the archive, then replaces each target by rename. It applies private modes to the configuration and state directories before updating executables.

## Project structure

- [`packaging/install-release.sh`](../../packaging/install-release.sh)
- [`packaging/lib/checksums.sh`](../../packaging/lib/checksums.sh)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [051 · Build and attest versioned distribution artifacts](../051-build-release-artifacts/spec.md)
- [055 · Verify a first run against a time budget](../055-bootstrap-benchmark/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give an operator the full set of executables for the current host with a recoverable update path. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`1208316` · feat(packaging,scripts): 60-second bootstrap, guardrailed installer, and native Linux/macOS packaging

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
