# Implementation plan · Check the locked workspace and embedded core

**Handfest** · Cargo and GitHub Actions · [Repository pin](repos.yaml)

## Technical approach

The workflow installs Rust 1.98.0, formatting and lint components and the Thumb target on Ubuntu. It runs separate core checks before workspace linting, testing and hook checks. The manifest and lockfile describe the shared build graph.

## Project structure

- [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)
- [`Cargo.toml`](../../Cargo.toml)
- [`Cargo.lock`](../../Cargo.lock)
- [`rust-toolchain.toml`](../../rust-toolchain.toml)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [001 · Canonical mandate text and identifiers](../001-mandate-language/spec.md)
- [049 · Check non-MCP tool calls before execution](../049-claude-tool-hook/spec.md)
- [051 · Build and attest versioned distribution artifacts](../051-build-release-artifacts/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Tell contributors whether a proposed change builds and passes the common checks, including the portable policy core. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`631936b` · feat(plugins,ledger,cli,core): harness integrations, atomic open_existing, and pure no_std core::policy

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
