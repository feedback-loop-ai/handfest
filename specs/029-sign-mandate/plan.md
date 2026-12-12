# Implementation plan · Prepare and sign canonical terms from the CLI

**Handfest** · Rust 2021 · `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

The command parser routes drafts through `cmd_fmt` or `cmd_sign`. Signer resolution returns a MandateSigner for the selected source. The signed envelope is serialized to standard output or the selected file.

## Project structure

- [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs)
- [`crates/handfest-cli/src/sign.rs`](../../crates/handfest-cli/src/sign.rs)
- [`crates/handfest-cli/Cargo.toml`](../../crates/handfest-cli/Cargo.toml)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [001 · Canonical mandate text and identifiers](../001-mandate-language/spec.md)
- [015 · Verify chains across signing schemes](../015-anchor-dispatch/spec.md)
- [030 · Verify an ordered delegation from the CLI](../030-verify-chain/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A grantor can review the canonical draft and issue a signed file bound to the named signer. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`04f08b8` · feat(slice-2): handfest-anchors

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
