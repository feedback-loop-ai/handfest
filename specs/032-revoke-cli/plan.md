# Implementation plan · Issue and record a signed withdrawal from the CLI

**Handfest** · Rust 2021 · `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

The revoke command resolves the target and actor, signs the statement, checks and writes any requested output, then optionally records it through `record_revocation_with_witness`.

## Project structure

- [`crates/handfest-cli/src/revoke.rs`](../../crates/handfest-cli/src/revoke.rs)
- [`crates/handfest-cli/src/witness.rs`](../../crates/handfest-cli/src/witness.rs)
- [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs)
- [`crates/handfest-cli/Cargo.toml`](../../crates/handfest-cli/Cargo.toml)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [007 · Authority and timing for mandate and key revocation](../007-revocation-authority/spec.md)
- [011 · Durable revocation records and enforcement](../011-persisted-revocations/spec.md)
- [013 · Checkpoint policies and verification of ledger history](../013-witness-checkpoints/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A grantor can withdraw a grant or key at a specified time and retain a signed statement for later checks. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`ea58445` · feat(protocol,cli,mcp): implement HANDFEST REVOKE v1 cryptographic grant revocation

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
