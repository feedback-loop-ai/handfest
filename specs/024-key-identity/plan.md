# Implementation plan · Create a local identity or resolve its public identifier

**Handfest** · Rust 2021 · `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

`cmd_keygen` creates an Ed25519 keypair and serializes its key file. The file branch writes with restricted permissions and prints the public ID. `run_keyid_cli` resolves the selected signing source and prints its identifier.

## Project structure

- [`crates/handfest-cli/src/keyid.rs`](../../crates/handfest-cli/src/keyid.rs)
- [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs)
- [`crates/handfest-cli/src/sign.rs`](../../crates/handfest-cli/src/sign.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [016 · Sign mandates with a local Ed25519 identity](../016-local-ed25519/spec.md)
- [025 · Initialize a Handfest profile and identify principals](../025-profile-bootstrap/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A principal can provision a local identity or share the public identifier of an existing signing method. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`fe3438c` · feat(cli,plugins): multi-interface keyid, handfest init bootstrap, install.sh, and skills

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
