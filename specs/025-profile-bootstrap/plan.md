# Implementation plan · Initialize a Handfest profile and identify principals

**Handfest** · Rust 2021 · `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

PrincipalKeyArgs selects one principal source. The initializer resolves directory precedence, checks Git ancestry, prepares directories, opens and verifies the ledger and creates or reuses the agent key. It publishes the public profile with a temporary file and returns InitSummary.

## Project structure

- [`crates/handfest-cli/src/init.rs`](../../crates/handfest-cli/src/init.rs)
- [`crates/handfest-cli/src/keyid.rs`](../../crates/handfest-cli/src/keyid.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [010 · SQLite ledger creation, access modes and schema checks](../010-ledger-opening/spec.md)
- [024 · Create a local identity or resolve its public identifier](../024-key-identity/spec.md)
- [047 · Install the review skills and local templates](../047-install-harness-skills/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Operators can prepare a reusable configuration directory and give agents the public identifiers needed to draft grants. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`fe3438c` · feat(cli,plugins): multi-interface keyid, handfest init bootstrap, install.sh, and skills

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
