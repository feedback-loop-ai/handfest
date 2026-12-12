# Implementation plan · Run a permitted process with a controlled environment

**Handfest** · Rust 2021 · `handfest-exec` · [Repository pin](repos.yaml)

## Technical approach

`ExecProxy::execute` records mapping failures or sends the mapped action to `GateEngine`. On permit it resolves `pass_env` and `env_secrets` and builds `ExecSpec`. `OsCommandExecutor` launches the program directly with `Command::env_clear` and captures both streams.

## Project structure

- [`crates/handfest-exec/src/executor.rs`](../../crates/handfest-exec/src/executor.rs)
- [`crates/handfest-exec/src/main.rs`](../../crates/handfest-exec/src/main.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [034 · Shared authorization for a verified mandate chain](../034-shared-authorization/spec.md)
- [035 · Load operator credentials after authorization](../035-credential-delivery/spec.md)
- [036 · Map command flags to actions and facts](../036-command-mapping/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Run an operator-selected program after authorization and return its output and status to the caller. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4400ae3` · feat(pep,exec,http,mcp): extract shared handfest-pep and add zero-dep handfest-exec & handfest-http PEPs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
