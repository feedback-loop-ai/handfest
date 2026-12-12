# Data model · Run a permitted process with a controlled environment

## State and constraints

- `ExecSpec` contains a `PathBuf`, ordered string arguments and an environment map keyed by variable name.
- `ExecOutput` contains byte vectors for stdout and stderr plus an `i32` exit code. Unix signal exits use 128 plus the signal number.

## Type definitions

[`ExecSpec`](../../crates/handfest-exec/src/executor.rs#L21) · [`ExecOutcome`](../../crates/handfest-exec/src/executor.rs#L129)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
