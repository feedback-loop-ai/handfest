# Contract · Run a permitted process with a controlled environment

## Inputs, outputs and failures

`handfest-exec` takes a logical `--command` and trailing flags. A refusal writes single-line `handfest_denied` JSON to stderr with `reason` and `receipt_hash`. Wrapper failures use `exec_error` with a code.

## Implementation entry points

[`OsCommandExecutor`](../../../crates/handfest-exec/src/executor.rs#L82) · [`ExecProxy`](../../../crates/handfest-exec/src/executor.rs#L191)

## Compatibility

The process wrapper added a CLI on top of shared authorization. Preserve child status propagation and the distinct structured wrapper errors for scripts.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
