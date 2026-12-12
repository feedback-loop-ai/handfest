# Contract · Route approvals to the active desktop or tmux session

## Inputs, outputs and failures

`--prompt auto` is the default. `--prompt tmux` explicitly selects the popup path. An unavailable client, unsuccessful command or missing confirmation prevents approval. Timeout triggers a best-effort popup dismissal.

## Implementation entry points

[`AutoPrompt`](../../../crates/handfest-approver/src/tmux.rs#L464) · [`TmuxPrompt`](../../../crates/handfest-approver/src/tmux.rs#L351)

## Compatibility

Automatic routing adds a headless review path alongside the existing explicit desktop and terminal choices. Selecting tmux explicitly overrides desktop detection on macOS.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
