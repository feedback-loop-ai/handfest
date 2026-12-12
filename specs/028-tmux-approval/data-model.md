# Data model · Route approvals to the active desktop or tmux session

## State and constraints

- Eligible tmux client records contain a validated name, activity and client flags. Selection uses the most recent eligible record.
- The popup creates a private result file containing `approved` and a newline. The parent accepts a regular file of at most 64 bytes only with this exact content.

## Type definitions

[`InternalPopupOutcome`](../../crates/handfest-approver/src/tmux_popup.rs#L31) · [`DisplayDetector`](../../crates/handfest-approver/src/tmux.rs#L424)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
