# Quickstart · Route approvals to the active desktop or tmux session

## Setup

On Linux, automatic desktop detection uses nonempty `DISPLAY` or `WAYLAND_DISPLAY`. Simulated tmux fixtures cover missing clients and timed-out popups.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-approver --test tmux_and_auto_prompt_tests
```

## Expected results

- Only the most recent eligible attached client is selected for one popup.
- A missing, invalid or late confirmation produces zero approvals.

The selected local command passed (11 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-approver/src/tmux.rs`](../../crates/handfest-approver/src/tmux.rs) | Implementation | `38cb248` |
| [`crates/handfest-approver/src/tmux_popup.rs`](../../crates/handfest-approver/src/tmux_popup.rs) | Implementation | `38cb248` |
| [`crates/handfest-approver/src/main.rs`](../../crates/handfest-approver/src/main.rs) | Implementation | `bf60f45` |
| [`crates/handfest-approver/src/tmux_tests.rs`](../../crates/handfest-approver/src/tmux_tests.rs) | Verification | `38cb248` |
| [`crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs`](../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs) | Verification | `38cb248` |
