# Implementation plan · Route approvals to the active desktop or tmux session

**Handfest** · Rust 2021 · `handfest-approver` · [Repository pin](repos.yaml)

## Technical approach

AutoPrompt chooses a desktop when a display is available and otherwise queries tmux. TmuxPrompt writes the review into a private directory and invokes the internal popup. The popup checks for trailing input before creating a confirmation and the parent validates the result.

## Project structure

- [`crates/handfest-approver/src/tmux.rs`](../../crates/handfest-approver/src/tmux.rs)
- [`crates/handfest-approver/src/tmux_popup.rs`](../../crates/handfest-approver/src/tmux_popup.rs)
- [`crates/handfest-approver/src/main.rs`](../../crates/handfest-approver/src/main.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [026 · Request a verified signature through a Unix socket](../026-approval-transport/spec.md)
- [027 · Review the exact terms in a terminal or desktop prompt](../027-approval-display/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · An operator on a headless host can review an approval in an attached interactive tmux client. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`38cb248` · feat(approver,mcp,plugins): tmux/auto popup prompts, systemd user service, and fail-closed MCP chain hot-reload

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
