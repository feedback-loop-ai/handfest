# Implementation plan · Review the exact terms in a terminal or desktop prompt

**Handfest** · Rust 2021 · `handfest-approver` · [Repository pin](repos.yaml)

## Technical approach

`WysiwysPromptView` validates canonical round trips, display characters, signer and mandate ID, then formats the full review. TtyPrompt reads a bounded answer from the controlling terminal. DesktopPrompt runs a platform dialog with the display supplied as data.

## Project structure

- [`crates/handfest-approver/src/prompt.rs`](../../crates/handfest-approver/src/prompt.rs)
- [`crates/handfest-approver/src/signer.rs`](../../crates/handfest-approver/src/signer.rs)
- [`crates/handfest-approver/src/daemon.rs`](../../crates/handfest-approver/src/daemon.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [026 · Request a verified signature through a Unix socket](../026-approval-transport/spec.md)
- [028 · Route approvals to the active desktop or tmux session](../028-tmux-approval/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · A principal can see the canonical grant, validity and signing identity before making an explicit approval decision. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`044f72c` · feat(approver,cli): out-of-band WYSIWYS signing daemon

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
