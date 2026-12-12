# Requirements checklist · Route approvals to the active desktop or tmux session

[Requirements](../spec.md) · [Tasks](../tasks/handfest.md) · [Run instructions](../quickstart.md)

Rust test functions below locate the evidence at `8c38fc6`. Checked items indicate traceability. [Verification limits](../../assurance.md) apply.

## US1 · Select a review surface

- [X] FR-001 and FR-002 define the outcome for T001. T002 checks SC-001.
- [X] Only the most recent eligible attached client is selected for one popup.

- [`auto_prompt_covers_all_three_branches_and_re_evaluates_per_request`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs#L665)
- [`tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs#L261)
- [`tmux_prompt_fails_closed_when_no_attached_client_or_invalid_client`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs#L199)

## US2 · Require one completed answer

- [X] FR-003 and FR-004 define the outcome for T003. T004 checks SC-002.
- [X] A missing, invalid or late confirmation produces zero approvals.

- [`tmux_prompt_fails_closed_on_missing_empty_denied_yes_and_nonzero_exit`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs#L314)
- [`tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs#L568)
- [`tmux_internal_popup_binary_rejects_two_separate_stdin_writes_yes_then_no`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs#L777)
- [`tmux_prompt_passes_millisecond_timeout_never_exceeding_remaining_budget`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs#L732)

## Scope check

- [X] The [contract](../contracts/README.md) describes the caller boundary and compatibility.
- [X] The [plan](../plan.md) links the implementation, adjacent responsibilities and known limits.
