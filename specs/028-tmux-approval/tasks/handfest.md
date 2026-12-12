# Handfest tasks · Route approvals to the active desktop or tmux session

[Feature](../spec.md) · [Implementation plan](../plan.md) · [Evidence by story](../checklists/requirements.md)

## US1 · Select a review surface

- [X] T001 [US1] Select a review surface in [`crates/handfest-approver/src/tmux.rs`](../../../crates/handfest-approver/src/tmux.rs) (FR-001, FR-002).
- [X] T002 [US1] Check SC-001 against [`crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs) with `auto_prompt_covers_all_three_branches_and_re_evaluates_per_request`.

## US2 · Require one completed answer

- [X] T003 [US2] Require one completed answer in [`crates/handfest-approver/src/tmux.rs`](../../../crates/handfest-approver/src/tmux.rs) (FR-003, FR-004).
- [X] T004 [US2] Check SC-002 against [`crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs`](../../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs) with `tmux_prompt_fails_closed_on_missing_empty_denied_yes_and_nonzero_exit`.

## Dependencies

T002 checks T001 and T004 checks T003. The two sets of evidence can be reviewed independently against the same [pinned tree](../repos.yaml).
