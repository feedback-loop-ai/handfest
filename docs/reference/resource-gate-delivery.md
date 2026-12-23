# Resource gate delivery record

HF-203 lets a server enforce a [profiled grant](../guides/domain-profiles.md) on a resource that it owns. The [guide](../guides/embedding-facts.md#9-enforce-on-your-own-resource) describes the use. This record holds what was observed, what stays unproved, what other stories must recheck and which documents are stale.

| Revision | Full SHA |
| --- | --- |
| Planning base | `30965c255a88e464cb2a617bd68793737eaaa050` |
| Last change to code and tests, gates and coverage measured here | `5fca98d8bfb5bc39ab5e0f428f392d96af1a9e53` |

Every result was observed on 23 December 2026 by the implementer, with synthetic data, disposable keys and no network. The commits of the story after the measured revision change this record only. The story was then merged with HF-904, HF-907 and HF-205. On that tree the returned type was renamed to `GateRecord`, the shared test setup got one home, and the gates ran again: 2167 tests passed with default features and 2191 with all features, with the core, hook and packaging checks. Coverage was not measured again.

The first review found two defects of medium severity. `f55d43e` closes both, and the second review confirmed that:

* The example opened its ledger without the authenticator of stored revocations, so the first recorded revocation made every call an error. Nothing was permitted by it. The example server now opens the ledger itself, and its tests go through that same constructor.
* No test showed that a permit's checkpoint is kept where a witnessed ledger holds its checkpoints in memory. `a_permit_is_checkpointed_where_the_writer_keeps_its_checkpoints_in_memory` shows it.

The second review, at `e91646a`, found one more of medium severity. `5fca98d` was made after that review and answers it:

* The guide said that a view which returns `FactsUnavailable` always gives a denial. That is false for grants that need no field: they are decided as if the source had answered, and a permit is charged and used. The guide, the document check and the Rust documentation now say so, and `a_failed_source_neither_refuses_nor_exempts_grants_that_need_no_fact` shows it.
* The behaviour is unchanged. [HF-202](../../specs/075-hf-202/plan.md) approved it for `decide_profiled`: with no needed field a failure "marks nothing and changes nothing". The alternative is a gate that refuses every failed source. It is stricter, but it would give the gate and `decide_profiled` different decisions on the same inputs, and a refusal that the recorded inputs do not explain. A server that wants it returns an error from its use, or `ViewUnavailable` when it opens the view.

The same commit answers two notes: the guide's example looks the resource up within the caller's tenant, and `with_revocations` says that a second call replaces the first set. The third review left one finding of low severity: the signed chain, terms and policy of `write_resource_tests` and `resource_ledger_tests` were written twice. Both now take them from `crates/handfest-ledger/tests/common/resource.rs`.

## Result

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `a_permit_is_committed_and_charged_before_the_use_of_the_same_view` |
| SC-002 | Met, with a [note on publication](#a-publication-that-fails) | `write_resource_tests`, `an_error_of_the_ledger_runs_no_use_and_releases_the_view`, `an_error_of_the_other_two_ledger_methods_is_no_refusal`, `a_witness_that_refuses_leaves_no_receipt_no_charge_and_no_use`, `a_use_that_fails_or_panics_keeps_its_receipt_and_its_charge`, `a_view_or_a_source_that_panics_leaves_neither_receipt_nor_charge` |
| SC-003 | Met | `resource_ledger_tests`, `a_version_1_ledger_is_refused_by_every_method_and_keeps_its_bytes`, `resource_gate_ledger_tests` |
| SC-004 | Met | `resource_gate_order_tests`, and `resource_judgment_tests` in core |
| SC-005 | Met | `a_child_that_may_read_a_code_reads_nothing_else`, `a_child_widened_from_code_to_body_is_refused_and_recorded` |
| SC-006 | Met | `a_resource_that_cannot_be_opened_is_a_recorded_refusal_judged_again`, `every_observation_refusal_is_recorded_without_a_charge_or_a_use`, `a_fact_that_becomes_stale_before_the_commit_is_refused`, `an_exhausted_limit_is_refused_after_its_last_charge`, `a_failed_source_neither_refuses_nor_exempts_grants_that_need_no_fact` |
| SC-007 | Met | `the_view_holds_the_resource_from_before_the_observation_until_the_call_ends`, `a_change_beside_a_snapshot_view_alters_neither_the_decision_nor_the_data` |
| SC-008 | Met | `a_call_that_completes_during_the_observation_takes_the_last_charge`, `a_revocation_recorded_during_the_observation_refuses_the_call`, `a_write_from_the_clock_of_the_commit_finds_the_ledger_busy` |
| SC-009 | Met | The documentation tests of `Operation` and `Permit` |
| SC-010 | Met | `every_early_refusal_is_reproduced_byte_for_byte_from_its_record`, `a_judged_decision_is_reproduced_from_its_record_and_from_nothing_less`, `a_decision_on_a_revocation_during_the_call_is_reproduced_from_its_record`, `a_refusal_without_a_view_or_without_a_chain_is_reproduced_from_its_record` |
| SC-011 | Met | `no_observed_value_blinding_value_or_result_of_the_use_is_recorded_or_shown`, `the_debug_form_of_a_permitted_outcome_tells_only_whether_the_use_succeeded` |
| SC-012 | Met | `both_adapters_decide_record_charge_and_answer_alike`, `the_example_names_no_socket` |
| SC-013 | Met | `scripts/check-hf203-documents.py` and `scripts/check-hf202-documents.py`, both with `--self-test` |
| SC-014 | Met | The next sections |

## Gates

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 0 | |
| The same with `--all-features` | 0 | |
| `cargo clippy -p handfest-core --all-targets --no-default-features --locked --offline -- -D warnings` | 0 | |
| `cargo test --workspace --locked --offline --no-fail-fast`, second run | 0 | 1920 |
| The first run of the same command, under load | 101 | 1919, and [1 failed](#three-tests-outside-this-story-that-failed-under-load) |
| The same with `--all-features` | 0 | 1943 |
| `cargo check -p handfest-core --no-default-features --locked --offline` | 0 | |
| The same with `--target thumbv7em-none-eabihf` | 0 | |
| `cargo test -p handfest-core --no-default-features --locked --offline` | 0 | |
| `cargo run --locked --offline -p handfest-pep --example resource_server` | 0 | |
| `python3 -I scripts/check-hf203-documents.py` and `check-hf202-documents.py`, also with `--self-test` | 0 | |
| `git diff --exit-code` from the planning base for the example definitions, the core and ledger fixtures and all Cargo files | 0 | |

No test was ignored in these runs, and one outside this story failed in the first. No existing test file is changed or removed. The largest production file that this story changed is ledger `lib.rs` with 769 lines, and the largest test file is `resource_gate_tests.rs` with 1,108.

The example answers the first read of a code and shows its length alone. It refuses the second as `profile_calls_exhausted` and the read of the text as `profile_action_not_allowed`. The refused text was not opened.

The added lines that name HF-907 or HF-911 are those of this record and one list of story names in the document check. They were read, and none describes how a defect works.

`cargo doc -p handfest-ledger` with warnings denied fails on a link to `WitnessProof` in `anchored.rs`. The line is unchanged from the base, so it is not of this story.

### A publication that fails

A checkpoint file that cannot be published after the commit cannot be arranged from outside the ledger: an obstructed mark file still lets the append succeed. So the integration test covers a witness that refuses and an obstructed staged file. The failure after the commit is injected in `a_commit_that_reports_an_error_after_it_persisted_gives_no_permit_and_keeps_both`, and given to the gate by a wrapper that returns `CheckpointUnpublished`.

### Three tests outside this story that failed under load

`hf108_concurrent_mixed_chains_charge_one_permit` in `trust_ledger_tests` failed in the first default run at `5fca98d`: six of its eight writers got `Storage("database is locked")`. The machine has eight cores and had a load average above 30. The test passed in the second default run, in the run with all features and in both instrumented runs. Alone under the same load it passed 12 of 12 times at the planning base and 12 of 12 times at `5fca98d`, in 0.6 to 0.7 seconds on both. The test file is unchanged from the base. It belongs to HF-108, and its wait under load is for HF-103 to judge.

An earlier instrumented default run, at `a8a8e34`, shared eight cores with the guard trials below. Two ledger tests failed there, each with `ledger busy: ... could not be read within the 5 s wait for writers`: `readers_beside_an_upgrade_wait_and_see_one_whole_format` and `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors`. Both passed then with all features, and in every run at `5fca98d`. This story changes neither. They belong to the ledger's read path (HF-110 and earlier). Whether they need a longer wait is for HF-103 to judge.

## Coverage of changed code

Measured with `cargo +nightly-2026-10-22 llvm-cov --branch --workspace --all-targets` and a run of the example, once with default and once with all features, in a disposable copy. Only production and example lines that differ from the planning base count.

| | Changed | Reached, default | Reached, all features |
| --- | ---: | ---: | ---: |
| Lines | 653 | 651 | 651 |
| Branch arms | 22 | 22 | 22 |

| Unreached line | Reason |
| --- | --- |
| `write.rs:372`, the error of the builder in `append_denial` | The check of the time on the line before refuses every value that the builder refuses. The story changed only how the error is made |
| `write_resource.rs:111`, the last hook of a plain ledger | It settles a guard, and the hook before it never makes one. The type requires it |

`crates/handfest-pep/src/lib.rs` and `crates/handfest-ledger/src/resource.rs` have no coverage record. They hold declarations only.

## Diagnostics of the rejected programs

Stable rustdoc does not check the error code of a `compile_fail` program. These are the diagnostics of the pinned compiler, rustc 1.98.0, at `5fca98d`. They were read on a copy in which the six programs are ordinary documentation tests. Each gave exactly one error. If a program is later rejected for another reason, compare it with this table.

| Program | Diagnostic |
| --- | --- |
| `Operation` (line 40) | `E0560`: struct `Operation` has no field named `actor_key` |
| `Operation` (line 51) | `E0560`: struct `Operation` has no field named `tenant` |
| `Operation` (line 62) | `E0560`: struct `Operation` has no field named `facts` |
| `Permit` (line 126) | `E0451`: fields `receipt`, `operation` and `call` of struct `handfest_pep::Permit` are private |
| `Permit` (line 143) | `E0277`: the trait bound `handfest_pep::Permit<'_>: Clone` is not satisfied |
| `Permit` (line 169) | `E0521`: borrowed data escapes outside of closure |

## Guard removals

Each row removed one guard in its own copy of the named revision, with its own target directory, and ran `cargo test --locked --offline` for the named target. Each copy compiled and the named tests failed. All copies are deleted. The last column is the first failing assertion.

The trials found two gaps in the tests and the review a third, all closed. A refused value in a reason went unnoticed, because the test searched for another spelling of it (`a8a8e34`). A record that returned only the server's revocations went unnoticed for a revocation made during the call (`de4fa53`). The loss of a checkpoint held in memory went unnoticed (`f55d43e`).

| Guard removed | Revision | Target | Failed | At |
| --- | --- | --- | --- | --- |
| Skip the tenant check of row 1 | `df5afc0` | `resource_judgment_tests` | `of_two_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` and 2 more | `tests/resource_judgment_tests.rs:223` |
| Skip the tenant check for an unverified envelope | `df5afc0` | `resource_judgment_tests` | `an_unverified_envelope_names_no_grant_and_is_refused_after_the_tenant` and 1 more | `tests/resource_judgment_tests.rs:727` |
| Check the tenant only after the grants | `df5afc0` | `resource_judgment_tests` | `of_two_defects_the_earlier_row_gives_the_refusal` | `tests/resource_judgment_tests.rs:663` |
| Ignore the refusals of rows 3 to 6 | `df5afc0` | `resource_judgment_tests` | `of_two_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` and 1 more | `tests/resource_judgment_tests.rs:686` |
| Ignore `check_profiled_scope` | `df5afc0` | `resource_judgment_tests` | `of_two_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` | `tests/resource_judgment_tests.rs:657` |
| Ignore the trust policy | `df5afc0` | `resource_judgment_tests` | `of_two_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` and 1 more | `tests/resource_judgment_tests.rs:802` |
| Ask the policy before the scope | `df5afc0` | `resource_judgment_tests` | `of_two_defects_the_earlier_row_gives_the_refusal` | `tests/resource_judgment_tests.rs:663` |
| Build row 9 without judging rows 1 to 8 again | `df5afc0` | `resource_judgment_tests` | `an_unavailable_resource_names_every_grant_and_never_carries_a_time_out_of_range`, `of_two_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` | `tests/resource_judgment_tests.rs:686` |
| Drop the override of `fail_precondition` | `df5afc0` | `resource_judgment_tests` | `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` and 1 more | `tests/resource_judgment_tests.rs:689` |
| Check the scope of the first grant only | `df5afc0` | `resource_judgment_tests` | `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` and 1 more | `tests/resource_judgment_tests.rs:657` |
| Name no grant where no evidence is judged | `df5afc0` | `resource_judgment_tests` | `an_unavailable_resource_names_every_grant_and_never_carries_a_time_out_of_range`, `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` | `tests/resource_judgment_tests.rs:683` |
| Name the first grant only | `df5afc0` | `resource_judgment_tests` | `an_unavailable_resource_names_every_grant_and_never_carries_a_time_out_of_range`, `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` | `tests/resource_judgment_tests.rs:683` |
| On a broken chain judge the root alone | `df5afc0` | `resource_judgment_tests` | `every_early_row_refuses_with_its_own_cause_and_names_every_grant_given` and 2 more | `tests/resource_judgment_tests.rs:737` |
| Anchor no permit | `81d20cc` | `resource_ledger_tests` | `a_permit_is_checkpointed_and_a_later_witnessed_write_is_accepted`, `an_anchor_or_a_checkpoint_file_that_fails_is_an_error_and_no_permit` and 1 more | `tests/resource_ledger_tests.rs:218` |
| Skip the layout check of `write` | `81d20cc` | `write_resource_tests` | `a_version_1_ledger_is_refused_by_every_method_and_keeps_its_bytes` | `src/write_resource_tests.rs:276` |
| Charge in a second transaction after the commit | `81d20cc` | `write_resource_tests` | `a_commit_that_reports_an_error_after_it_persisted_gives_no_permit_and_keeps_both`, `a_failure_before_the_commit_leaves_neither_receipt_nor_charge` | `src/../tests/common/mod.rs:569` |
| Do not authenticate stored revocations in the screen | `81d20cc` | `resource_ledger_tests` | `a_forged_stored_revocation_stops_every_judgment_of_a_chain_and_no_unverified_call`, `stored_and_extra_revocations_both_apply_and_are_returned` | `tests/resource_ledger_tests.rs:447` |
| Reason of one clock reading, receipt of a second | `81d20cc` | `resource_ledger_tests` | `a_refusal_carries_the_reason_and_the_time_of_its_own_transaction` | `tests/resource_ledger_tests.rs:388` |
| Run the checkpoint check on a clear screen | `81d20cc` | `resource_ledger_tests` | `every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none` | `tests/resource_ledger_tests.rs:266` |
| No checkpoint check before a screened refusal | `81d20cc` | `resource_ledger_tests` | `every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none` | `tests/resource_ledger_tests.rs:261` |
| No checkpoint check before an unverified call | `81d20cc` | `resource_ledger_tests` | `every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none` | `tests/resource_ledger_tests.rs:261` |
| No checkpoint check before row 9 | `81d20cc` | `resource_ledger_tests` | `every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none` | `tests/resource_ledger_tests.rs:261` |
| Authenticate revocations on an unverified call | `81d20cc` | `resource_ledger_tests` | `a_forged_stored_revocation_stops_every_judgment_of_a_chain_and_no_unverified_call` | `tests/resource_ledger_tests.rs:462` |
| Drop the revocations of the server | `81d20cc` | `resource_ledger_tests` | `stored_and_extra_revocations_both_apply_and_are_returned` | `tests/resource_ledger_tests.rs:514` |
| Run the checks under a disabled witness policy | `81d20cc` | `resource_ledger_tests` | `a_disabled_policy_passes_every_method_through` | `tests/resource_ledger_tests.rs:294` |
| Run the use before the commit | `81d20cc` | `resource_gate_tests` | `a_permit_is_committed_and_charged_before_the_use_of_the_same_view`, `a_witness_that_refuses_leaves_no_receipt_no_charge_and_no_use`, `an_error_of_the_ledger_runs_no_use_and_releases_the_view` and 6 more | `tests/resource_gate_tests.rs:319` |
| Relax `open` to `Fn`, drop the view after observing, open another for the use | `81d20cc` | `resource_gate_tests` | `a_permit_is_committed_and_charged_before_the_use_of_the_same_view`, `a_change_beside_a_snapshot_view_alters_neither_the_decision_nor_the_data`, `the_view_holds_the_resource_from_before_the_observation_until_the_call_ends` and 7 more | `tests/resource_gate_tests.rs:327` |
| Run the use when the commit is an error | `81d20cc` | `resource_gate_tests` | `a_witness_that_refuses_leaves_no_receipt_no_charge_and_no_use`, `an_error_of_the_ledger_runs_no_use_and_releases_the_view` | `tests/resource_gate_tests.rs:472` |
| Go on when the screen is an error | `a8a8e34` | `resource_gate_tests` | `an_error_of_the_ledger_runs_no_use_and_releases_the_view` | `tests/resource_gate_tests.rs:417` |
| Never drop the view | `81d20cc` | `resource_gate_tests` | `a_view_or_a_source_that_panics_leaves_neither_receipt_nor_charge`, `a_use_that_fails_or_panics_keeps_its_receipt_and_its_charge`, `the_view_holds_the_resource_from_before_the_observation_until_the_call_ends`, `an_error_of_the_ledger_runs_no_use_and_releases_the_view` and 9 more | `tests/resource_gate_tests.rs:508` |
| Run the use on a refusal | `81d20cc` | `resource_gate_tests` | `a_fact_that_becomes_stale_before_the_commit_is_refused`, `a_revocation_recorded_during_the_observation_refuses_the_call`, `every_observation_refusal_is_recorded_without_a_charge_or_a_use`, `an_exhausted_limit_is_refused_after_its_last_charge` and 1 more | `tests/resource_gate_tests.rs:741` |
| Judge the commit at the time of the screen | `81d20cc` | `resource_gate_tests` | `a_fact_that_becomes_stale_before_the_commit_is_refused` and 3 more | `tests/resource_gate_tests.rs:571` |
| Read the clock before the transaction | `81d20cc` | `resource_gate_tests` | `a_write_from_the_clock_of_the_commit_finds_the_ledger_busy` | `tests/resource_gate_tests.rs:926` |
| Build row 9 without judging rows 1 to 8 again | `81d20cc` | `resource_gate_tests` | `a_resource_that_cannot_be_opened_is_a_recorded_refusal_judged_again` | `tests/resource_gate_tests.rs:585` |
| Name no grant at row 9 | `81d20cc` | `resource_gate_tests` | `a_resource_that_cannot_be_opened_is_a_recorded_refusal_judged_again` | `tests/resource_gate_tests.rs:569` |
| Judge with the usage of the screen, which reads none | `81d20cc` | `resource_gate_tests` | `a_call_that_completes_during_the_observation_takes_the_last_charge`, `an_exhausted_limit_is_refused_after_its_last_charge` and 3 more | `tests/resource_gate_tests.rs:493` |
| Carry the revocations from the screen | `81d20cc` | `resource_gate_tests` | `a_revocation_recorded_during_the_observation_refuses_the_call` | `tests/resource_gate_tests.rs:903` |
| Derive `Debug` on `GateRecord` | `81d20cc` | `resource_gate_tests` | `no_observed_value_blinding_value_or_result_of_the_use_is_recorded_or_shown` | `tests/resource_gate_tests.rs:1051` |
| Put the observed values in the reason | `a8a8e34` | `resource_gate_tests` | `no_observed_value_blinding_value_or_result_of_the_use_is_recorded_or_shown` and 1 more | `tests/resource_gate_tests.rs:721` |
| Observe the facts inside the transaction | `81d20cc` | `resource_gate_tests` | `a_call_that_completes_during_the_observation_takes_the_last_charge`, `a_revocation_recorded_during_the_observation_refuses_the_call` and 1 more | `tests/resource_gate_tests.rs:423` |
| Report a failed use as an error of the ledger | `a8a8e34` | `resource_gate_tests` | `a_use_that_fails_or_panics_keeps_its_receipt_and_its_charge` and 3 more | `tests/resource_gate_tests.rs:484` |
| Derive `Debug` on `GateOutcome` | `a8a8e34` | `resource_gate_tests` | `the_debug_form_of_a_permitted_outcome_tells_only_whether_the_use_succeeded`, `no_observed_value_blinding_value_or_result_of_the_use_is_recorded_or_shown` | `tests/resource_gate_tests.rs:1084` |
| Skip the tenant check of row 1 | `a8a8e34` | `resource_gate_order_tests` | `of_two_adjacent_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 2 more | `tests/resource_gate_order_tests.rs:598` |
| Ignore the refusals of rows 3 to 6 | `a8a8e34` | `resource_gate_order_tests` | `of_two_adjacent_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 3 more | `tests/resource_gate_order_tests.rs:470` |
| Ignore `check_profiled_scope` | `a8a8e34` | `resource_gate_order_tests` | `of_two_adjacent_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 1 more | `tests/resource_gate_order_tests.rs:677` |
| Ignore the trust policy | `a8a8e34` | `resource_gate_order_tests` | `of_two_adjacent_defects_the_earlier_row_gives_the_refusal`, `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 1 more | `tests/resource_gate_order_tests.rs:677` |
| Skip the tenant check for an unverified envelope | `a8a8e34` | `resource_gate_order_tests` | `an_envelope_that_does_not_verify_is_recorded_without_a_mandate` | `tests/resource_gate_order_tests.rs:519` |
| On a broken chain judge the root alone | `a8a8e34` | `resource_gate_order_tests` | `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 2 more | `tests/resource_gate_order_tests.rs:549` |
| Name no grant where no evidence is judged | `a8a8e34` | `resource_gate_order_tests` | `a_refusal_without_a_view_or_without_a_chain_is_reproduced_from_its_record`, `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 2 more | `tests/resource_gate_order_tests.rs:549` |
| Name the first grant only | `a8a8e34` | `resource_gate_order_tests` | `a_refusal_without_a_view_or_without_a_chain_is_reproduced_from_its_record`, `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 2 more | `tests/resource_gate_order_tests.rs:549` |
| Drop the override of `fail_precondition` | `a8a8e34` | `resource_gate_order_tests` | `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 1 more | `tests/resource_gate_order_tests.rs:622` |
| Ask the policy before the scope | `a8a8e34` | `resource_gate_order_tests` | `of_two_adjacent_defects_the_earlier_row_gives_the_refusal` | `tests/resource_gate_order_tests.rs:450` |
| Do not authenticate stored revocations in the screen | `a8a8e34` | `resource_gate_order_tests` | `a_forged_stored_revocation_is_an_error_where_a_chain_is_judged` and 4 more | `tests/resource_gate_order_tests.rs:574` |
| Reason of one clock reading, receipt of a second | `a8a8e34` | `resource_gate_order_tests` | `an_early_refusal_quotes_the_time_that_its_receipt_carries` | `tests/resource_gate_order_tests.rs:487` |
| Drop the revocations of the server | `a8a8e34` | `resource_gate_order_tests` | `a_revocation_that_the_server_adds_refuses_beside_the_stored_ones` | `tests/resource_gate_order_tests.rs:621` |
| Authenticate revocations on an unverified call | `a8a8e34` | `resource_gate_order_tests` | `a_forged_stored_revocation_is_an_error_where_a_chain_is_judged` | `tests/resource_gate_order_tests.rs:583` |
| Let the screen judge rows 1 and 2 only | `a8a8e34` | `resource_gate_order_tests` | `every_early_row_refuses_before_the_resource_is_opened_and_names_every_grant` and 4 more | `tests/resource_gate_order_tests.rs:470` |
| Clamp a time outside the receipt range | `a8a8e34` | `resource_gate_order_tests` | `a_clock_outside_the_receipt_range_is_an_error_for_another_tenant` | `tests/resource_gate_order_tests.rs:598` |
| Return only the revocations of the server | `de4fa53` | `resource_gate_order_tests` | `a_decision_on_a_revocation_during_the_call_is_reproduced_from_its_record` | `tests/resource_gate_order_tests.rs:784` |
| Return no usage | `a8a8e34` | `resource_gate_order_tests` | `a_judged_decision_is_reproduced_from_its_record_and_from_nothing_less` | `tests/resource_gate_order_tests.rs:750` |
| Return no revocations from the ledger | `a8a8e34` | `resource_gate_order_tests` | `every_early_refusal_is_reproduced_byte_for_byte_from_its_record` and 1 more | `tests/resource_gate_order_tests.rs:623` |
| Judge the structure while loading envelopes | `a8a8e34` | `resource_gate_order_tests` | `both_envelope_loaders_leave_the_structure_to_the_gate` and 4 more | `tests/resource_gate_order_tests.rs:544` |
| Accept another definition than the reference names | `a8a8e34` | `resource_gate_order_tests` | `a_gate_is_not_made_from_another_definition_than_the_reference_names` | `tests/resource_gate_order_tests.rs:637` |
| Ignore `check_profiled_scope` | `a8a8e34` | `resource_example_tests` | `a_child_that_may_read_a_code_reads_nothing_else` and 1 more | `tests/resource_example_tests.rs:149` |
| On a broken chain judge the root alone | `a8a8e34` | `resource_example_tests` | `a_child_widened_from_code_to_body_is_refused_and_recorded` and 1 more | `tests/resource_example_tests.rs:172` |
| REST adapter: map headers to the code action | `a8a8e34` | `resource_example_tests` | `both_adapters_decide_record_charge_and_answer_alike` and 1 more | `tests/resource_example_tests.rs:148` |
| MCP adapter: drop the tenant | `a8a8e34` | `resource_example_tests` | `both_adapters_decide_record_charge_and_answer_alike` | `tests/resource_example_tests.rs:278` |
| MCP adapter: accept unknown arguments | `a8a8e34` | `resource_example_tests` | `a_request_that_states_a_caller_or_names_no_message_is_not_decided` | `tests/resource_example_tests.rs:317` |
| REST adapter: show the error of the ledger | `a8a8e34` | `resource_example_tests` | `an_error_of_the_ledger_is_shown_without_its_cause` | `tests/resource_example_tests.rs:333` |
| Name a socket type | `a8a8e34` | `resource_example_tests` | `the_example_names_no_socket` | `tests/resource_example_tests.rs:352` |
| Add `actor_key` to `Operation` | `a8a8e34` | `documentation tests` | `resource::Operation (line 40) - compile fail` and 1 more | The rejected program compiles |
| Add `tenant` to `Operation` | `a8a8e34` | `documentation tests` | `resource::Operation (line 51) - compile fail` and 1 more | The rejected program compiles |
| Add `facts` to `Operation` | `a8a8e34` | `documentation tests` | `resource::Operation (line 62) - compile fail` and 1 more | The rejected program compiles |
| Make the members of `Permit` public | `a8a8e34` | `documentation tests` | `resource::Permit (line 126) - compile fail` | The rejected program compiles |
| Derive `Clone` on `Permit` | `a8a8e34` | `documentation tests` | `resource::Permit (line 143) - compile fail` | The rejected program compiles |
| Give the use one lifetime that the caller chooses | `a8a8e34` | `documentation tests` | `resource::Permit (line 169) - compile fail` | The rejected program compiles |
| Ignore the stored revocations | `a8a8e34` | `resource_gate_ledger_tests` | `the_gate_and_the_shipped_command_share_one_ledger` | `tests/resource_gate_ledger_tests.rs:144` |
| Lose the typed cause in the two earlier evaluators | `de4fa53` | `resource_judgment_tests` | `typed_causes_change_no_output_of_the_two_profile_aware_evaluators` | `tests/resource_judgment_tests.rs:99` |
| Judge the commit without the observations | `a8a8e34` | `resource_judgment_tests` | `a_permit_has_the_bytes_of_the_profiled_evaluator_and_every_input_can_change_the_result`, `an_observation_or_signed_condition_refuses_as_the_profiled_evaluator_does` and 2 more | `tests/resource_judgment_tests.rs:230` |
| Append a row on a clear screen | `a8a8e34` | `resource_ledger_tests` | `a_clear_screen_leaves_the_file_unchanged` and 2 more | `tests/resource_ledger_tests.rs:361` |
| Clamp a time outside the receipt range | `a8a8e34` | `resource_ledger_tests` | `a_clock_outside_the_receipt_range_is_an_error_where_no_evidence_is_judged` | `tests/resource_ledger_tests.rs:480` |
| Return a refusal when recording row 9 is an error | `a8a8e34` | `resource_gate_tests` | `an_error_of_the_other_two_ledger_methods_is_no_refusal` | `tests/resource_gate_tests.rs:447` |
| Accept a version 1 layout for writing | `de4fa53` | `resource_gate_ledger_tests` | `a_version_1_ledger_does_not_open_for_the_gate_and_keeps_its_bytes` | `tests/resource_gate_ledger_tests.rs:168` |
| Do not keep a checkpoint held in memory | `f55d43e` | `resource_ledger_tests` | `a_permit_is_checkpointed_where_the_writer_keeps_its_checkpoints_in_memory` | `tests/resource_ledger_tests.rs:251` |
| Example: open the ledger without the authenticator | `f55d43e` | `resource_example_tests` | `both_adapters_decide_record_charge_and_answer_alike` | `tests/resource_example_tests.rs:273` |
| Refuse every failed source as a resource that cannot be opened | `5fca98d` | `resource_gate_tests` | `a_failed_source_neither_refuses_nor_exempts_grants_that_need_no_fact`, `every_observation_refusal_is_recorded_without_a_charge_or_a_use` and 1 more | `tests/resource_gate_tests.rs:737` |
| Decide and charge twice where the grants need no field | `5fca98d` | `resource_gate_tests` | `a_failed_source_neither_refuses_nor_exempts_grants_that_need_no_fact` | `tests/resource_gate_tests.rs:737` |

The document checks show the same for each statement, false sentence and macro with `--self-test`.

## What stays unproved

The gate cannot check the server that embeds it. A permit does not show that the view held the resource still, that the server used only the resource and the action of the permit, that no other path reached the resource, that a use took effect or took effect only once, or that the server's authentication named the right caller. The [guide](../guides/embedding-facts.md#what-stays-unproved) states this to embedders.

* **The shipped commands still refuse profiled grants.** `handfest check`, `handfest request`, the approver and the three proxies have no definitions. This story enables none of them.
* The gate was not built into a real server. The example holds synthetic messages in memory and opens no connection.
* The server owes a clock, a revocation authenticator and a witness that never wait for the resource or the ledger. No test here can show that of another server's code.
* Handfest stores no recorded inputs. HF-212 owns that.

## Rechecks with unmerged stories

The rows were written before any of these stories was merged. Repeat each one on the tree that holds both changes. The rows of HF-904, HF-907 and HF-205 were checked on the merged tree by its reviewers:

* **HF-904:** `resource_gate_ledger_tests` passes, and no installed guidance claims that a shipped command enforces a profiled grant.
* **HF-907:** the approver tests pass, and this story changes no approver or Cargo file.
* **HF-205:** a candidate set refuses a profiled chain, so a choice cannot pass the gate by. The gate takes one chain and needs no row for a no match. Both charge through one function, and interleaved writers on one ledger left exact counters.

HF-212, HF-911 and HF-103 are open.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-907 | `crates/handfest-approver`, its `Cargo.toml`, `Cargo.lock`, `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md`, `docs/reference/cli.md`, `README.md`, the quickstart and folder guides | Both stories' statements stay in `ARCHITECTURE.md`, the security model and the status page. The approver still refuses a profiled request before any prompt. Run the dependency and license checks on the merged lock file. This story's checks for unchanged lock and test files hold only on its own branch |
| HF-904 | `crates/handfest-cli` (`main.rs`, new modules), `plugins`, `ARCHITECTURE.md` (the CLI row of the crate table), `docs/reference/cli.md`, the quickstart, `packaging/README.md` | `resource_gate_ledger_tests` passes with its `revoke` command. No installed guidance claims that a shipped command enforces a profiled grant. A revocation made by its documented steps on a shared ledger refuses the gate. The CLI reference keeps its refusal wording |
| HF-205 | Core `gate.rs`, `gate/evaluation.rs`, `gate/evaluation/scope.rs`, `gate/profiled.rs`, `gate/resource.rs`, `trust.rs`, `lib.rs`, `receipt/mod.rs`. Ledger `lib.rs`, `resource.rs`, `write.rs` (the shared `append_and_charge`), `write_resource.rs`, `anchored.rs`, `anchored_resource.rs`, `sqlite_trust.rs` (a comment). Pep `engine.rs`, `lib.rs`, `resource.rs`. `ARCHITECTURE.md`, the security model, status page, receipt and CLI references | Selection must not bypass the order, tenant, policy, scope or definition checks. It must charge only the chosen chain on the gate path too, and keep the typed causes. Recheck the exports and which mandate IDs a refusal names when several chains were considered. Decide whether its no-match outcome needs a row and a cause. Each story's statements stay in the shared documents |
| HF-212 | Core `gate.rs`, `gate/evaluation.rs`, `gate/profiled.rs`, `gate/resource.rs`, `lib.rs`, `receipt/mod.rs`. Ledger `lib.rs`, `resource.rs`, `write.rs`, `write_resource.rs`, `anchored.rs`, `anchored_resource.rs`, `sqlite_trust.rs` (a comment). Pep `engine.rs`, `lib.rs`, `resource.rs`. `ARCHITECTURE.md`, the receipt and CLI references, the embedding guide, security model and status page | It can record every member of `GateRecord` and the question's inputs, the policy bytes and tenant among them. Its replay reaches the resource functions and not only `authorize_profiled_v2`. Redaction keeps values, totals and blinding out of all output. Where it stores inputs, those of a gate receipt commit in the same transaction as the receipt and its charges, on a plain and a witnessed ledger, for all four appending methods of `ResourceLedger`, `record_resource_unverified` included. The envelopes that did not verify never reach the gate, so it has to add them to that call. No gate receipt is left without its inputs |
| HF-911 | `crates/handfest-approver`. Statements that name it in `README.md`, `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md`, `docs/reference/cli.md`, the quickstart, the folder guides and the product brief | This story changes no prompt code and leaves each statement in place. A profiled draft is still refused before any prompt. Older delivery and evidence records that name it are history and are not changed |
| HF-103 | `crates/handfest-http/tests/hf903_http_tests.rs`. The targets `resource_ledger_tests`, `resource_gate_tests`, `resource_gate_order_tests`, `resource_example_tests`, `resource_gate_ledger_tests` and the module `write_resource_tests` | It owns the load-sensitive HTTP target, which this story does not change. Repeat this story's tests with concurrent gates and a busy ledger under its changes |

## Stale documents, left unchanged

Both are refreshed once before the release rehearsal.

* [Product brief](../product-brief.md), lines 130 (the stories it builds on), 136 (HF-203 row), 252 (contract of an embedded server), 272 (`handfest-core`), 274 (`handfest-ledger`), 275 (`handfest-pep`), 278 (`handfest-http`) and 288 (embedded resource authorization). Its line links into core `gate.rs` on 272 and 287 and into ledger `write.rs` on 44 and 327 shift.
* [P-256 review packet](p256-review-packet.md): the digest rows and expected results of core `gate.rs` and `gate/evaluation.rs`, on lines 172, 173, 218 and 219. Its file list does not name `gate/evaluation/scope.rs`, which takes checks out of a listed file. `scripts/check-review-packet.py` already fails at the planning base.
