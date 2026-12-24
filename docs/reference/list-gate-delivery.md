# List gate delivery record (HF-204)

What the list gate delivery proves, what it leaves open, and what other stories must check again. The [guide](../guides/embedding-facts.md#11-list-and-search-your-own-resources) describes the use, and the [plan](../../specs/077-hf-204/plan.md) the design.

| Revision | Full SHA |
| --- | --- |
| Planning base | `0c6879fb957f544b66edcb10811ffd7184ab5341` |
| Last change to code and tests, checks run here | `4a4072a5334c1e7634ea8a0faee89e8e9aa17162` |
| Coverage | `0d29990f2e3b60f7443b27023ac26d2737e04911` |
| Guard removals | `2671ffa544852775fe807115fd45d5caa1d0dd27`, one named below at `0d29990f`, and those after the review at `4a4072a5` |

Every result was observed on 24 December 2026 by the implementer, with synthetic data, disposable keys and no network. From `0d29990f` to `4a4072a5` no line of the library or the example outside unit tests changed. The commits after `4a4072a5` change this record only.

## Result

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `a_page_holds_exactly_the_permitted_rows_and_the_asked_fields`, `a_term_in_a_field_that_was_not_asked_for_gives_no_hit`, `a_gate_needs_the_pinned_definition_and_a_description_that_it_supports`, `a_row_is_returned_exactly_when_single_reads_of_its_fields_are_permitted`, `a_policy_that_differs_by_action_hides_the_rows_whose_single_reads_it_refuses` |
| SC-002 | Met | `each_check_refuses_one_call_before_the_next_one_and_charges_nothing`, `each_check_refuses_with_its_code_and_the_first_failing_one_wins`, `each_refusal_has_its_typed_cause` |
| SC-003 | Met | `list_paired_tests` |
| SC-004 | Met | `a_page_is_full_exactly_when_enough_rows_are_visible`, `an_all_hidden_and_an_empty_collection_give_the_same_answer_for_one_call_each`, `match_and_order_see_the_values_of_one_visible_row_and_nothing_of_a_hidden_one`, `the_view_holds_the_rows_from_the_opening_through_the_commit_until_the_call_ends` |
| SC-005 | Met | `every_page_charges_the_exact_totals_of_its_rows_on_both_grants`, `a_limit_of_ten_rows_counts_eight_visible_ones_beside_five_hundred_hidden`, `a_page_over_a_limit_is_refused_whole_and_a_smaller_one_passes` |
| SC-006 | Met | `of_two_calls_for_the_last_call_or_the_last_row_one_gets_a_page`, `what_changes_between_observation_and_commit_is_judged_at_the_commit`, `write_list_tests`, `list_ledger_tests`, `list_audit_cli_tests` |
| SC-007 | Met | `cursors_visit_every_visible_row_once_and_serve_no_other_call`, `list_statement_tests` |
| SC-008 | Met | `each_left_out_row_is_in_the_record_with_its_cause_and_changes_nothing_for_the_caller`, `ids_values_facts_and_terms_are_in_no_receipt_reason_or_debug_text` |
| SC-009 | Met | `every_outcome_is_reproduced_from_the_returned_record`, `a_page_and_its_causes_are_reproduced_and_one_change_is_noticed`, `equal_calls_with_two_secrets_differ_wherever_the_call_is_bound`, the unit tests of `gate/list/statement.rs` |
| SC-010 | Met | `list_example_tests` and the run of the example |
| SC-011 | Met | `single_action_frozen_tests`, which also pass on the unchanged sources of the planning base |
| SC-012 | Met | `scripts/check-hf204-documents.py` with `--self-test`, and the next sections |
| SC-013 | Met | `a_page_holds_exactly_the_rows_whose_single_reads_are_permitted` and the other tests of `list_action_facts_tests`; in core `a_judged_action_without_a_set_leaves_the_row_out_and_another_set_is_not_read` |
| SC-014 | Met | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers`, `a_condition_that_accepts_another_count_still_needs_one`, `a_row_count_that_only_a_limit_sums_is_the_gates_own`; in core `a_condition_of_a_child_alone_has_the_row_count_judged_on_the_source` |

## What stays unproved

* That the candidates of a server are the rows of the named collection, chosen without regard to the term and the cursor.
* That a server's state stayed the same during a call, and that no row depends on another.
* That an answer was made for the action that was asked about. An observation names no action.
* That a row-count field is one for every row, where only a sum limit reads it.
* That the time of a call does not depend on hidden rows. It does.
* That no other path reaches the rows.

## Checks

At `4a4072a5`:

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 0 | |
| The same with `--all-features` | 0 | |
| `cargo clippy -p handfest-core --all-targets --no-default-features --locked --offline -- -D warnings` | 0 | |
| `cargo test --workspace --locked --offline --no-fail-fast` | 0 | 2278 |
| The same with `--all-features` | 0 | 2302 |
| `cargo check -p handfest-core --no-default-features --locked --offline` | 0 | |
| The same with `--target thumbv7em-none-eabihf` | 0 | |
| `cargo test -p handfest-core --no-default-features --locked --offline` | 0 | |
| The test commands and the example of the [quickstart](../../specs/077-hf-204/quickstart.md) | 0 | |
| `python3 -I scripts/check-hf204-documents.py`, and those of HF-202, HF-203 and HF-205, each also with `--self-test` | 0 | |
| `git diff --exit-code` from the planning base for all Cargo files, `deny.toml`, the toolchain file, the core and ledger fixtures and `examples/resource_server` | 0 | |

No test was ignored. No existing test file is changed or removed: every changed file under a `tests` directory is new. One required sentence of the HF-203 document check is replaced by a longer one that names both gates. The largest production file of this story is ledger `lib.rs` with 773 lines, and its largest test file is `list_judgment_tests.rs` with 1,328. Clippy holds the limits for functions.

The example lists two codes and then one. It refuses the request for bodies as `profile_action_not_allowed` before the mailbox is opened.

`cargo doc -p handfest-ledger` with warnings denied fails on a link to `WitnessProof` in `anchored.rs`. The file is unchanged from the base, so this is not of this story. Core and pep pass.

### Two tests outside this story that failed under load

The machine has eight cores and had a load average above 100 from other work. Both tests stopped with "ledger busy: ... could not be read within the 5 s wait for writers", and neither they nor the code they test is changed here.

| Test | Failed | Passed |
| --- | --- | --- |
| `readers_beside_an_upgrade_wait_and_see_one_whole_format` in `read_gate_v2_tests.rs` (HF-110) | Once, in the default run at `f65b1bd0` | Five of five times alone right after it, in the run with all features at `f65b1bd0`, and in both runs at `0d29990f` and above |
| `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors` in `hardening_and_denial_tests.rs` | Once, in a run with all features at `9b73d5e7` | In the repeated run at `9b73d5e7`, and in both runs at `0d29990f` and above |

The [record of HF-203](resource-gate-delivery.md#three-tests-outside-this-story-that-failed-under-load) names the same two. Whether they need a longer wait is for HF-103 to judge.

## Coverage of changed code

Measured at `0d29990f` with `cargo +nightly-2026-10-22 llvm-cov --branch --all-targets` for core, ledger and pep and a run of the example, once with default and once with all features. Both gave the same numbers. Only production and example lines that differ from the planning base count.

| | Lines | Reached | Branch arms | Reached |
| --- | ---: | ---: | ---: | ---: |
| Library | 1339 | 1338 | 102 | 102 |
| Example | 226 | 220 | 6 | 5 |

| Unreached | Reason |
| --- | --- |
| `write_list.rs:65`, the last hook of a plain ledger | It settles a guard, and the hook before it never makes one. The type requires it. The resource gate has the same line |
| Example `server.rs:104`, an observation that is refused | Each field is answered once, so none can repeat |
| Example `server.rs:115`, a field of another name | The gate asks only for the four fields of the description |
| Example `server.rs:149`, a gate that cannot be built | The definition and the description are fixed. The gate's own tests show each error |
| Example `main.rs:38`, `39` and `57`, with one branch arm: a refused page of codes, and a permitted page of bodies | The demo has fixed grants and requests. `list_example_tests` shows both kinds of answer |

The ledger's `list.rs` and `resource.rs` and pep `lib.rs` have no coverage record. They hold declarations only.

## Guard removals

Each trial changed one place in a disposable copy with its own target directory, compiled, and ran `cargo test --offline --locked --no-fail-fast` for the file of the named test. That test failed. The last column is the first failing assertion. All copies are deleted.

These closing trials found one gap, now closed: `a_term_in_a_field_that_was_not_asked_for_gives_no_hit` said that the order field is not searched, and looked for a term that its order values did not hold. It now looks for the order value itself (`0d29990f`).

| Criterion | Guard removed | Failed | First at |
| --- | --- | --- | --- |
| SC-001 | Accept a list action that the definition does not declare | `a_description_that_the_definition_does_not_support_is_refused` | `core/tests/list_judgment_tests.rs:540` |
| SC-001 | Accept a field action that the definition does not declare | `a_description_that_the_definition_does_not_support_is_refused` | `core/tests/list_judgment_tests.rs:540` |
| SC-001 | Accept a list action that also reads a field | `a_description_that_the_definition_does_not_support_is_refused` | `core/tests/list_judgment_tests.rs:540` |
| SC-001 | Accept a row-count field of another type | `a_description_that_the_definition_does_not_support_is_refused` | `core/tests/list_judgment_tests.rs:540` |
| SC-001 | Accept a field that is described twice | `a_description_that_the_definition_does_not_support_is_refused` | `core/tests/list_judgment_tests.rs:540` |
| SC-001 | Do not check `ALLOW` and `ON` on a row | `a_row_is_returned_exactly_when_single_reads_of_its_fields_are_permitted` and 1 more | `core/tests/list_judgment_tests.rs:1026` |
| SC-001 | Do not ask the policy about a row | `a_row_is_returned_exactly_when_single_reads_of_its_fields_are_permitted` and 1 more | `core/tests/list_judgment_tests.rs:1026` |
| SC-001 | Ignore the signed conditions on a row | `a_defect_in_one_set_names_its_action_and_fresh_sets_of_others_renew_nothing` and 6 more | `core/tests/list_judgment_tests.rs:657` |
| SC-001 | Admit rows outside `ON` or the policy | `a_page_and_its_causes_are_reproduced_and_one_change_is_noticed` and 2 more | `pep/tests/list_gate_tests.rs:698` |
| SC-001 | Return the order field although it was not asked for | `a_page_holds_exactly_the_permitted_rows_and_the_asked_fields` | `pep/tests/list_gate_tests.rs:72` |
| SC-001 | Accept a description without its order field | `a_gate_needs_the_pinned_definition_and_a_description_that_it_supports` | `pep/tests/list_gate_tests.rs:319` |
| SC-001 | Match the term against the order field too | `a_term_in_a_field_that_was_not_asked_for_gives_no_hit` | `pep/tests/list_gate_tests.rs:98` |
| SC-002 | Ignore the refusals of rows 1 to 4 | `each_check_refuses_with_its_code_and_the_first_failing_one_wins` and 1 more | `core/tests/list_judgment_tests.rs:351` |
| SC-002 | Ignore the refusal of row 6 | `each_refusal_has_its_typed_cause` | `core/tests/list_judgment_tests.rs:399` |
| SC-002 | Accept 17 fields | `a_request_outside_its_bounds_is_refused_before_its_vocabulary_is_judged` | `core/tests/list_judgment_tests.rs:448` |
| SC-002 | Accept a field that is asked for twice | `a_request_outside_its_bounds_is_refused_before_its_vocabulary_is_judged` | `core/tests/list_judgment_tests.rs:446` |
| SC-002 | Accept a term of 257 bytes | `a_request_outside_its_bounds_is_refused_before_its_vocabulary_is_judged` | `core/tests/list_judgment_tests.rs:446` |
| SC-002 | Accept a term without a searchable field | `a_request_outside_its_bounds_is_refused_before_its_vocabulary_is_judged` and 1 more | `core/tests/list_judgment_tests.rs:446` |
| SC-002 | Open the collection for a refused call | `each_check_refuses_one_call_before_the_next_one_and_charges_nothing` and 1 more | `pep/tests/list_gate_tests.rs:245` |
| SC-002 | Accept one candidate more than the bound | `each_check_refuses_one_call_before_the_next_one_and_charges_nothing` and 1 more | `pep/tests/list_gate_tests.rs:672` |
| SC-002 | Drop the revocations of the server at the gate | `revocations_of_the_server_apply_beside_the_stored_ones` | `pep/tests/list_gate_tests.rs:764` |
| SC-002 | Accept a page limit of zero | `a_request_outside_its_bounds_is_refused_before_its_vocabulary_is_judged` and 1 more | `core/tests/list_judgment_tests.rs:446` |
| SC-002 | Do not check the action of each field for the call | `each_check_refuses_with_its_code_and_the_first_failing_one_wins` and 1 more | `core/tests/list_judgment_tests.rs:351` |
| SC-002 | Ignore the refusal of the policy | `each_check_refuses_with_its_code_and_the_first_failing_one_wins` and 1 more | `core/tests/list_judgment_tests.rs:351` |
| SC-002 | Ask the policy before the field actions | `each_check_refuses_with_its_code_and_the_first_failing_one_wins` | `core/tests/list_judgment_tests.rs:343` |
| SC-002 | Do not judge conditions on the time for the call | `each_check_refuses_with_its_code_and_the_first_failing_one_wins` | `core/tests/list_judgment_tests.rs:335` |
| SC-002 | Judge one candidate more than the bound | `a_thousand_candidates_are_judged_and_one_more_is_refused` and 1 more | `core/tests/list_judgment_tests.rs:550` |
| SC-003 | Give a cursor when hidden rows remain | `hidden_rows_do_not_change_what_a_limit_refuses` and 2 more | `pep/tests/list_paired_tests.rs:230` |
| SC-003 | Let rows that are left out into sort and page | `hidden_rows_do_not_change_what_a_limit_refuses` and 1 more | `pep/tests/list_paired_tests.rs:213` |
| SC-003 | Do not filter by the conditions | `hidden_rows_do_not_change_what_a_limit_refuses` and 2 more | `pep/tests/list_paired_tests.rs:213` |
| SC-003 | Let a hidden row count as a repeated ID | `a_repeated_id_hides_only_rows_that_are_otherwise_visible` | `core/tests/list_judgment_tests.rs:1066` |
| SC-003 | Return rows that do not match | `a_search_returns_only_visible_rows_that_match` | `core/tests/list_judgment_tests.rs:1273` |
| SC-004 | Read and match rows before they are judged | `a_row_that_becomes_visible_only_at_the_commit_is_left_out` and 1 more | `pep/tests/list_order_tests.rs:329` |
| SC-004 | Give the match every field that is read | `a_panic_in_any_server_function_records_and_charges_nothing` and 1 more | `pep/tests/list_order_tests.rs:447` |
| SC-004 | Do not cut at the page limit | `a_limit_of_ten_rows_counts_eight_visible_ones_beside_five_hundred_hidden` and 3 more | `pep/tests/list_order_tests.rs:472` |
| SC-004 | Always give a cursor | `following_cursors_visits_every_row_once_with_ties_in_the_order_value` | `core/tests/list_statement_tests.rs:84` |
| SC-005 | Charge the total of all visible rows | `a_limit_of_ten_rows_counts_eight_visible_ones_beside_five_hundred_hidden` and 1 more | `pep/tests/list_order_tests.rs:199` |
| SC-005 | Read the answer of the source where the gate states the count | `a_condition_of_a_child_alone_has_the_row_count_judged_on_the_source` | `core/tests/list_judgment_tests.rs:788` |
| SC-005 | Ignore the refusal of a limit | `a_page_over_a_limit_is_refused_whole_and_a_smaller_one_passes` and 4 more | `core/tests/list_judgment_tests.rs:891` |
| SC-005 | Charge the total of all visible rows | `a_page_charges_one_call_and_the_exact_totals_of_its_rows_at_every_hop` and 2 more | `core/tests/list_judgment_tests.rs:854` |
| SC-005 | Start again at zero when a total overflows | `exhausted_calls_and_a_total_that_overflows_refuse` | `core/tests/list_judgment_tests.rs:938` |
| SC-006 | Judge the commit without the stored usage | `a_limit_of_ten_rows_counts_eight_visible_ones_beside_five_hundred_hidden` and 2 more | `pep/tests/list_order_tests.rs:75` |
| SC-006 | Judge the commit without the stored revocations | `what_changes_between_observation_and_commit_is_judged_at_the_commit` | `pep/tests/list_order_tests.rs:276` |
| SC-006 | Charge on top of no stored usage | `a_limit_of_ten_rows_counts_eight_visible_ones_beside_five_hundred_hidden` and 1 more | `pep/tests/list_order_tests.rs:75` |
| SC-006 | Clamp a time outside the receipt range | `a_clock_outside_the_receipt_range_is_an_error_where_no_evidence_is_judged` | `ledger/tests/list_ledger_tests.rs:437` |
| SC-006 | Drop the revocations of the server | `an_extra_revocation_applies_beside_the_stored_ones` | `ledger/tests/list_ledger_tests.rs:413` |
| SC-006 | Judge without the stored usage | `a_decision_returns_the_usage_of_every_grant_and_the_other_methods_none` and 3 more | `ledger/tests/list_ledger_tests.rs:148` |
| SC-006 | Do not append a screened refusal | `a_clear_screen_leaves_the_file_unchanged_and_a_refused_one_is_recorded` and 2 more | `ledger/tests/list_ledger_tests.rs:100` |
| SC-006 | No checkpoint check before a screened refusal | `every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none` | `ledger/tests/list_ledger_tests.rs:333` |
| SC-006 | No checkpoint check before a source fault | `every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none` | `ledger/tests/list_ledger_tests.rs:333` |
| SC-006 | Return usage for a source fault | `a_decision_returns_the_usage_of_every_grant_and_the_other_methods_none` | `ledger/tests/list_ledger_tests.rs:153` |
| SC-006 | Anchor no permit | `a_page_is_checkpointed_and_a_later_witnessed_write_is_accepted` and 2 more | `ledger/tests/list_ledger_tests.rs:301` |
| SC-006 | Ignore a failure to settle the checkpoint | `a_commit_that_reports_an_error_after_it_persisted_gives_no_page` | `ledger/tests/common/mod.rs:571` |
| SC-006 | Run the checks under a disabled witness policy | `every_appended_row_runs_the_check_before_the_write_and_a_clear_screen_runs_none` | `ledger/tests/list_ledger_tests.rs:346` |
| SC-006 | Ignore the error of the commit | `a_commit_that_reports_an_error_after_it_persisted_gives_no_page` and 1 more | `ledger/tests/common/mod.rs:571` |
| SC-006 | Judge the commit at an earlier time | `a_change_between_the_screen_and_the_decision_is_judged_at_the_decision` and 2 more | `ledger/tests/list_ledger_tests.rs:203` |
| SC-006 | Skip the layout check of the write | `a_version_1_ledger_is_refused_by_every_method_and_keeps_its_bytes` | `ledger/src/write_list_tests.rs:190` |
| SC-006 | Command: ignore the stored revocations | `the_shipped_audit_and_revocation_hold_for_lists_beside_single_reads` | `cli/tests/list_audit_cli_tests.rs:72` |
| SC-006 | Judge the facts of the commit at the time of the gate | `a_row_that_becomes_visible_only_at_the_commit_is_left_out` and 1 more | `pep/tests/list_order_tests.rs:330` |
| SC-006 | Read the clock before the questions | `what_changes_between_observation_and_commit_is_judged_at_the_commit` | `pep/tests/list_order_tests.rs:308` |
| SC-006 | Give the page although the commit is an error | `an_unconfirmed_commit_or_a_failing_witness_gives_an_error_and_no_page` | `pep/tests/list_order_tests.rs:414` |
| SC-006 | Command: accept a version 1 layout for writing | `a_version_1_ledger_does_not_open_for_a_list_gate_and_keeps_its_bytes` | `cli/tests/list_audit_cli_tests.rs:91` |
| SC-007 | Take a bad cursor for none | `a_cursor_is_bound_to_its_tenant` and 8 more | `core/tests/list_judgment_tests.rs:1242` |
| SC-007 | Ignore the starting position | `a_cursor_is_bound_to_its_tenant` and 3 more | `core/tests/list_statement_tests.rs:111` |
| SC-007 | Return the row at the position again | `a_cursor_is_bound_to_its_tenant` and 3 more | `core/tests/list_statement_tests.rs:155` |
| SC-007 | Do not sort | `a_cursor_is_bound_to_its_tenant` and 3 more | `core/tests/list_statement_tests.rs:111` |
| SC-007 | Accept a longer cursor | `an_altered_cursor_is_refused_with_one_reason` | `core/tests/list_statement_tests.rs:197` |
| SC-007 | Make the tag under a fixed key | `a_cursor_serves_only_the_same_caller_tenant_grants_and_query` | `core/tests/list_statement_tests.rs:131` |
| SC-007 | Ignore the tag | `a_cursor_is_bound_to_its_tenant` and 2 more | `core/tests/list_statement_tests.rs:131` |
| SC-007 | Ignore the version byte | `an_altered_cursor_is_refused_with_one_reason` | `core/tests/list_statement_tests.rs:178` |
| SC-007 | Accept upper case | `an_altered_cursor_is_refused_with_one_reason` | `core/tests/list_statement_tests.rs:194` |
| SC-007 | Use the inner pad of the authentication code twice | `published_vectors_hold` | `core/src/gate/list/mac.rs:75` |
| SC-007 | Compare the first half of the tag | `codes_are_the_same_only_when_every_byte_is` | `core/src/gate/list/mac.rs:86` |
| SC-008 | Show the cursor key in its debug form | `a_cursor_key_shows_nothing_of_itself` | `core/tests/list_statement_tests.rs:492` |
| SC-008 | Do not bound the values of a row while reading | `a_value_over_its_bound_stops_every_further_call_for_its_row` | `pep/tests/list_order_tests.rs:165` |
| SC-008 | Do not bound the order value while reading | `a_value_over_its_bound_stops_every_further_call_for_its_row` | `pep/tests/list_order_tests.rs:173` |
| SC-008 | Show row IDs in the debug form of the outcome | `ids_values_facts_and_terms_are_in_no_receipt_reason_or_debug_text` | `pep/tests/list_gate_tests.rs:529` |
| SC-008 | Show row IDs in the debug form of the call record | `ids_values_facts_and_terms_are_in_no_receipt_reason_or_debug_text` | `pep/tests/list_gate_tests.rs:529` |
| SC-008 | Show the term in the debug form of the request | `ids_values_facts_and_terms_are_in_no_receipt_reason_or_debug_text` | `pep/tests/list_gate_tests.rs:529` |
| SC-008 | Accept a row ID of any length | `each_left_out_row_has_its_cause_and_changes_nothing_that_the_caller_sees` | `core/tests/list_judgment_tests.rs:1026` |
| SC-008 | Do not check the row ID against the definition | `each_left_out_row_has_its_cause_and_changes_nothing_that_the_caller_sees` | `core/tests/list_judgment_tests.rs:1026` |
| SC-008 | Accept a negative summed value | `a_negative_summed_value_leaves_the_row_out` and 1 more | `core/tests/list_judgment_tests.rs:721` |
| SC-008 | Name a row that is visible only at the commit unreadable | `each_left_out_row_has_its_cause_and_changes_nothing_that_the_caller_sees` | `core/tests/list_judgment_tests.rs:1026` |
| SC-008 | Do not require a value for each field that is read | `the_values_of_a_row_are_bounded_together_and_must_be_the_ones_that_the_call_reads` | `core/src/gate/list/page.rs:109` |
| SC-008 | Bound each value alone | `the_values_of_a_row_are_bounded_together_and_must_be_the_ones_that_the_call_reads` | `core/tests/list_judgment_tests.rs:1105` |
| SC-008 | Accept one byte more in an order value | `the_values_of_a_row_are_bounded_together_and_must_be_the_ones_that_the_call_reads` | `core/tests/list_judgment_tests.rs:1111` |
| SC-008 | Return both rows of a repeated ID | `a_repeated_id_hides_only_rows_that_are_otherwise_visible` and 1 more | `core/tests/list_judgment_tests.rs:1072` |
| SC-008 | Show the ID of a left-out row in its debug form | `ids_values_facts_and_terms_reach_no_receipt_reason_or_debug_text` | `core/tests/list_judgment_tests.rs:1182` |
| SC-008 | Show the values of a returned row in its debug form | `ids_values_facts_and_terms_reach_no_receipt_reason_or_debug_text` | `core/tests/list_judgment_tests.rs:1182` |
| SC-008 | Show the ID of a candidate in its debug form | `ids_values_facts_and_terms_reach_no_receipt_reason_or_debug_text` | `core/tests/list_judgment_tests.rs:1182` |
| SC-008 | Show the read values in their debug form | `ids_values_facts_and_terms_reach_no_receipt_reason_or_debug_text` | `core/tests/list_judgment_tests.rs:1182` |
| SC-008 | Show the term in the debug form of the query | `ids_values_facts_and_terms_reach_no_receipt_reason_or_debug_text` | `core/tests/list_judgment_tests.rs:1182` |
| SC-008 | Name a count that is not one a failed condition | `a_row_count_that_is_not_one_is_a_cause_that_names_its_action` | `pep/tests/list_gate_tests.rs:517` |
| SC-008 | Ignore the signed conditions on a row | `a_page_and_its_causes_are_reproduced_and_one_change_is_noticed` and 2 more | `pep/tests/list_gate_tests.rs:482` |
| SC-008 | Leave the action out of the text of a cause | `a_cause_displays_declared_names_and_codes` | `core/tests/list_judgment_tests.rs:1171` |
| SC-009 | Derive with a fixed secret | `equal_calls_with_two_secrets_differ_wherever_the_call_is_bound` | `core/tests/list_statement_tests.rs:442` |
| SC-009 | Bind the query alone in a permit | `a_hidden_row_shows_in_no_receipt_member_but_the_digest` and 1 more | `core/tests/list_statement_tests.rs:462` |
| SC-009 | Return the call record without its sets | `a_page_and_its_causes_are_reproduced_and_one_change_is_noticed` and 1 more | `pep/tests/list_gate_tests.rs:700` |
| SC-009 | Return the call record without its source fault | `a_view_that_cannot_produce_its_rows_is_an_unavailable_collection` and 1 more | `pep/tests/list_gate_tests.rs:274` |
| SC-009 | Record an unverified envelope with another resource kind | `an_unverified_envelope_is_recorded_without_a_chain_and_reproduced` | `pep/tests/list_gate_tests.rs:745` |
| SC-010 | Example: serve the body as the headers | `the_wider_grant_of_the_assistant_shows_headers_and_bodies_of_every_message` | `pep/tests/list_example_tests.rs:121` |
| SC-010 | Example: oldest first | `the_child_lists_the_codes_of_signin_messages_newest_first_and_in_pages` and 1 more | `pep/tests/list_example_tests.rs:121` |
| SC-010 | Example: every message has the label `signin` | `a_limit_on_rows_counts_the_messages_that_were_returned` and 2 more | `pep/tests/list_example_tests.rs:128` |
| SC-010 | Example: the child may also read bodies | `a_request_for_bodies_is_refused_before_the_mailbox_is_opened` | `pep/tests/list_example_tests.rs:98` |
| SC-010 | Example: name a socket type | `the_example_names_no_socket` | `pep/tests/list_example_tests.rs:173` |
| SC-011 | Seal a single decision with another blinding value | `single_decisions_keep_their_bytes_reasons_and_charges` | `core/tests/single_action_frozen_tests.rs:167` |
| SC-011 | Do not ask the policy about one resource | `a_trust_denial_keeps_its_bytes_and_reason` | `core/tests/single_action_frozen_tests.rs:179` |
| SC-013 | Judge an action once for each field that has it | `fields_that_share_an_action_are_judged_once_for_it` | `core/tests/list_judgment_tests.rs:644` |
| SC-013 | Ask every question for the list action | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers` and 7 more | `pep/tests/list_action_facts_tests.rs:290` |
| SC-013 | Judge one set for all actions | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers` and 3 more | `pep/tests/list_action_facts_tests.rs:130` |
| SC-013 | Judge the first set alone | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers` and 3 more | `pep/tests/list_action_facts_tests.rs:141` |
| SC-013 | Drop the list action's set | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers` and 6 more | `pep/tests/list_action_facts_tests.rs:130` |
| SC-013 | Take the summed value of one set | `a_summed_value_that_differs_between_two_actions_hides_the_row_and_names_no_value` | `pep/tests/list_action_facts_tests.rs:141` |
| SC-013 | Stop asking after a failed set | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers` and 4 more | `pep/tests/list_action_facts_tests.rs:290` |
| SC-013 | Ask about rows that no grant admits | `match_and_order_see_the_values_of_one_visible_row_and_nothing_of_a_hidden_one` | `pep/tests/list_order_tests.rs:131` |
| SC-013 | Skip a judged action that has no set | `a_judged_action_without_a_set_leaves_the_row_out_and_another_set_is_not_read` | `core/tests/list_judgment_tests.rs:621` |
| SC-013 | Take the summed value of the first set | `a_summed_value_must_be_the_same_for_every_judged_action` | `core/tests/list_judgment_tests.rs:689` |
| SC-013 | Judge the first set alone | `a_condition_of_a_child_alone_has_the_row_count_judged_on_the_source` and 7 more | `core/tests/list_judgment_tests.rs:621` |
| SC-013 | Never judge the list action on a row | `a_condition_of_a_child_alone_has_the_row_count_judged_on_the_source` and 5 more | `core/tests/list_judgment_tests.rs:657` |
| SC-013 | Judge the list action also without a condition | `a_judged_action_without_a_set_leaves_the_row_out_and_another_set_is_not_read` and 1 more | `core/tests/list_judgment_tests.rs:616` |
| SC-014 | Keep the answer of the source beside the stated count | `a_row_count_that_only_a_limit_sums_is_the_gates_own` | `pep/tests/list_action_facts_tests.rs:290` |
| SC-014 | State one although a condition reads the row count | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers` and 1 more | `pep/tests/list_action_facts_tests.rs:261` |
| SC-014 | Do not require each answer to be one | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers` and 1 more | `pep/tests/list_action_facts_tests.rs:265` |
| SC-014 | Count the field as stated when asking whether a question is needed | `a_condition_on_the_row_count_is_judged_on_what_the_source_answers` and 2 more | `pep/tests/list_action_facts_tests.rs:275` |
| SC-014 | Read the conditions of the root grant alone | `a_condition_of_a_child_alone_has_the_row_count_judged_on_the_source` | `core/tests/list_judgment_tests.rs:752` |
| SC-014 | Do not require each answer for the row count to be one | `a_condition_of_a_child_alone_has_the_row_count_judged_on_the_source` | `core/tests/list_judgment_tests.rs:763` |
| SC-014 | State one although a condition reads the row count | `a_condition_of_a_child_alone_has_the_row_count_judged_on_the_source` | `core/tests/list_judgment_tests.rs:752` |

**Every bound member.** One trial for each of the 12 parts of what a cursor's tag covers, and for each of the 33 writes of the two statements, left out that part alone. Each made a test that compares the bytes with an encoding written by hand fail: `a_cursor_is_bound_to_the_caller_the_grants_the_query_and_its_position` or `both_statements_hold_each_member_once_in_the_stated_order`, in the unit tests of `gate/list/statement.rs`. For 29 of the 45 a second test that changes the member failed too.

### Guards that the review found untested

The review of `5ab724a9` found three guards whose removal no list test noticed. Four new tests now fail without them. The code was right and did not change. Trials at `4a4072a5`:

| Criterion | Guard removed | Failed | First at |
| --- | --- | --- | --- |
| SC-001 | Ask the policy about a row for the first field action alone | `the_policy_admits_a_row_for_every_field_action_and_not_for_one_of_them` | `core/tests/list_judgment_tests.rs:1320` |
| SC-001 | The same, through the gate | `a_policy_that_differs_by_action_hides_the_rows_whose_single_reads_it_refuses` | `pep/tests/list_action_facts_tests.rs:344` |
| SC-001 | Do not ask the policy about a row for the action of an order field that was not asked for | `the_policy_admits_a_row_for_every_field_action_and_not_for_one_of_them` | `core/tests/list_judgment_tests.rs:1320` |
| SC-001 | The same, through the gate | `a_policy_that_differs_by_action_hides_the_rows_whose_single_reads_it_refuses` | `pep/tests/list_action_facts_tests.rs:344` |
| SC-004 | Drop the view before the decision is recorded | `the_view_holds_the_rows_from_the_opening_through_the_commit_until_the_call_ends` | `pep/tests/list_order_tests.rs:601` |
| SC-004 | Drop the view before a source fault is recorded | `the_view_holds_the_rows_from_the_opening_through_the_commit_until_the_call_ends` | `pep/tests/list_order_tests.rs:609` |
| SC-009 | Leave the clock of the signed time conditions out of a permit's evidence | `the_evidence_of_a_permit_holds_the_clock_of_each_signed_condition_on_the_time` | `core/src/gate/list/statement.rs:691` |
| SC-009 | Record every time condition of a grant as its first | `the_evidence_of_a_permit_holds_the_clock_of_each_signed_condition_on_the_time` | `core/src/gate/list/statement.rs:691` |

The document check shows the same for each statement, false sentence and macro with `--self-test`.

## Joined with the stories before it

The story was joined with HF-206, HF-207, HF-208, HF-211, HF-212 and HF-911. Its results, coverage and guard removals above are those of the story alone, at the named revisions. This was settled in the join:

| Story | Settled |
| --- | --- |
| HF-206 | A list holds call and sum limits over a period. The ledger counts them in the transaction that charges, at the decision time of the list, and returns what it counted. A field of such a sum must agree between the actions of a row. A field under a lifetime limit and one over a period is held to both and charged once |
| HF-207 | A list decides on an upgraded ledger as on any other, and takes no operation identity. A repeated list is a new decision with a new charge. The core has one HMAC-SHA-256, `operation::hmac_sha256`, which the call secret and the cursor use |
| HF-208 | The wait gate takes a resource gate and decides no list. A cursor or a returned page gives no authority for a later event |
| HF-211 | The run broker example has no list operation, and refuses one as unmapped |
| HF-212 | A list decision is not captured, and the page on replay says so. The host has the inputs in `ListRecord` |

Each of these removals was made on the joined tree, and the named test failed. Without an edit, the same tree passed.

| Removed | Failing test |
| --- | --- |
| Load no usage of periods for a list | `hf206_a_list_holds_limits_over_a_period` |
| Leave the field of a sum over a period out of the totalled fields | `hf206_a_page_is_held_to_limits_over_a_period` |
| Skip a call limit over a period | the same |

A second review found that the gate dropped each row as soon as it was prepared, so that a lock which a server keeps in the row itself was free before the commit. The gate now holds every row, as it holds the view, until the decision is recorded.

The review also found six lines whose removal no list test noticed. There the code was right and did not change. They are the first six rows below, and the last row is the change above. On the joined tree each of the seven now fails the named test:

| Changed | Failing test |
| --- | --- |
| Drop the checkpoint of a permit where the writer keeps its checkpoints in memory | `a_list_permit_is_checkpointed_where_the_writer_keeps_its_checkpoints_in_memory` |
| Judge the time conditions of the first grant alone | `a_time_condition_of_the_child_alone_refuses_the_collection` |
| Refuse a row ID of exactly 256 bytes | `a_row_id_at_its_bound_is_visible` |
| Refuse values of exactly 65,536 bytes | `a_value_at_its_bound_is_read_and_returned` |
| Refuse an order value of exactly 256 bytes | the same |
| Accept a row count without a unit | `a_row_count_without_a_unit_is_refused` |
| Drop each row once it is prepared | `every_row_is_held_through_the_commit_until_the_call_ends` |

## Rechecks with other stories

The rows below are as the story left them. The section above says how those of the joined stories were settled. The row of HF-103 is open.

Read from the unmerged refs at the revisions that the table names, and again at the end of this delivery, when none of the three had moved. No code was copied. HF-103, HF-208 and HF-211 have none.

| Story | Files both touch or must agree on | What the ref does today, and the recheck |
|---|---|---|
| HF-103 | theirs: `crates/handfest-http/tests/hf903_http_tests.rs`; ours: `write_list_tests.rs`, `list_ledger_tests.rs`, `list_gate_tests.rs`, `list_action_facts_tests.rs`, `list_order_tests.rs`, `list_paired_tests.rs`, `list_example_tests.rs`, `list_audit_cli_tests.rs` | No ref. It owns the load-sensitive HTTP tests. Repeat the concurrent and busy-ledger list tests under its deadline changes |
| HF-206 | theirs: core `ast/mandate.rs` (declares `Quota::sum_key`), `ast/window_length.rs`, `window.rs`, `profile/validation.rs` (uses `sum_key`), `gate.rs` (`QuotaSnapshot.windows`), `gate/evaluation/quota.rs`; ledger `lib.rs`, `window.rs`, `write.rs`, `write_resource.rs`, `write_select.rs`; pep `lib.rs`, `select.rs` and the files of HF-212, which it holds; docs `embedding-facts.md`, `decision-receipts.md`, `security-model.md`, `status.md`, `ARCHITECTURE.md`, `specs/architecture.md`; `scripts/check-hf206-documents.py`. Ours: `write_resource.rs`, `write_list.rs`, `list.rs`, `list/record.rs`, `profile/validation.rs`, `gate/list/` and the same documents | At `3546176c`, all its tasks marked. It holds this story's base, so HF-203, and HF-212 at `163e0abd`. It adds `Quota::WindowCalls` and `WindowSum`, and reads window usage with `load_window_usage` in `crates/handfest-ledger/src/window.rs`, after the lifetime snapshot, in `write.rs`, `write_resource.rs` and `write_select.rs`; in `write_resource.rs` with the decision time read inside the transaction, before `authorize_resource` judges. There it edits a caller of `Read::take`; this story moves the body of `take` into `take_with` and leaves that caller alone. Recheck: the window read still follows the read and the resource record step still compiles; the list totals match both new variants; `write_list.rs` runs the same derivation at the same place, or window limits refuse every list; no append charges without the window check; the call record and replay carry window usage; the sum keys name the fields totalled and the fields that must agree across sets, and `RowCount` takes "a sum limit reads the field" from them, so that a sum over a period counts; no document calls quotas lifetime only; its check requires a sentence of line 5 of `specs/architecture.md` and its line 12 is rewritten there, so the list sentence is added after what line 5 says and keeps that sentence. No signed limit may be ignored |
| HF-207 | theirs: core `operation.rs`, `lib.rs`, `trust.rs`, `receipt/codec.rs`, `receipt/evidence.rs`; ledger `lib.rs`, `write.rs`, `write_select.rs`, `write_operation.rs`, `anchored.rs`, `anchored_operation.rs`, `operations.rs`, `operation_read.rs`, `schema.rs`, `history.rs`, `audit.rs`, `reconcile.rs`, `transition.rs`, `upgrade.rs`; pep `lib.rs`, `operation.rs`; cli `upgrade.rs`, `main.rs`, `witness.rs`; docs `ARCHITECTURE.md`, `decision-receipts.md`, `trust-policy.md`, `security-model.md`, `status.md`, `specs/architecture.md`; `scripts/check-hf207-documents.py`. Ours: `write_list.rs`, `list.rs`, `receipt/codec.rs`, `receipt/evidence.rs` and the same six documents | At `cd4c2cde`. **Present in the ref:** the core module with a private `hmac_sha256`; the operations table layout and `SqliteLedger::upgrade`; the `upgrade-ledger` command; identified calls and fresh checks in the library, whose write path is `crates/handfest-ledger/src/write_operation.rs`; a record step in `write.rs` split into `record_ruling_under` and `insert_entry`; a shared `choose` in `write_select.rs`; wider codec writers and a crate-visible `encode_scalar`. In the shared documents it edits the header lines `ARCHITECTURE.md:3`, `security-model.md:3` and `status.md:3`, the first sentence and the history list of `decision-receipts.md` and the "Library use" part of `trust-policy.md`. In `specs/architecture.md` it edits line 14, the first sentence of which gains the check for fresh authority, and line 15, the kinds of write transaction. Its delivery record is `docs/reference/operation-delivery.md`. **Open there:** no task; it is not merged. Its base `7853add` precedes HF-203, and neither the resource gate nor a list call takes an identity. Recheck: compare `write_list.rs` with `write_operation.rs`; keep one `hmac_sha256`; compile the list append against the split record step; `write_list.rs` accepts the upgraded layout; audit and reconcile pass list receipts and charges; the header lines, the first sentence of `decision-receipts.md` with its history list, line 14 of `specs/architecture.md` and "Library use" keep the text of both stories, and line 15 there stays true of a list commit |
| HF-208 | pep `list.rs`; core `gate/list.rs`, `gate/list/`, `gate/resource.rs` | No ref. A wait or stream must not treat a cursor, returned page, fact set or verdict as authority. A recheck of a page must ask and judge every judged action of each row again, and must not charge. This story adds no event |
| HF-211 | pep `list.rs`, `resource.rs` | No ref. A broker must decide lists through `ListGate` or refuse them, never through `ResourceGate`, which filters no row |
| HF-212 | theirs: ledger `lib.rs`, `reads.rs`, `replay_read.rs`, `anchored_reads.rs`, `write.rs`, `anchored.rs`, `revocations.rs`, `sqlite.rs`, `sqlite_trust.rs`; pep `lib.rs`, `capture.rs`, `engine.rs`, `error.rs`, `trust.rs`, `record/`, `replay/`; cli `check.rs`, `check_candidates.rs`, `main.rs`, `replay.rs`, `revoke.rs`, `witness.rs`; docs `decision-replay.md`, `decision-replay-delivery.md`, `cli.md`, `decision-receipts.md`, `security-model.md`, `status.md`, `ARCHITECTURE.md`, `specs/architecture.md`; `scripts/check-hf212-documents.py`. Ours: `write_list.rs`, `list.rs`, `list/record.rs` | At `163e0abd`, on a base with HF-203, with document corrections since the last reading. It commits the decision first and then writes a record file; a permit is withheld if the record fails. It captures no resource gate decision, and its `decision-replay.md` says so under "Who captures". Recheck: add list decisions to that bullet (replay would report `no_record`, `no_profiled_record` or `pre_gate_denial`), or capture them with call record, secret and cursor key, redacted, keeping each fact set under its action; its `ARCHITECTURE.md` sentence that `--capture` keeps each evaluated decision's inputs must not be read to cover the gates; `write_list.rs` compiles with its changed revocation load; its sentence of the embedding guide on records says that there is none for "the gate", which must name neither gate as captured; its check requires its own sentence of line 5 of `specs/architecture.md`, so the list sentence is added after it; status line 3 and the crate rows of `ARCHITECTURE.md` are edited by both |

## Statements searched again

The search of the plan was repeated on the finished tree, over the guides, references, architecture pages and source comments: for the names of the resource gate and its functions, "only", receipts for each ruling, who supplies a value, blinding, evidence, replay, refused requests, filtering and `HF-204`. It found no statement that a list makes false beside those of the plan's table, which the document check holds.

## Stale documents, left unchanged

Both are refreshed once before the release rehearsal.

- `docs/product-brief.md` rows at lines 137 (HF-204 proposed), 252 (contract question), 272, 274 and 275 (core, ledger and gate members name no list support), 278 (list filtering proposed), 287 and 288 (embedded authorization).
- The same file's links to source lines that moved: `crates/handfest-core/src/gate.rs#L344-L364` on line 272 and `gate.rs#L247` on line 287. Each target is now eight lines further down. Every `#L` link into a file that this story touches was compared with the planning base. The link to `receipt/mod.rs#L300-L312` on line 272 still shows the same lines.
- `docs/reference/p256-review-packet.md` checksum rows for `crates/handfest-core/src/gate.rs` (lines 172 and 218) and `crates/handfest-core/src/gate/evaluation.rs` (lines 173 and 219). It has no checksum row for any other file this story changes. Its lines 59 and 63 name `profile/mod.rs`, and stay true. `scripts/check-review-packet.py` reports seven stale files, five of which this story does not touch.
- Records of earlier deliveries under `specs/` link to lines of core `gate.rs` and ledger `lib.rs` that moved by up to eight lines. They describe their own revision and are not changed.
