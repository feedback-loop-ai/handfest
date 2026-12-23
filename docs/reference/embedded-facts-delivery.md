# Embedded facts delivery record

HF-202 lets a server decide a request on a [profiled grant](../guides/domain-profiles.md) with facts from its own source. The [guide](../guides/embedding-facts.md) describes the use. This record holds what was observed, what other stories must recheck and which documents are stale.

| Revision | Full SHA |
| --- | --- |
| Planning base | `896b7b23d393e97cd0a7a4a8ed08d57b5d7f1d50` |
| Last change to code and tests, measured here | `61bab9ca6bc4604f215013681ad894d6990f1087` |

Every result was observed on 23 December 2026 by the implementer, with synthetic data, disposable keys and no network. The commits after the measured revision change documents, task marks and the document check only.

## Result

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `profiled_embedding_tests` |
| SC-002 | Met | The documentation tests of `ProfileFacts` and `ProfileObservation` |
| SC-003 | Met | `profiled_observation_tests` |
| SC-004 | Met | `every_defect_refuses_the_permitted_control_with_its_own_reason`, `every_defect_has_its_reason_code_and_documented_digest_and_charges_nothing`, `every_defect_of_an_answer_has_its_reason_code_and_no_charge` |
| SC-005 | Met | `supply_order_leaves_no_trace_in_the_receipt`, `of_two_adjacent_defects_the_earlier_one_gives_the_reason` |
| SC-006 | Met | `t006_complete_wire_code_table_0_through_255`, `t006_all_five_display_contracts`, `every_profiled_reason_has_the_code_of_the_same_failure`, `every_chain_shape_with_a_profiled_hop_is_refused_by_every_unprofiled_gate` |
| SC-007 | Met | The earlier frozen vectors, `every_new_code_keeps_its_frozen_frame`, `scripts/check-hf202-prior-reader.py` |
| SC-008 | Met | `profiled_replay_tests`, `every_bound_part_changes_the_digest_and_an_unread_field_does_not` and the independent encoder in `tests/common/profiled_oracle.rs` |
| SC-009 | Met | `no_receipt_reason_error_or_debug_output_shows_a_value_or_the_blinding`, `no_output_shows_an_observed_value_or_the_blinding_value`, `a_failing_source_leaves_every_field_unknown_and_none_of_its_text` |
| SC-010 | Met | The refusal tests of every shipped command in the workspace gates, `scripts/check-hf202-documents.py` with `--self-test` |
| SC-011 | Met | The next sections. One test outside this story [fails under load](#a-test-outside-this-story-that-fails-under-load) |

## Gates

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 0 | |
| The same with `--all-features` | 0 | |
| `cargo clippy -p handfest-core --all-targets --no-default-features --locked --offline -- -D warnings` | 0 | |
| `cargo test --workspace --locked --offline` | 0 | 1629 |
| `cargo test --workspace --all-features --locked --offline` | 0 | 1649 |
| `cargo check -p handfest-core --no-default-features --locked --offline` | 0 | |
| The same with `--target thumbv7em-none-eabihf` | 0 | |
| `cargo test -p handfest-core --no-default-features --locked --offline` | 0 | 368 |
| `python3 -I scripts/check-hf202-prior-reader.py` | 0 | 2 |
| `python3 -I scripts/check-hf202-documents.py`, also with `--self-test` | 0 | |
| `git diff --exit-code` from the planning base for the example profiles, the ledger fixtures and all Cargo files | 0 | |

No test failed or was ignored in these runs. The largest production file that this story changed is `gate/evaluation.rs` with 618 lines, and the largest test file is `receipt_v2_oracle.rs` with 1,946.

The refusal tests of `handfest-ledger`, `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest-cli` and `handfest-approver` pass unchanged. The added lines that name HF-907 or HF-911 were read: they are the ones in the [recheck list](#rechecks-with-unmerged-stories) below, and none describes how a defect works.

`scripts/check-review-packet.py` fails, as planned: see [stale documents](#stale-documents-left-unchanged).

## Coverage of changed code

Measured with `cargo +nightly-2026-10-22 llvm-cov --branch --workspace --all-targets`, once with default and once with all features, in a disposable clone. The [HF-201 script](../../specs/074-hf-201/quickstart.md#coverage-acceptance) counted the production lines and arms that differ from the planning base.

| | Changed | Reached |
| --- | ---: | ---: |
| Lines | 683 | 683 |
| Branch arms | 40 | 40 |

`crates/handfest-pep/src/lib.rs` has no coverage record. It holds declarations and exports only.

## A test outside this story that fails under load

One of three instrumented default passes at `61bab9c` stopped with 2 failed tests. Its output was not kept. The count of tests before the stop points to `hf903_http_tests` in `handfest-http`, which HF-202 does not change. The two other passes were clean.

The same target was then run 36 times on the planning base and 36 times on this story, three at a time beside 32 busy loops. On the planning base 4 runs failed and here 6 did, each with one test. The failures were a reset connection at `hf903_http_tests.rs:251`, an empty answer at line 252 and unexpected statuses at lines 357, 362 and 396. So the target is sensitive to load without this story. No test, assertion or timeout was changed. **Owner: HF-903.**

## Guard removals

Each row removed one guard in a disposable copy of the named revision with its own target directory, ran the test target, required the named test to fail without a compile error, and deleted the copy. For the documentation tests the failure is that the rejected program compiles. The command was `cargo test --locked --offline` with the package and target of the test.

The code of `61bab9c` differs from the earlier revisions of this table in one function, `judge` in `profile/observation.rs`. The trials of the lines that it changed were repeated there and end in "final code".

| Revision | Guard removed | Failing test | First failing assertion |
| --- | --- | --- | --- |
| `f535f83` | FR-001 early call drops vocabulary | `the_early_refusal_is_the_full_decision_and_reads_no_facts_or_usage` | `profiled_receipt_v2_tests.rs:186` |
| `52e4db9` | FR-004 clock limit allowed | `a_definition_limit_is_a_positive_integer_of_at_most_i64_max` | `profiled_observation_tests.rs:80` |
| `456c890` | FR-004 limit missing from the review | `a_facts_age_limit_is_shown_only_when_the_definition_sets_one` | `review.rs:791` |
| `52e4db9` | FR-004 members counted, not required by name | `a_definition_limit_is_a_positive_integer_of_at_most_i64_max` | `decode.rs:138` |
| `45af2dd` | FR-005 empty chain accepted | `the_profiled_loader_checks_every_envelope_and_its_verifier` | `profiled_embedding_tests.rs:714` |
| `45af2dd` | FR-005 existing loader accepts profiles | `the_profiled_loader_checks_the_structure_and_the_existing_seams_still_refuse` | `profiled_embedding_tests.rs:746` |
| `45af2dd` | FR-005 postconditions dropped | `the_profiled_loader_checks_every_envelope_and_its_verifier` | `profiled_embedding_tests.rs:736` |
| `45af2dd` | FR-005 structure dropped | `the_profiled_loader_checks_the_structure_and_the_existing_seams_still_refuse` | `profiled_embedding_tests.rs:746` |
| `52e4db9` | FR-006 swap future and stale | `several_items_of_one_field_are_judged_together_in_every_order` | `profiled_observation_tests.rs:230` |
| `456c890` | FR-007 decimals compared as text | `equal_decimals_agree_whatever_their_scale` | `profiled_observation_tests.rs:244` |
| `52e4db9` | FR-007 keep first item only | `a_host_can_record_every_item_it_supplied` | `profiled_observation_tests.rs:271` |
| `45af2dd` | FR-008 context.time queried | `fields_no_grant_needs_and_context_time_are_not_read` | `profiled_embedding_tests.rs:637` |
| `45af2dd` | FR-008 failure leaves fields absent | `a_failing_source_leaves_every_field_unknown_and_none_of_its_text` | `profiled_embedding_tests.rs:609` |
| `61bab9c` | FR-013 earliest proof kept, whatever the order, final code | `recorded_inputs_reproduce_the_frozen_receipts_and_digests` | `profiled_replay_tests.rs:188` |
| `45af2dd` | SC-001 ask twice | `both_examples_permit_and_the_source_is_asked_once_about_the_requested_resource` | `profiled_embedding_tests.rs:320` |
| `45af2dd` | SC-001 decide at the first reading | `both_examples_permit_and_the_source_is_asked_once_about_the_requested_resource` | `profiled_embedding_tests.rs:317` |
| `45af2dd` | SC-001 drop the early refusal | `no_source_is_asked_when_a_check_before_the_observations_fails` | `profiled_embedding_tests.rs:420` |
| `45af2dd` | SC-001 drop used facts from the result | `both_examples_permit_and_the_source_is_asked_once_about_the_requested_resource` | `profiled_embedding_tests.rs:327` |
| `45af2dd` | SC-001 first reading, expiry | `both_examples_permit_and_the_source_is_asked_once_about_the_requested_resource` | `profiled_embedding_tests.rs:317` |
| `45af2dd` | SC-001 skip an empty list | `a_source_is_asked_once_even_when_no_grant_needs_a_field` | `profiled_embedding_tests.rs:346` |
| `52e4db9` | SC-002 convert request field | documentation tests of `profile::observation` | compiles |
| `52e4db9` | SC-002 convert scalar | documentation tests of `profile::observation` | compiles |
| `52e4db9` | SC-002 convert verified facts | documentation tests of `profile::observation` | compiles |
| `52e4db9` | SC-002 default observation | documentation tests of `profile::observation` | compiles |
| `456c890` | SC-002 remove a member | documentation tests of `profile::observation` | compiles |
| `456c890` | SC-002 request with facts | documentation tests of `profile::observation` | compiles |
| `52e4db9` | SC-003 `>=` to `>` in the age check | `the_smaller_of_the_two_limits_decides_and_its_last_second_is_exclusive` | `profiled_observation_tests.rs:49` |
| `52e4db9` | SC-003 clock rule judged before the form of the member | `a_definition_limit_is_a_positive_integer_of_at_most_i64_max` | `profiled_observation_tests.rs:114` |
| `52e4db9` | SC-003 definition limit read as `u64` | `a_definition_limit_is_a_positive_integer_of_at_most_i64_max` | `profiled_observation_tests.rs:80` |
| `52e4db9` | SC-003 drop definition limit | `the_smaller_of_the_two_limits_decides_and_its_last_second_is_exclusive` | `profiled_observation_tests.rs:49` |
| `52e4db9` | SC-003 drop future check | `the_smaller_of_the_two_limits_decides_and_its_last_second_is_exclusive` | `profiled_observation_tests.rs:52` |
| `52e4db9` | SC-003 drop host limit | `the_smaller_of_the_two_limits_decides_and_its_last_second_is_exclusive` | `profiled_observation_tests.rs:49` |
| `52e4db9` | SC-003 zero accepted | `a_definition_limit_is_a_positive_integer_of_at_most_i64_max` | `profiled_observation_tests.rs:80` |
| `52e4db9` | SC-004 absent | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `61bab9c` | SC-004 absent, core, final code | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 conflict | `equal_decimals_agree_whatever_their_scale` | `profiled_observation_tests.rs:245` |
| `52e4db9` | SC-004 duplicate | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `45af2dd` | SC-004 embedding conflict | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding duplicate | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding future | `what_changes_during_the_lookup_is_judged_at_the_second_reading` | `profiled_embedding_tests.rs:454` |
| `45af2dd` | SC-004 embedding producer | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding profile | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding resource ID | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding resource kind | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding stale | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding unit | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding unknown | `a_failing_source_leaves_every_field_unknown_and_none_of_its_text` | `profiled_embedding_tests.rs:609` |
| `45af2dd` | SC-004 embedding unverified | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `45af2dd` | SC-004 embedding value | `no_output_shows_an_observed_value_or_the_blinding_value` | `profiled_embedding_tests.rs:849` |
| `52e4db9` | SC-004 future | `the_smaller_of_the_two_limits_decides_and_its_last_second_is_exclusive` | `profiled_observation_tests.rs:52` |
| `52e4db9` | SC-004 kind v1 | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 pairing v1 | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 producer | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 profile | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 resource ID | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 resource kind | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 scope v1 | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 stale | `the_smaller_of_the_two_limits_decides_and_its_last_second_is_exclusive` | `profiled_observation_tests.rs:49` |
| `f535f83` | SC-004 type v2 | `every_new_code_keeps_its_frozen_frame` | `profiled_receipt_v2_tests.rs:450` |
| `52e4db9` | SC-004 undeclared action v1 | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 unit | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `52e4db9` | SC-004 unknown | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `61bab9c` | SC-004 unknown, core, final code | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `61bab9c` | SC-004 unknown, embedding, final code | `a_failing_source_leaves_every_field_unknown_and_none_of_its_text` | `profiled_embedding_tests.rs:609` |
| `52e4db9` | SC-004 unverified | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `61bab9c` | SC-004 unverified, core, final code | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `61bab9c` | SC-004 unverified, embedding, final code | `every_defect_of_an_answer_has_its_reason_code_and_no_charge` | `profiled_embedding_tests.rs:571` |
| `52e4db9` | SC-004 value | `every_defect_refuses_the_permitted_control_with_its_own_reason` | `profiled_observation_tests.rs:159` |
| `f535f83` | SC-005 conflict check removed | `every_new_code_keeps_its_frozen_frame` | `profiled_receipt_v2_tests.rs:450` |
| `f535f83` | SC-005 item sort removed | `supply_order_leaves_no_trace_in_the_receipt` | `profiled_receipt_v2_tests.rs:315` |
| `f535f83` | SC-005 keep the first item only | `supply_order_leaves_no_trace_in_the_receipt` | `profiled_receipt_v2_tests.rs:315` |
| `45af2dd` | SC-005 swap action and kind | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `f535f83` | SC-005 swap definition and resource | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `f535f83` | SC-005 swap duplicate and unverified | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `61bab9c` | SC-005 swap duplicate and unverified, final code | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `f535f83` | SC-005 swap future and stale | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `45af2dd` | SC-005 swap kind and pairing | `every_defect_has_its_reason_code_and_documented_digest_and_charges_nothing` | `profiled_receipt_v2_tests.rs:110` |
| `45af2dd` | SC-005 swap pairing and scope | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `f535f83` | SC-005 swap resource and value | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `45af2dd` | SC-005 swap scope and absent | `every_defect_has_its_reason_code_and_documented_digest_and_charges_nothing` | `profiled_receipt_v2_tests.rs:110` |
| `f535f83` | SC-005 swap source and definition | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `45af2dd` | SC-005 swap stale and conflict | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `f535f83` | SC-005 swap type and unit | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `f535f83` | SC-005 swap unit and future | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `f535f83` | SC-005 swap unknown and producer | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `61bab9c` | SC-005 swap unknown and producer, final code | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `f535f83` | SC-005 swap value and type | `of_two_adjacent_defects_the_earlier_one_gives_the_reason` | `profiled_receipt_v2_tests.rs:406` |
| `45af2dd` | SC-006 code 30 back to 2 | `every_chain_shape_with_a_profiled_hop_is_refused_by_every_unprofiled_gate` | `domain_profile_gate_tests.rs:1111` |
| `f535f83` | SC-006 decoder, each of the codes 30 to 47 removed (18 trials) | `t006_complete_wire_code_table_0_through_255` | `receipt_v2_codec_tests.rs:869` |
| `45af2dd` | SC-006 mapping, each of the reasons sent to another code (27 trials) | `every_profiled_reason_has_the_code_of_the_same_failure` | `codec_tests.rs:74` |
| `f535f83` | SC-006 name of each of the codes 30 to 47 changed (18 trials) | `t006_all_five_display_contracts` | `receipt_v2_codec_tests.rs:1397` |
| `45af2dd` | SC-007 code 30 added to the table of the earlier reader | `an_earlier_reader_refuses_every_new_code_and_keeps_its_cursor` | `hf202_prior_reader.rs:40` |
| `f535f83` | SC-008 not bound: absent mark | `every_new_code_keeps_its_frozen_frame` | `profiled_receipt_v2_tests.rs:450` |
| `f535f83` | SC-008 not bound: blinding entry | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `45af2dd` | SC-008 not bound: definition limit | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: digest | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: host limit | `supply_order_leaves_no_trace_in_the_receipt` | `profiled_receipt_v2_tests.rs:315` |
| `f535f83` | SC-008 not bound: observed_at | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: producer | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: profile entry | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: resource ID | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: resource kind | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `45af2dd` | SC-008 not bound: scalar | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: supplied entry | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: unit | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `f535f83` | SC-008 not bound: unverified mark | `every_new_code_keeps_its_frozen_frame` | `profiled_receipt_v2_tests.rs:450` |
| `45af2dd` | SC-008 receipt time one second later | `recorded_inputs_reproduce_the_frozen_receipts_and_digests` | `profiled_replay_tests.rs:188` |
| `45af2dd` | SC-008 replay digest part | `recorded_inputs_reproduce_the_frozen_receipts_and_digests` | `profiled_replay_tests.rs:188` |
| `45af2dd` | SC-008 replay revocation window | `recorded_inputs_reproduce_the_frozen_receipts_and_digests` | `profiled_replay_tests.rs:188` |
| `61bab9c` | SC-008 replay revocation window, final code | `recorded_inputs_reproduce_the_frozen_receipts_and_digests` | `profiled_replay_tests.rs:188` |
| `f535f83` | SC-008 syntax refusal blinded early | `a_refusal_before_request_syntax_adds_no_profile_entry_and_is_not_blinded` | `profiled_receipt_v2_tests.rs:173` |
| `45af2dd` | SC-009 blinding ignored | `a_permit_has_the_documented_digest_and_charges_the_observed_amount` | `profiled_receipt_v2_tests.rs:96` |
| `45af2dd` | SC-009 derived Debug blinding | `no_receipt_reason_error_or_debug_output_shows_a_value_or_the_blinding` | `profiled_receipt_v2_tests.rs:493` |
| `45af2dd` | SC-009 derived Debug observation | `no_receipt_reason_error_or_debug_output_shows_a_value_or_the_blinding` | `profiled_receipt_v2_tests.rs:491` |
| `45af2dd` | SC-009 derived Debug observation, embedding | `no_output_shows_an_observed_value_or_the_blinding_value` | `profiled_embedding_tests.rs:831` |
| `45af2dd` | SC-009 value in a reason | `no_output_shows_an_observed_value_or_the_blinding_value` | `profiled_embedding_tests.rs:850` |
| `45af2dd` | SC-009 value in a reason, core | `no_receipt_reason_error_or_debug_output_shows_a_value_or_the_blinding` | `profiled_receipt_v2_tests.rs:491` |

"v1" names a trial at the version 1 call, "embedding" one through `decide_profiled`, and "swap" two adjacent checks in the other order. "SC-010" has no row: `check-hf202-documents.py --self-test` removes each of its statements from a copy and requires a failure for each.

**The type check has a second line of defense.** Without it, the version 1 call and the embedding call still refuse a value of the wrong type with the same reason, because the signed term checks the type again. So those two trials did not fail. The digest shows the difference, since the refusal then comes later. That is the row "SC-004 type v2".

## Rechecks with unmerged stories

HF-110, HF-907 and HF-904 were read at `96cd317`, `c94994c` and `183ab21`. None was merged when this delivery was written, and none of their code is copied. HF-911 has no code yet. Repeat each row on the tree that holds both changes.

**HF-110 has been merged since, at main `776a58c`, and its rows and steps below are applied.** Codes 29 and 30 to 47 stand side by side. The agreement test runs in its own module with a profiled case for code 30. The ledger, `handfest check` and every trust policy record or return code 30 for a chain that pins one definition, with the reason `profile_context_required` and no charge. The profile refusal tests of core, ledger and commands require it. The other counts and digests in this record are those of the tree before that merge.

| Story | What to do |
| --- | --- |
| HF-110, gate agreement test | This tree has no such test, so `receipt_v2_gate_tests.rs` is unchanged. The steps for the merged tree follow this table |
| HF-110, code table | `receipt/mod.rs`: keep its 29 `TrustPolicy` and the codes 30 to 47 in `RefusalCode`, `from_u8`, `name`, the range comment, `EvaluatedRefusalCode` and `into_refusal_code`. Add row 29 to `tests/common/receipt_v2_codes.rs`, which then has 47 rows, and to the display list of `receipt_v2_codec_tests.rs`. In the receipt reference add 29 to the table and take it out of the rejected values. `check-hf202-documents.py` names that sentence, so change it there too |
| HF-110, gate | Keep `authorize_v2_with_reason` and `authorize_v2_admitting` beside `mod profiled` in `gate.rs`. `gate/profiled.rs` uses `build_receipt`, which HF-110 makes private; a child module still sees it. `ProfiledSink` in `gate/evaluation.rs` is separate from `V2Sink`. The profiled evaluators must not pass through a trust policy |
| HF-110, trust policy | `TrustBinding::authorize` must deny a profiled chain with code 30 before any policy rule, and `forecloses` must still refuse it. The merged paragraph of the trust policy reference names `authorize_v2_with_reason` and the profiled calls |
| HF-110, ledger | A profiled chain given to `handfest check` or a ledger call is then recorded with code 30 and the reason `profile_context_required`. Repeat the profile refusal tests of ledger, engine and commands. State in its compatibility notes that an earlier program cannot verify or audit a ledger with such a record |
| HF-110, sizes and documents | Check `receipt/mod.rs`, `gate.rs` and `gate/evaluation.rs` against 800 lines, and `receipt_v2_gate_tests.rs`, `receipt_v2_oracle.rs` and `receipt_v2_codec_tests.rs` against 2,000. Read the receipt reference, security model and status page again |
| HF-907 | Keep both sets of statements in the guides, security model, status page and CLI reference. A profiled request is still refused before any prompt |
| HF-904 | No installed guidance may claim that profiled grants are enforced. The CLI reference keeps its refusal wording |
| HF-911 | This story changes no prompt code. The existing statements stay |

Steps for the gate agreement test of HF-110, `authorize_v2_with_reason_agrees_with_v1_for_every_reachable_class_and_permits`. Its `match` has no wildcard, so it does not compile with the new codes.

1. Move `ReasonCase`, its `impl` and that test unchanged from `receipt_v2_gate_tests.rs` to `tests/common/receipt_v2_reason_cases.rs`. Declare that file as a child module of `receipt_v2_gate_tests.rs`, so that the test runs in the same target and reaches `make_two_hop_sum_chain` through `super`. The first file would otherwise pass 2,000 lines.
2. Extend the byte range of the test to 47.
3. Give code 30 a profiled case in range: `ProfileContextRequired` is reachable by that evaluator.
4. Name the codes 31 to 47 in the skip arm, with the reason that only the profiled evaluator gives them.
5. Remove no class and no test.

## Stale documents, left unchanged

Both are refreshed once before the release rehearsal.

* [Product brief](../product-brief.md), line numbers of the planning base: 115 (HF-109 row), 128 (HF-202 row), 245 (question of issue 20), 265 (`handfest-core`), 268 (`handfest-pep`), 280 (repeating a decision offline) and 281 (embedded resource authorization). The line links into `gate.rs` on 265 and 280 shift.
* [P-256 review packet](p256-review-packet.md): the digest rows and expected results of core `gate.rs`, `gate/evaluation.rs` and `gate_errors.rs`, on lines 172 to 174 and 218 to 220. `scripts/check-review-packet.py` reports `passed=9 failed=1 not_verified=5` until the packet is reissued. Core `lib.rs` is unchanged.

## Not shown here

* Independent correctness and adversarial reviews judged this delivery at `ee4b75f`. They found no fault in how it decides. Their low finding, that the review text gave an age limit as inclusive, is corrected, as are their notes on two documents. A separate review of the combination with HF-110 found no fault in code or tests, and its document findings are corrected.
* `handfest-pep` was not built into a real server. HF-203 owns the complete embedding example, the owners of a resource, and a stable view of it through its use.
* Handfest stores no recorded inputs. HF-212 owns that.
