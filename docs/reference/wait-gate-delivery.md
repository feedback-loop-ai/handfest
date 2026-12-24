# Wait gate delivery record

HF-208 lets a server recheck a [profiled grant](../guides/domain-profiles.md) for callers who wait, for streams and for queued effects. The [guide](../guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects) describes the use. This record holds what was observed, what stays unproved, which sentences were restated, what other stories must recheck and which documents are stale.

| Revision | Full SHA |
| --- | --- |
| Planning base | `0c6879fb957f544b66edcb10811ffd7184ab5341` |
| Last change to code and tests, gates and coverage measured here | `af68bfa3d8e5aa034c157757a52e41c47e5773ce` |

Every result was observed on 23 December 2026 by the implementer, with synthetic data, disposable keys and no network. The commits of the story on its own base after the measured revision change this record, the guide, the document check and the completion marks only. The answer to the review and the merges with HF-206 and HF-212 changed code and tests later: see [Added after the review](#added-after-the-review). On that tree the same commands passed again. Coverage was not measured again.

## Result

All tests below are in `crates/handfest-pep/tests` unless named.

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `wait_gate_delivery_tests`: `each_event_has_its_own_receipt_and_charge_before_its_use`, `a_use_that_fails_or_panics_keeps_its_charge_and_the_registration` |
| SC-002 | Met | `wait_gate_delivery_tests`: `a_refused_watched_resource_is_recorded_and_opens_no_registration`, `an_event_outside_the_watched_resource_never_reaches_the_gate`, `an_event_that_the_grants_do_not_allow_is_recorded_and_the_wait_goes_on`, `no_observed_value_blinding_value_or_result_of_a_use_is_shown_or_recorded`. The documentation tests of `WaitGate::deliver` |
| SC-003 | Met | `wait_gate_revocation_tests`: `an_expiry_before_or_during_an_event_ends_the_registration`, `a_revocation_before_or_during_an_event_ends_the_registration`, `a_revocation_that_commits_during_a_use_stops_only_the_next_event`. `wait_gate_check_tests`: `an_expiry_or_a_stored_revocation_ends_each_idle_wait_with_one_denial` |
| SC-004 | Met | The other tests of `wait_gate_revocation_tests`, `a_check_judges_an_answer_on_clocks_read_after_it`, and the unit tests of `src/wait/time.rs` and `src/wait/confirm.rs` |
| SC-005 | Met | `wait_gate_check_tests`, and `the_reader_returns_while_another_connection_holds_the_write_lock` in ledger `revocation_read_tests` |
| SC-006 | Met | `wait_gate_outage_tests`, and `a_screen_and_a_decision_read_the_clock_after_they_authenticated_every_row` in ledger `revocation_read_tests` |
| SC-007 | Met | `wait_gate_bounds_tests`: the five tests whose names begin with `a_cancellation` or `only_the_caller`, and `a_registration_cancelled_before_a_check_records_it_leaves_no_denial` |
| SC-008 | Met | `wait_gate_handoff_tests` |
| SC-009 | Met | `a_handoff_is_attempted_once_whatever_became_of_it`, `a_handoff_that_a_lifetime_a_clock_or_a_window_ends_says_so`, `the_ledger_does_not_tell_a_withheld_permit_from_a_used_one` |
| SC-010 | Met | `no_more_registrations_open_than_the_server_allows`, `a_registration_ends_at_its_lifetime_and_whichever_call_finds_it_reports_it` |
| SC-011 | Met | `wait_gate_bounds_tests`: the tests whose names begin with `a_clock_that_goes_back`, `a_backward_reading`, `a_monotonic_clock` or `a_panic_after`, and `the_system_monotonic_clock_never_decreases` |
| SC-012 | Met | `wait_example_tests`, and the run of the example below |
| SC-013 | Met | `wait_compat_tests`, `wait_gate_ledger_tests` in the CLI, and the [empty diff](#what-stayed-the-same) |
| SC-014 | Met | The next sections |

## Gates

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --offline --locked --workspace --all-targets -- -D warnings` | 0 | |
| The same with `--all-features` | 0 | |
| `cargo test --workspace --locked --offline --no-fail-fast` | 0 | 2245 |
| The same with `--all-features` | 0 | 2269 |
| `cargo test --offline --locked -p handfest-pep --doc` | 0 | 13 |
| `cargo run --offline --locked -p handfest-pep --example wait_server` | 0 | |
| `python3 scripts/check-hf208-documents.py`, also with `--self-test` | 0 | |
| `python3 scripts/check-hf202-documents.py`, `check-hf203-documents.py` and `check-hf205-documents.py`, unchanged | 0 | |

No test failed and none was ignored in these runs. `hf903_http_tests`, which is sensitive to load and belongs to HF-103, passed in both.

`cargo doc -p handfest-ledger` with warnings denied fails on a link to `WitnessProof` in `anchored.rs`. The line is unchanged from the base, so it is not of this story.

The example prints these lines. None holds the text of an item.

```text
queue/inbox/1: shown; registration open
queue/inbox/2: shown; registration open
the owner revokes the reading grant
queue/inbox/3: refused, code 9; registration ended
check: 1 ended, 1 recorded
the owner revokes the sending grant
queue/outbox/1: refused, code 9; registration ended
in total: 2 shown, 0 sent
recorded: 2 permits, 3 denials
```

### What stayed the same

* `git diff --exit-code 0c6879fb957f544b66edcb10811ffd7184ab5341 -- Cargo.toml Cargo.lock 'crates/*/Cargo.toml' crates/handfest-ledger/src/schema.rs` prints nothing and exits 0.
* `git diff --diff-filter=MDR --name-only` against the planning base names no file in a `tests` directory. This story adds test files and edits, removes, relaxes, ignores, serializes or retries no existing test.
* `wait_compat_tests` was written and filled on a clone of the planning base, before any source edit. It passed there and passes now. Its constants are the receipt bytes, entry hashes, reasons and counters of `ResourceGate`, `GateEngine` and `evaluate_and_record`.
* The largest production file that this story changed is ledger `lib.rs` with 773 lines. The largest new one is `src/wait/table.rs` with 298. Clippy enforces the limits on functions.

## Coverage of changed code

Measured with `cargo +nightly-2026-10-22 llvm-cov --offline --locked --branch --no-fail-fast -p handfest-core -p handfest-ledger -p handfest-pep -p handfest-cli --all-targets`, which exited 0 with 1385 tests passed. Only lines and branch arms that this story adds or changes in library code count, without the unit test modules. **706 of 706 lines and 82 of 82 branch arms were reached.** So no line needs a reason for being unreached.

| File | Lines | Branch arms |
| --- | ---: | ---: |
| `crates/handfest-ledger/src/revocation_read.rs` | 3 of 3 | 0 of 0 |
| `crates/handfest-pep/src/resource.rs` | 49 of 49 | 2 of 2 |
| `crates/handfest-pep/src/wait/attempt.rs` | 143 of 143 | 14 of 14 |
| `crates/handfest-pep/src/wait/check.rs` | 81 of 81 | 16 of 16 |
| `crates/handfest-pep/src/wait/confirm.rs` | 38 of 38 | 0 of 0 |
| `crates/handfest-pep/src/wait/limits.rs` | 35 of 35 | 8 of 8 |
| `crates/handfest-pep/src/wait/mod.rs` | 94 of 94 | 8 of 8 |
| `crates/handfest-pep/src/wait/outcome.rs` | 16 of 16 | 0 of 0 |
| `crates/handfest-pep/src/wait/source.rs` | 24 of 24 | 6 of 6 |
| `crates/handfest-pep/src/wait/table.rs` | 171 of 171 | 24 of 24 |
| `crates/handfest-pep/src/wait/time.rs` | 52 of 52 | 4 of 4 |

The other changed library files gain comments, exports or a module line alone.

### A test outside this story that failed

The same command for the whole workspace stopped at `tmux_internal_popup_binary_times_out_when_yes_arrives_with_less_than_25ms_remaining` in `handfest-approver` (`tests/tmux_and_auto_prompt_tests.rs:1014`): "the child must have consumed the affirmative line before it timed out", with `Ok(4)` where `Ok(0)` was expected. The test depends on a wait of a few milliseconds, and the binary was instrumented. It passed in both workspace runs above. This story changes no approver file. The deadline tests of the approver belong to HF-103. The run was not repeated for the workspace, so coverage was measured for the four packages above.

## Guard trials

Each trial removed one guard on a copy of the tree outside the checkout, with a target directory of its own. The copy still compiled, the named test failed, and the copy was deleted. The revision is the last commit below the working tree that was copied. Trials that can block ran under an outer `timeout`, and the hang is their failure.

The table lists 111 trials, all at `af68bfa` except the last three of `wait_compat_tests`, which ran at `496f5c1` with the same code and tests. Each ran as `cargo test --offline --locked` on the named target. A location is that of the first panic in the output, which can be one that the test itself provokes.

| Guard removed | Test target | Failing tests | First failing assertion |
| --- | --- | --- | --- |
| Reader takes exclusive | `revocation_read_tests` | `the_reader_returns_while_another_connection_holds_the_write_lock` | `tests/revocation_read_tests.rs:72` |
| Reader skips authentication | `revocation_read_tests` | `a_stored_row_that_does_not_authenticate_fails_the_whole_reading`, `the_reader_returns_while_another_connection_holds_the_write_lock` | `tests/revocation_read_tests.rs:83` |
| Clock before authentication | `revocation_read_tests` | `a_screen_and_a_decision_read_the_clock_after_they_authenticated_every_row` | `tests/revocation_read_tests.rs:140` |
| Compat: blinding of the shared path | `wait_compat_tests` | `a_call_of_the_resource_gate_keeps_its_verdict_record_and_counters` | `tests/wait_compat_tests.rs:130` |
| Compat: reason of a refusal | `wait_compat_tests` | `a_call_of_the_resource_gate_keeps_its_verdict_record_and_counters` | `tests/wait_compat_tests.rs:130` |
| Compat: reason of a refused action | `wait_compat_tests` | `a_decision_of_the_engine_keeps_its_verdict_record_and_counters` | `tests/wait_compat_tests.rs:168` |
| Compat: reason outside the validity window | `wait_compat_tests` | `a_recorded_evaluation_keeps_its_verdict_record_and_counters` | `tests/wait_compat_tests.rs:181` |
| Compat: typed refusal of a profiled decision | `wait_compat_tests` | `a_profiled_decision_without_a_ledger_keeps_its_verdict_and_bytes` | `tests/wait_compat_tests.rs:210` |
| Use before the commit | `wait_gate_delivery_tests` | `a_use_that_fails_or_panics_keeps_its_charge_and_the_registration`, `an_event_that_the_grants_do_not_allow_is_recorded_and_the_wait_goes_on` and 2 more | `tests/wait_gate_delivery_tests.rs:75` |
| First event serves the second | `wait_gate_delivery_tests` | `an_event_that_the_grants_do_not_allow_is_recorded_and_the_wait_goes_on`, `each_event_has_its_own_receipt_and_charge_before_its_use` | `tests/common/wait_gate.rs:408` |
| No screen at registration | `wait_gate_delivery_tests` | `a_refused_watched_resource_is_recorded_and_opens_no_registration`, `each_event_has_its_own_receipt_and_charge_before_its_use` | `tests/wait_gate_delivery_tests.rs:62` |
| No watched test | `wait_gate_delivery_tests` | `an_event_outside_the_watched_resource_never_reaches_the_gate` | `tests/wait_gate_delivery_tests.rs:250` |
| Exact watched resource as prefix | `wait_gate_delivery_tests` | `an_event_outside_the_watched_resource_never_reaches_the_gate` | `tests/wait_gate_delivery_tests.rs:250` |
| Derived debug of the outcome | `wait_gate_delivery_tests` | `no_observed_value_blinding_value_or_result_of_a_use_is_shown_or_recorded` | `tests/wait_gate_delivery_tests.rs:407` |
| Deliver with a shared receiver | documentation tests | The `compile_fail` program of `WaitGate::deliver` | It compiles |
| Entry kept after a standing refusal | `wait_gate_revocation_tests` | `a_revocation_before_or_during_an_event_ends_the_registration`, `a_revocation_that_a_later_answer_drops_still_refuses` and 3 more | `tests/wait_gate_revocation_tests.rs:377` |
| Delivery at the time of the registration | `wait_gate_revocation_tests` | `a_source_reading_that_grows_too_old_before_the_commit_withholds_a_charged_permit`, `an_answer_of_the_source_is_judged_on_clocks_read_after_it` and 3 more | `tests/wait_gate_revocation_tests.rs:247` |
| Elapsed time subtracts with wrapping (unit) | unit tests | `a_time_that_cannot_be_computed_is_over_every_bound_and_equal_readings_are_young` | `src/wait/time.rs:160` |
| Elapsed time subtracts with wrapping (delivery) | `wait_gate_revocation_tests` | `an_answer_of_the_source_is_judged_on_clocks_read_after_it` | `tests/wait_gate_revocation_tests.rs:359` |
| Step 6 without the clock term | `wait_gate_bounds_tests`, `wait_gate_handoff_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration` | `tests/wait_gate_bounds_tests.rs:452` |
| Step 6 without the lifetime term | `wait_gate_handoff_tests` | `a_handoff_that_a_lifetime_a_clock_or_a_window_ends_says_so` | `tests/wait_gate_handoff_tests.rs:251` |
| Step 6 without the source age term | `wait_gate_revocation_tests` | `a_source_reading_that_grows_too_old_before_the_commit_withholds_a_charged_permit` | `tests/wait_gate_revocation_tests.rs:247` |
| Step 6 without the stored age term | `wait_gate_revocation_tests` | `a_ledger_that_never_reads_the_clock_in_its_commit_withholds`, `a_window_that_passes_after_the_commit_withholds_and_ends_the_registration` and 1 more | `tests/wait_gate_revocation_tests.rs:419` |
| Step 6 without the fact source term | `wait_gate_outage_tests` | `a_failed_fact_source_withholds_the_event_also_where_no_grant_needs_a_fact` | `tests/wait_gate_outage_tests.rs:173` |
| Step 6 without the judgment | `wait_gate_revocation_tests` | `a_window_that_passes_after_the_commit_withholds_and_ends_the_registration`, `an_observation_that_ages_after_the_commit_withholds_and_keeps_the_registration` | `tests/wait_gate_revocation_tests.rs:543` |
| Age bound reached counts as over | `wait_gate_revocation_tests` | `a_source_reading_that_grows_too_old_before_the_commit_withholds_a_charged_permit`, `an_answer_of_the_source_is_judged_on_clocks_read_after_it` and 1 more | `tests/wait_gate_revocation_tests.rs:245` |
| Answer judged on earlier clocks at delivery | `wait_gate_revocation_tests` | `an_answer_of_the_source_is_judged_on_clocks_read_after_it` | `tests/wait_gate_revocation_tests.rs:348` |
| Answer judged on earlier clocks at registration | `wait_gate_revocation_tests` | `an_answer_of_the_source_is_judged_on_clocks_read_after_it` | `tests/wait_gate_revocation_tests.rs:348` |
| Answer judged on earlier clocks at a check | `wait_gate_check_tests` | `a_check_judges_an_answer_on_clocks_read_after_it` | `tests/wait_gate_check_tests.rs:217` |
| No test for a future time | `wait_gate_revocation_tests` | `an_answer_of_the_source_is_judged_on_clocks_read_after_it` | `tests/wait_gate_revocation_tests.rs:356` |
| Only the latest answer is kept | `wait_gate_revocation_tests` | `a_revocation_that_a_later_answer_drops_still_refuses`, `a_revocation_that_an_accepted_answer_gave_and_the_gate_s_own_both_stay` | `tests/wait_gate_revocation_tests.rs:402` |
| A refused answer is not remembered | `wait_gate_revocation_tests` | `a_revocation_that_a_later_answer_drops_still_refuses`, `an_answer_of_the_source_is_judged_on_clocks_read_after_it` | `tests/wait_gate_revocation_tests.rs:377` |
| A commit without a reading counts as fresh | `wait_gate_revocation_tests` | `a_ledger_that_never_reads_the_clock_in_its_commit_withholds` | `tests/wait_gate_revocation_tests.rs:419` |
| The reading of the screen counts for the commit | `wait_gate_revocation_tests` | `a_ledger_that_never_reads_the_clock_in_its_commit_withholds` | `tests/wait_gate_revocation_tests.rs:419` |
| Step 6 stops at its first cause | `wait_gate_revocation_tests` | `a_window_that_passes_after_the_commit_withholds_and_ends_the_registration` | `tests/wait_gate_revocation_tests.rs:516` |
| A standing refusal of step 6 ends nothing | `wait_gate_revocation_tests` | `a_window_that_passes_after_the_commit_withholds_and_ends_the_registration` | `tests/wait_gate_revocation_tests.rs:516` |
| A judgment that cannot be computed permits | unit tests | `a_judgment_that_cannot_be_computed_withholds_and_ends_nothing` | `src/wait/confirm.rs:194` |
| Check: remembered set left out in memory | `wait_gate_check_tests` | `a_revocation_that_only_the_source_reports_ends_an_idle_wait_and_refuses_a_new_one` | `tests/wait_gate_check_tests.rs:232` |
| Check: remembered set left out of the recording | `wait_gate_check_tests` | `a_revocation_that_only_the_source_reports_ends_an_idle_wait_and_refuses_a_new_one` | `tests/wait_gate_check_tests.rs:232` |
| Registration: remembered set left out of the screen | `wait_gate_check_tests` | `a_revocation_that_only_the_source_reports_ends_an_idle_wait_and_refuses_a_new_one` | `tests/wait_gate_check_tests.rs:240` |
| Check: every entry screened in the ledger | `wait_gate_check_tests` | `a_check_that_ends_nothing_reads_once_and_writes_nothing`, `a_failed_record_ends_every_refused_registration_and_writes_no_more` and 3 more | `tests/wait_gate_check_tests.rs:98` |
| Check: reader takes an exclusive transaction | `wait_gate_check_tests` | `a_check_passes_a_lock_that_stops_an_exclusive_transaction` | `tests/wait_gate_check_tests.rs:118` |
| Check: refused entry kept | `wait_gate_check_tests` | `a_revocation_that_only_the_source_reports_ends_an_idle_wait_and_refuses_a_new_one`, `a_source_that_fails_is_reported_and_stops_no_ending_that_the_ledger_supports` and 2 more | `tests/wait_gate_check_tests.rs:232` |
| Check: failed record ends nothing | `wait_gate_check_tests` | `a_failed_record_ends_every_refused_registration_and_writes_no_more` | `tests/wait_gate_check_tests.rs:288` |
| Check: failed record does not stop the writes | `wait_gate_check_tests` | `a_failed_record_ends_every_refused_registration_and_writes_no_more` | `tests/wait_gate_check_tests.rs:274` |
| Check: returns on a source failure | `wait_gate_check_tests` | `a_failed_record_ends_every_refused_registration_and_writes_no_more`, `a_source_that_fails_is_reported_and_stops_no_ending_that_the_ledger_supports` | `tests/wait_gate_check_tests.rs:274` |
| Check: entry that is clear at the recording ends | `wait_gate_check_tests` | `a_registration_that_the_recording_finds_clear_stays_open` | `tests/wait_gate_check_tests.rs:256` |
| Check: due time beyond the age | `wait_gate_check_tests` | `a_check_that_ends_nothing_reads_once_and_writes_nothing` | `tests/wait_gate_check_tests.rs:101` |
| A ledger error ends the registration | `wait_gate_outage_tests` | `a_ledger_error_runs_no_use_and_leaves_the_wait_open`, `a_revocation_recorded_during_an_outage_refuses_the_next_event` | `tests/wait_gate_outage_tests.rs:75` |
| A failed commit falls back to a judgment in memory | `wait_gate_outage_tests` | `a_ledger_error_runs_no_use_and_leaves_the_wait_open` | `tests/wait_gate_outage_tests.rs:77` |
| A missing entry does not withhold | `wait_gate_bounds_tests` | `a_cancellation_from_another_thread_while_the_view_observes_withholds_the_event` | `tests/wait_gate_bounds_tests.rs:93` |
| No comparison of the caller | `wait_gate_bounds_tests` | `only_the_caller_who_registered_and_the_server_can_cancel` | `tests/wait_gate_bounds_tests.rs:149` |
| Comparison of the actor alone | `wait_gate_bounds_tests` | `only_the_caller_who_registered_and_the_server_can_cancel` | `tests/wait_gate_bounds_tests.rs:149` |
| Table lock across the order | `wait_gate_bounds_tests` | `another_thread` | Hangs until the outer `timeout` |
| The guard removes nothing | `wait_gate_handoff_tests` | `a_handoff_is_attempted_once_whatever_became_of_it`, `a_panic_closes_a_handoff_and_the_next_call_reports_it` and 2 more | `tests/wait_gate_handoff_tests.rs:197` |
| The guard is armed by a permit | `wait_gate_handoff_tests` | `a_handoff_is_attempted_once_whatever_became_of_it`, `a_panic_closes_a_handoff_and_the_next_call_reports_it` and 1 more | `tests/wait_gate_handoff_tests.rs:197` |
| The guard is armed when the gate is asked | `wait_gate_handoff_tests` | `a_source_that_panics_closes_a_handoff_before_the_gate_is_asked` | `tests/wait_gate_handoff_tests.rs:197` |
| The guard ignores a panic | `wait_gate_handoff_tests` | `a_panic_closes_a_handoff_and_the_next_call_reports_it`, `a_source_that_panics_closes_a_handoff_before_the_gate_is_asked` | `tests/wait_gate_handoff_tests.rs:197` |
| A handoff that asked nobody closes | `wait_gate_handoff_tests` | `a_handoff_that_never_asked_the_gate_stays_open` | `tests/wait_gate_handoff_tests.rs:217` |
| The in-use mark is not set | `wait_gate_bounds_tests` | `a_cancellation_tells_whether_a_use_may_be_running` | `tests/wait_gate_bounds_tests.rs:117` |
| The in-use mark is not taken back | `wait_gate_bounds_tests` | `a_cancellation_tells_whether_a_use_may_be_running`, `only_the_caller_who_registered_and_the_server_can_cancel` | `tests/wait_gate_bounds_tests.rs:132` |
| The use runs where step 6 refused | `wait_gate_handoff_tests` | `a_cancelled_handoff_is_reported_to_its_canceller_alone`, `a_handoff_is_attempted_once_whatever_became_of_it` and 2 more | `tests/wait_gate_handoff_tests.rs:274` |
| One more in total | `wait_gate_bounds_tests` | `no_more_registrations_open_than_the_server_allows` | `tests/wait_gate_bounds_tests.rs:283` |
| One more per caller | `wait_gate_bounds_tests` | `no_more_registrations_open_than_the_server_allows` | `tests/wait_gate_bounds_tests.rs:272` |
| Room is tested after the ledger | `wait_gate_bounds_tests` | `no_more_registrations_open_than_the_server_allows` | `tests/wait_gate_bounds_tests.rs:272` |
| Lifetime one second longer | `wait_gate_bounds_tests` | `a_lifetime_that_passes_while_the_source_answers_ends_the_registration`, `a_monotonic_clock_that_stands_still_lengthens_nothing` and 2 more | `tests/wait_gate_bounds_tests.rs:370` |
| Lapsed entries count at registration | `wait_gate_bounds_tests` | `a_registration_ends_at_its_lifetime_and_whichever_call_finds_it_reports_it` | `tests/wait_gate_bounds_tests.rs:345` |
| A lapsed entry is not ended by an attempt | `wait_gate_bounds_tests` | `a_lifetime_that_passes_while_the_source_answers_ends_the_registration`, `a_registration_ends_at_its_lifetime_and_whichever_call_finds_it_reports_it` and 1 more | `tests/wait_gate_bounds_tests.rs:370` |
| Registration does not report | `wait_gate_bounds_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration`, `a_clock_that_goes_back_ends_every_registration_and_opens_none` and 3 more | `tests/wait_gate_bounds_tests.rs:452` |
| Delivery does not report | `wait_gate_bounds_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration`, `a_clock_that_goes_back_ends_every_registration_and_opens_none` and 5 more | `tests/wait_gate_bounds_tests.rs:473` |
| Handoff does not report | `wait_gate_bounds_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration`, `a_clock_that_goes_back_ends_every_registration_and_opens_none` and 4 more | `tests/wait_gate_bounds_tests.rs:473` |
| Check does not report | `wait_gate_bounds_tests` | `a_clock_that_goes_back_ends_every_registration_and_opens_none`, `a_clock_that_goes_back_while_a_check_records_ends_every_registration` and 5 more | `tests/wait_gate_bounds_tests.rs:491` |
| Elapsed time on the monotonic clock alone | `wait_gate_bounds_tests` | `a_monotonic_clock_that_stands_still_lengthens_nothing` | `tests/wait_gate_bounds_tests.rs:385` |
| Elapsed time on the wall clock alone | `wait_gate_revocation_tests` | `a_source_reading_that_grows_too_old_before_the_commit_withholds_a_charged_permit`, `an_answer_of_the_source_is_judged_on_clocks_read_after_it` and 1 more | `tests/wait_gate_revocation_tests.rs:353` |
| No back test of the wall clock | `wait_gate_bounds_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration`, `a_clock_that_goes_back_ends_every_registration_and_opens_none` and 2 more | `tests/wait_gate_bounds_tests.rs:452` |
| No back test of the monotonic clock | `wait_gate_bounds_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration`, `a_clock_that_goes_back_ends_every_registration_and_opens_none` and 1 more | `tests/wait_gate_bounds_tests.rs:491` |
| The mark follows the last reading | `wait_gate_bounds_tests` | `a_clock_that_goes_back_ends_every_registration_and_opens_none` | `tests/wait_gate_bounds_tests.rs:424` |
| No back test before an attempt | `wait_gate_bounds_tests` | `a_clock_that_goes_back_ends_every_registration_and_opens_none`, `a_clock_that_goes_back_while_the_source_answers_ends_every_registration` | `tests/wait_gate_bounds_tests.rs:473` |
| No back test at the start of a registration | `wait_gate_bounds_tests` | `a_clock_that_goes_back_ends_every_registration_and_opens_none` | `tests/wait_gate_bounds_tests.rs:419` |
| No back test after the answer at registration | `wait_gate_bounds_tests` | `a_clock_that_goes_back_while_the_source_answers_ends_every_registration` | `tests/wait_gate_bounds_tests.rs:475` |
| No back test after the screen at registration | `wait_gate_bounds_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration` | `tests/wait_gate_bounds_tests.rs:452` |
| No back test at the start of a check | `wait_gate_bounds_tests` | `a_clock_that_goes_back_ends_every_registration_and_opens_none` | `tests/wait_gate_bounds_tests.rs:419` |
| No back test after the readings of a check | `wait_gate_bounds_tests` | `a_clock_that_goes_back_while_the_source_answers_ends_every_registration` | `tests/wait_gate_bounds_tests.rs:473` |
| A check records on after a backward clock | `wait_gate_bounds_tests` | `a_clock_that_goes_back_while_a_check_records_ends_every_registration` | `tests/wait_gate_bounds_tests.rs:495` |
| A noted reading settles only on entry | `wait_gate_bounds_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration`, `a_clock_that_goes_back_ends_every_registration_and_opens_none` and 2 more | `tests/wait_gate_bounds_tests.rs:452` |
| A noted reading is forgotten by a panic | `wait_gate_bounds_tests` | `a_panic_after_a_backward_reading_leaves_the_endings_to_the_next_call` | `tests/wait_gate_bounds_tests.rs:511` |
| The guard reports a handoff for a backward clock | `wait_gate_bounds_tests` | `a_backward_reading_inside_the_ledger_ends_every_registration`, `a_panic_after_a_backward_reading_leaves_the_endings_to_the_next_call` | `tests/wait_gate_bounds_tests.rs:511` |
| A dropped wait gate keeps its table | `wait_gate_bounds_tests` | `only_the_caller_who_registered_and_the_server_can_cancel` | `tests/wait_gate_bounds_tests.rs:159` |
| Zero registrations accepted | `wait_gate_revocation_tests` | `zero_is_refused_for_every_bound_and_the_default_age_is_one_second` | `tests/wait_gate_revocation_tests.rs:284` |
| Zero lifetime accepted | `wait_gate_revocation_tests` | `zero_is_refused_for_every_bound_and_the_default_age_is_one_second` | `tests/wait_gate_revocation_tests.rs:284` |
| Zero age accepted | `wait_gate_revocation_tests` | `zero_is_refused_for_every_bound_and_the_default_age_is_one_second` | `tests/wait_gate_revocation_tests.rs:284` |
| Default age of two seconds | `wait_gate_revocation_tests` | `a_source_reading_that_grows_too_old_before_the_commit_withholds_a_charged_permit`, `an_answer_of_the_source_is_judged_on_clocks_read_after_it` and 2 more | `tests/wait_gate_revocation_tests.rs:247` |
| A ledger error opens the registration | `wait_gate_outage_tests` | `a_ledger_error_at_registration_opens_nothing` | `tests/wait_gate_outage_tests.rs:91` |
| A source fault does not stop a delivery | `wait_gate_outage_tests` | `a_source_that_is_unavailable_or_too_old_withholds_the_event_uncharged` | `tests/wait_gate_outage_tests.rs:116` |
| An event refusal ends the registration | `wait_gate_outage_tests` | `a_view_that_cannot_open_or_answer_runs_no_use_and_leaves_the_wait_open` | `tests/wait_gate_outage_tests.rs:141` |
| A record before the view opens | `wait_gate_delivery_tests` | `a_view_or_a_source_that_panics_before_the_commit_records_and_charges_nothing`, `an_event_that_the_grants_do_not_allow_is_recorded_and_the_wait_goes_on` and 2 more | `tests/wait_gate_delivery_tests.rs:131` |
| Ids of all wait gates alike | `wait_gate_delivery_tests` | `an_id_of_another_wait_gate_is_unknown` | `tests/wait_gate_delivery_tests.rs:344` |
| No comparison of the caller (delivery target) | `wait_gate_delivery_tests` | `a_registration_is_bound_to_the_key_and_the_tenant_of_its_caller` | `tests/wait_gate_delivery_tests.rs:445` |
| Cancellation waits for the ledger | `wait_gate_bounds_tests` | `does_not_wait_for_the_ledger` | Hangs until the outer `timeout` |
| A cancelled registration is listed | `wait_gate_bounds_tests` | `a_cancellation_while_a_check_records_leaves_the_denial_and_no_listed_ending` | `tests/wait_gate_bounds_tests.rs:228` |
| The monotonic clock runs back | `wait_gate_bounds_tests` | `the_system_monotonic_clock_never_decreases` | `tests/wait_gate_bounds_tests.rs:545` |
| The smaller elapsed time counts | unit tests | `the_greater_elapsed_time_counts` | `src/wait/time.rs:145` |
| The first cause alone can end (unit) | unit tests | `the_first_cause_is_reported_and_the_first_that_ends_is_the_ending` | `src/wait/confirm.rs:147` |
| An exhausted counter is an event refusal | unit tests | `of_the_profile_codes_only_those_of_a_call_counter_are_standing` | `src/wait/confirm.rs:157` |
| A check records a registration that is gone | `wait_gate_bounds_tests` | `a_registration_cancelled_before_a_check_records_it_leaves_no_denial` | `tests/wait_gate_bounds_tests.rs:248` |
| Example without the revocation of the reading grant | `wait_example_tests` | `the_example_shows_two_items_and_no_more_after_the_revocations` | `tests/wait_example_tests.rs:31` |
| Example without the revocation of the sending grant | `wait_example_tests` | `the_example_shows_two_items_and_no_more_after_the_revocations` | `tests/wait_example_tests.rs:31` |
| Example prints an item | `wait_example_tests` | `the_example_shows_two_items_and_no_more_after_the_revocations` | `tests/wait_example_tests.rs:31` |
| A permit leaves its counters alone | `wait_gate_ledger_tests` | `the_audit_and_the_witness_accept_a_witnessed_ledger_that_waits_wrote`, `the_shipped_audit_accepts_a_ledger_that_waits_wrote` | `tests/wait_gate_ledger_tests.rs:79` |
| A permit is not checkpointed | `wait_gate_ledger_tests` | `the_audit_and_the_witness_accept_a_witnessed_ledger_that_waits_wrote` | `tests/wait_gate_ledger_tests.rs:79` |
| Something is recorded after a use | `wait_gate_handoff_tests` | `a_handoff_is_attempted_once_whatever_became_of_it`, `a_revoked_queued_send_stays_unsent_and_a_permitted_one_is_sent_once` and 1 more | `tests/wait_gate_handoff_tests.rs:164` |

`scripts/check-hf208-documents.py --self-test` removes each statement and restores each false sentence in the same way.


## Restated sentences

The eight searches of the [plan](../../specs/081-hf-208/plan.md#sentences-and-comments-that-this-story-makes-false) were repeated at `af68bfa` and compared with the same searches at the planning base. Every hit that is new or gone is a line of this story. No further false sentence was found. That is not proof that none exists.

| File | What the base said | What it says now |
| --- | --- | --- |
| Core `gate/resource.rs`, module comment | A ledger and a replay call the functions | A wait gate calls two of them too, to end or to withhold and never to permit |
| Core `gate/resource.rs`, `ResourceState` | What one moment reads | What one judgment reads. A wait gate judges once more on it, later, and records nothing |
| Core `gate/resource.rs`, `ResourceRefusal::reason` | The text recorded beside the receipt | The reason of this judgment, recorded where the receipt is |
| Pep `facts.rs`, `FactsUnavailable` | A failed source alone does not stop a permit where no field is needed | The same, and a wait gate then withholds the use |
| Pep `lib.rs`, crate documentation | One gate for embedding servers | Two, with `WaitGate` and `MonotonicClock` in the list |
| [Embedding guide](../guides/embedding-facts.md#what-each-outcome-means), section 9 | The outcome rows hold for every use, and a failed source does not stop grants that need no field | The rows are for a single call. A delivery is withheld, and its permit and charge stand |
| [`ARCHITECTURE.md`](../../ARCHITECTURE.md), section 4 | One gate for servers that embed Handfest | Two entry points |
| [Status page](../status.md), lead and HF-903 row | The added stories end with HF-205. Every decision authenticates every stored row | HF-208 is added. Every recorded decision does |
| [Security model](../security-model.md), properties 3 and 4 | Every permit charges. A stored revocation counts inside the transaction that authenticates it | Every recorded permit charges. A wait gate also judges on what such a transaction authenticated and on what the server supplies |
| [Architecture notes](../../specs/architecture.md), invariants 5 and 6 | Every ruling leaves a receipt. A decision reads the revocations in its own transaction | Every recorded decision does. The further judgment and the check of a wait gate are named |
| [Receipt reference](decision-receipts.md), lead | Receipts for every authorization ruling | Receipts for every recorded authorization decision |

## What stays unproved

The [guide](../guides/embedding-facts.md#how-soon-a-revocation-counts) lists what no wait gate can promise. In addition:

* **The shipped commands still refuse profiled grants.** No shipped enforcement point uses a wait gate.
* The wait gate was not built into a real server. The example holds synthetic items in memory and opens no connection.
* No test here can show that another server's clocks, revocation source, view and routing of events keep their duties.
* No test suspends a host. A monotonic clock that stands still while the wall clock moves stands for it.
* No test stops a process between the commit and the use. The ledger that this would leave is shown to equal that of a withheld permit.
* The cost of a check was not measured. It authenticates every stored revocation once, whatever the number of registrations.

## Added after the review

These cases were added when the story was joined with HF-206 and HF-212. Each guard was removed on a disposable copy, and the named test failed.

| Guard removed | Test |
| --- | --- |
| The age of a source's answer counts from the question | `the_age_of_an_answer_counts_from_the_question` |
| A check judges on the clock after its readings | `a_check_judges_on_the_clock_after_its_readings` |
| A check first ends what has lapsed | `a_registration_that_lapsed_before_a_check_keeps_that_cause_when_a_clock_goes_back` |
| The last judgment gets the usage that the commit read | `a_limit_over_a_period_holds_on_a_stream` |

`Attempt` can be shown whatever the use returns (`an_attempt_can_be_shown_whatever_its_use_returns`).

## Rechecks with other stories

Repeat each row on the tree that holds both changes, whichever merges first. No code of another story was copied. For every document or comment that a row names, recheck also that the statements of both stories stay and that the document checks of both pass on the merged tree.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-206 | At `551613f`: core `gate.rs`, `gate/evaluation/quota.rs`, `window.rs`; ledger `window.rs`, `lib.rs`, `write_resource.rs` (`Read`, `record_resource_decision_atomic`); pep `src/wait/confirm.rs`, `resource.rs` (`Committed`); `ARCHITECTURE.md`, `specs/architecture.md`, `docs/guides/embedding-facts.md`, `docs/reference/decision-receipts.md`, `docs/security-model.md`, `docs/status.md` | The commit must load window usage into the usage that `Recorded` returns, and step 6 must get that same snapshot; without it both refuse the limit as unknown. Decide whether an exhausted window still ends a registration: this design keeps it standing, because the code is shared. Test a window limit on a stream. **Checked on the merged tree:** the commit loads and returns that usage, step 6 gets it, and an exhausted window ends the registration, as the guide says (`a_limit_over_a_period_holds_on_a_stream`). |
| HF-207 | At `1a16e17`: pep `src/wait/attempt.rs`, `resource.rs` (`run_order`), `lib.rs`; ledger `upgrade.rs`, `lib.rs`; core `operation.rs`; `ARCHITECTURE.md`, `specs/architecture.md`, `docs/reference/decision-receipts.md`, `docs/security-model.md`, `docs/status.md` | An identified handoff is a new entry point beside `handoff` that keeps step 6 and the single attempt. A replayed record gives no authority. A ledger after `upgrade-ledger` accepts unidentified deliveries. |
| HF-212 | At `1250612`: pep `resource.rs`, `src/wait/attempt.rs`, `src/wait/check.rs`, `lib.rs`; ledger `write_resource.rs`, `anchored.rs`, `anchored_resource.rs`, `lib.rs`; `ARCHITECTURE.md`, `specs/architecture.md`, `docs/status.md`, `docs/security-model.md`, `docs/reference/decision-receipts.md` | Capture covers denials of registration and check and permits of deliveries and handoffs in the recording transaction. `GateRecord.revocations` holds the remembered source set. Replay reports a withheld permit as permitted and not as delivered. Its ref already rewrites the status lead, the two `ARCHITECTURE.md` crate rows and the line of invariant 6 (a link range), which this story also edits: keep both. **Checked on the merged tree:** both sets of statements stay. HF-212 captures no decision of a resource gate, so none of a wait gate either, and replay reports them without a record. The first part of this row stays open until a version of the record can hold them. |
| HF-204 | No ref yet: pep `resource.rs` (`run_order`), `src/wait/attempt.rs`. Compare every shared file below | A delivery of a set filters its rows under its own decision. No filter is kept in an entry. |
| HF-211 | No ref yet: the broker's own code; pep `wait/`. Compare every shared file below | A call kept open uses `deliver` or `handoff` for what it sends later, or states that it does not wait. |
| HF-103 | `hf903_http_tests`; the `wait_gate_*` targets, `revocation_read_tests`, `wait_gate_ledger_tests` | It owns the load-sensitive HTTP target, which this story does not change. Recheck this story's barrier tests under its changes. |

The shared files that this story edits, to compare with HF-204 and HF-211: core `gate/resource.rs`; ledger `lib.rs`, `resource.rs`; pep `lib.rs`, `resource.rs`, `facts.rs`; `ARCHITECTURE.md`, `specs/architecture.md`, `docs/guides/embedding-facts.md`, `docs/guides/README.md`, `docs/guides/domain-profiles.md`, `docs/reference/decision-receipts.md`, `docs/security-model.md`, `docs/status.md`.

## Stale documents, left unchanged

Both are refreshed once before the release rehearsal.

* [Product brief](../product-brief.md), lines 141 (HF-208 row), 252 (contract of an embedded server), 275 (`handfest-pep`) and 288 (embedded resource authorization). None of its line links points into a file that this story edits.
* [P-256 review packet](p256-review-packet.md): it lists no file that this story edits, so no digest row becomes stale. `scripts/check-review-packet.py` already fails at the planning base.
