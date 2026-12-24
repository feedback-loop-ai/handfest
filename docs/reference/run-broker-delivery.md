# Run broker delivery record

HF-211 adds a synthetic run broker that decides each operation of a worker host on a signed grant, through the [resource gate](resource-gate-delivery.md). The [guide](../guides/run-broker.md) describes the use, and the [contract](run-broker-contract.md) what a server would owe.

**Brokkr supports nothing described here.** The server does not exist. The story changes Handfest only, and every result below is of an example whose store is in memory.

| Revision | Full SHA |
| --- | --- |
| Planning base | `0c6879fb957f544b66edcb10811ffd7184ab5341` |
| Last change to code and tests before the story was joined, and gates, coverage and guard removals measured here | `385e240247f8b28cac0d148966e11c1abc69caf8` |

Every result was observed on 24 December 2026 by the implementer, with synthetic data, disposable keys and no network. The commits of the story on its own base after the measured revision change documents, task marks and the document check only. Two rows and one test were [added when it was joined](#joined-with-hf-206-hf-208-and-hf-212). Coverage was not measured again.

## What ran here, against the synthetic fixture

The tests are in `run_broker_mapping_tests` and `run_broker_tests` of `handfest-pep` and in `run_broker_ledger_tests` of `handfest-cli`.

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `each_operation_takes_effect_only_after_its_permit_is_recorded_and_charged` |
| SC-002 | Met | `what_does_not_map_is_refused_before_the_gate_and_recorded_in_fixed_words`, `an_unknown_operation_or_a_malformed_name_maps_to_nothing` |
| SC-003 | Met | `the_definition_declares_exactly_what_the_table_maps`, `the_table_belongs_to_one_frozen_revision`, `each_operation_maps_to_its_own_row`, `a_grant_of_one_revision_permits_nothing_under_another` |
| SC-004 | Met | `the_shipped_command_revokes_and_audits_what_the_broker_records`, which runs the built `handfest` |
| SC-005 | Met | `a_limit_of_two_calls_gives_two_claims_and_appends_use_none_of_them` |
| SC-006 | Met | `a_narrowed_grant_covers_no_other_realm_and_no_administrative_operation`, `a_child_that_is_wider_than_the_operators_grant_is_refused_as_a_chain`, `a_revoked_child_or_parent_refuses_the_next_call`, `an_envelope_that_does_not_verify_is_refused_and_names_no_grant` |
| SC-007 | Met | `a_pattern_without_a_star_before_its_realm_ends_covers_no_other_realm_name_or_kind`, `a_broad_grant_gives_a_caller_of_one_realm_nothing_in_another`, `a_caller_without_a_realm_that_is_served_is_turned_away_unrecorded` |
| SC-008 | Met | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it`, `what_a_client_states_changes_neither_the_reply_nor_the_receipt`, `a_condition_on_the_platform_is_judged_on_the_stored_label`, `a_label_that_is_30_seconds_old_at_the_commit_is_refused` |
| SC-009 | Met | `a_store_that_fails_before_the_decision_refuses_every_grant_without_a_charge`, `a_change_that_fails_after_the_permit_keeps_its_charge_and_changes_nothing`, `a_call_that_is_interrupted_before_its_decision_leaves_no_record_and_closes_what_it_held`, `a_call_that_is_interrupted_in_its_change_keeps_its_charge_and_closes_what_it_held`, `an_error_of_the_ledger_at_the_decision_leaves_the_store_unchanged`, `an_error_of_the_ledger_at_an_early_denial_is_not_answered_as_a_refusal`, `an_operation_that_does_not_map_is_recorded_whatever_revocations_are_stored`, `two_claims_at_once_take_the_one_entry_once`, `a_run_is_held_from_before_its_observation_until_after_its_change` |
| SC-010 | Met | `scripts/check-hf211-documents.py`, also with `--self-test` |
| SC-011 | Met | `the_example_names_no_socket`, and the sections on gates and coverage below |
| SC-012 | Met for the copies and for failures outside the story. The review comes after this record | The guard removals below. Every disposable copy is deleted |

The broker tells a caller only that it was refused. So the tests compare the code and the reason in the ledger with the causes in the broker's own log. For the cases of SC-006 and for a used-up limit that is the typed cause of the gate. It tells the three ways to widen a child apart, which the recorded reason does not.

## What a real integration still has to show

A run of the example shows what Handfest decides, records and charges when the broker keeps its duties. Nothing here shows any of these:

* that a real server authenticates its callers and gives each one key and one realm,
* that clients and hosts have no other path to a real run store,
* that a real store holds a queue or a run still from the first read until the change has ended, across processes and hosts,
* what a real server's transaction leaves after a crash between the ledger commit and its own change,
* that platform labels, assignments and heads in a real store are true and current,
* that names are never used again,
* that clocks, blinding values and one shared ledger work on a real host, under its real load,
* that these four operations, their names and their preconditions fit what the Brokkr side needs.

Issues 61 of this repository and 1463 of brokkr were not read, because no phase of this story had network access. The four operations follow the account of the proposal in the commission of this story.

## Outstanding operator decisions

None blocks this story. These remain with the operator:

* Whether to put the [contract](run-broker-contract.md) before the Brokkr side, and in which form.
* Whether a later table should add enqueue, reindex, migrate or a list of runs. Each is a new definition revision.

Where more than one answer was defensible, the safer one was taken. The [specification](../../specs/084-hf-211/spec.md#clarifications) and the [research](../../specs/084-hf-211/research.md) hold every alternative. Those that an embedder would notice:

| Choice taken | Alternative |
| --- | --- |
| The table is code, bound to one definition digest | A file that an operator edits, which could change what a signed grant permits |
| A second revision has its own endpoint | One entry that picks the table by the definition that the grants pin |
| A failed read of the label refuses every grant | Permit a grant that needs no label, as the gate alone does |
| Assignment, head and cancellation are preconditions | Facts, which a grant could leave out |
| A claim takes the front entry without reading the grant, so a grant whose platform condition that entry does not meet is refused until another host takes it | Search the queue for an entry that the grant allows, which tells the host what is waiting (HF-204) |
| A held queue or run refuses at once | Wait, for a bounded time |
| Claims and appends take two grants | One grant with a sum over a claim count that the broker reports |
| The charge comes before the change, with no refund | Reserve, act and confirm, which needs operation identities (HF-207) |

## Gates

Run on a copy of the measured revision with its own target directory, on eight cores with a load average between 47 and 118.

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 0 | |
| The same with `--all-features` | 0 | |
| `cargo test --workspace --locked --offline --no-fail-fast`, first run | 101 | 2198, and 1 failed |
| The same, second run | 101 | 2198, and 1 failed |
| The same, third run | 0 | 2199 |
| The same with `--all-features` | 0 | 2223 |
| `cargo run --locked --offline -p handfest-pep --example run_broker` | 0 | |

No test was ignored, and no test of this story and none in `hf903_http_tests` failed.

**Two tests outside this story failed, each once,** under a load average that went above 75 in the first run and above 110 in the second:

* First run, `audit_snapshot_stays_consistent_under_concurrent_writes` in `ledger_tests` of `handfest-ledger`: `Storage("ledger busy: ... could not be read within the 5 s wait for writers")`.
* Second run, `tmux_caller_returns_by_cutoff_with_held_owner` in the unit tests of `handfest-approver`: `called Option::unwrap() on a None value` in the shared setup of that file (`tmux_attempt_tests.rs:72`). The test works with a budget of 120 milliseconds.

Each passed in the two other default runs and with all features. This story changes nothing in either crate. An earlier default run, at `e80e215`, had two other failures in `mcp_tests` of `handfest-mcp`, `pending_request_observes_cancellation_and_client_eof_on_silent_upstream` and `tools_call_permit_forwards_verbatim_relays_response_and_persists_receipt`. Both passed in all four runs here. Their output was not kept. Whether the waits of these four tests hold under load is for HF-103 to judge.

The example permits two claims, refuses the third as `profile_calls_exhausted`, permits an append, and refuses a cancel as `profile_action_not_allowed` and an enqueue as `unmapped_operation`. No test binds what the example prints.

These ran in the checkout with the documents of the story in place, each with exit 0:

* `python3 -I scripts/check-hf211-documents.py`, also with `--self-test`, and the checks of HF-202, HF-203 and HF-205.
* `git diff --exit-code` from the planning base for all library sources, the Cargo files, the example definitions and the core and ledger fixtures. No existing test file is changed or removed.

The added lines outside `specs` that name Brokkr were read. None says or implies that Brokkr supports the mapping, the contract or any Handfest check.

Every file is below the limits of the house rules. The largest example file is `broker.rs` with 290 lines and the largest test file `run_broker_tests.rs` with 739.

## Coverage of the added code

Measured with `cargo +nightly-2026-10-22 llvm-cov --branch` over the three test targets of the story and a run of the example, once with default and once with all features, in a disposable copy. No other target compiles these files.

| | Added | Reached, default | Reached, all features |
| --- | ---: | ---: | ---: |
| Lines of the example | 400 | 400 | 400 |
| Branch arms of the example | 12 | 12 | 12 |

In the test files 7 lines and 9 branch arms are unreached. Each is the failing side of an assertion that holds, for example the count of rows when it is not one.

## Guard removals

Each row changed one thing in its own copy of the measured revision, with its own target directory, and ran `cargo test --locked --offline` for the named target. Each copy compiled and the named test failed. All 51 copies are deleted. The rows that begin with "Case" remove the one difference between a refused case and its permitted control, and two rows change the core library. The last column is the failing assertion of the named test.

| Criterion | Change | Target | Failed | At |
| --- | --- | --- | --- | --- |
| SC-001 | Perform the effect while the view is opened | `run_broker_tests` | `each_operation_takes_effect_only_after_its_permit_is_recorded_and_charged` and 5 more | `run_broker_tests.rs:96:25` |
| SC-002 | Map an unknown operation to the first row | `run_broker_mapping_tests` | `what_does_not_map_is_refused_before_the_gate_and_recorded_in_fixed_words` and 1 more | `run_broker_mapping_tests.rs:229:27` |
| SC-002 | Drop the check of the name | `run_broker_mapping_tests` | `what_does_not_map_is_refused_before_the_gate_and_recorded_in_fixed_words` and 1 more | `run_broker_mapping_tests.rs:229:27` |
| SC-002 | Record the operation that the client named | `run_broker_mapping_tests` | `what_does_not_map_is_refused_before_the_gate_and_recorded_in_fixed_words` | `run_broker_mapping_tests.rs:234:9` |
| SC-002 | Record an unmapped call at time 0 | `run_broker_mapping_tests` | `what_does_not_map_is_refused_before_the_gate_and_recorded_in_fixed_words` | `run_broker_mapping_tests.rs:233:9` |
| SC-002 | Verify the envelopes before mapping | `run_broker_mapping_tests` | `what_does_not_map_is_refused_before_the_gate_and_recorded_in_fixed_words` | `run_broker_mapping_tests.rs:229:27` |
| SC-003 | Change the summary of a row and not the definition | `run_broker_mapping_tests` | `the_definition_declares_exactly_what_the_table_maps` | `run_broker_mapping_tests.rs:104:5` |
| SC-003 | Drop a precondition from a row and not from the definition | `run_broker_mapping_tests` | `each_operation_maps_to_its_own_row` and 1 more | `run_broker_mapping_tests.rs:173:9` |
| SC-003 | Change a meaning and keep the digest | `run_broker_mapping_tests` | `the_table_belongs_to_one_frozen_revision` and 7 more | `run_broker_mapping_tests.rs:131:5` |
| SC-003 | Declare an action that the table lacks, with both digests renewed | `run_broker_mapping_tests` | `the_definition_declares_exactly_what_the_table_maps` and 1 more | `run_broker_mapping_tests.rs:104:5` |
| SC-003 | Resolve a pin to any revision of the same ID (core) | `run_broker_mapping_tests` | `a_grant_of_one_revision_permits_nothing_under_another` | `run_broker_mapping_tests.rs:267:23` |
| SC-004 | Open the ledger without the authenticator | `run_broker_ledger_tests` | `the_shipped_command_revokes_and_audits_what_the_broker_records` | `run_broker_ledger_tests.rs:93:28` |
| SC-005 | One grant for claims and appends with one limit | `run_broker_tests` | `a_limit_of_two_calls_gives_two_claims_and_appends_use_none_of_them` and 3 more | `run_broker_tests.rs:168:22` |
| SC-006 | Perform the effect without reading the outcome | `run_broker_tests` | `a_child_that_is_wider_than_the_operators_grant_is_refused_as_a_chain` and 10 more | `run_broker_tests.rs:267:9` |
| SC-006 | Case: name alpha instead of beta | `run_broker_tests` | `a_narrowed_grant_covers_no_other_realm_and_no_administrative_operation` | `run_broker_tests.rs:209:5` |
| SC-006 | Case: the caller of beta has the grant for beta | `run_broker_tests` | `a_narrowed_grant_covers_no_other_realm_and_no_administrative_operation` | `run_broker_tests.rs:212:5` |
| SC-006 | Case: the grant allows the cancel | `run_broker_tests` | `a_narrowed_grant_covers_no_other_realm_and_no_administrative_operation` | `run_broker_tests.rs:221:9` |
| SC-006 | Case: the child keeps to the realms of its parent | `run_broker_tests` | `a_child_that_is_wider_than_the_operators_grant_is_refused_as_a_chain` | `run_broker_tests.rs:267:9` |
| SC-006 | Case: the child keeps to the actions of its parent | `run_broker_tests` | `a_child_that_is_wider_than_the_operators_grant_is_refused_as_a_chain` | `run_broker_tests.rs:267:9` |
| SC-006 | Case: the child keeps to the limit of its parent | `run_broker_tests` | `a_child_that_is_wider_than_the_operators_grant_is_refused_as_a_chain` | `run_broker_tests.rs:267:9` |
| SC-006 | Case: the child is not revoked | `run_broker_tests` | `a_revoked_child_or_parent_refuses_the_next_call` | `run_broker_tests.rs:295:9` |
| SC-006 | Case: the parent is not revoked | `run_broker_tests` | `a_revoked_child_or_parent_refuses_the_next_call` | `run_broker_tests.rs:295:9` |
| SC-006 | Case: the signature is the genuine one | `run_broker_tests` | `an_envelope_that_does_not_verify_is_refused_and_names_no_grant` | `run_broker_tests.rs:306:5` |
| SC-006 | Log another cause than that of the gate | `run_broker_tests` | `a_child_that_is_wider_than_the_operators_grant_is_refused_as_a_chain` and 3 more | `run_broker_tests.rs:267:9` |
| SC-006 | Log another cause for an unverified call | `run_broker_tests` | `an_envelope_that_does_not_verify_is_refused_and_names_no_grant` | `run_broker_tests.rs:306:5` |
| SC-007 | A realm's rules name every realm | `run_broker_mapping_tests` | `a_broad_grant_gives_a_caller_of_one_realm_nothing_in_another` | `run_broker_mapping_tests.rs:392:35` |
| SC-007 | Drop the comparison of the realms in the lookup | `run_broker_mapping_tests` | `a_broad_grant_gives_a_caller_of_one_realm_nothing_in_another` | `run_broker_mapping_tests.rs:396:35` |
| SC-007 | Choose the gate by the realm that the request names | `run_broker_mapping_tests` | `a_broad_grant_gives_a_caller_of_one_realm_nothing_in_another` and 2 more | `run_broker_mapping_tests.rs:392:35` |
| SC-007 | Ignore the signed ALLOW and ON terms before the view (core) | `run_broker_mapping_tests` | `a_pattern_without_a_star_before_its_realm_ends_covers_no_other_realm_name_or_kind` | `run_broker_mapping_tests.rs:313:9` |
| SC-007 | Map before the realm of the caller is checked | `run_broker_mapping_tests` | `a_caller_without_a_realm_that_is_served_is_turned_away_unrecorded` | `run_broker_mapping_tests.rs:420:13` |
| SC-007 | Verify the envelopes before the realm of the caller is checked | `run_broker_mapping_tests` | `a_caller_without_a_realm_that_is_served_is_turned_away_unrecorded` and 1 more | `run_broker_mapping_tests.rs:420:13` |
| SC-008 | Drop WaitingEntry | `run_broker_tests` | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it` and 1 more | `run_broker_tests.rs:357:31` |
| SC-008 | Drop NotCancelled | `run_broker_tests` | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it` | `run_broker_tests.rs:357:31` |
| SC-008 | Drop Assigned | `run_broker_tests` | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it` | `run_broker_tests.rs:357:31` |
| SC-008 | Drop HeadStored | `run_broker_tests` | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it` and 1 more | `run_broker_tests.rs:357:31` |
| SC-008 | Drop Exists: take any queue or run where the name is unknown | `run_broker_tests` | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it` | `run_broker_tests.rs:357:31` |
| SC-008 | Take the label from the claims | `run_broker_tests` | `a_condition_on_the_platform_is_judged_on_the_stored_label` | `run_broker_tests.rs:398:11` |
| SC-008 | Take the head from the claims | `run_broker_tests` | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it` | `run_broker_tests.rs:357:31` |
| SC-008 | Take the assignment from the claims | `run_broker_tests` | `a_precondition_refuses_every_grant_and_no_statement_of_the_client_meets_it` | `run_broker_tests.rs:357:31` |
| SC-008 | Give a missing label a value | `run_broker_tests` | `a_condition_on_the_platform_is_judged_on_the_stored_label` | `run_broker_tests.rs:403:11` |
| SC-008 | Accept a label for 60 seconds | `run_broker_tests` | `a_label_that_is_30_seconds_old_at_the_commit_is_refused` | `run_broker_tests.rs:433:14` |
| SC-009 | Perform the effect after an error of the ledger | `run_broker_tests` | `an_error_of_the_ledger_at_the_decision_leaves_the_store_unchanged` | `run_broker_tests.rs:545:9` |
| SC-009 | Change the store before the fault is read | `run_broker_tests` | `a_change_that_fails_after_the_permit_keeps_its_charge_and_changes_nothing` | `run_broker_tests.rs:499:9` |
| SC-009 | Turn a failed read into an unknown field | `run_broker_tests` | `a_store_that_fails_before_the_decision_refuses_every_grant_without_a_charge` | `run_broker_tests.rs:476:31` |
| SC-009 | Release the queue after its front entry was read | `run_broker_tests` | `two_claims_at_once_take_the_one_entry_once` and 1 more | `run_broker_tests.rs:686:31` |
| SC-009 | Release the run before its change | `run_broker_tests` | `a_run_is_held_from_before_its_observation_until_after_its_change` and 1 more | `run_broker_tests.rs:711:35` |
| SC-009 | Answer a refusal although the denial of an unmapped call was not recorded | `run_broker_tests` | `an_error_of_the_ledger_at_an_early_denial_is_not_answered_as_a_refusal` | `run_broker_tests.rs:568:40` |
| SC-009 | Answer a refusal although the denial of an unverified call was not recorded | `run_broker_tests` | `an_error_of_the_ledger_at_an_early_denial_is_not_answered_as_a_refusal` | `run_broker_tests.rs:568:40` |
| SC-009 | Take a lock that a panic has poisoned | `run_broker_tests` | `a_call_that_is_interrupted_before_its_decision_leaves_no_record_and_closes_what_it_held` and 1 more | `run_broker_tests.rs:615:9` |
| SC-009 | Read the stored revocations before the denial of an unmapped call | `run_broker_tests` | `an_operation_that_does_not_map_is_recorded_whatever_revocations_are_stored` | `run_broker_tests.rs:607:35` |
| SC-011 | Name a socket type | `run_broker_tests` | `the_example_names_no_socket` | `run_broker_tests.rs:736:13` |

**A held queue or run refuses at once** has no row. A broker that waits for the lock makes `two_claims_at_once_take_the_one_entry_once` and `a_run_is_held_from_before_its_observation_until_after_its_change` wait for ever instead of failing. This was seen on a copy, which was stopped after 240 seconds with every other test of the target passed. Only a time limit could turn that into a failure, and the tests have none on purpose.

For SC-010 the guard removals are the `--self-test` of the document check. It removes each required statement once. Every line that the failure order, the proposed contract and this record had when the story ended is such a statement, except the table above. A line that is added later is not held. For SC-012 they are the deletion of the copies.

The rule that a table goes only with the gates of its own definition is a duty of the contract. The example has one table, so no code here can break it, and SC-010 holds the statement.

## Sentences made false

Found by a search of all guides, references, architecture pages and source comments. No source comment became false.

| File | Text of the planning base | Treatment |
| --- | --- | --- |
| [Status page](../status.md), introduction | "and the choice of one grant among several chains (HF-205) added since." | Restated. It names the run broker example (HF-211), which has its own row |
| [Product brief](../product-brief.md) | Three rows | [Left unchanged](#stale-documents-left-unchanged) |

The [plan](../../specs/084-hf-211/plan.md#sentences-and-comments-made-false) also lists the sentences that were checked and stay true.

Two more stay true and are not in that list. The [security model](../security-model.md) and the [command reference](cli.md) say that a denial reads no stored revocation where no mandate chain is available. They describe the ledger and the shipped commands. The example's denial of an unmapped operation gives the ledger no chain either, but its caller may have presented one, which a shipped proxy would check against the stored revocations. The [guide](../guides/run-broker.md#4-the-order-and-what-a-failure-leaves) states the difference.

## Where the code differs from the plan

The approved plan is kept as it was. None of these changes what the broker permits, records or charges.

| Plan | Code |
| --- | --- |
| The interface names the reply of a view `Viewed(RunView)` | `Viewed(Run)`, a copy of the stored run |
| The broker's log holds the causes of views that did not open | `Broker::refusals` also keeps the typed cause of each refusal by the gate, for the operator only |
| A claim cannot fail once it is permitted (T004) | `claim` returns an error for an empty queue. The broker cannot reach it, because it checks for a waiting entry under the same hold. A test calls it directly |

## Joined with HF-206, HF-208 and HF-212

The results above are those of the story alone. The review after them left two small points and notes, which are answered here: the contract page now requires the form of names, two calls with names in other letter case are refused, and the document check lets a section gain a line. The full suite, the example and every document check passed again on the joined tree.

## Rechecks with other stories

Each row is repeated on the tree that holds both changes, whichever merges first. HF-206, HF-207 and HF-212 were read at `refs/operator/`. HF-204 and HF-208 have no ref. No code of another story is copied. `run_broker` names the example directory.

Three places meet in several rows. This story restates the introduction of `docs/status.md`, adds a row there and adds a row to `docs/guides/README.md`. A merge keeps the additions of both sides: one introduction that names each, and every row.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-103 | `crates/handfest-http/tests/hf903_http_tests.rs`, `run_broker_tests`, `docs/status.md`, `docs/guides/README.md` | It owns the load-sensitive target, which this story does not change. Repeat the two tests of concurrent calls under its changes |
| HF-204 | `run_broker/mapping.rs`, `broker-runs-v1.json`, `store.rs`, the guide, `docs/status.md`, `docs/guides/README.md` | A list operation is a new row and a new definition revision. A claim takes the broker's pick without reading the grant, unless a later story searches the queue |
| HF-205 | `run_broker/broker.rs` (`handle`), pep `resource.rs`, the guide, `docs/status.md` | It is on the base. If its selection later admits profiled grants, a host's claim and append grants could be chosen for it, and the one-chain statement changes |
| HF-206 | `run_broker/fixture.rs`, `run_broker_tests`, the guide, `check-hf211-documents.py`, ledger `write_resource.rs`, `docs/status.md`, `docs/guides/README.md` | A claim grant with a limit over a period must be charged on the gate's write path, or refused there. The statement that a limit is for the lifetime of the grant changes with its required sentence. Settled: `a_limit_over_a_period_holds_for_claims`, and the guide names both kinds |
| HF-207 | `run_broker/broker.rs`, `run_broker_tests`, `run_broker_ledger_tests`, the contract page, `docs/status.md`, `docs/guides/README.md` | A repeated claim has no identity and is charged again. Run the example, its tests and `handfest audit` on a ledger before and after its opt-in upgrade. Settled: `hf207_the_broker_goes_on_after_the_upgrade_of_its_ledger`, and the contract page names the identified operations |
| HF-208 | `run_broker/broker.rs`, `mapping.rs`, the guide, the contract page, `docs/status.md`, `docs/guides/README.md` | Following a run is a stream. `run.view` is one read decided at its time. A follow operation is a new row with its own rechecks. Settled: the contract page names the wait gate for it, and the example has no such row |
| HF-212 | `run_broker/broker.rs` and `store.rs`, core `gate/resource.rs`, ledger `write_resource.rs` and `sqlite.rs` (`record_denial`), pep `lib.rs`, `specs/architecture.md`, `docs/status.md`, `docs/guides/README.md` | A replay of a broker refusal needs to know that the view did not open. The precondition is only in the broker's log. An unmapped denial has no recorded inputs. Check both against what it says is captured. Settled: the gate and pre-gate denials are not captured, and [replay](decision-replay.md) reports them as `no_record` and `pre_gate_denial` |

After each merge run `check-hf211-documents.py` with `--self-test`, the checks of HF-202, HF-203 and HF-205, and the document check of the other story.

## Stale documents, left unchanged

These are refreshed once before the release rehearsal.

| File | Row | Why it is stale |
| --- | --- | --- |
| [Product brief](../product-brief.md) | HF-211, "Brokkr capability broker integration", "Proposed" | The Handfest side exists as an example. The integration does not |
| The same | Gap "Brokkr as a capability broker", "None yet. HF-211 proposes the Handfest side." | The same |
| The same | `handfest-mcp`, "The Brokkr broker adapter is proposed (HF-211)." | The example is in `handfest-pep`, and no adapter of `handfest-mcp` is planned |

The [P-256 review packet](p256-review-packet.md) lists no file that this story adds or changes, so it gains no stale row.
