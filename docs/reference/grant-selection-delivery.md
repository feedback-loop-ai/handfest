# Grant selection delivery record

HF-205 lets an actor who holds several independent chains offer them together. Handfest charges one of them, chosen by a fixed rule. The [CLI reference](cli.md#several-candidate-chains) describes the use. This record holds what was observed, which choices were made, what other stories must recheck and which documents are stale.

| Revision | Full SHA |
| --- | --- |
| Planning base | `30965c255a88e464cb2a617bd68793737eaaa050` |
| Last change to code and tests | `37009f27a5ec4eb9e5e035360fe99a0b0fc07281` |
| Measured here, documents and their check added | `e8441f1ceb0b071ac7b916da0f4891a0ba8dc4b3` |
| Merged with main, which then held HF-907 and HF-904 | `b155ed334c88d0b9a97fb28a07f3dde47943346a` |

"Last change" above is that of the implementer. Every result was observed on 23 December 2026 by the implementer, with synthetic data, disposable keys and no network, unless the next section says otherwise.

## After the delivery

Independent correctness and security reviews of the delivery found nothing above low. These changes answer them:

* `2cf862d` spells the refusal codes of a no match with `RefusalCode::name()` in `select.rs` and `check_candidates.rs`. The text is the same as before. The test of request faults now reaches a request that the grants allow and no policy rule covers. With that denial removed on a disposable copy, the test failed.
* A later commit binds the unwitnessed path of `anchored_select.rs` in `hf205_witnesses_a_permit_and_not_a_no_match`. With that branch removed on a disposable copy, the test failed.
* A later commit keeps the ledger of `hf205_concurrent_last_calls` in shared memory where the system has it. On a stalled disk a writer had waited longer than the 5 seconds of SQLite, was refused, and the test failed. Its assertions are unchanged. Other systems use the temporary directory as before.
* The other changes correct documents.

On `2cf862d`, merged with main, formatting, Clippy and the workspace tests passed with both feature sets (2095 and 2119 tests), as did the core checks and the hook and packaging suites. Coverage and the 68 guard removals were not repeated after `e8441f1`.

## Result

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `hf205_every_permutation_records_the_same_bytes`, `hf205_order_is_by_ids_prefix_first`, `hf205_each_candidate_option_is_one_chain` |
| SC-002 | Met | `hf205_permit_equals_single_chain_permit`, `hf205_shared_ancestor_charged_once` |
| SC-003 | Met | `hf205_reads_usage_after_taking_the_lock`, `hf205_concurrent_last_calls` |
| SC-004 | Met | `hf205_each_skip_row`, `hf205_request_faults_refuse_every_candidate`, `hf205_given_revocation_applies_to_candidates` |
| SC-005 | Met | `hf205_each_refusal_row` (core and ledger), `hf205_cli_refusals`, `hf205_limits_16_and_64`, `hf205_unrecordable_choice_is_not_replaced`, `hf205_failed_step_records_nothing` |
| SC-006 | Met | `hf205_no_match_vector`, `hf205_no_match_is_one_uncharged_denial`, `hf205_no_match_leaks_no_value`, `hf205_no_match_lists_every_candidate` |
| SC-007 | Met | `hf205_set_of_one_equals_single_chain`, `hf205_set_of_one_mismatch_equals_engine`, `hf205_set_of_one_prints_what_the_chain_prints` |
| SC-008 | Met | `hf205_pure_rule_reproduces_ledger`, `hf205_mismatch_judges_nothing`, `hf205_judges_each_candidate_at_most_once`, `hf205_one_authentication_pass` |
| SC-009 | Met | `hf205_single_chain_values_are_those_of_the_base`, `scripts/check-hf205-prior-program.py` |
| SC-010 | Met | `hf205_two_roots_stay_refused` (command and library), `hf205_witnesses_a_permit_and_not_a_no_match` (ledger and command), the unchanged suites of the other programs |
| SC-011 | Met | `scripts/check-hf205-documents.py` with `--self-test`, and the [reading of the added lines](#gates) |
| SC-012 | Met | The next sections |

## Gates

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 0 | |
| The same with `--all-features` | 0 | |
| `cargo test --workspace --locked --offline` | 0 | 1886 |
| `cargo test --workspace --all-features --locked --offline` | 0 | 1910 |
| `cargo check -p handfest-core --no-default-features --locked --offline` | 0 | |
| The same with `--target thumbv7em-none-eabihf` | 0 | |
| `cargo test -p handfest-core --no-default-features --locked --offline` | 0 | 379 |
| `python3 -I scripts/check-hf205-prior-program.py` | 0 | |
| `python3 -I scripts/check-hf205-documents.py`, also with `--self-test` | 0 | |
| `python3 -I scripts/check-hf202-documents.py`, also with `--self-test` | 0 | |
| `python3 -I scripts/test-spec-delivery.py` and `scripts/test-retrospec.py` | 0 | |

The two workspace test runs used `--no-fail-fast`. They include the focused commands of the quickstart. No test failed, and none outside the story needs an owner. No test, assertion or timeout was removed, relaxed, ignored, serialized or retried.

`git diff --exit-code` from the planning base is empty for every Cargo file, the fixture directories of core, ledger and `handfest-pep`, the crates `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest-approver` and `handfest-anchors`, the command files `main.rs`, `request.rs` and `verify.rs`, `plugins/`, the product brief and the review packet.

The largest production file that this story changed is `crates/handfest-ledger/src/lib.rs` with 767 lines, and the largest test file is `crates/handfest-ledger/tests/selection_tests.rs` with 1003.

**Failures that the planning base has too.** Each was run on both trees with the same result.

* `scripts/check-review-packet.py` reports `passed=9 failed=1 not_verified=5`. The same seven file digests differ on both trees. Core `lib.rs` is one of them, so this story adds no failing row but moves that file further.
* `scripts/test-review-packet.py` ends with 48 failures.
* `cargo doc --workspace` with warnings denied fails in the approver, command and ledger crates, on the same links and tags.

**Added lines about other stories.** Every added line that names HF-907, HF-911 or a prompt was read. They are the recheck rows below and the planning files. None describes how a defect works.

## Coverage of changed code

Measured with `cargo +nightly-2026-10-22 llvm-cov --branch --workspace --all-targets`, once with default and once with all features, in a disposable clone. The count takes the production lines and branch arms that differ from the planning base. It is the [HF-201 script](../../specs/074-hf-201/quickstart.md#coverage-acceptance), changed to pass over a test module in the middle of `log_files.rs`.

| | Changed | Reached |
| --- | ---: | ---: |
| Lines | 543 | 540 |
| Branch arms | 30 | 30 |

| Not reached | Reason |
| --- | --- |
| `check_candidates.rs:183-184` | The `--witness ots` arm of a build without `witness-ots`. `validate_witness_mode` refuses before it, as for the existing arms in `witness.rs` |
| `write_select.rs:34` | The hook after a commit, for a ledger without a witness. The hook before it returns nothing to publish, so it is never called. The trait requires a value for it |

`crates/handfest-pep/src/lib.rs` has no coverage record. It holds declarations and exports only.

Two conditions of the refusal table cannot be produced from outside. A malformed actor key cannot reach a candidate set, because the set takes a `KeyId`. A mandate that fails its own rules cannot be built, so the text of that fault is tested on a constructed error.

## Choices

| Choice | Alternative not taken |
| --- | --- |
| Order by mandate IDs from the root, a prefix first | Earliest expiry, remaining quota, narrowest grant or input order. Each can be moved by a signer, by use or by the caller, or is not a total order |
| A chain that cannot be judged refuses the request | Skip it. A damaged file would then move spending to another chain |
| A profiled chain refuses the request | Skip it. The same set would spend differently once a command can judge profiles |
| A no match is `PreGate` without a chain | A new code, which earlier readers reject, or the denial of the first chain, which was not selected |
| The reason of a no match lists codes in JSON | The gate's full reasons, which can quote facts and conditions |
| A permit does not show that a choice was made | A stored reason or a new receipt field. Both change the record |
| At most 16 chains and 64 mandates | Other limits. They can be raised later without a change to a record |
| `check` and the library only | All enforcement points. Each proxy has one chain in its discovery, reload and credential handling |

**Differences from the contract.**

* `AnchoredLedger` has the plain operation, `SelectionLedger`, and not `TransactionalSelectionLedger`. That trait builds on `TransactionalLedger`, which `AnchoredLedger` does not have at the planning base either. A second layer of hooks would have no user.
* `Selection::ruling()` was added. The ledger and the command both need the ruling whatever the outcome.

## Guard removals

Each of the 68 rows removed one guard in a disposable copy of the named revision with its own target directory, ran `cargo test --locked --offline` with the package and target of the row, required the named test to fail without a compile error, and deleted the copy. A row names one failing test. The trial `core-reason-leak` first did not compile; its edit was rewritten and the row shows the second run. At `e8441f1` the code under each guard was that of the revision of its row, except for the two SC-009 rows at `5094964`, which were repeated at `e8441f1`. The spelling of the refusal codes changed later, in `2cf862d`.

| Criterion | Revision | Guard removed | Package and target | Failing test | Assertion |
| --- | --- | --- | --- | --- | --- |
| SC-001 | `30a80d7` | The sort in CandidateSet::new (`core-sort`) | handfest-core, selection_tests | `hf205_order_is_by_ids_prefix_first` | `selection_tests.rs:204` |
| SC-001 | `30a80d7` | Order by length before IDs (`core-sort-length`) | handfest-core, selection_tests | `hf205_order_is_by_ids_prefix_first` | `selection_tests.rs:204` |
| SC-001 | `d61913d` | The sort in CandidateSet::new (`ledger-no-sort`) | handfest-ledger, selection_tests | `hf205_permit_equals_single_chain_permit` | `selection_tests.rs:261` |
| SC-001 | `37009f2` | Join the occurrences into one chain (`cli-one-list`) | handfest-cli, candidate_cli_tests | `hf205_each_candidate_option_is_one_chain` | `candidate_cli_tests.rs:223` |
| SC-001 | `37009f2` | Print no chain_ids on a permit (`cli-no-chain-ids`) | handfest-cli, candidate_cli_tests | `hf205_every_permutation_records_the_same_bytes` | `candidate_cli_tests.rs:287` |
| SC-001 | `37009f2` | Let both options through (`cli-both-options`) | handfest-cli, candidate_cli_tests | `hf205_each_candidate_option_is_one_chain` | `candidate_cli_tests.rs:231` |
| SC-001 | `37009f2` | Require neither option (`cli-neither-option`) | handfest-cli, candidate_cli_tests | `hf205_each_candidate_option_is_one_chain` | `candidate_cli_tests.rs:231` |
| SC-001 | `37009f2` | Keep the earlier chains on an update (`cli-update-keeps`) | handfest-cli, bin handfest | `hf205_updated_candidates_replace_the_earlier_ones` | `check_candidates.rs:252` |
| SC-001 | `37009f2` | Keep the chains in the given order (`cli-no-sort`) | handfest-cli, candidate_cli_tests | `hf205_every_permutation_records_the_same_bytes` | `candidate_cli_tests.rs:287` |
| SC-002 | `30a80d7` | Pass no trust binding to the judgment (`core-no-policy`) | handfest-core, selection_tests | `hf205_no_match_vector` | `selection_tests.rs:423` |
| SC-002 | `d61913d` | Pass no trust binding to the judgment (`ledger-no-policy`) | handfest-ledger, selection_tests | `hf205_permit_equals_single_chain_permit` | `selection_tests.rs:261` |
| SC-002 | `d61913d` | Charge the mandates of every candidate (`ledger-charge-all`) | handfest-ledger, selection_tests | `hf205_permit_equals_single_chain_permit` | `selection_tests.rs:263` |
| SC-003 | `d61913d` | Load usage before the write (`ledger-usage-before-lock`) | handfest-ledger, lib | `hf205_reads_usage_after_taking_the_lock` | `write_select_tests.rs:51` |
| SC-004 | `30a80d7` | Return on the first ruling, a denial included (`core-first-ruling`) | handfest-core, selection_tests | `hf205_first_eligible_is_ruled_on_as_alone` | `selection_tests.rs:221` |
| SC-004 | `d61913d` | Drop the extra revocations (`ledger-no-extra-revocations`) | handfest-ledger, selection_tests | `hf205_each_skip_row` | `selection_tests.rs:643` |
| SC-004 | `d61913d` | Return on the first ruling (`ledger-first-ruling`) | handfest-ledger, selection_tests | `hf205_each_skip_row` | `selection_tests.rs:642` |
| SC-004 | `d61913d` | Report a fixed code (`ledger-fixed-code`) | handfest-ledger, selection_tests | `hf205_each_skip_row` | `selection_tests.rs:649` |
| SC-004 | `37009f2` | Drop the given revocations (`cli-no-extra`) | handfest-cli, candidate_cli_tests | `hf205_given_revocation_applies_to_candidates` | `candidate_cli_tests.rs:365` |
| SC-005 | `30a80d7` | The limit on candidates (`core-limit-candidates`) | handfest-core, selection_tests | `hf205_limits_16_and_64` | `selection_tests.rs:401` |
| SC-005 | `30a80d7` | The limit on candidates, one lower (`core-limit-candidates-low`) | handfest-core, selection_tests | `hf205_limits_16_and_64` | `selection_tests.rs:393` |
| SC-005 | `30a80d7` | The limit on mandates (`core-limit-mandates`) | handfest-core, selection_tests | `hf205_limits_16_and_64` | `selection_tests.rs:401` |
| SC-005 | `30a80d7` | The limit on mandates, one lower (`core-limit-mandates-low`) | handfest-core, selection_tests | `hf205_limits_16_and_64` | `selection_tests.rs:393` |
| SC-005 | `30a80d7` | The refusal of an empty set (`core-none`) | handfest-core, selection_tests | `hf205_each_refusal_row` | `selection_tests.rs:294` |
| SC-005 | `30a80d7` | The refusal of a repeated ID sequence (`core-duplicate`) | handfest-core, selection_tests | `hf205_each_refusal_row` | `selection_tests.rs:303` |
| SC-005 | `30a80d7` | Skip instead of refuse for a structure fault (`core-structure-skip`) | handfest-core, selection_tests | `hf205_each_refusal_row` | `selection_tests.rs:326` |
| SC-005 | `30a80d7` | The refusal of a profile pin (`core-profile`) | handfest-core, selection_tests | `hf205_each_refusal_row` | `selection_tests.rs:346` |
| SC-005 | `d61913d` | Try the next candidate after a failed record (`ledger-next-after-failure`) | handfest-ledger, lib | `hf205_unrecordable_choice_is_not_replaced` | `write_select_tests.rs:83` |
| SC-005 | `d61913d` | Go on when a stored revocation does not authenticate (`ledger-unauthenticated-skip`) | handfest-ledger, selection_tests | `hf205_each_refusal_row` | `selection_tests.rs:750` |
| SC-005 | `d61913d` | Go on when a counter cannot be read (`ledger-counter-skip`) | handfest-ledger, selection_tests | `hf205_each_refusal_row` | `selection_tests.rs:731` |
| SC-005 | `d61913d` | Read only the first candidate's usage (`ledger-first-counter-only`) | handfest-ledger, selection_tests | `hf205_each_refusal_row` | `selection_tests.rs:731` |
| SC-005 | `37009f2` | Count nothing before the files are read (`cli-no-limits`) | handfest-cli, candidate_cli_tests | `hf205_cli_refusals` | `candidate_cli_tests.rs:420` |
| SC-005 | `37009f2` | Leave out a chain that does not load or verify (`cli-skip-faulty`) | handfest-cli, candidate_cli_tests | `hf205_cli_refusals` | `candidate_cli_tests.rs:231` |
| SC-005 | `37009f2` | Name no file for an unsound chain (`cli-no-first-file`) | handfest-cli, candidate_cli_tests | `hf205_cli_refusals` | `candidate_cli_tests.rs:381` |
| SC-005 | `37009f2` | Rule without the trust policy (`cli-no-trust`) | handfest-cli, candidate_cli_tests | `hf205_no_match_lists_every_candidate` | `candidate_cli_tests.rs:223` |
| SC-005 | `37009f2` | Hide the refusal of the rule (`cli-refusal-line`) | handfest-cli, bin handfest | `hf205_time_out_of_range_has_its_own_line` | `check_candidates.rs:302` |
| SC-005 | `e8441f1` | Commit what was written before a failed step (`ledger-partial-commit`) | handfest-ledger, lib | `hf205_failed_step_records_nothing` | `mod.rs:569` |
| SC-006 | `30a80d7` | Record the first candidate's ruling (`core-first-denial`) | handfest-core, selection_tests | `hf205_no_match_vector` | `selection_tests.rs:482` |
| SC-006 | `30a80d7` | The error exposes and quotes its source (`core-error-source`) | handfest-core, selection_tests | `hf205_no_match_quotes_no_value_or_condition` | `selection_tests.rs:566` |
| SC-006 | `30a80d7` | The gate's reason in the list (`core-reason-leak`) | handfest-core, selection_tests | `hf205_no_match_quotes_no_value_or_condition` | `selection_tests.rs:566` |
| SC-006 | `d61913d` | Store no reason for a no match (`ledger-no-reason`) | handfest-ledger, selection_tests | `hf205_no_match_is_one_uncharged_denial` | `selection_tests.rs:818` |
| SC-006 | `d61913d` | The gate's reason in the stored list (`ledger-reason-leak`) | handfest-ledger, selection_tests | `hf205_no_match_leaks_no_value` | `selection_tests.rs:887` |
| SC-006 | `d61913d` | Record the first candidate's ruling (`ledger-first-denial`) | handfest-ledger, selection_tests | `hf205_no_match_is_one_uncharged_denial` | `selection_tests.rs:801` |
| SC-006 | `37009f2` | Print no list for a no match (`cli-no-candidates`) | handfest-cli, candidate_cli_tests | `hf205_no_match_lists_every_candidate` | `candidate_cli_tests.rs:613` |
| SC-006 | `37009f2` | Leave the policy's text out of the list (`cli-no-denial`) | handfest-cli, candidate_cli_tests | `hf205_no_match_lists_every_candidate` | `candidate_cli_tests.rs:613` |
| SC-007 | `30a80d7` | The len() > 1 condition of the skip (`core-set-of-one`) | handfest-core, selection_tests | `hf205_time_out_of_range_is_refused_for_two` | `selection_tests.rs:373` |
| SC-007 | `d61913d` | The len() > 1 condition of the skip (`ledger-set-of-one`) | handfest-ledger, selection_tests | `hf205_set_of_one_equals_single_chain` | `selection_tests.rs:910` |
| SC-007 | `37009f2` | Print more than the chain option for one candidate (`cli-more-for-one`) | handfest-cli, candidate_cli_tests | `hf205_set_of_one_prints_what_the_chain_prints` | `candidate_cli_tests.rs:653` |
| SC-008 | `30a80d7` | Judge before the actor check (`core-judge-before-actor`) | handfest-core, lib | `hf205_judges_each_candidate_at_most_once` | `select.rs:498` |
| SC-008 | `30a80d7` | Keep judging after a permit (`core-judge-after-permit`) | handfest-core, lib | `hf205_judges_each_candidate_at_most_once` | `select.rs:500` |
| SC-008 | `30a80d7` | Bind the request's actor on a mismatch (`core-mismatch-actor`) | handfest-core, selection_tests | `hf205_actor_mismatch_names_a_chain_only_for_a_set_of_one` | `selection_tests.rs:248` |
| SC-008 | `d61913d` | Authenticate once for each candidate (`ledger-authenticate-per-candidate`) | handfest-ledger, selection_tests | `hf205_one_authentication_pass` | `selection_tests.rs:453` |
| SC-008 | `d61913d` | Read usage although the actor differs (`ledger-usage-on-mismatch`) | handfest-ledger, selection_tests | `hf205_mismatch_judges_nothing` | `selection_tests.rs:378` |
| SC-008 | `f95141c` | Use another clock than the given one (`pep-other-clock`) | handfest-pep, selection_tests | `hf205_pure_rule_reproduces_ledger` | `selection_tests.rs:190` |
| SC-008 | `f95141c` | Drop the trust binding (`pep-no-trust`) | handfest-pep, selection_tests | `hf205_pure_rule_reproduces_ledger` | `selection_tests.rs:190` |
| SC-008 | `f95141c` | Drop the extra revocations (`pep-no-extra`) | handfest-pep, selection_tests | `hf205_pure_rule_reproduces_ledger` | `selection_tests.rs:190` |
| SC-009 | `5094964` | Mismatch text changed by one byte in pep engine.rs (`sc009-mismatch-text`) | handfest-cli, hf205_compat_tests | `hf205_single_chain_values_are_those_of_the_base` | `hf205_compat_tests.rs:219` |
| SC-009 | `5094964` | A permit stores an empty reason instead of none (`sc009-entry-reason`) | handfest-cli, hf205_compat_tests | `hf205_single_chain_values_are_those_of_the_base` | `hf205_compat_tests.rs:122` |
| SC-009 | `f95141c` | Change the engine's mismatch text (`pep-engine-text`) | handfest-pep, selection_tests | `hf205_set_of_one_mismatch_equals_engine` | `selection_tests.rs:270` |
| SC-009 | `e8441f1` | Mismatch text changed by one byte in the core function (`sc009-mismatch-text-final`) | handfest-cli, hf205_compat_tests | `hf205_single_chain_values_are_those_of_the_base` | `hf205_compat_tests.rs:219` |
| SC-009 | `e8441f1` | A permit stores an empty reason instead of none (`sc009-entry-reason-final`) | handfest-cli, hf205_compat_tests | `hf205_single_chain_values_are_those_of_the_base` | `hf205_compat_tests.rs:122` |
| SC-009 | `e8441f1` | Charge the mandates of every candidate, read by the base's audit (`script-base-audit`) | check-hf205-prior-program.py | audit of the base | `quota_calls mismatch` |
| SC-010 | `d61913d` | Route a selection around anchor_decision (`anchored-around`) | handfest-ledger, selection_tests | `hf205_witnesses_a_permit_and_not_a_no_match` | `selection_tests.rs:922` |
| SC-010 | `d61913d` | Anchor whatever the verdict (`anchored-always`) | handfest-ledger, selection_tests | `hf205_witnesses_a_permit_and_not_a_no_match` | `selection_tests.rs:929` |
| SC-010 | `d61913d` | Skip the witness checks before the write (`anchored-plain`) | handfest-ledger, selection_tests | `hf205_witnesses_a_permit_and_not_a_no_match` | `selection_tests.rs:922` |
| SC-010 | `d61913d` | Forget the in-memory record (`anchored-kept`) | handfest-ledger, selection_tests | `hf205_witnesses_a_permit_and_not_a_no_match` | `selection_tests.rs:937` |
| SC-010 | `37009f2` | Take the files of the chain option as candidates (`cli-chain-as-candidates`) | handfest-cli, candidate_cli_tests | `hf205_two_roots_stay_refused` | `candidate_cli_tests.rs:223` |
| SC-010 | `37009f2` | Write a witnessed selection to the plain ledger (`cli-around-witness`) | handfest-cli, candidate_cli_tests, all features | `hf205_witnesses_a_permit_and_not_a_no_match` | `candidate_cli_tests.rs:701` |
| SC-010 | `37009f2` | Build an engine over a chain without checking its structure (`pep-no-structure`) | handfest-pep, selection_tests | `hf205_two_roots_stay_refused` | `selection_tests.rs:287` |

SC-011 has no row: `check-hf205-documents.py --self-test` removes each of its 47 statements from a copy and requires a failure for each. SC-012 is a gate.

## Rechecks with other stories

The specification read HF-907 and HF-904 at `09dfeb0` and `cc90a34`. None of their code is copied. Both were merged into main before this story. Their two rows were checked on the merged tree by the correctness review: the merged statements do not contradict this story, and the installer, hook and guidance checks pass. The other rows are open.

| Story | What to do |
| --- | --- |
| HF-203 | Both stories change `write.rs` (`record_ruling`, `judge_chain`, the module line and `Step::Begin`), `anchored.rs`, the exports of the ledger, core and pep `lib.rs`, and `engine.rs`. `anchored_select.rs` passes the hooks of `anchored.rs`. Add a new step of the single-chain transaction to `write_select.rs` too, or the two paths drift. Its contract must say that the host chooses the candidates. Read the merged security model, status page, CLI reference and receipt reference again |
| HF-212 | A replay must report the choice behind a permit as incomplete, and a no match as not evaluated. The entry hash of both stays |
| HF-206 | Windows must reach the one usage load in `write_select.rs` and `SelectionInputs::usage`. A selection still charges one chain |
| HF-207 | The lookup of an earlier result went into a transaction of its own, `write_operation.rs`, which shares the choice of `write_select.rs`. A retry never chooses again |
| HF-907 | No approver code or statement changed here. Read the security model, status page and CLI reference again after the merge |
| HF-904 | It edits the command's `main.rs` and the CLI reference. This story leaves `main.rs` and the first lines of that reference alone. Run its installer, hook and guidance checks. Their `check --chain` argument lists stay valid |
| HF-911 | No prompt code or statement changed here. The existing statements stay |
| HF-103 | It owns `hf903_http_tests` and the other tests that are sensitive to load. None failed in the runs above |

## Stale documents, left unchanged

Both are refreshed once before the release rehearsal.

* [Product brief](../product-brief.md): line 138 (HF-205 row), 252 (the question of issue 20), 272, 274, 275 and 280 (`handfest-core`, `handfest-ledger`, `handfest-pep` and `handfest-cli`), 288 (embedded resource authorization), and the line links into `write.rs`, `engine.rs`, `check.rs` and other files that moved, such as the one on line 327.
* [P-256 review packet](p256-review-packet.md): the digest of core `lib.rs` on line 171 and its expected result on line 217.

## Not shown here

* `authorize_candidates` was not built into a real server. HF-203 owns the embedding contract.
* Handfest stores no candidate set and no recorded inputs. HF-212 owns the evidence of a decision.
* The OpenTimestamps case ran against the repository's stub of the client, not a real calendar.
* The implementer read the whole change once more and knows of no open finding of medium or higher severity. That is not an independent review.
