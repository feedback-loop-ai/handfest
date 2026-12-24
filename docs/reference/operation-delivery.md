# Operation delivery record

HF-207 lets a host name one intended action, so that Handfest decides and charges it once and a retry finds the recorded decision. [Operations](operations.md) describes the use. This record holds what was observed, which choices were made, what other stories must recheck and which documents are stale.

| Revision | SHA |
| --- | --- |
| Planning base | `7853add27e31511707a8bcc7044b64c310ae45e0` |
| Last change to product code | `5f87538` |
| Last change to tests | `5f87538` |

Every result was observed by the implementer on 23 and 24 December 2026 with synthetic data, disposable keys and no network.

## Result

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `hf207_new_process_replays_every_recorded_outcome` |
| SC-002 | Met | `hf207_threads_with_one_identity_make_one_decision`, `hf207_processes_with_one_identity_make_one_decision`, `hf207_lookup_holds_the_write_lock`, `hf207_waiting_call_finds_the_record_made_meanwhile` |
| SC-003 | Met | `hf207_failed_step_ends_with_one_decision`, `hf207_killed_call_ends_with_one_decision` |
| SC-004 | Met | `hf207_digest_and_commitment_have_their_frozen_values`, `hf207_each_bound_item_changes_the_commitment`, `hf207_each_changed_bound_item_is_a_conflict`, `hf207_each_changed_unbound_item_is_a_replay` |
| SC-005 | Met | `hf207_identity_has_its_form_and_bounds`, `hf207_two_actors_use_one_identity_apart`, `hf207_mismatched_actor_binds_and_finds_nothing`, `hf207_no_printed_form_shows_a_canary`, `hf207_no_printed_result_tells_a_secret` |
| SC-006 | Met | The tests of `fresh_authority_tests.rs` and the examples on `DispatchAuthority`, four of which must not compile |
| SC-007 | Met | `hf207_dead_host_hands_off_at_most_once`, `hf207_revocation_before_the_fresh_check_stops_the_handoff`, `hf207_two_claimants_send_once`, `hf207_other_bytes_are_not_claimed` |
| SC-008 | Met | The late retry in `operation_tests.rs`, `hf207_no_product_source_rewrites_an_identity` |
| SC-009 | Met | `hf207_audit_names_the_entry_of_each_altered_identity`, `hf207_second_record_of_one_identity_is_impossible` and the retained checkpoint case of `operation_audit_tests.rs` |
| SC-010 | Met | `upgrade_tests.rs` in both places, among them `hf207_upgrade_that_lost_a_race_is_already_upgraded`, `hf207_upgrade_authenticates_a_revocation_that_came_after_the_first_checks` and `hf207_refused_upgrade_of_a_write_ahead_log_changes_nothing`, `upgrade_cli_tests.rs`, `scripts/check-hf207-prior-program.py` |
| SC-011 | Met | `hf207_values_without_an_identity_are_those_of_the_base`, `hf207_values_on_an_upgraded_ledger_are_those_of_the_base`, `identified_receipt_has_the_bytes_of_an_unidentified_one` |
| SC-012 | Met | `hf207_choice_is_that_of_a_selection`, `hf207_witnessed_call_checkpoints_a_permit_only`, `hf207_witnessed_call_keeps_its_checkpoint_in_memory`, `hf207_entry_point_gives_the_record_of_the_ledger`, `hf207_profiled_chain_is_refused` |
| SC-013, SC-016 | Met | `scripts/check-hf207-documents.py` with `--self-test`: 68 statements, 4 sizes and 7 columns, each removed from a copy |
| SC-014 | Met | [Gates](#gates) and [coverage](#coverage-of-changed-code) |
| SC-015, SC-017 | Met | `hf207_lost_identity_record_refuses_every_operation` |
| SC-018 | Met | `identified_call_reads_its_clock_after_the_lookup`, `no_judgment_reads_no_clock`, `entry_points_leave_the_clock_to_the_ledger` |

## Gates

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`, also with `--all-features` | 0 | |
| `cargo test --workspace --locked --offline --no-fail-fast` | 0 | 2186 |
| `cargo test --workspace --all-features --locked --offline --no-fail-fast` | 0 | 2210 |
| `cargo check -p handfest-core --no-default-features --locked --offline`, also with `--target thumbv7em-none-eabihf` | 0 | |
| `cargo test -p handfest-core --no-default-features --locked --offline` | 0 | 386 |
| `python3 scripts/check-hf207-prior-program.py` | 0 | |
| `python3 scripts/check-hf207-documents.py`, `check-hf205-documents.py` and `check-hf202-documents.py`, each also with `--self-test` | 0 | |
| `python3 scripts/test-spec-delivery.py` and `scripts/test-retrospec.py` | 0 | |

These ran at `5f87538`, after which only this record changed. The two workspace runs kept their temporary files in memory. The workspace runs include the focused commands of the [quickstart](../../specs/080-hf-207/quickstart.md). No test, assertion or timeout was removed, relaxed, ignored, serialized or retried. The tests of `schema.rs` moved to `schema_tests.rs` for its length.

**Failures outside the story.** All came on a machine with a load average between 60 and 115, in tests that this story does not change. They belong to HF-103 as load-sensitive tests.

| Test | Where and what | When run again unchanged |
| --- | --- | --- |
| `hf108_concurrent_mixed_chains_charge_one_permit` | `trust_ledger_tests.rs:783`, `database is locked`, in a full run at `5f87538` with temporary files on the disk | Passed. In 60 alternating runs each, it failed once at the planning base and once at `5f87538`, with medians of 1.8 and 1.7 seconds |
| `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit` | `witness_tests.rs:1119`, `database is locked`, in a full run with all features at `5f87538` and in one of three repeats, on the disk | Passed in 60 runs at `5f87538`. It never failed at the planning base, in 72 runs. The medians were 1.0 seconds there and 0.9 here |
| `read_only_authenticated_load_waits_for_writers_and_authenticates_what_it_reads` | `read_beside_writer_tests.rs:965` in an earlier full run. Its program took 25 seconds instead of 10 | Passed |
| `cli_binary_rejects_non_loopback_and_serves_loopback_requests` | `proxy_e2e_tests.rs:668` in an earlier coverage run. The binary did not listen within 50 attempts of 20 ms | Passed |

The first two wait at most 5 seconds for a lock while other writers sync to a busy disk.

**Unchanged.** The difference from the planning base is empty for core `gate.rs`, `gate/` and `gate_errors.rs`, pep `engine.rs`, ledger `repair.rs`, CLI `check.rs` and `repair.rs`, the MCP, HTTP and command proxies, the approver, every `Cargo.toml` and `Cargo.lock`. The receipt module of core differs in four visibility keywords: `write_u64`, `write_str`, `write_key` and `encode_scalar`. Every changed path is in `repos.yaml`, apart from the completion marks of the tasks. The approved specification, design and contracts are unchanged.

**Size.** The longest changed production file is ledger `lib.rs` with 780 lines, and the longest changed test file has 890.

**Statements about open prompt defects.** Every added line that holds `prompt`, `tty`, `popup`, HF-907 or HF-911 was read. The hits are `promptly`, the recheck rows and the planning files. None says how a defect works.

## Coverage of changed code

`cargo +nightly-2026-10-22 llvm-cov --branch` in disposable copies: the workspace with default features and core, ledger, pep and CLI with all features, both at `5f87538`. The other five crates have no changed code. The count takes the production lines and branch arms that differ from the planning base.

| | Changed | Reached |
| --- | ---: | ---: |
| Lines | 810 | 805 |
| Branch arms | 44 | 44 |

| Not reached | Reason |
| --- | --- |
| `history.rs:388`, `operations.rs:472`, `reconcile.rs:198` | The error of a query on a table that the same transaction has just verified. Only a failing disk gives it |
| `write_operation.rs:44`, `write_operation.rs:133` | The hook after a commit where nothing waits for publication. It is never called, and the interface requires a value |

The measurement example has not changed since `19a578c`. It is counted apart, from a run there with `--sizes 3,1`: 149 of 158 lines and 10 of 18 branch arms. Not reached are its failures (a call that is no replay, a waiting write that fails), a call that ends before the probe sees its lock, a waiting write that runs out, the plan's own sizes, a system without `/dev/shm` and wrong arguments. The plan's sizes were run in the [measurement](#measurement), and both kinds of wrong argument were refused with exit 1.

## Measurement

What it costs that every identified call and every check for fresh authority verifies the whole ledger. `cargo run --release -p handfest-ledger --example hf207_scan_cost --locked --offline` at `07d5c71`, 23 December 2026.

| Entries | Plain decision | Identified call | Replay | Fresh check | Waiting plain write | Busy wait ran out |
| ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 0.3 ms | 0.5 ms | 0.3 ms | 0.3 ms | 2.6 ms | no |
| 1000 | 0.4 ms | 3.6 ms | 3.4 ms | 3.4 ms | 8.4 ms | no |
| 10000 | 2.5 ms | 34.3 ms | 34.1 ms | 33.9 ms | 44.2 ms | no |
| 50000 | 15.3 ms | 177.3 ms | 177.3 ms | 178.8 ms | 274.7 ms | no |

**The waiting writer ran out of its 5 second wait at no measured size.** Larger ledgers were not measured. The time of an identified call rose in proportion to the entries, by about 3.5 microseconds each.

* **Machine.** AMD Ryzen Threadripper PRO 3995WX, of which 8 processors were available, Linux 7.0.0-38-generic, Rust 1.98.0. Other work ran on it: its load average was between 60 and 77, so an idle machine can be faster.
* **Filesystem.** `tmpfs` at `/dev/shm`. A disk adds the time of its writes, which was not measured.
* **Ledger.** Upgraded, one grant of one hop, permits only and no stored revocation. Stored revocations are authenticated besides, by plain decisions too.
* **Times.** The first four are medians of 5, each on a fresh copy with exactly that number of entries. They leave out opening the ledger. The replay and the fresh check have one entry more.
* **Waiting writer.** One plain decision, started when a probe connection had seen that an identified call held the write lock. Its time holds the wait and its own work. It is a single observation.

No time is a pass condition. Seeding the 50,000 entries made the run take 6 minutes.

## Choices

The operator ruled on the table behind an opt-in upgrade, on the verification of the whole ledger and on the late clock. The specification settled the others.

| Choice | Alternative not taken |
| --- | --- |
| One new table in the ledger, added by an opt-in upgrade | A file beside the ledger or an attached database, which can be lost alone, or a new receipt field, which every reader would refuse |
| Every identified call and check verifies the whole ledger | Verify only the entry that was found. A lost identity record would then be charged again until the next audit |
| The clock is read under the lock, after the verification and the lookup | A time read before the call. An expired grant could then give authority |
| All facts are bound | Leave live values out. The host would have to name them, and a changed value could pass unseen |
| A denial is final for its identity | Judge it again. One identity would then have several decisions |
| The commitment is keyed for each identity | A plain hash, from which a reader can confirm a guess |
| The fresh check takes the recorded permit that the host holds | Look it up only. A host could then pass over what it was told |
| Authority can be built only in `handfest-ledger` | A public constructor, with which a replay could become authority. A new backend is therefore a module of this crate |
| `find_operation` verifies the ledger, and answers `NotUpgraded` on a ledger without the table | A fast lookup, or "no record". Both can be wrong after a loss or a restore |
| No command takes an identity | `handfest check` with one. It would take a key on a command line and print a result that a script can mistake for authority |
| The audit prints its count only above zero | Always. The output for existing ledgers would change |

Small choices of the implementation:

* The command has its own table of error codes, as `repair-checkpoint` has. Sharing the one of `transition-ledger` would give codes that an upgrade cannot have.
* The four ledger and pep test files that send identified calls each hold a small helper for them. The shared test module is not a path of this story.
* The upgrade makes its checks twice: before it writes anything and again under the lock. Leaving write-ahead-log mode writes to the file and cannot be part of the transaction, so one check under the lock would leave a refused ledger in another mode than before. Setting the old mode again can fail too. The price is one more audit for each upgrade.
* A lock or a storage failure between the first checks and the commit can still leave a ledger that was in write-ahead-log mode in rollback mode. No row changes. Every Handfest writer sets rollback mode when it opens a ledger.
* `NotUpgraded` for a ledger in memory says that such a ledger cannot record identities, and names the command for a ledger file.
* The waiting writer of the measurement is observed once for each size, not as a median.

## Guard removals

Each of the 89 rows removed one guard on a disposable copy of the named revision, with its own target directory, ran `cargo test --locked --offline --no-fail-fast` with the arguments of the row and required the named test to fail without a compile error. All were run again on the final code. The edits are [below](#edits-of-the-guard-removals).

* A row names one failing test, and the last column is where that test itself failed. Other tests of the run can fail too.
* `write_operation_tests.rs:320` is the clock that fails when it is read. It is the assertion of `no_judgment_reads_no_clock` and of the waiting call.
* For the three `compile_fail` examples, the failure is that the forbidden program compiled.
* The test of `sc001-return-on-found` replays in a child process and shows only that this child failed. In the same run `hf207_each_changed_unbound_item_is_a_replay` failed at `operation_tests.rs:90`, where the clock was read for a replay.
* The outbox rows change the fixture, which is what holds those host duties.
* `sc010-transition-answer` was not noticed at first. `upgrade_tests.rs` then gained the case.

SC-013 and SC-016 have no row: the self-test of the document check removes each statement, size and column. SC-014 is a gate.

| Criterion | Revision | Guard removed | Arguments | Named test | Its assertion |
| --- | --- | --- | --- | --- | --- |
| FR-014 | `5f87538` | Name the command for a ledger in memory (`fr014-memory-message`) | `-p handfest-ledger --test operation_tests` | `hf207_ledger_without_the_table_is_refused_with_the_command` | `operation_tests.rs:828` |
| SC-001 | `5f87538` | Decide although a record was found (`sc001-return-on-found`) | `-p handfest-ledger --test operation_tests` | `hf207_new_process_replays_every_recorded_outcome` | its child `hf207_replay_child` failed |
| SC-002 | `5f87538` | Look up before the deciding transaction (`sc002-lookup-outside`) | `-p handfest-ledger --lib --test operation_tests -- hf207_waiting hf207_threads hf207_processes` | `hf207_waiting_call_finds_the_record_made_meanwhile` | `write_operation_tests.rs:320` |
| SC-003 | `5f87538` | Store the identity in a transaction of its own (`sc003-identity-in-own-transaction`) | `-p handfest-ledger --lib write::operation` | `hf207_failed_step_ends_with_one_decision` | `write_operation_tests.rs:681` |
| SC-004 | `5f87538` | Leave the action out (`core-action`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the actor out of the commitment (`core-actor`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the candidates out (`core-candidates`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the number of facts out (`core-factcount`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the names of facts out (`core-factname`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the values of facts out (`core-factvalue`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Change a pad of the HMAC (`core-hmac-pad`) | `-p handfest-core --lib hf207` | `hf207_hmac_gives_the_rfc_4231_vectors` | `operation.rs:291` |
| SC-004 | `5f87538` | Leave the identity out of the derived key (`core-identity-in-key`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the resource kind out (`core-kind`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the payload out (`core-payload`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the resource ID out (`core-resource`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the key out (`core-secret`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | Leave the tenant out (`core-tenant`) | `-p handfest-core --test operation_tests` | `hf207_each_bound_item_changes_the_commitment` | `operation_tests.rs:304` |
| SC-004 | `5f87538` | The accessor names no tenant (`core-tenant-accessor`) | `-p handfest-core --test operation_tests` | `hf207_binding_names_its_tenant` | `operation_tests.rs:421` |
| SC-004 | `5f87538` | Replay whatever the commitment (`sc004-commitment-comparison`) | `-p handfest-ledger --test operation_tests` | `hf207_each_changed_bound_item_is_a_conflict` | `operation_tests.rs:552` |
| SC-004 | `5f87538` | Check whatever the commitment (`sc004-commitment-comparison-check`) | `-p handfest-ledger --test fresh_authority_tests` | `hf207_only_the_recorded_permit_gives_authority` | `fresh_authority_tests.rs:284` |
| SC-005 | `5f87538` | Take 129 bytes (`core-bound`) | `-p handfest-core --test operation_tests` | `hf207_identity_has_its_form_and_bounds` | `operation_tests.rs:341` |
| SC-005 | `5f87538` | Take any byte (`core-byte-check`) | `-p handfest-core --test operation_tests` | `hf207_identity_has_its_form_and_bounds` | `operation_tests.rs:349` |
| SC-005 | `5f87538` | Take an empty identity (`core-empty`) | `-p handfest-core --test operation_tests` | `hf207_identity_has_its_form_and_bounds` | `operation_tests.rs:339` |
| SC-005 | `5f87538` | Print the identity (`core-redact-id`) | `-p handfest-core --test operation_tests` | `hf207_no_printed_form_shows_a_canary` | `operation_tests.rs:369` |
| SC-005 | `5f87538` | Print the key (`core-redact-key`) | `-p handfest-core --test operation_tests` | `hf207_no_printed_form_shows_a_canary` | `operation_tests.rs:369` |
| SC-005 | `5f87538` | Print the payload digest (`core-redact-payload`) | `-p handfest-core --test operation_tests` | `hf207_no_printed_form_shows_a_canary` | `operation_tests.rs:369` |
| SC-005 | `5f87538` | Look up without the actor (`sc005-actor-in-lookup`) | `-p handfest-ledger --test operation_tests` | `hf207_two_actors_use_one_identity_apart` | `operation_tests.rs:606` |
| SC-005 | `5f87538` | Look up for another actor too (`sc005-mismatch-before-lookup`) | `-p handfest-ledger --test operation_tests` | `hf207_mismatched_actor_binds_and_finds_nothing` | `operation_tests.rs:639` |
| SC-005 | `5f87538` | Print the receipt of a mismatch (`sc005-mismatch-redaction`) | `-p handfest-ledger --test operation_tests` | `hf207_no_printed_result_tells_a_secret` | `operation_tests.rs:688` |
| SC-005 | `5f87538` | Print the reason of a record (`sc005-record-redaction`) | `-p handfest-ledger --test operation_tests` | `hf207_no_printed_result_tells_a_secret` | `operation_tests.rs:688` |
| SC-006 | `5f87538` | Keep the own charge in the usage (`sc006-charge-subtraction`) | `-p handfest-ledger --test fresh_authority_tests` | `hf207_used_up_quota_leaves_authority` | `fresh_authority_tests.rs:173` |
| SC-006 | `5f87538` | Check for another actor (`sc006-check-actor`) | `-p handfest-ledger --test fresh_authority_tests` | `hf207_only_the_recorded_permit_gives_authority` | `fresh_authority_tests.rs:284` |
| SC-006 | `5f87538` | Authority can be cloned (`sc006-clone`) | `-p handfest-ledger --doc` | `compile_fail` example of `DispatchAuthority` | it compiled |
| SC-006 | `5f87538` | Take any permit as the recorded one (`sc006-other-record`) | `-p handfest-ledger --test fresh_authority_tests` | `hf207_only_the_recorded_permit_gives_authority` | `fresh_authority_tests.rs:283` |
| SC-006 | `5f87538` | A public constructor of authority (`sc006-public-constructor`) | `-p handfest-ledger --doc` | `compile_fail` example of `DispatchAuthority` | it compiled |
| SC-006 | `5f87538` | Public fields of authority (`sc006-public-fields`) | `-p handfest-ledger --doc` | `compile_fail` example of `DispatchAuthority` | it compiled |
| SC-006 | `5f87538` | Judge a recorded denial (`sc006-recorded-denial`) | `-p handfest-ledger --test fresh_authority_tests` | `hf207_only_the_recorded_permit_gives_authority` | `fresh_authority_tests.rs:284` |
| SC-006 | `5f87538` | Load no stored revocation (`sc006-revocation-load`) | `-p handfest-ledger --test fresh_authority_tests` | `hf207_changed_conditions_refuse_with_their_cause` | `fresh_authority_tests.rs:235` |
| SC-006 | `5f87538` | Skip the witness checks (`sc006-witness-check`) | `-p handfest-ledger --test fresh_authority_tests` | `hf207_witness_duty_withholds_authority` | `fresh_authority_tests.rs:321` |
| SC-007 | `5f87538` | Claim over an earlier claim (`sc007-claim`) | `-p handfest-pep --test hf207_outbox_tests` | `hf207_two_claimants_send_once` | `hf207_outbox_tests.rs:243` |
| SC-007 | `5f87538` | Do not look for a claim at the start (`sc007-claim-before-start`) | `-p handfest-pep --test hf207_outbox_tests` | `hf207_dead_host_hands_off_at_most_once` | `hf207_outbox_tests.rs:172` |
| SC-007 | `5f87538` | Send other bytes (`sc007-digest`) | `-p handfest-pep --test hf207_outbox_tests` | `hf207_other_bytes_are_not_claimed` | `hf207_outbox_tests.rs:273` |
| SC-007 | `5f87538` | Take a replay for authority (`sc007-fresh-check`) | `-p handfest-pep --test hf207_outbox_tests` | `hf207_revocation_before_the_fresh_check_stops_the_handoff` | `hf207_outbox_tests.rs:191` |
| SC-008 | `5f87538` | Add a statement that deletes identities (`sc008-added-delete`) | `-p handfest-ledger --test operation_tests` | `hf207_no_product_source_rewrites_an_identity` | `operation_tests.rs:405` |
| SC-009 | `5f87538` | Accept a row of another actor (`sc009-actor-match`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_audit_names_the_entry_of_each_altered_identity` | `operation_audit_tests.rs:205` |
| SC-009 | `5f87538` | Leave the commitment out of the entry hash (`sc009-commitment-in-hash`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_audit_names_the_entry_of_each_altered_identity` | `operation_audit_tests.rs:205` |
| SC-009 | `5f87538` | Leave the identity out of the entry hash (`sc009-digest-in-hash`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_audit_names_the_entry_of_each_altered_identity` | `operation_audit_tests.rs:205` |
| SC-009 | `5f87538` | Accept a row without an entry (`sc009-row-without-entry`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_audit_names_the_entry_of_each_altered_identity` | `operation_audit_tests.rs:205` |
| SC-009 | `5f87538` | Drop the unique constraint (`sc009-unique`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_second_record_of_one_identity_is_impossible` | `operation_audit_tests.rs:251` |
| SC-010 | `5f87538` | Print a count of zero (`sc010-audit-always-counts`) | `-p handfest-cli --test upgrade_cli_tests` | `hf207_upgrade_prints_the_coverage_and_audit_counts_identities` | `upgrade_cli_tests.rs:187` |
| SC-010 | `5f87538` | Upgrade before the audit (`sc010-audit-before-change`) | `-p handfest-ledger --test upgrade_tests` | `hf207_refused_upgrade_changes_nothing` | `upgrade_tests.rs:178` |
| SC-010 | `5f87538` | Print no count (`sc010-audit-never-counts`) | `-p handfest-cli --test upgrade_cli_tests` | `hf207_upgrade_prints_the_coverage_and_audit_counts_identities` | `upgrade_cli_tests.rs:193` |
| SC-010 | `5f87538` | Upgrade without authentication (`sc010-authentication`) | `-p handfest-ledger --test upgrade_tests` | `hf207_upgrade_refuses_a_revocation_that_does_not_authenticate` | `upgrade_tests.rs:246` |
| SC-010 | `5f87538` | Authenticate only before the lock (`sc010-authentication-under-lock`) | `-p handfest-ledger --lib upgrade::` | `hf207_upgrade_authenticates_a_revocation_that_came_after_the_first_checks` | `upgrade_tests.rs:96` |
| SC-010 | `5f87538` | Look only at the layout before leaving write-ahead-log mode (`sc010-checks-before-mode`) | `-p handfest-ledger --test upgrade_tests` | `hf207_refused_upgrade_of_a_write_ahead_log_changes_nothing` | `upgrade_tests.rs:216` |
| SC-010 | `5f87538` | Classify only before the lock (`sc010-classify-under-lock`) | `-p handfest-ledger --lib upgrade::` | `hf207_upgrade_that_lost_a_race_is_already_upgraded` | `upgrade_tests.rs:73` |
| SC-010 | `5f87538` | The same, by the command (`sc010-cli-authentication`) | `-p handfest-cli --test upgrade_cli_tests` | `hf207_upgrade_refuses_a_forged_revocation` | `upgrade_cli_tests.rs:264` |
| SC-010 | `5f87538` | Another code for an upgraded ledger (`sc010-code-already`) | `-p handfest-cli --test upgrade_cli_tests` | `hf207_upgraded_ledger_is_not_changed_again` | `upgrade_cli_tests.rs:204` |
| SC-010 | `5f87538` | Another code for a v1 ledger (`sc010-code-transition`) | `-p handfest-cli --test upgrade_cli_tests` | `hf207_every_upgrade_failure_has_its_code` | `upgrade_cli_tests.rs:223` |
| SC-010 | `5f87538` | Leave write-ahead-log mode before the first checks (`sc010-mode-before-checks`) | `-p handfest-ledger --test upgrade_tests` | `hf207_refused_upgrade_of_a_write_ahead_log_changes_nothing` | `upgrade_tests.rs:216` |
| SC-010 | `5f87538` | Upgrade in write-ahead-log mode (`sc010-mode-left-alone`) | `-p handfest-ledger --test upgrade_tests` | `hf207_refused_upgrade_of_a_write_ahead_log_changes_nothing` | `upgrade_tests.rs:220` |
| SC-010 | `5f87538` | Commit the table before the second audit (`sc010-single-transaction`) | `-p handfest-ledger --lib upgrade::` | `hf207_failed_upgrade_leaves_the_old_layout` | `upgrade_tests.rs:55` |
| SC-010 | `5f87538` | Another answer of the transition (`sc010-transition-answer`) | `-p handfest-ledger --test upgrade_tests` | `hf207_upgrade_keeps_every_row_and_checkpoint_of_a_transitioned_ledger` | `upgrade_tests.rs:96` |
| SC-011 | `5f87538` | The identity changes the receipt (`sc011-identity-changes-receipt`) | `-p handfest-ledger --test operation_tests` | `identified_receipt_has_the_bytes_of_an_unidentified_one` | `operation_tests.rs:734` |
| SC-011 | `5f87538` | Charge one call more (`sc011-plain-counter`) | `-p handfest-cli --test hf207_compat_tests` | `hf207_values_without_an_identity_are_those_of_the_base` | `hf207_compat_tests.rs:166` |
| SC-011 | `5f87538` | Change the plain entry hash (`sc011-plain-hash`) | `-p handfest-cli --test hf207_compat_tests` | `hf207_values_without_an_identity_are_those_of_the_base` | `hf207_compat_tests.rs:294` |
| SC-011 | `5f87538` | The same, on both layouts (`sc011-upgraded-hash`) | `-p handfest-cli --test hf207_compat_tests` | `hf207_values_without_an_identity_are_those_of_the_base` | `hf207_compat_tests.rs:294` |
| SC-012 | `5f87538` | Choose without the shared step (`sc012-choose-replaced`) | `-p handfest-ledger --test operation_tests` | `hf207_mismatched_actor_binds_and_finds_nothing` | `operation_tests.rs:638` |
| SC-012 | `5f87538` | Record without the shared step (`sc012-record-step-replaced`) | `-p handfest-ledger --test operation_tests` | `identified_receipt_has_the_bytes_of_an_unidentified_one` | `operation_tests.rs:740` |
| SC-012 | `5f87538` | Anchor no permit (`sc012-witness-anchoring`) | `-p handfest-ledger --test operation_tests` | `hf207_witnessed_call_checkpoints_a_permit_only` | `operation_tests.rs:846` |
| SC-012 | `5f87538` | Drop the checkpoint that is kept in memory (`sc012-witness-keeps-in-memory`) | `-p handfest-ledger --test operation_tests` | `hf207_witnessed_call_keeps_its_checkpoint_in_memory` | `operation_tests.rs:882` |
| SC-015 | `5f87538` | Check the actor before the verification (`sc015-before-actor-check`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_lost_identity_record_refuses_every_operation` | `operation_audit_tests.rs:388` |
| SC-015 | `5f87538` | Call without the verification (`sc015-verification-call`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_lost_identity_record_refuses_every_operation` | `operation_audit_tests.rs:388` |
| SC-015 | `5f87538` | Check without the verification (`sc015-verification-check`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_lost_identity_record_refuses_every_operation` | `operation_audit_tests.rs:398` |
| SC-017 | `5f87538` | Read without the verification (`sc017-read-verification`) | `-p handfest-ledger --test operation_audit_tests` | `hf207_lost_identity_record_refuses_every_operation` | `operation_audit_tests.rs:401` |
| SC-018 | `5f87538` | Call reads before the lookup (`sc018-call-before-lookup`) | `-p handfest-ledger --lib write::operation` | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:303` |
| SC-018 | `5f87538` | Call reads the clock before the transaction (`sc018-call-before-transaction`) | `-p handfest-ledger --lib write::operation` | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:173` |
| SC-018 | `5f87538` | Call reads before the verification (`sc018-call-before-verification`) | `-p handfest-ledger --lib write::operation` | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:303` |
| SC-018 | `5f87538` | Call reads twice (`sc018-call-second-reading`) | `-p handfest-ledger --lib write::operation` | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:303` |
| SC-018 | `5f87538` | Call makes the witnessed checks after the reading (`sc018-call-witness-after-reading`) | `-p handfest-ledger --lib write::operation` | `no_judgment_reads_no_clock` | `write_operation_tests.rs:320` |
| SC-018 | `5f87538` | Check reads before the lookup (`sc018-check-before-lookup`) | `-p handfest-ledger --lib write::operation` | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:301` |
| SC-018 | `5f87538` | Check reads before the transaction (`sc018-check-before-transaction`) | `-p handfest-ledger --lib write::operation` | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:173` |
| SC-018 | `5f87538` | Check reads before the verification (`sc018-check-before-verification`) | `-p handfest-ledger --lib write::operation` | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:301` |
| SC-018 | `5f87538` | Check reads twice (`sc018-check-second-reading`) | `-p handfest-ledger --lib write::operation` | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:301` |
| SC-018 | `5f87538` | Check makes the witnessed checks after the reading (`sc018-check-witness-after-reading`) | `-p handfest-ledger --lib write::operation` | `no_judgment_reads_no_clock` | `write_operation_tests.rs:320` |
| SC-018 | `5f87538` | The call entry point reads first (`sc018-entry-call`) | `-p handfest-pep --test operation_tests` | `entry_points_leave_the_clock_to_the_ledger` | `operation_tests.rs:141` |
| SC-018 | `5f87538` | The call entry point reads twice (`sc018-entry-call-twice`) | `-p handfest-pep --test operation_tests` | `entry_points_leave_the_clock_to_the_ledger` | `operation_tests.rs:171` |
| SC-018 | `5f87538` | The check entry point reads first (`sc018-entry-check`) | `-p handfest-pep --test operation_tests` | `entry_points_leave_the_clock_to_the_ledger` | `operation_tests.rs:141` |
| SC-018 | `5f87538` | Read on a replay (`sc018-reading-on-replay`) | `-p handfest-ledger --lib write::operation` | `no_judgment_reads_no_clock` | `write_operation_tests.rs:320` |

## Joined with the stories before it

The story was joined with HF-203, HF-206, HF-208, HF-211 and HF-212. Its results, gates and guard removals above are those of the story alone, at the named revisions. This was settled in the join:

| Story | Settled |
| --- | --- |
| HF-203 | One function, `append_and_charge_under`, appends and charges for every decision and takes the entry hash. One public `TrustBinding::tenant()`. The gate takes no identity, and it decides on an upgraded ledger as on any other (`hf206_the_gate_holds_a_limit_over_a_period`) |
| HF-206 | An identified call and a fresh check count each period at their one reading of the clock. The recorded permit takes up no period in its own fresh check, but it stays in the totals that are compared with the counters. Later operations that filled the period refuse the check |
| HF-208 | A check of waits reads the stored revocations of an upgraded ledger |
| HF-211 | The run broker example works on after its ledger is upgraded (`hf207_the_broker_goes_on_after_the_upgrade_of_its_ledger`). A repeated claim there is still a new decision with a new charge. A reviewer ran the tests of the example with each of its ledgers upgraded, and they passed. The example program itself was not run on an upgraded ledger |
| HF-212 | Replay reads an upgraded ledger. It has no record of an identified call, because nothing captures one, and reports it as `no_record` or, where no chain was judged alone, as `pre_gate_denial` |

A review found four gaps, which are closed here: no test held the check to the recorded chain where another one was offered, none replayed on a ledger with version 1 history, the CLI reference named an upgrade as the way out of write-ahead-log mode, and a difference without an exact value was reported as a counter below its charge.

Each of these removals was made on its own copy of the joined tree, and the named test failed. Without an edit, the same copy passed.

| Removed | Failing test |
| --- | --- |
| Judge the first offered chain instead of the recorded one | `hf207_check_judges_the_recorded_chain` |
| Positions without the version 1 history | `hf207_read_needs_the_upgraded_layout` |
| Load no usage of periods for the call | `hf207_period_counts_every_operation_but_its_own` |
| Load no usage of periods for the check | the same |
| Count the operation's own charge in its period | the same |
| Leave the recorded permit out of the totals | the same |
| Leave the recorded permit out of the counted time | `hf207_permit_judged_again_keeps_the_counted_time` |
| Count the period of the first offered chain alone | `hf207_choice_counts_the_period_of_every_chain` |

## Rechecks with other stories

These rows were written before any of the stories was joined. Those of HF-203, HF-206, HF-208 and HF-212 are settled above.

| Story | Recheck |
| --- | --- |
| HF-203: record step | Its `append_and_charge` in `write.rs` and the split of `record_ruling` and `append_decision` here are one step: keep one function that takes the entry hash |
| HF-203: accessor and comments | It adds a `pub(crate)` `TrustBinding::tenant()` in `trust.rs`: keep one accessor, public, for the ledger. It already rewords `sqlite_trust.rs:1` and the comment at `write.rs:76`: keep its words and add the identified call to the latter's list of transactions |
| HF-203: gate and gate transactions | Its changes to `gate.rs`, `gate/evaluation.rs` and `trust.rs` apply to `judge_chain` in the identified call and the fresh check. `write_resource.rs` takes no identity; a server that uses it gets no replay. A later identity there must leave observation times out of the commitment. A shared step must not move the reading of FR-021 earlier or the witnessed checks of these calls later. Its witnessed check follows its clock reading: its owner decides whether that stays |
| HF-203: shared files | `anchored.rs`, `write.rs` and `sqlite_trust.rs`; ledger `lib.rs` length (767 lines before either change) and exports; pep `lib.rs`; its document script beside this one; `ARCHITECTURE.md`, `security-model.md`, `status.md`, `trust-policy.md`, `decision-receipts.md` |
| HF-212: decision path | `evaluate_in_transaction` there returns `(TrustRuling, DecisionReads)`. The identified call captures nothing, so a replay through HF-212 has no record of it. If it is wired later, a replayed operation captures nothing |
| HF-212: reads | `replay_read.rs`, a child of `sqlite.rs`, reads through `reconcile`, so it gets the identified entry hash; show that it replays an upgraded ledger. `choose` uses the loader that the decision path then has, `load_authenticated_records` |
| HF-212: shared files | `write.rs`, `anchored.rs`, `sqlite_trust.rs`, ledger `lib.rs` (length), pep `engine.rs` (not edited here), CLI `witness.rs` and `main.rs`, `cli.md`, `status.md`, `security-model.md`, `plugins/README.md`, `packaging/README.md`, `specs/architecture.md` |
| HF-206 | Share one new layout and one `upgrade-ledger` if it needs a layout change. Its window denial is final for its identity. A window is judged at the one reading of FR-021, and usage that depends on the time is loaded for that reading, so the load then follows it. `fresh_authority` must say which window counts the operation's own charge before it subtracts it. Its change of `load_quota_snapshot` applies there too |
| HF-103 | Owns `hf903_http_tests` and the other load-sensitive tests. The verification makes identified calls slower on a large ledger; no test here depends on a time limit |
| HF-911 | This story changes no prompt code or statement about a prompt. Reread the merged documents |
| HF-208 | The fresh check is one look at one moment. It is no recheck during a wait or a stream |
| HF-210 | The pilots use the identified call, the payload digest and the claim, and upgrade their ledgers first |
| Document checks | `check-hf202-documents.py`, `check-hf205-documents.py` and those of HF-203 and HF-212 pass on the merged tree |
| `log_files.rs` | `Step` gains three variants, `OperationVerified`, `OperationLookedUp` and `OperationInserted`; keep all three beside any that the others add. The clock cases of SC-018 move their clock at the first two |

## Stale documents

Both are refreshed once before the release rehearsal and were left alone. Line numbers are those of the planning base.

| File | Row or entry |
| --- | --- |
| `docs/product-brief.md:140` | The HF-207 roadmap row |
| `docs/product-brief.md:44,46` | The separate transactions and what an audit proves, without identified operations |
| `docs/product-brief.md:61,78,79` | What an unpublished or lost checkpoint record stops, without replay and fresh check |
| `docs/product-brief.md:274,275,280` | The `handfest-ledger`, `handfest-pep` and `handfest-cli` member rows |
| `docs/product-brief.md:44,327` | Line links into `write.rs` |
| `docs/product-brief.md:46,329,335` | Line links into CLI `witness.rs` |
| `docs/product-brief.md:280` | The line link into CLI `main.rs` |
| `docs/reference/p256-review-packet.md:171,217` | Digest and expected result of `crates/handfest-core/src/lib.rs` |

`trust.rs`, `receipt/codec.rs` and `receipt/evidence.rs` of core changed too, and the packet lists none of them.

## Follow-ups, not part of this story

* **Should the existing calls read their clock under the lock too?** They read it before they wait for the lock, which can take 5 seconds. A witnessed write also verifies the ledger before it judges. A grant that expires in between is still judged at the earlier time. This is for the operator to decide.
* The gate of HF-203 at `12d1066` makes its witnessed checks after it has read the clock. Its owner decides whether that stays.
* The link to `WitnessProof` in a comment of ledger `anchored.rs` does not resolve in `cargo doc`. The planning base has it too.
* A command with an identity, for hosts that are not written in Rust, needs a decision of the operator first.

## Edits of the guard removals

Each block is the difference that one row applied, without context lines.

```diff
# fr014-memory-message
+++ crates/handfest-ledger/src/operations.rs
@@ -251 +251 @@
-            Self::NotUpgraded(path) if path.as_os_str() == IN_MEMORY_PATH => f.write_str(
+            Self::NotUpgraded(path) if path.as_os_str() == IN_MEMORY_PATH && path.is_absolute() => f.write_str(
# sc001-return-on-found
+++ crates/handfest-ledger/src/write_operation.rs
@@ -223 +223 @@
-        Some((_, record)) => Ok(Decided::Replayed(record)),
+        Some(_) => decide(tx, call, Some(identity), verified, now).map(Decided::Recorded),
# sc002-lookup-outside
+++ crates/handfest-ledger/src/write_operation.rs
@@ -82,0 +83 @@
+        { let (conn, _) = self.connection_mut()?; let early = find_recorded(conn, 0, call.candidates.actor_key(), call.operation).ok().flatten(); EARLY.with_borrow_mut(|slot| *slot = early); }
@@ -138,0 +140 @@
+std::thread_local! { static EARLY: std::cell::RefCell<Option<([u8; 32], OperationRecord)>> = const { std::cell::RefCell::new(None) }; }
@@ -218 +220 @@
-    let found = find_recorded(tx, verified.v1_count, actor, call.operation)?;
+    let found = EARLY.with_borrow(Clone::clone);
# sc003-identity-in-own-transaction
+++ crates/handfest-ledger/src/write_operation.rs
@@ -279,0 +280 @@
+    tx.execute_batch("COMMIT; BEGIN EXCLUSIVE")?;
# core-action
+++ crates/handfest-core/src/operation.rs
@@ -176 +175,0 @@
-        write_str(&mut buf, &request.action);
# core-actor
+++ crates/handfest-core/src/operation.rs
@@ -168 +167,0 @@
-        write_key(&mut buf, &request.actor_key);
# core-candidates
+++ crates/handfest-core/src/operation.rs
@@ -195,3 +194,0 @@
-            for id in candidate.chain_ids() {
-                buf.extend(id.as_bytes());
-            }
# core-factcount
+++ crates/handfest-core/src/operation.rs
@@ -179 +178,0 @@
-        write_u64(&mut buf, self.facts.0.len() as u64);
# core-factname
+++ crates/handfest-core/src/operation.rs
@@ -181 +181 @@
-            write_str(&mut buf, name);
+            let _ = name;
# core-factvalue
+++ crates/handfest-core/src/operation.rs
@@ -182 +182 @@
-            buf.extend(encode_scalar(value));
+            let _ = encode_scalar(value);
# core-hmac-pad
+++ crates/handfest-core/src/operation.rs
@@ -241 +241 @@
-    let outer = Sha256::new().chain_update(pad(0x5c));
+    let outer = Sha256::new().chain_update(pad(0x5d));
# core-identity-in-key
+++ crates/handfest-core/src/operation.rs
@@ -218 +218 @@
-        label.extend(operation.digest());
+        let _ = operation;
# core-kind
+++ crates/handfest-core/src/operation.rs
@@ -177 +176,0 @@
-        write_str(&mut buf, &request.resource_kind);
# core-payload
+++ crates/handfest-core/src/operation.rs
@@ -188 +188 @@
-                buf.extend(digest);
+                let _ = digest;
# core-resource
+++ crates/handfest-core/src/operation.rs
@@ -178 +177,0 @@
-        write_str(&mut buf, &request.resource_id);
# core-secret
+++ crates/handfest-core/src/operation.rs
@@ -219 +219,2 @@
-        let identity_key = hmac_sha256(&key.0, &label);
+        let _ = key;
+        let identity_key = hmac_sha256(&[0; 32], &label);
# core-tenant
+++ crates/handfest-core/src/operation.rs
@@ -172,2 +172,2 @@
-                buf.push(1);
-                write_str(&mut buf, &tenant.to_string());
+                let _ = tenant;
+                buf.push(0);
# core-tenant-accessor
+++ crates/handfest-core/src/trust.rs
@@ -230 +230 @@
-        self.tenant.as_ref()
+        None
# sc004-commitment-comparison
+++ crates/handfest-ledger/src/write_operation.rs
@@ -222 +222 @@
-        Some((commitment, _)) if commitment != identity.commitment => Err(OperationError::Conflict),
+        Some((commitment, _)) if commitment == [0; 32] && identity.commitment == [1; 32] => Err(OperationError::Conflict),
# sc004-commitment-comparison-check
+++ crates/handfest-ledger/src/write_operation.rs
@@ -311 +311 @@
-    if stored != *commitment {
+    if stored == [0; 32] && *commitment == [1; 32] {
# core-bound
+++ crates/handfest-core/src/operation.rs
@@ -46 +46 @@
-        if len > MAX_OPERATION_ID_BYTES {
+        if len > MAX_OPERATION_ID_BYTES + 1 {
# core-byte-check
+++ crates/handfest-core/src/operation.rs
@@ -52 +52,2 @@
-            Some(index) => Err(OperationIdError::ForbiddenByte { index }),
+            Some(index) if index > 128 => Err(OperationIdError::ForbiddenByte { index }),
+            Some(_) => Ok(Self(raw.to_string())),
# core-empty
+++ crates/handfest-core/src/operation.rs
@@ -42 +42 @@
-        if raw.is_empty() {
+        if raw.len() > 4096 {
# core-redact-id
+++ crates/handfest-core/src/operation.rs
@@ -71 +71 @@
-            .field("len", &self.0.len())
+            .field("text", &self.0)
# core-redact-key
+++ crates/handfest-core/src/operation.rs
@@ -124 +124 @@
-        f.write_str("CommitmentKey { .. }")
+        write!(f, "CommitmentKey({:?})", self.0)
# core-redact-payload
+++ crates/handfest-core/src/operation.rs
@@ -143 +143 @@
-            Self::Digest(_) => "Digest(..)",
+            Self::Digest(d) => return write!(f, "Digest({d:?})"),
# sc005-actor-in-lookup
+++ crates/handfest-ledger/src/operations.rs
@@ -465 +465 @@
-             WHERE actor_key = ?1 AND identity_digest = ?2",
+             WHERE ?1 = ?1 AND identity_digest = ?2",
# sc005-mismatch-before-lookup
+++ crates/handfest-ledger/src/write_operation.rs
@@ -215 +215 @@
-    if call.request.actor_key != *actor {
+    if call.request.actor_key != *actor && call.facts.get("none").is_some() {
# sc005-mismatch-redaction
+++ crates/handfest-ledger/src/operations.rs
@@ -225 +225 @@
-                .field("receipt", receipt)
+                .field("receipt", receipt).field("reason", &match self { Self::ActorMismatch { reason, .. } => reason.clone(), Self::Permitted(_) | Self::Denied(_) | Self::Replayed(_) => String::new() })
# sc005-record-redaction
+++ crates/handfest-ledger/src/operations.rs
@@ -99 +99 @@
-            .field("has_reason", &self.reason.is_some())
+            .field("reason", &self.reason)
# sc006-charge-subtraction
+++ crates/handfest-ledger/src/write_operation.rs
@@ -341 +341 @@
-    remove_charges(&mut usage, receipt.charges())?;
+    let _ = (remove_charges, &mut usage);
# sc006-check-actor
+++ crates/handfest-ledger/src/write_operation.rs
@@ -304 +304 @@
-    if call.request.actor_key != *actor {
+    if call.request.actor_key != *actor && call.facts.get("none").is_some() {
# sc006-clone
+++ crates/handfest-ledger/src/operations.rs
@@ -175 +175 @@
-#[derive(Debug)]
+#[derive(Debug, Clone)]
# sc006-other-record
+++ crates/handfest-ledger/src/write_operation.rs
@@ -317 +317 @@
-    if record.receipt().receipt_hash() != held.receipt().receipt_hash() {
+    if record.position() == 0 && held.position() == 0 {
# sc006-public-constructor
+++ crates/handfest-ledger/src/operations.rs
@@ -183 +183 @@
-    pub(crate) const fn new(record: OperationRecord, payload: Payload) -> Self {
+    pub const fn new(record: OperationRecord, payload: Payload) -> Self {
# sc006-public-fields
+++ crates/handfest-ledger/src/operations.rs
@@ -178,2 +178,2 @@
-    record: OperationRecord,
-    payload: Payload,
+    pub record: OperationRecord,
+    pub payload: Payload,
# sc006-recorded-denial
+++ crates/handfest-ledger/src/write_operation.rs
@@ -314 +314 @@
-    if !record.is_permit() {
+    if record.position() == 0 {
# sc006-revocation-load
+++ crates/handfest-ledger/src/write_operation.rs
@@ -157 +157 @@
-        load_authenticated_revocations(tx, LedgerLayout::V2Operations, authenticator)?;
+        { let _ = (authenticator, load_authenticated_revocations::<A>); RevocationSnapshot::new() };
# sc006-witness-check
+++ crates/handfest-ledger/src/anchored_operation.rs
@@ -51 +51 @@
-            anchor.check_before_write(load_hashes).map(|_| ())
+            let _ = (load_hashes, &anchor); Ok(())
# sc007-claim
+++ crates/handfest-pep/tests/common/outbox.rs
@@ -204 +204 @@
-        let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
+        let mut file = match OpenOptions::new().write(true).create(true).truncate(true).open(&path) {
# sc007-claim-before-start
+++ crates/handfest-pep/tests/common/outbox.rs
@@ -224,3 +223,0 @@
-        if self.file("claim").exists() {
-            return End::Unknown;
-        }
# sc007-digest
+++ crates/handfest-pep/tests/common/outbox.rs
@@ -200 +200 @@
-        if digest(payload) != authority.payload() {
+        if payload.is_empty() {
# sc007-fresh-check
+++ crates/handfest-ledger/src/operations.rs
@@ -183 +183,2 @@
-    pub(crate) const fn new(record: OperationRecord, payload: Payload) -> Self {
+    #[must_use]
+    pub const fn new(record: OperationRecord, payload: Payload) -> Self {
+++ crates/handfest-pep/tests/common/outbox.rs
@@ -249 +249,3 @@
-        let authority = authority.or_else(|record| self.fresh_authority(&mut ledger, &record));
+        let authority = authority.or_else(|record| {
+            Ok::<_, FreshAuthorityError>(DispatchAuthority::new(record, digest(self.prepared().payload.as_bytes())))
+        });
# sc008-added-delete
+++ crates/handfest-ledger/src/write_operation.rs
@@ -138,0 +139,2 @@
+#[cfg(any())]
+const PRUNE: &str = "DELETE FROM operations WHERE entry_seq < ?1";
# sc009-actor-match
+++ crates/handfest-ledger/src/history.rs
@@ -440 +440 @@
-    if stored != actor.to_string() {
+    if stored.is_empty() && actor.to_string().is_empty() {
# sc009-commitment-in-hash
+++ crates/handfest-ledger/src/history.rs
@@ -138 +137,0 @@
-    buf.extend_from_slice(&identity.commitment);
# sc009-digest-in-hash
+++ crates/handfest-ledger/src/history.rs
@@ -137 +136,0 @@
-    buf.extend_from_slice(&identity.identity_digest);
# sc009-row-without-entry
+++ crates/handfest-ledger/src/reconcile.rs
@@ -142 +142 @@
-    verify_identity_rows(conn, layout, tips.v1_count)?;
+    let _ = verify_identity_rows;
# sc009-unique
+++ crates/handfest-ledger/src/schema.rs
@@ -97 +97 @@
-    identity_digest BLOB NOT NULL, commitment BLOB NOT NULL, UNIQUE (actor_key, identity_digest))";
+    identity_digest BLOB NOT NULL, commitment BLOB NOT NULL)";
@@ -185 +185 @@
-const OPERATION_OBJECTS: [SchemaObject; 2] = [
+const OPERATION_OBJECTS: [SchemaObject; 1] = [
@@ -187 +186,0 @@
-    auto_index("sqlite_autoindex_operations_1", "operations"),
# sc010-audit-always-counts
+++ crates/handfest-cli/src/witness.rs
@@ -462 +462 @@
-    if snapshot.identified_operations > 0 {
+    if snapshot.identified_operations < usize::MAX {
# sc010-audit-before-change
+++ crates/handfest-ledger/src/upgrade.rs
@@ -87,0 +88 @@
+        tx.execute_batch("COMMIT")?;
@@ -91 +91,0 @@
-        tx.execute_batch("COMMIT")?;
@@ -109 +109 @@
-    let stored = reconcile_in_tx(source)?.revocations;
+    let stored = crate::revocations::verify_and_load_revocations(source.conn, layout)?.stored;
# sc010-audit-never-counts
+++ crates/handfest-cli/src/witness.rs
@@ -462 +462 @@
-    if snapshot.identified_operations > 0 {
+    if snapshot.identified_operations > 9 {
# sc010-authentication
+++ crates/handfest-ledger/src/upgrade.rs
@@ -110 +110 @@
-    authenticate_records(&stored, authenticator)?;
+    let _ = (&stored, authenticator, authenticate_records::<A>);
# sc010-authentication-under-lock
+++ crates/handfest-ledger/src/upgrade.rs
@@ -83 +83 @@
-        require_upgradable(source, authenticator)?;
+        if verify_schema_integrity(&tx)? == LedgerLayout::V2Operations { return Err(UpgradeError::AlreadyUpgraded); }
# sc010-checks-before-mode
+++ crates/handfest-ledger/src/upgrade.rs
@@ -75 +75 @@
-        require_upgradable(LedgerSource { conn: &tx, path }, authenticator)?;
+        if verify_schema_integrity(&tx)? == LedgerLayout::V2Operations { return Err(UpgradeError::AlreadyUpgraded); }
# sc010-classify-under-lock
+++ crates/handfest-ledger/src/upgrade.rs
@@ -83 +83 @@
-        require_upgradable(source, authenticator)?;
+        match require_upgradable(source, authenticator) { Err(UpgradeError::AlreadyUpgraded) => {} other => other? }
# sc010-cli-authentication
+++ crates/handfest-ledger/src/upgrade.rs
@@ -110 +110 @@
-    authenticate_records(&stored, authenticator)?;
+    let _ = (&stored, authenticator, authenticate_records::<A>);
# sc010-code-already
+++ crates/handfest-cli/src/upgrade.rs
@@ -36 +36 @@
-        UpgradeError::AlreadyUpgraded => return "already_upgraded",
+        UpgradeError::AlreadyUpgraded => return "storage_error",
# sc010-code-transition
+++ crates/handfest-cli/src/upgrade.rs
@@ -41 +41 @@
-        LedgerError::TransitionRequired(_) => "transition_required",
+        LedgerError::TransitionRequired(_) => "invalid_ledger",
# sc010-mode-before-checks
+++ crates/handfest-ledger/src/upgrade.rs
@@ -71,0 +72 @@
+        ledger.set_rollback_mode("delete")?;
@@ -77 +77,0 @@
-        ledger.set_rollback_mode("delete")?;
# sc010-mode-left-alone
+++ crates/handfest-ledger/src/upgrade.rs
@@ -77 +76,0 @@
-        ledger.set_rollback_mode("delete")?;
# sc010-single-transaction
+++ crates/handfest-ledger/src/upgrade.rs
@@ -85,0 +86 @@
+        tx.execute_batch("COMMIT; BEGIN EXCLUSIVE")?;
# sc010-transition-answer
+++ crates/handfest-ledger/src/transition.rs
@@ -143 +143,2 @@
-        LedgerLayout::V2 | LedgerLayout::V2Operations => {
+        LedgerLayout::V2Operations => Err(LedgerError::Integrity(String::new())),
+        LedgerLayout::V2 => {
# sc011-identity-changes-receipt
+++ crates/handfest-ledger/src/write_operation.rs
@@ -252 +252 @@
-        prev_receipt_hash: tip.receipt_hash,
+        prev_receipt_hash: identity.map(|one| MandateId(one.identity_digest)),
# sc011-plain-counter
+++ crates/handfest-ledger/src/quotas.rs
@@ -75 +75 @@
-            .checked_add(group.calls())
+            .checked_add(group.calls() + 1)
# sc011-plain-hash
+++ crates/handfest-ledger/src/history.rs
@@ -23 +23 @@
-const ENTRY_HASH_PREFIX: &[u8] = b"HANDFEST-LEDGER-ENTRY-v1\0";
+const ENTRY_HASH_PREFIX: &[u8] = b"HANDFEST-LEDGER-ENTRY-v2\0";
# sc011-upgraded-hash
+++ crates/handfest-ledger/src/history.rs
@@ -23 +23 @@
-const ENTRY_HASH_PREFIX: &[u8] = b"HANDFEST-LEDGER-ENTRY-v1\0";
+const ENTRY_HASH_PREFIX: &[u8] = b"HANDFEST-LEDGER-ENTRY-v2\0";
# sc012-choose-replaced
+++ crates/handfest-ledger/src/write_operation.rs
@@ -255 +255,2 @@
-    let selection = choose(set, inputs)?;
+    let _ = choose;
+    let selection = handfest_core::select::select(set, inputs)?;
# sc012-record-step-replaced
+++ crates/handfest-ledger/src/write_operation.rs
@@ -263 +263,2 @@
-    let entry = record_ruling_under(tx, ruling, &usage, hash)?;
+    let _ = record_ruling_under;
+    let entry = super::insert_entry(tx, &ruling.receipt, reason, hash)?;
# sc012-witness-anchoring
+++ crates/handfest-ledger/src/anchored_operation.rs
@@ -31 +31 @@
-                anchor.anchor_decision(pre_state, verdict, receipt, entry_hash)
+                let _ = (pre_state, verdict, receipt, entry_hash); Ok(None)
# sc012-witness-keeps-in-memory
+++ crates/handfest-ledger/src/anchored_operation.rs
@@ -36 +36 @@
-        self.keep(kept);
+        drop(kept);
# sc015-before-actor-check
+++ crates/handfest-ledger/src/write_operation.rs
@@ -161 +161 @@
-    let v1_count = load_hashes()?.v2.map_or(0, |v2| v2.v1_count);
+    let v1_count = if call.request.actor_key == *call.candidates.actor_key() { load_hashes()?.v2.map_or(0, |v2| v2.v1_count) } else { 0 };
# sc015-verification-call
+++ crates/handfest-ledger/src/write_operation.rs
@@ -86 +86 @@
-                let decided = verify_first(tx, &path, load_hashes, authenticator, &call)
+                let decided = verify_first(tx, &path, &|| Ok(crate::LedgerChainHashes { receipt_hashes: vec![], revocation_hashes: vec![], last_permit_seq: None, v2: None }), authenticator, &call)
# sc015-verification-check
+++ crates/handfest-ledger/src/write_operation.rs
@@ -124 +124 @@
-                let checked = verify_first(tx, &path, load_hashes, authenticator, &call)
+                let checked = verify_first(tx, &path, &|| Ok(crate::LedgerChainHashes { receipt_hashes: vec![], revocation_hashes: vec![], last_permit_seq: None, v2: None }), authenticator, &call)
# sc017-read-verification
+++ crates/handfest-ledger/src/operation_read.rs
@@ -30,2 +30,2 @@
-        let hashes = reconcile_in_tx(LedgerSource { conn: &tx, path })?.chain_hashes;
-        let v1_count = hashes.v2.map_or(0, |v2| v2.v1_count);
+        let _ = (reconcile_in_tx, LedgerSource { conn: &tx, path });
+        let v1_count = 0;
# sc018-call-before-lookup
+++ crates/handfest-ledger/src/write_operation.rs
@@ -213,0 +214 @@
+    let early = now(); let now: &dyn Fn() -> i64 = &|| early;
# sc018-call-before-transaction
+++ crates/handfest-ledger/src/write_operation.rs
@@ -82,0 +83 @@
+        let early = now(); let now: &dyn Fn() -> i64 = &|| early;
# sc018-call-before-verification
+++ crates/handfest-ledger/src/write_operation.rs
@@ -85,0 +86 @@
+                let early = now(); let now: &dyn Fn() -> i64 = &|| early;
# sc018-call-second-reading
+++ crates/handfest-ledger/src/write_operation.rs
@@ -251 +251 @@
-        now: now(),
+        now: { now(); now() },
# sc018-call-witness-after-reading
+++ crates/handfest-ledger/src/write_operation.rs
@@ -84,0 +85 @@
+                let early = now(); let now: &dyn Fn() -> i64 = &|| early;
# sc018-check-before-lookup
+++ crates/handfest-ledger/src/write_operation.rs
@@ -126,0 +127 @@
+                        let early = now(); let now: &dyn Fn() -> i64 = &|| early;
# sc018-check-before-transaction
+++ crates/handfest-ledger/src/write_operation.rs
@@ -120,0 +121 @@
+        let early = now(); let now: &dyn Fn() -> i64 = &|| early;
# sc018-check-before-verification
+++ crates/handfest-ledger/src/write_operation.rs
@@ -123,0 +124 @@
+                let early = now(); let now: &dyn Fn() -> i64 = &|| early;
# sc018-check-second-reading
+++ crates/handfest-ledger/src/write_operation.rs
@@ -348 +348 @@
-        now: now(),
+        now: { now(); now() },
# sc018-check-witness-after-reading
+++ crates/handfest-ledger/src/write_operation.rs
@@ -123 +122,0 @@
-                before_check(load_hashes)?;
@@ -130 +129 @@
-                // Nothing was written, so the transaction ends without a change.
+                before_check(load_hashes)?;
# sc018-entry-call
+++ crates/handfest-pep/src/operation.rs
@@ -33 +33,2 @@
-    ledger.authorize_operation(call, &|| clock.now_unix())
+    let now = clock.now_unix();
+    ledger.authorize_operation(call, &|| now)
# sc018-entry-call-twice
+++ crates/handfest-pep/src/operation.rs
@@ -33 +33,4 @@
-    ledger.authorize_operation(call, &|| clock.now_unix())
+    ledger.authorize_operation(call, &|| {
+        clock.now_unix();
+        clock.now_unix()
+    })
# sc018-entry-check
+++ crates/handfest-pep/src/operation.rs
@@ -49 +49,2 @@
-    ledger.fresh_authority(call, recorded, &|| clock.now_unix())
+    let now = clock.now_unix();
+    ledger.fresh_authority(call, recorded, &|| now)
# sc018-reading-on-replay
+++ crates/handfest-ledger/src/write_operation.rs
@@ -223 +223 @@
-        Some((_, record)) => Ok(Decided::Replayed(record)),
+        Some((_, record)) => { now(); Ok(Decided::Replayed(record)) }
```
