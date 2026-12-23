# Operation delivery record

HF-207 lets a host name one intended action, so that Handfest decides and charges it once and a retry finds the recorded decision. [Operations](operations.md) describes the use. This record holds what was observed, which choices were made, what other stories must recheck and which documents are stale.

| Revision | SHA |
| --- | --- |
| Planning base | `7853add27e31511707a8bcc7044b64c310ae45e0` |
| Last change to product code | `19a578c14a8da309b42cfe8397ddc0a33bc04e67` |
| Last change to tests | `d45045b` |

Every result was observed by the implementer on 23 December 2026 with synthetic data, disposable keys and no network.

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
| SC-010 | Met | `upgrade_tests.rs` in both places, `upgrade_cli_tests.rs`, `scripts/check-hf207-prior-program.py` |
| SC-011 | Met | `hf207_values_without_an_identity_are_those_of_the_base`, `hf207_values_on_an_upgraded_ledger_are_those_of_the_base`, `identified_receipt_has_the_bytes_of_an_unidentified_one` |
| SC-012 | Met | `hf207_choice_is_that_of_a_selection`, `hf207_witnessed_call_checkpoints_a_permit_only`, `hf207_entry_point_gives_the_record_of_the_ledger`, `hf207_profiled_chain_is_refused` |
| SC-013, SC-016 | Met | `scripts/check-hf207-documents.py` with `--self-test`: 63 statements, 4 sizes and 7 columns, each removed from a copy |
| SC-014 | Met | [Gates](#gates) and [coverage](#coverage-of-changed-code) |
| SC-015, SC-017 | Met | `hf207_lost_identity_record_refuses_every_operation` |
| SC-018 | Met | `identified_call_reads_its_clock_after_the_lookup`, `no_judgment_reads_no_clock`, `entry_points_leave_the_clock_to_the_ledger` |

## Gates

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`, also with `--all-features` | 0 | |
| `cargo test --workspace --locked --offline --no-fail-fast` | 0 | 2181 |
| `cargo test --workspace --all-features --locked --offline --no-fail-fast` | 0 | 2205 |
| `cargo check -p handfest-core --no-default-features --locked --offline`, also with `--target thumbv7em-none-eabihf` | 0 | |
| `cargo test -p handfest-core --no-default-features --locked --offline` | 0 | 386 |
| `python3 scripts/check-hf207-prior-program.py` | 0 | |
| `python3 scripts/check-hf207-documents.py`, `check-hf205-documents.py` and `check-hf202-documents.py`, each also with `--self-test` | 0 | |
| `python3 scripts/test-spec-delivery.py` and `scripts/test-retrospec.py` | 0 | |

These ran at `19a578c`. The tests of `d45045b` came afterwards: Clippy with both feature sets and the 575 tests of `handfest-ledger` passed there. The workspace runs include the focused commands of the [quickstart](../../specs/080-hf-207/quickstart.md). No test, assertion or timeout was removed, relaxed, ignored, serialized or retried. The tests of `schema.rs` moved to `schema_tests.rs` for its length.

**One failure outside the story.** In an earlier full run of `handfest-ledger`, on a loaded machine, `read_only_authenticated_load_waits_for_writers_and_authenticates_what_it_reads` failed at `read_beside_writer_tests.rs:965`. Its program took 25 seconds instead of 10. It passed when it was run again unchanged and in every later full run. It is one of the load-sensitive tests, which belong to HF-103.

**Unchanged.** The difference from the planning base is empty for core `gate.rs`, `gate/` and `gate_errors.rs`, pep `engine.rs`, ledger `repair.rs`, CLI `check.rs` and `repair.rs`, the MCP, HTTP and command proxies, the approver, every `Cargo.toml` and `Cargo.lock`. The receipt module of core differs in four visibility keywords: `write_u64`, `write_str`, `write_key` and `encode_scalar`. Every changed path is in `repos.yaml`, apart from the completion marks of the tasks.

**Size.** The longest changed production file is ledger `lib.rs` with 780 lines, and the longest changed test file has 855.

**Statements about open prompt defects.** Every added line that holds `prompt`, `tty`, `popup`, HF-907 or HF-911 was read. The hits are `promptly`, the recheck rows and the planning files. None says how a defect works.

## Coverage of changed code

`cargo +nightly-2026-10-22 llvm-cov --branch` in disposable copies: the workspace with default features and core, ledger, pep and CLI with all features at `19a578c`, and the changed ledger tests at `d45045b`. The other five crates have no changed code. The count takes the production lines and branch arms that differ from the planning base.

| | Changed | Reached |
| --- | ---: | ---: |
| Lines | 798 | 793 |
| Branch arms | 42 | 42 |

| Not reached | Reason |
| --- | --- |
| `history.rs:388`, `operations.rs:466`, `reconcile.rs:198` | The error of a query on a table that the same transaction has just verified. Only a failing disk gives it |
| `write_operation.rs:44`, `write_operation.rs:133` | The hook after a commit where nothing waits for publication. It is never called, and the interface requires a value |

The measurement example is counted apart, from a run with `--sizes 3,1`: 149 of 158 lines and 10 of 18 branch arms. Not reached are its failures (a call that is no replay, a waiting write that fails), a call that ends before the probe sees its lock, a waiting write that runs out, the plan's own sizes, a system without `/dev/shm` and wrong arguments. The plan's sizes were run in the [measurement](#measurement), and both kinds of wrong argument were refused with exit 1.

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
* The waiting writer of the measurement is observed once for each size, not as a median.

## Guard removals

Each of the 82 rows removed one guard on a disposable copy of the named revision, with its own target directory, and required the named test to fail without a compile error. A row names one failing test. For the three `compile_fail` examples, the failure is that the forbidden program compiled.

`sc010-transition-answer` was first not noticed. `upgrade_tests.rs` then gained the case, and the row shows the second run. The first edits of `sc011-plain-hash` and `sc010-audit-always-counts` did not apply or compile and were rewritten. The outbox rows change the fixture, which is what holds those host duties.

SC-013 and SC-016 have no row: the self-test of the document check removes each statement, size and column. SC-014 is a gate.

| Criterion | Revision | Guard removed | Package and target | Failing test | First assertion |
| --- | --- | --- | --- | --- | --- |
| SC-001 | `bc25faf` | Decide although a record was found (`sc001-return-on-found`) | handfest-ledger, operation_tests | `hf207_each_changed_bound_item_is_a_conflict` | `operation_tests.rs:90` |
| SC-002 | `bc25faf` | Look up before the deciding transaction (`sc002-lookup-outside`) | handfest-ledger, lib, operation_tests -- hf207_waiting hf207_threads hf207_processes | `hf207_processes_with_one_identity_make_one_decision` | `write_operation_tests.rs:320` |
| SC-003 | `bc25faf` | Store the identity in a transaction of its own (`sc003-identity-in-own-transaction`) | handfest-ledger, lib write::operation | `hf207_failed_step_ends_with_one_decision` | `write_operation_tests.rs:775` |
| SC-004 | `d6f064c` | Leave the action out (`core-action`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the actor out of the commitment (`core-actor`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the candidates out (`core-candidates`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the number of facts out (`core-factcount`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the names of facts out (`core-factname`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the values of facts out (`core-factvalue`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Change a pad of the HMAC (`core-hmac-pad`) | handfest-core, lib hf207 | `hf207_hmac_gives_the_rfc_4231_vectors` | `operation.rs:291` |
| SC-004 | `d6f064c` | Leave the identity out of the derived key (`core-identity-in-key`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the resource kind out (`core-kind`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:304` |
| SC-004 | `d6f064c` | Leave the payload out (`core-payload`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the resource ID out (`core-resource`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the key out (`core-secret`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | Leave the tenant out (`core-tenant`) | handfest-core, operation_tests | `hf207_digest_and_commitment_have_their_frozen_values` | `operation_tests.rs:188` |
| SC-004 | `d6f064c` | The accessor names no tenant (`core-tenant-accessor`) | handfest-core, operation_tests | `hf207_binding_names_its_tenant` | `operation_tests.rs:421` |
| SC-004 | `bc25faf` | Replay whatever the commitment (`sc004-commitment-comparison`) | handfest-ledger, operation_tests | `hf207_each_changed_bound_item_is_a_conflict` | `operation_tests.rs:552` |
| SC-004 | `bc25faf` | Check whatever the commitment (`sc004-commitment-comparison-check`) | handfest-ledger, fresh_authority_tests | `hf207_only_the_recorded_permit_gives_authority` | `fresh_authority_tests.rs:284` |
| SC-005 | `d6f064c` | Take 129 bytes (`core-bound`) | handfest-core, operation_tests | `hf207_identity_has_its_form_and_bounds` | `operation_tests.rs:341` |
| SC-005 | `d6f064c` | Take any byte (`core-byte-check`) | handfest-core, operation_tests | `hf207_identity_has_its_form_and_bounds` | `operation_tests.rs:349` |
| SC-005 | `d6f064c` | Take an empty identity (`core-empty`) | handfest-core, operation_tests | `hf207_identity_has_its_form_and_bounds` | `operation_tests.rs:339` |
| SC-005 | `d6f064c` | Print the identity (`core-redact-id`) | handfest-core, operation_tests | `hf207_no_printed_form_shows_a_canary` | `operation_tests.rs:369` |
| SC-005 | `d6f064c` | Print the key (`core-redact-key`) | handfest-core, operation_tests | `hf207_no_printed_form_shows_a_canary` | `operation_tests.rs:369` |
| SC-005 | `d6f064c` | Print the payload digest (`core-redact-payload`) | handfest-core, operation_tests | `hf207_no_printed_form_shows_a_canary` | `operation_tests.rs:369` |
| SC-005 | `bc25faf` | Look up without the actor (`sc005-actor-in-lookup`) | handfest-ledger, operation_tests | `hf207_two_actors_use_one_identity_apart` | `operation_tests.rs:606` |
| SC-005 | `bc25faf` | Look up for another actor too (`sc005-mismatch-before-lookup`) | handfest-ledger, operation_tests | `hf207_mismatched_actor_binds_and_finds_nothing` | `operation_tests.rs:679` |
| SC-005 | `bc25faf` | Print the receipt of a mismatch (`sc005-mismatch-redaction`) | handfest-ledger, operation_tests | `hf207_no_printed_result_tells_a_secret` | `operation_tests.rs:688` |
| SC-005 | `bc25faf` | Print the reason of a record (`sc005-record-redaction`) | handfest-ledger, operation_tests | `hf207_no_printed_result_tells_a_secret` | `operation_tests.rs:688` |
| SC-006 | `bc25faf` | Keep the own charge in the usage (`sc006-charge-subtraction`) | handfest-ledger, fresh_authority_tests | `hf207_changed_conditions_refuse_with_their_cause` | `fresh_authority_tests.rs:193` |
| SC-006 | `bc25faf` | Check for another actor (`sc006-check-actor`) | handfest-ledger, fresh_authority_tests | `hf207_only_the_recorded_permit_gives_authority` | `fresh_authority_tests.rs:284` |
| SC-006 | `bc25faf` | Authority can be cloned (`sc006-clone`) | handfest-ledger, doc | compile_fail example of `DispatchAuthority` | it compiled |
| SC-006 | `bc25faf` | Take any permit as the recorded one (`sc006-other-record`) | handfest-ledger, fresh_authority_tests | `hf207_only_the_recorded_permit_gives_authority` | `fresh_authority_tests.rs:283` |
| SC-006 | `bc25faf` | A public constructor of authority (`sc006-public-constructor`) | handfest-ledger, doc | compile_fail example of `DispatchAuthority` | it compiled |
| SC-006 | `bc25faf` | Public fields of authority (`sc006-public-fields`) | handfest-ledger, doc | compile_fail example of `DispatchAuthority` | it compiled |
| SC-006 | `bc25faf` | Judge a recorded denial (`sc006-recorded-denial`) | handfest-ledger, fresh_authority_tests | `hf207_only_the_recorded_permit_gives_authority` | `fresh_authority_tests.rs:284` |
| SC-006 | `bc25faf` | Load no stored revocation (`sc006-revocation-load`) | handfest-ledger, fresh_authority_tests | `hf207_changed_conditions_refuse_with_their_cause` | `fresh_authority_tests.rs:299` |
| SC-006 | `bc25faf` | Skip the witness checks (`sc006-witness-check`) | handfest-ledger, fresh_authority_tests | `hf207_witness_duty_withholds_authority` | `fresh_authority_tests.rs:321` |
| SC-007 | `7f6697e` | Claim over an earlier claim (`sc007-claim`) | handfest-pep, hf207_outbox_tests | `hf207_late_claimant_sends_nothing` | `hf207_outbox_tests.rs:259` |
| SC-007 | `7f6697e` | Do not look for a claim at the start (`sc007-claim-before-start`) | handfest-pep, hf207_outbox_tests | `hf207_dead_host_hands_off_at_most_once` | `hf207_outbox_tests.rs:246` |
| SC-007 | `7f6697e` | Send other bytes (`sc007-digest`) | handfest-pep, hf207_outbox_tests | `hf207_other_bytes_are_not_claimed` | `hf207_outbox_tests.rs:273` |
| SC-007 | `7f6697e` | Take a replay for authority (`sc007-fresh-check`) | handfest-pep, hf207_outbox_tests | `hf207_revocation_before_the_fresh_check_stops_the_handoff` | `hf207_outbox_tests.rs:191` |
| SC-008 | `bc25faf` | Add a statement that deletes identities (`sc008-added-delete`) | handfest-ledger, operation_tests | `hf207_no_product_source_rewrites_an_identity` | `operation_tests.rs:405` |
| SC-009 | `bc25faf` | Accept a row of another actor (`sc009-actor-match`) | handfest-ledger, operation_audit_tests | `hf207_audit_names_the_entry_of_each_altered_identity` | `operation_audit_tests.rs:204` |
| SC-009 | `bc25faf` | Leave the commitment out of the entry hash (`sc009-commitment-in-hash`) | handfest-ledger, operation_audit_tests | `hf207_audit_names_the_entry_of_each_altered_identity` | `operation_audit_tests.rs:204` |
| SC-009 | `bc25faf` | Leave the identity out of the entry hash (`sc009-digest-in-hash`) | handfest-ledger, operation_audit_tests | `hf207_audit_names_the_entry_of_each_altered_identity` | `operation_audit_tests.rs:204` |
| SC-009 | `bc25faf` | Accept a row without an entry (`sc009-row-without-entry`) | handfest-ledger, operation_audit_tests | `hf207_audit_names_the_entry_of_each_altered_identity` | `operation_audit_tests.rs:204` |
| SC-009 | `bc25faf` | Drop the unique constraint (`sc009-unique`) | handfest-ledger, operation_audit_tests | `hf207_second_record_of_one_identity_is_impossible` | `operation_audit_tests.rs:250` |
| SC-010 | `786552b` | Print a count of zero (`sc010-audit-always-counts`) | handfest-cli, upgrade_cli_tests | `hf207_upgrade_prints_the_coverage_and_audit_counts_identities` | `upgrade_cli_tests.rs:187` |
| SC-010 | `bc25faf` | Upgrade before the audit (`sc010-audit-before-change`) | handfest-ledger, upgrade_tests | `hf207_refused_upgrade_changes_nothing` | `upgrade_tests.rs:264` |
| SC-010 | `786552b` | Print no count (`sc010-audit-never-counts`) | handfest-cli, upgrade_cli_tests | `hf207_upgrade_prints_the_coverage_and_audit_counts_identities` | `upgrade_cli_tests.rs:193` |
| SC-010 | `bc25faf` | Upgrade without authentication (`sc010-authentication`) | handfest-ledger, upgrade_tests | `hf207_upgrade_refuses_a_revocation_that_does_not_authenticate` | `upgrade_tests.rs:193` |
| SC-010 | `786552b` | The same, by the command (`sc010-cli-authentication`) | handfest-cli, upgrade_cli_tests | `hf207_upgrade_refuses_a_forged_revocation` | `upgrade_cli_tests.rs:264` |
| SC-010 | `786552b` | Another code for an upgraded ledger (`sc010-code-already`) | handfest-cli, upgrade_cli_tests | `hf207_upgraded_ledger_is_not_changed_again` | `upgrade_cli_tests.rs:204` |
| SC-010 | `786552b` | Another code for a v1 ledger (`sc010-code-transition`) | handfest-cli, upgrade_cli_tests | `hf207_every_upgrade_failure_has_its_code` | `upgrade_cli_tests.rs:223` |
| SC-010 | `bc25faf` | Commit the table before the second audit (`sc010-single-transaction`) | handfest-ledger, lib upgrade:: | `hf207_failed_upgrade_leaves_the_old_layout` | `mod.rs:569` |
| SC-010 | `79f3115` | Another answer of the transition (`sc010-transition-answer`) | handfest-ledger, upgrade_tests | `hf207_upgrade_keeps_every_row_and_checkpoint_of_a_transitioned_ledger` | `upgrade_tests.rs:96` |
| SC-011 | `79f3115` | The identity changes the receipt (`sc011-identity-changes-receipt`) | handfest-ledger, operation_tests | `hf207_choice_is_that_of_a_selection` | `operation_tests.rs:679` |
| SC-011 | `79f3115` | Charge one call more (`sc011-plain-counter`) | handfest-cli, hf207_compat_tests | `hf207_values_without_an_identity_are_those_of_the_base` | `hf207_compat_tests.rs:158` |
| SC-011 | `79f3115` | Change the plain entry hash (`sc011-plain-hash`) | handfest-cli, hf207_compat_tests | `hf207_values_without_an_identity_are_those_of_the_base` | `hf207_compat_tests.rs:281` |
| SC-011 | `786552b` | The same, on both layouts (`sc011-upgraded-hash`) | handfest-cli, hf207_compat_tests | `hf207_values_on_an_upgraded_ledger_are_those_of_the_base` | `hf207_compat_tests.rs:294` |
| SC-012 | `79f3115` | Choose without the shared step (`sc012-choose-replaced`) | handfest-ledger, operation_tests | `hf207_mismatched_actor_binds_and_finds_nothing` | `operation_tests.rs:638` |
| SC-012 | `79f3115` | Record without the shared step (`sc012-record-step-replaced`) | handfest-ledger, operation_tests | `hf207_choice_is_that_of_a_selection` | `operation_tests.rs:589` |
| SC-012 | `79f3115` | Anchor no permit (`sc012-witness-anchoring`) | handfest-ledger, operation_tests | `hf207_witnessed_call_checkpoints_a_permit_only` | `operation_tests.rs:833` |
| SC-015 | `79f3115` | Check the actor before the verification (`sc015-before-actor-check`) | handfest-ledger, operation_audit_tests | `hf207_lost_identity_record_refuses_every_operation` | `operation_audit_tests.rs:385` |
| SC-015 | `79f3115` | Call without the verification (`sc015-verification-call`) | handfest-ledger, operation_audit_tests | `hf207_lost_identity_record_refuses_every_operation` | `operation_audit_tests.rs:363` |
| SC-015 | `79f3115` | Check without the verification (`sc015-verification-check`) | handfest-ledger, operation_audit_tests | `hf207_lost_identity_record_refuses_every_operation` | `operation_audit_tests.rs:395` |
| SC-017 | `79f3115` | Read without the verification (`sc017-read-verification`) | handfest-ledger, operation_audit_tests | `hf207_lost_identity_record_refuses_every_operation` | `operation_audit_tests.rs:364` |
| SC-018 | `bc25faf` | Call reads before the lookup (`sc018-call-before-lookup`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:320` |
| SC-018 | `bc25faf` | Call reads the clock before the transaction (`sc018-call-before-transaction`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:320` |
| SC-018 | `bc25faf` | Call reads before the verification (`sc018-call-before-verification`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:320` |
| SC-018 | `bc25faf` | Call reads twice (`sc018-call-second-reading`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `mod.rs:569` |
| SC-018 | `bc25faf` | Call makes the witnessed checks after the reading (`sc018-call-witness-after-reading`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:320` |
| SC-018 | `bc25faf` | Check reads before the lookup (`sc018-check-before-lookup`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:320` |
| SC-018 | `bc25faf` | Check reads before the transaction (`sc018-check-before-transaction`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:320` |
| SC-018 | `bc25faf` | Check reads before the verification (`sc018-check-before-verification`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `write_operation_tests.rs:320` |
| SC-018 | `bc25faf` | Check reads twice (`sc018-check-second-reading`) | handfest-ledger, lib write::operation | `identified_call_reads_its_clock_after_the_lookup` | `mod.rs:569` |
| SC-018 | `bc25faf` | Check makes the witnessed checks after the reading (`sc018-check-witness-after-reading`) | handfest-ledger, lib write::operation | `no_judgment_reads_no_clock` | `mod.rs:569` |
| SC-018 | `7f6697e` | The call entry point reads first (`sc018-entry-call`) | handfest-pep, operation_tests | `entry_points_leave_the_clock_to_the_ledger` | `operation_tests.rs:141` |
| SC-018 | `7f6697e` | The call entry point reads twice (`sc018-entry-call-twice`) | handfest-pep, operation_tests | `entry_points_leave_the_clock_to_the_ledger` | `operation_tests.rs:171` |
| SC-018 | `7f6697e` | The check entry point reads first (`sc018-entry-check`) | handfest-pep, operation_tests | `entry_points_leave_the_clock_to_the_ledger` | `operation_tests.rs:141` |
| SC-018 | `bc25faf` | Read on a replay (`sc018-reading-on-replay`) | handfest-ledger, lib write::operation | `no_judgment_reads_no_clock` | `write_operation_tests.rs:320` |

## Rechecks with other stories

HF-203 was read at `12d1066` and HF-212 at `ee1a8c8`. Neither was merged, no code of theirs is copied, and no ref of HF-206 or HF-911 existed. Every row is open. Check it on the tree that holds both changes, whichever merges first. The places to repeat are the guard rows of the criterion that a change touches, `scripts/check-hf207-documents.py` and `scripts/check-hf207-prior-program.py`.

| Story | Recheck |
| --- | --- |
| HF-203: record step | Its `append_and_charge` in `write.rs` and the split of `record_ruling` and `append_decision` here are one step: keep one function that takes the entry hash |
| HF-203: accessor and comments | It adds a `pub(crate)` `TrustBinding::tenant()` in `trust.rs`: keep one accessor, public, for the ledger. It already rewords `sqlite_trust.rs:1` and the comment at `write.rs:76`: keep its words and add the identified call to the latter's list of transactions |
| HF-203: gate and gate transactions | Its changes to `gate.rs`, `gate/evaluation.rs` and `trust.rs` apply to `judge_chain` in the identified call and the fresh check. `write_resource.rs` takes no identity; a server that uses it gets no replay. A later identity there must leave observation times out of the commitment. A shared step must not move the reading of FR-021 earlier or the witnessed checks of these calls later. Its witnessed check follows its clock reading: its owner decides whether that stays |
| HF-203: shared files | `anchored.rs`, `write.rs` and `sqlite_trust.rs`; ledger `lib.rs` length (767 lines before either change) and exports; pep `lib.rs`; its document script beside this one; `ARCHITECTURE.md`, `security-model.md`, `status.md`, `trust-policy.md`, `decision-receipts.md` |
| HF-212: decision path | `evaluate_in_transaction` there returns `(TrustRuling, DecisionReads)`. The identified call captures nothing, so a replay through HF-212 reports `no_record`. If it is wired later, a replayed operation captures nothing |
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
