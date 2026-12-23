# Authentication of stored revocations (HF-903)

## Starting point

Prepared revision: `cd47725c6d78e296b3d4e76215dc1e92ca63b872` on `delivery/126-hf-903`. It contains `a193aac4cb8b1d4d0c9b2a0747eec88780feac08` and differs from it only under `specs/126-hf-903`.

Before any edit, on that revision:

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, and with `--all-features` | passed |
| `cargo test --workspace --locked --no-fail-fast` | 1,135 passed, 0 failed, 0 ignored |
| `cargo test --workspace --all-features --locked --no-fail-fast` | 1,147 passed, 0 failed, 0 ignored |
| All-feature inventory (`-- --list`) | 1,145 entries |
| `duplicate_cutoffs` | 12 passed |
| `hf107_cli_cutoffs` | 7 passed |

No failure was already present. The pass counts include a few child-process summaries that some tests print, so they exceed the inventory slightly.

## Cost of authenticating every stored row

`cargo run --release --locked -p handfest-cli --example hf903_revocation_cost` was run on 2026-12-23 before any program was wired to the authenticator. Machine: AMD Ryzen Threadripper PRO 3995WX with 8 CPUs visible, Linux 7.0.0-38-generic, release profile, ledger file in the temporary directory. The figures say nothing about slower disks or processors.

A whole decision transaction over genuine Ed25519 rows, and the structural read of the same rows, median of five:

| Stored rows | Decision, ms | Structural read, ms |
| ---: | ---: | ---: |
| 0 | 10.68 | 0.07 |
| 10 | 12.32 | 0.30 |
| 100 | 20.71 | 1.29 |
| 1,000 | 93.59 | 11.12 |
| 10,000 | 863.75 | 133.76 |

Time for one verification with the default registry (mean of 500, each sample asserted to verify before it was timed), and the decision time derived from it. The last column is the row count at which one decision would hold the exclusive lock for longer than the 5 s lock wait:

| Scheme | One verification, ms | 10 rows, ms | 100 rows, ms | 1,000 rows, ms | 10,000 rows, ms | Rows at 5 s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Ed25519 | 0.0655 | 11.5 | 18.6 | 89.5 | 799.2 | 63,273 |
| PIV | 0.0619 | 11.4 | 18.2 | 86.0 | 763.6 | 66,263 |
| OpenPGP | 0.0633 | 11.4 | 18.3 | 87.3 | 777.1 | 65,097 |
| FIDO2 Ed25519 | 0.0830 | 11.6 | 20.3 | 107.0 | 974.4 | 51,772 |
| SSH-SK Ed25519 | 0.0905 | 11.7 | 21.1 | 114.6 | 1,049.5 | 48,029 |
| WebAuthn P-256 | 0.2233 | 13.0 | 34.3 | 247.3 | 2,377.2 | 21,083 |
| SSH-SK P-256 | 0.2331 | 13.1 | 35.3 | 257.1 | 2,475.3 | 20,244 |

The derived columns are calculated, not measured. 100 rows stay far below 1 s for every scheme, so the condition for a report to the operator before shipping was not met. No cache was added and no row is skipped.

The `paper2_bench` example, whose revocation case now attaches the real authenticator, ran to completion once in a release build after the wiring (1m09s, exit 0). No recorded result was updated.

## What was decided

* **One contract.** `RevocationAuthenticator` in `handfest-core` turns stored envelope fields and signature text into a verified value or a typed reason. `AnchorRevocationAuthenticator` in `handfest-anchors` adapts one selected verifier to it and never falls back to the default registry. The CLI, the engine and all three hosts use this adapter.
* **One loader.** `SqliteLedger` authenticates every stored row, in sequence order, inside the transaction that uses the result: the decision, the early denial, `load_revocations`, a replay of an [identified call](operations.md), a check for fresh authority and the ledger upgrade. It admits a result only if it is the row's own statement and proof, and if any attached evidence binds the row's exact envelope.
* **A refusing default.** A `SqliteLedger` without an authenticator refuses once it holds a stored revocation. `with_revocation_authenticator` attaches one.
* **Structural operations stay available and structural:** `list_stored_revocations`, `verify_integrity`, `audit_snapshot`, `audit_full_snapshot`, `track_record`, `list_receipts`, `verified_chain_hashes` and `find_operation`. Their result asserts encoding, hashes and sequence, not that any signature is genuine.
* **No trait signature changed.** The schema, the receipt format and the manifests are also unchanged.

| Alternative | Why it was not chosen |
| --- | --- |
| Verify in each caller before the transaction | The rows could change between the check and the decision |
| A verifier argument on each ledger method | It changes every trait signature and lets one call site forget it |
| Default to the shipped registry | The ledger crate would depend on the anchors crate, and a caller with its own verifier would not notice the default |
| Drop a bad row, or skip one that seems unrelated | It would hide a damaged history. The refusal names the record instead |
| Remember which rows were already verified | A changed row could keep an old result, and the measured cost does not call for it |

Every implementation of the two ledger traits in this repository was read. `AnchoredLedger` delegates to the ledger it wraps, and in shipped programs that is a `SqliteLedger`. In the tests, `CommitFailingLedger`, `ReadOnlySnapshotWrapper` and the `RecordingLedger` of `round11_tests.rs` wrap a `SqliteLedger`. The `RecordingLedger` of `denial_receipt_tests.rs`, `InMemoryLedger`, `FailingDenialLedger` and the `FailingLedger` of `proxy_e2e_tests.rs` in `handfest-http` hold no stored revocation. The compiler does not enforce the duty on a new backend. The `ReceiptLedger` documentation states it.

## Proof

Commands: `cargo test --locked --all-features -p <crate> --test <file>`, and `cargo test --locked -p handfest-ledger --lib sqlite` for the unit tests. File names stand for these:

| Short name | File |
| --- | --- |
| core | `handfest-core/tests/hf903_revocation_auth_tests.rs` |
| anchors | `handfest-anchors/tests/hf903_authenticator_tests.rs` |
| ledger | `handfest-ledger/tests/hf903_authentication_tests.rs` |
| sqlite | `handfest-ledger/src/sqlite_tests.rs` |
| engine | `handfest-pep/tests/hf903_engine_tests.rs` |
| cli | `handfest-cli/tests/hf903_revocation_cli_tests.rs` |
| classifier | `handfest-cli/src/hf903_classifier_tests.rs` |
| mcp, http, exec | `handfest-<name>/tests/hf903_<name>_tests.rs` |
| mcp proxy | `handfest-mcp/tests/revocation_mcp_tests.rs`, module `supplied_verifier` |

### Acceptance criteria

The brief has five numbered criteria. The subject rows named here follow in the second table.

| Criterion of the brief | Proof or stated limitation |
| --- | --- |
| 1. One verifier contract for explicit and stored revocations, and structural audit kept distinct from an authenticated result | The rows on explicit inputs, persisted inputs, custom verifiers and structural checks. The named review lines are under [Review observations](#review-observations) |
| 2. The exact stored snapshot authenticated for decisions, early denials and discovery, with atomic quotas and decisions | The rows on persisted inputs and transaction consistency. Precedence and binding: the `duplicate_cutoffs` and `hf107_cli_cutoffs` selections under [Final gates](#final-gates) |
| 3. Positive and negative fixtures, typed errors, no permission, charge, tool exposure or upstream effect after a failed check, and the CLI flag and output faults | The rows on persisted inputs and custom verifiers, including the missing verifier and verifier selection. The classifier test. [Revoke flag rules](#revoke-flag-rules). Invalid signed targets and output faults: lines A15 and A27 under [Review observations](#review-observations) |
| 4. The same stored evidence authenticated again after reopening | cli `genuine_stored_revocation_denies_check_again_after_reopening_and_charges_nothing`. Limitations: a caller inside the process is trusted to attach its verifier. An old ledger is read as it is, and a row that does not authenticate stops every decision until an operator acts. Authentication does not show that a row is missing from the end of the history; only a [checkpoint](cli.md) kept elsewhere can. See the [security model](../security-model.md) |
| 5. Snapshot ordering proven on observed lock contention, with bounded waits, reported worker failures and a control that reads before the lock | The row on transaction consistency, [the concurrent test under load](#the-concurrent-test-under-load) and the early-read control under [Controls](#controls) |

| Subject | Proof |
| --- | --- |
| Explicit inputs | cli `default_registry_refuses_the_same_fault_in_a_file_and_in_a_stored_row`; engine `supplied_verifier_alone_decides_file_and_stored_revocations`; the startup file cases of `structural_failure_and_invalid_startup_target_keep_their_own_refusals` in mcp, http and exec |
| Persisted inputs | cli `genuine_stored_revocation_denies_check_again_after_reopening_and_charges_nothing`, `genuine_unrelated_rows_permit_and_charge_check`, `check_refuses_each_bad_row_by_name_without_receipt_or_charge`; the genuine and `each_bad_row_*` tests of mcp, http and exec |
| Custom verifiers | anchors `a_supplied_verifier_decides_although_the_default_registry_accepts`; engine `supplied_verifier_alone_decides_file_and_stored_revocations`, `unattached_ledger_with_a_stored_row_has_no_authenticator`; mcp proxy, both tests |
| Transaction consistency | sqlite `record_denial_with_revocations_is_atomic_against_concurrent_revocation_commit`, `decision_uses_exactly_the_revocation_committed_while_it_waited`, `load_revocations_returns_exactly_the_revocation_committed_while_it_waited`; ledger `each_kind_authenticates_exactly_the_stored_rows_in_sequence` |
| Structural checks distinct from authenticated results | cli `structural_reads_accept_the_ledger_that_check_verify_and_audit_name_as_bad`; ledger `a_refusing_authenticator_stops_a_ledger_that_structural_audit_accepts` |

### Review observations

| Review line | Result | Proof |
| --- | --- | --- |
| A7, C4: stored signatures are not checked at enforcement | Closed | The persisted-input rows above |
| A11: checked rows and used rows can differ | Closed | The transaction rows above |
| A15: an invalid signed target | Closed | engine `authentication_invalid_target_and_structural_failures_keep_their_own_types`; the startup case in mcp, http and exec |
| A19: typed discovery errors | Closed | mcp `each_bad_row_ends_the_program_at_every_enforcing_request` covers `tools/list` |
| A27: ordinary output failure | Closed | cli `revoke_refuses_an_altered_mandate_and_an_unwritable_output_before_recording` |
| A31: verifier selection | Closed | The custom-verifier row above. HF-902 closed the encoding part. |
| A35: flag and target controls | Closed | cli `revoke_refuses_each_flag_fault_before_recording`; the invalid-target proof of A15 |
| C9, and the elapsed-time reviews `d5df2cad` and `0e954a01` | Closed | The timed wait is gone. The concurrent test now waits for observed lock contention, and every wait ends after at most 5 s. |
| Init line of review `04c55403` | Closed | cli `init_accepts_an_existing_ledger_with_a_genuine_stored_revocation`, `verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged` |
| Transport snapshot group (`4a01C2`, `2cadA12`, `2cadC2`, `2cadC3`, `7a14A18`, `7a14C7`, `5e66C5`, `9386A12`) | Closed | The three concurrent tests. The authenticator is given exactly the row that was committed while the worker waited. |

### Revoke flag rules

| Rule | Test |
| --- | --- |
| `--witness` needs `--ledger` | `default_witness_none_creates_no_sidecar_and_verify_witness_fails_closed_when_missing` in `witness_cli_tests.rs` |
| `--witness ots` needs the feature | `ots_witness_flags_fail_closed_when_feature_not_compiled` |
| `--out` must not be the ledger or a sidecar | `cli_revoke_refuses_absent_ledger_and_sidecar_out_paths_before_any_write` in `revocation_cli_tests.rs`, and the alias tests of `witness_cli_tests.rs` |
| `--by-kind` spelling | `hf902_by_kind_refuses_noncanonical_actor_kinds` |
| One target, one signer, dependent signer flags, `--effective`, the validity window, malformed targets | No earlier test was found. Added: cli `revoke_refuses_each_flag_fault_before_recording` |

### Proof that was already on the base

The `duplicate_cutoffs` modules (ledger, CLI and MCP) and `hf107_cli_cutoffs_*` already proved the HF-102 rule for both source orders and the HF-107 flags and binding. They are kept with their assertions. Where a test ledger now needs an authenticator, only its construction changed.

### The new tests on the prepared revision

The four program test files were copied to a disposable copy of `cd47725c` and run with all features and their own target directory. The refusals failed because the old programs decided on the bad row. Everything else passed.

| File | Failed there | Outcome of the first bad row | Passed there |
| --- | --- | --- | --- |
| cli | `check_refuses_each_bad_row_by_name_without_receipt_or_charge` | Permitted, before the cutoff of the forged row | The three genuine-revocation tests, the init test, both `revoke` tests, `verify_audit_and_init_refuse_*` and `witnessed_check_permits_*` |
| cli | `default_registry_refuses_the_same_fault_in_a_file_and_in_a_stored_row`, `structural_reads_accept_*`, `witnessed_check_refuses_*` | Denied by the forged row | |
| mcp | `each_bad_row_ends_the_program_at_every_enforcing_request`, `restart_over_a_bad_ledger_*` | Denied by the forged row | 3 tests |
| http | `each_bad_row_answers_500_and_ends_the_program_before_any_effect`, `restart_over_a_bad_ledger_*` | Denied by the forged row | 3 tests |
| exec | `each_bad_row_ends_mapped_and_unmapped_commands_before_any_effect` | Denied by the forged row | 3 tests |

Limitation: each of these tests stops at its first wrong outcome. For discovery and for the other three kinds of bad row, the failure on the old revision was not observed separately.

### Controls

Each control changed one thing in a disposable copy with its own target directory. The run covered every HF-903 test and `revocation_mcp_tests.rs`: 61 tests, with temporary files in memory. All 61 passed before the change and again after it was undone. Every control compiled.

| Change | Tests that failed | The named test |
| --- | ---: | --- |
| Authentication skipped in the loader | 19 | cli `check_refuses_each_bad_row_by_name_without_receipt_or_charge` |
| A failing row dropped, loading continued | 22 | ledger `the_first_bad_row_is_named_and_recording_a_genuine_one_does_not_unblock` |
| Statement and proof comparison removed | 1 | ledger `a_result_that_differs_from_the_row_in_any_field_is_a_mismatch` |
| Authenticated rows not returned to the decision | 20 | ledger `genuine_rows_rule_and_charge_alike_before_and_after_reopening_with_and_without_a_witness` |
| Attached-evidence binding check removed | 1 | engine `value_of_another_envelope_with_the_same_statement_and_proof_is_a_mismatch` |
| `check` without the authenticator | 7 | cli `genuine_unrelated_rows_permit_and_charge_check` |
| MCP without it | 4 | mcp `genuine_unrelated_rows_let_calls_through_and_charge_them` |
| HTTP without it | 4 | http `genuine_unrelated_rows_let_requests_through_and_charge_them` |
| exec without it | 3 | exec `genuine_unrelated_rows_let_commands_run_and_charge_them` |
| Stored-signature call removed from `init` | 1 | cli `verify_audit_and_init_refuse_each_bad_row_and_leave_the_ledger_unchanged` |
| Classifier arm moved to storage: ledger open, witness audit, audit open (three runs) | 1 each | classifier `hf903_classifier_codes_treat_failed_authentication_as_an_integrity_failure` |
| Early denial reads the revocations before it takes the lock | 1 | sqlite `record_denial_with_revocations_is_atomic_against_concurrent_revocation_commit` |
| `init` refuses any stored row | 2 | cli `init_accepts_an_existing_ledger_with_a_genuine_stored_revocation` |
| `revoke` records before it writes `--out` | 1 | cli `revoke_refuses_an_altered_mandate_and_an_unwritable_output_before_recording` |
| `revoke` trusts an unverified mandate | 1 | the same test |
| `revoke` accepts an inverted window | 1 | cli `revoke_refuses_each_flag_fault_before_recording` |
| Adapter uses the default registry, not the supplied verifier | 4 | engine `supplied_verifier_alone_decides_file_and_stored_revocations` |
| Adapter changes a field | 21 | anchors `genuine_envelopes_give_the_result_and_evidence_of_direct_registry_verification` |
| Snapshot keeps the first copy whatever its cutoff | 5 | engine `combined_snapshot_takes_the_earlier_cutoff_and_every_engine_entry_point_agrees` |
| Row hash not compared | 4 | the structural case in engine, mcp, http and exec |
| Structural fault ignored | 5 | ledger `a_structural_fault_in_a_later_row_is_reported_before_any_authentication` |
| Empty ledger refused | 12 | ledger `a_ledger_without_rows_never_asks_the_authenticator` |
| Absent authenticator gives another reason; its text changed; error source dropped (three runs) | 4, 2, 8 | core, one test each |

Where the table shows more than one failure, the others exercise the same path. One further change, which reversed the order in which file and stored copies are merged, failed no test: with equal cutoffs the ruling is the same, and the retained copy is asserted on the snapshot itself.

### The concurrent test under load

The unit tests selected by `sqlite` ran 50 times in each of four shells at once, 200 runs of 37 tests, with temporary files in memory. All passed. In the read-before-lock control the failure was the missing revocation: the denial gave the fallback reason instead.

### An unrelated failure seen once

While another build was running, `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors` in `hardening_and_denial_tests.rs` failed once at `concurrent open_read_only must not return false Integrity error`. It passed in six runs of that file alone and in every later full run. The full error text was not captured. It concerns opening a ledger beside a writer, which HF-910 owns. The test was not changed.

### Final gates

Run on the finished change, with temporary files in memory. They say nothing about slow disks.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, and with `--all-features` | passed |
| `cargo test --workspace --locked --no-fail-fast` | 1,188 passed, 0 failed, 0 ignored |
| `cargo test --workspace --all-features --locked --no-fail-fast` | 1,202 passed, 0 failed, 0 ignored |
| All-feature inventory | 1,200 entries. None of the 1,145 starting entries is missing. |
| `duplicate_cutoffs` | 12 passed |
| `hf107_cli_cutoffs` | 7 passed |

Changed production files stay within 800 lines and test files within 2,000. No manifest, lockfile or schema file changed.

Line coverage from `cargo llvm-cov --workspace --all-features --locked` (0.9.1): `revocation_auth.rs` 18 of 18, `revocation_authenticator.rs` 35 of 35, `sqlite_rows.rs` 51 of 51, `revocations.rs` 360 of 364, `sqlite.rs` 549 of 557, CLI `revoke.rs` 388 of 439. In the loader, one branch was not reached: an authenticated record that the snapshot then refuses to insert. The structural read already applies the same check first.

## Integration with main `0501436`

HF-108 (operator trust policy) and HF-902 (one field encoding) have merged. This branch contains both since the merge of `05014363f89208a31531108101d0687e7321a652`.

* **HF-108.** Decisions with and without a trust policy share one transaction, `evaluate_in_transaction` in `sqlite_eval.rs`. It uses the authenticating loader, so a bad row refuses before the policy rules and before any receipt, charge or checkpoint. The trust traits of `SqliteLedger` require an authenticator type. `anchored_trust.rs`, the engine and the MCP proxy reach the ledger through that transaction and needed no change. `check`, `handfest-mcp`, `handfest-http` and `handfest-exec` settle the trust choice first, then open the ledger and attach the default registry in both modes.
* **HF-902.** It changed tests and documents only. The field encoding keeps its single home in `handfest-core/src/envelope.rs`, and the loader passes the row's fields through it.

The `hf903_*` program tests now run the genuine, unrelated and bad-row cases with `--unpinned` and with `--trust-policy`, the witnessed `check` included. The ledger tests run a decision under a policy as a further kind, plain and witnessed, and the engine test repeats its refusals with a policy installed. Ledger `a_bad_row_stops_a_policy_refusal_before_its_receipt_and_a_genuine_one_does_not` covers a policy that would refuse anyway. HF-108's own tests keep their assertions. Where they decide on stored revocations, their ledgers now have an authenticator.

Control: with the structural loader put back into the shared transaction, 27 of the 115 tests in the `hf903_*` and `trust_*` files failed, among them every bad-row test with and without a policy. All 115 passed before the change and after it was undone.

The sections above describe the delivery revision before this merge. The cost figures were not measured again: the policy adds no signature check of a stored row.

## Integration with HF-110

HF-110 moves the ledger to version 2 records. Its branch contains this story since the merge of main `89f36625ed24ba2af21a22095a77c3919b4ee652`. The sections above name files and line numbers as they were before that merge. `sqlite_eval.rs` and `sqlite_rows.rs` no longer exist: the shared decision transaction is `evaluate_in_transaction` in `write.rs`.

| Operation | Stored revocations | Where |
| --- | --- | --- |
| Decision, with or without a trust policy, plain or witnessed | Authenticated inside the write transaction, before the policy rules and before any receipt, charge or checkpoint | `write.rs` `evaluate_in_transaction` |
| Early denial with a chain | Authenticated likewise | `write.rs` `record_denial_with_revocations_atomic` |
| `load_revocations`, on a version 1 or version 2 ledger | Authenticated inside its read transaction, which on a read-only handle the read gate of HF-910 admits | `sqlite_read.rs` |
| `SqliteLedger::transition` and `handfest transition-ledger` | Every row authenticated inside the one upgrade transaction, after the version 1 audit and before anything is rebuilt. The first that fails refuses with its id and sequence number, and no row or log byte changes. Only the journal mode of a ledger in write-ahead-log mode may have been set back | `transition.rs` |
| Identified call, its replay and the check for fresh authority, plain or witnessed | Authenticated inside the write transaction, before the ledger is verified and the identity is looked up | `write_operation.rs` |
| `SqliteLedger::upgrade` and `handfest upgrade-ledger` | Every row authenticated after the audit, once before anything is written and again inside the one upgrade transaction, before the table is added. The first that fails refuses, and no row changes | `upgrade.rs` |
| `find_operation` | Structure only. It gives no authority | `operation_read.rs` |
| `repair_checkpoint` and `handfest repair-checkpoint` | Structure only. It completes a checkpoint and says nothing about signatures | `repair.rs` |
| Library audits, `list_stored_revocations` and witness verification | Structure only | `reconcile.rs`, `witness_audit.rs` |
| `handfest audit`, `verify --ledger` and `init` | Structure in the ledger's transaction, then every signature with the default registry | CLI `revoke.rs` |
| `record_denial`, for a request without a chain | Not read | `write.rs` |

* **The upgrade licenses nothing.** Accepting a row once leaves no mark. Each later decision authenticates it again with the verifier of its own ledger.
* **A version 1 ledger is refused for its format first.** A writer never reaches authentication there.
* **The upgrade's check is this contract.** Its earlier caller-supplied function and the error `TransitionRefusal::RevocationRejected` are gone; the error is `LedgerError::RevocationAuthentication`. A library caller without a verifier can upgrade only a ledger that holds no revocation.
* **No format changed.** A version 2 receipt commits to the statement and proof of a revocation that matched, not to the evidence that authentication attaches in memory.
* **No route repairs a version 1 ledger with a row that does not authenticate.** It stays readable, and nothing can be decided from it or recorded in it. The refusal of the upgrade and the [command reference](cli.md#a-v1-ledger-with-a-revocation-that-does-not-authenticate) say what an operator can do: keep it as evidence and restore a copy that verifies, or start a new ledger.

| Subject | Proof |
| --- | --- |
| Refused and genuine rows on new and upgraded ledgers, for a decision without a policy, under one that admits and one that refuses, an early denial and the read, each plain and witnessed, and without an authenticator | `handfest-ledger/tests/hf110_authentication_tests.rs` `v2_writes_refuse_a_bad_row_on_new_and_upgraded_ledgers` |
| Format refusal before authentication, and version 1 reads | the same file, `a_v1_ledger_is_refused_for_its_format_before_any_row_is_authenticated` |
| The upgrade | the same file, `the_upgrade_authenticates_every_row_and_refuses_without_a_change`; CLI `every_transition_failure_has_its_code`, `check_authenticates_the_stored_revocations_of_an_upgraded_ledger` with real signatures |
| Repair and audit stay structural | `repair_and_audit_check_structure_and_unblock_no_bad_row` |
| Receipt bytes with and without attached evidence | `handfest-pep/tests/hf903_engine_tests.rs` `attached_evidence_changes_no_byte_of_a_version_2_receipt` |

Controls: one edit at a time in a copy with its own target directory, against every test of the ledger, engine, command-line and proxy crates with all features. The unedited copy passed. Each row counts distinct names of failed tests.

| Edit | Failed | One of them |
| --- | ---: | --- |
| The decision reads structure only | 30 | `v2_writes_refuse_a_bad_row_on_new_and_upgraded_ledgers` |
| The same, only under a trust policy | 15 | `each_bad_row_is_refused_alike_under_a_trust_policy` |
| The early denial reads structure only | 22 | `v2_writes_refuse_a_bad_row_on_new_and_upgraded_ledgers` |
| `load_revocations` reads structure only | 22 | `a_v1_ledger_is_refused_for_its_format_before_any_row_is_authenticated` |
| A row that fails is accepted all the same | 32 | `the_first_bad_row_is_named_and_recording_a_genuine_one_does_not_unblock` |
| The decision transaction ignores the trust policy | 26 | `hf108_refusal_uncharged_atomic` |
| The upgrade authenticates nothing | 4 | `the_upgrade_authenticates_every_row_and_refuses_without_a_change` |
| Opening accepts a version 1 ledger | 12 | `every_writer_refuses_a_v1_ledger_with_a_command_that_runs` |
| A write transaction does not check the format | 2 | `a_v1_ledger_is_refused_for_its_format_before_any_row_is_authenticated` |

The cost figures above were taken on version 1 records and not measured again. The upgrade verifies every stored signature while it holds the exclusive lock.

## Other stories

HF-910 was read with `git show` and `git grep` at its operator ref. No code was copied or merged, and it was not on main `0501436`. The branch of HF-110 now contains it, with this row [applied](../../specs/072-hf-110/plan.md#recheck-of-hf-910). HF-110 is combined with this story [below](#integration-with-hf-110).

| Story and revision read | Places where authentication must be repeated |
| --- | --- |
| HF-910, `56b2c9db` | `sqlite_read.rs` `load_revocations` (93); `sqlite.rs` decision (246) and early denial (423). Its own busy handler `wait_for_lock` must be reconciled with the test's handler. Its read wait does not count verification time, so measure it again. |

Recheck after a merge:

* **HF-201:** done. It adds no decision or discovery path. The [delivery record](domain-profile-delivery.md#rechecks-after-hf-108-hf-902-and-hf-903) has the order of refusals on each path.
* **HF-904:** overlap with installed guidance and plugin text.
* **HF-907 and HF-911:** `docs/security-model.md`, `docs/status.md` and the approver crate. This story changed no approver file. Their fixes must stay intact.

## Product brief rows that this story makes stale

`docs/product-brief.md` was not edited. These lines need the next refresh: 71 (the open limit on stored signatures), 108 (the limit on the HF-102 row), 123 (stories that need the HF-903 correction), 206 (`HF-903 waits for it`, stale before this story), 207 (HF-903 delivery state), 229 (integrations not delivered), and the source line references on 43, 320 and 326 and in the capability rows for the ledger, the hosts and the CLI.
