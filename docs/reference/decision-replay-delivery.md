# HF-212 delivery record

What was checked for [decision records and offline replay](decision-replay.md), and what other stories must check again. Base `30965c255`. Everything ran on synthetic data, offline, on one Linux host.

## Gates

The gates ran at `c803e2c`, which holds the corrections after the second review. The story was then merged with HF-203, HF-205, HF-904 and HF-907 and corrected after its third review, in `check.rs`, `revoke.rs`, the `hf212` tests and documents. On that tree the same commands passed again with 2299 tests by default and 2325 with all features, 48 hook tests and the packaging suite. The table and the coverage below hold the earlier run.

| Command | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed |
| The same with `--all-features` | Passed |
| `cargo clippy -p handfest-core --all-targets --no-default-features --locked -- -D warnings` | Passed |
| `cargo test --workspace --locked --no-fail-fast` | 1975 passed, 0 failed, 0 ignored |
| `cargo test --workspace --all-features --locked --no-fail-fast` | 2000 passed, 0 failed, 0 ignored |
| `cargo check -p handfest-core --no-default-features --locked`, and for `thumbv7em-none-eabihf` | Passed |
| `cargo test -p handfest-core --no-default-features --locked` | Passed |
| `bash plugins/tests/test-hooks.sh` | 40 passed |
| `python3 -I scripts/check-hf202-documents.py` | 76 statements and 14 quiet files |
| `python3 -I scripts/check-hf212-documents.py --self-test` | Passed: each removed statement, list entry and moved link end was noticed |
| Changed paths against the base | At `c803e2c`, only the paths of the change manifest and its own specification. No Cargo file, ledger schema, core file or existing test or fixture. The merge also changed the setup of one HF-205 test in `check_candidates.rs`, whose assertion is the same |
| Limits of 100 lines for a function, 800 for a source file and 2000 for a test file | Kept |
| A search of the added lines for descriptions of open prompt defects | None |

**An earlier failure outside this story.** In one earlier run on the loaded host (load average above 30), two older ledger tests failed: `audit_snapshot_stays_consistent_under_concurrent_writes` and `concurrent_connections_enforce_delete_journal_and_atomic_quota_without_race`, in `crates/handfest-ledger/tests/ledger_tests.rs`. **Their output was not kept, so it cannot be given here.** Alone they passed, here and three times at the base. At `1a89e05` both full runs above passed, and 192 more runs of the two tests, 16 at a time under a load average of 40, did not fail either. At `c803e2c` both full runs passed again, under a load average between 37 and 75. They appear to depend on load, which is not proven. The owner is HF-910: the [HF-110 evidence](../research/hf-110-evidence.md) records an earlier failure of the first one with `Storage("database is locked")` under that owner, and the [HF-910 plan](../../specs/133-hf-910/plan.md) measures the second. Neither test was changed. `scripts/check-review-packet.py` was started and did not finish within its time limit here, so its result is not known. No file that the packet lists was edited.


## Coverage of changed lines

`cargo llvm-cov --branch --all-features` over the six changed crates, with only the `hf212` tests, reached **2228 of 2303 added or changed lines (96.7 %) and 158 of 162 branches (97.5 %)** at `c803e2c`. A second run with all tests of these crates did not finish within its time limit, so what the older tests reach is not counted.

| Not reached | Reason |
| --- | --- |
| `handfest-http`: start, serving and denial report in `main.rs`, and going on after a failed record in `proxy.rs` | The tests stop a serving process, which then writes no coverage. Trials T037-report and T037-large show that tests observe the last two |
| `check.rs`: the early returns for a refusal by a policy map and for `--require-existing-ledger` | No `hf212` test takes them. They end `check` before it decides, with capture or without |
| `check.rs`: a policy that does not bind when the capture is made, and `witness.rs`: every other error of a captured decision | Both are on the capture path and **cannot be reached today**. The same policy bytes were bound just before, and a captured decision returns only a ledger error or a failed record. The match names every variant, and each arm refuses |
| `witness.rs`: the text of a failed record in a shared message helper | `check` prints that failure itself, and `revoke` captures nothing |
| `handfest-mcp` `proxy.rs`: ledger errors | No `hf212` test takes them. Trial Q-mcp-ledger shows that older tests observe the arm |
| The `main.rs` of `handfest-mcp` and `handfest-http`, and `trust.rs`: paths without capture, and errors passed on | No `hf212` test takes them |
| `Display`, `source` and debug text of new types | No `hf212` test reads this text |
| `record/store.rs`: the text for the unsupported platform | It needs another system |


## Rechecks with other stories

The story was written without HF-203, HF-205, HF-904 and HF-907. It was then merged with all four, and these rows were checked on that tree:

- **HF-205.** `handfest check` refuses `--capture` with `--candidate` before it opens a ledger, and `hf212_check_refuses_capture_of_a_choice_among_candidates` shows it. `authorize_candidates` has no capture.
- **HF-203.** Its returned type is `GateRecord`, so `DecisionRecord` names the stored record alone. Decisions of the resource gate are not captured. Replay reports them without a record, or as `pre_gate_denial` where the gate refused before it judged the grants. **This part of the row stays open.** Version 1 of the record cannot hold the trust policy and the caller's tenant beside profiled inputs, and replay does not call the functions of the gate. It needs a new record version. No story has it yet, and the guide states the limit.
- **HF-904.** Both commands are named in each list. The two owner-only writers stay apart: the one of HF-904 replaces a file, and a record must never be replaced.
- **HF-907.** Both sets of statements are kept.
- **All.** Every decision is stored by one function, and a single chain returns what it read to the capture.

The third review found no wrong ruling. Its findings were corrected on the combined tree: the tests below, one loop for the admission of revocation files in `revoke.rs`, the library table of the contract, and one sentence of the guide. Each guard was broken alone on a disposable copy, and the named test failed:

| Guard | Test |
| --- | --- |
| Debug form of `ProfiledDecisionSources` | `hf212_items_without_an_observation_are_recorded_as_they_were_supplied` and two more |
| A duplicate item is supplied and judged | `hf212_a_decision_on_a_duplicate_is_reproduced` |
| A version 1 denial charges nothing | `hf212_a_version_1_denial_is_not_taken_for_a_charge` |
| The reading writer keeps its checkpoint | `hf212_a_reading_writer_keeps_its_checkpoints_in_memory` |
| Text of `RecordWriteError`, source of `AcceptedTrustError` | `hf212_write_and_trust_errors_name_their_cause` |
| Source of `CaptureFailure` | `hf212_a_failed_write_withholds_a_permit_and_only_reports_a_denial` |
| Text of `ReplayReadError` | `hf212_content_that_fails_is_told_from_a_ledger_that_was_not_read` |

The rows as they were written:

| Story | What to check |
| --- | --- |
| HF-203 | Ledger `write.rs::evaluate_in_transaction` and what it returns, its caller `sqlite_trust.rs`, the loader in `revocations.rs`, the module lines of `sqlite.rs`, `anchored.rs` and `lib.rs`. In `handfest-pep`, the `engine.rs` hook, `error.rs` and `lib.rs`. In the core, `gate.rs` and `gate/evaluation.rs`. The security model, status page, `cli.md`, `decision-receipts.md`, `ARCHITECTURE.md`, `specs/architecture.md` and the range of its `write.rs` link. Its profiled write path must return its reads with its ruling and write a profiled record, without the self-check if it holds the blinding bytes itself. Codes 31 to 47 must then replay |
| HF-205 | The same files, both architecture pages and the range of the `write.rs` link included. Version 1 of the record holds one chain. Capture must refuse a decision with more than one candidate until a new record version holds every candidate and its usage |
| HF-904 | `Commands` in the CLI's `main.rs`, and the opening exit rules and command table of `cli.md`. Each merged command list of `ARCHITECTURE.md`, `packaging/README.md` and `plugins/README.md` must name both `preview-revocation` and `replay`. Decide whether record writing shares its owner-only writer without weakening either. No installed guidance may claim capture that it does not set up |
| HF-907 | No code overlaps. Keep both sets of statements in the security model, status page, `cli.md` and `ARCHITECTURE.md` |
| HF-911 | No code overlaps. Keep its statements in the same four documents |
| HF-103 | It owns the load-sensitive `hf903_http_tests`. The new HTTP tests wait only for answers and for the end of the process |
| HF-206 | Done on the tree that holds both. See the [delivery record of HF-206](windowed-limits-delivery.md#rechecks-for-other-stories) |
| HF-207 | It changes what a decision reads, so it needs a new record version and a recheck of the running totals |

## Known differences and limits

- The plan and T031 name `crates/handfest-exec/src/executor.rs`. It did not have to change: only `main.rs` of that crate did.
- The types of a decision record and its bounds are public in `handfest-pep`, although no shipped program outside that crate uses them. A host that keeps its own records needs them, and the contract's library table lists them.
- The sync tests of the record store run on Linux only, because they rely on files that Linux refuses to sync.

## Source break

`PepError` and `ProxyError` gain the variant `Capture`. A caller that matches either one without a wildcard must add an arm. No signature, receipt, ledger schema or answer changes where capture is off.

## Stale documents, left unchanged

`docs/product-brief.md` and `docs/reference/p256-review-packet.md` are refreshed once before the release rehearsal. In the product brief these became stale:

- The HF-109 roadmap row, where it limits receipts to what replay did not yet do, and the HF-212 roadmap row, which says "Proposed".
- The sentence that lists what HF-212 needs, and the evidence decision row that leaves replay to it.
- The gaps of the `handfest-core` and `handfest-cli` rows that name inputs or offline replay.
- The row "Repeating a decision offline".
- The HF-410 sentence that waits for the replay work of HF-212.
- Line links into moved source: `handfest-pep/src/engine.rs`, `handfest-mcp/src/proxy.rs`, `handfest-http/src/proxy.rs`, `handfest-cli/src/main.rs`, `handfest-cli/src/witness.rs` and `handfest-ledger/src/write.rs`.

In the review packet nothing became stale: it names no file that this change edits.

## Guard trials

Each trial made one compiling change to a disposable copy of the named revision, with its own target directory, and ran `cargo test -p <crate> --offline --locked --no-fail-fast <filter>`. Each of these 166 trials made the named test fail. The last column is the first failed assertion, shortened.

These first attempts proved nothing and were replaced by a stronger trial with the suffix `-2`: T005-count-chain (too weak, survived), T005-count-revocations (too weak, survived), T005-count-items (too weak, survived), T012-anchor (too weak, survived), T017-redacted (too weak, survived), T034-supplied (did not compile).

The document check proves its own guards with `--self-test`: it removes each statement, takes `replay` from each list and moves each end of the source link by one line.

| Criterion | Trials |
| --- | --- |
| SC-001, SC-002 | T012, T021, T024, T034 to T037 |
| SC-003 | T005, T018 |
| SC-004 | T007, T008, T024, T034 to T037, Q-link-error, the three Q-sync trials, Q-stderr |
| SC-005 | T039 |
| SC-006 | T017, T040 |
| SC-007 | T025 |
| SC-008 | T014, T028, T029, T041, Q-lookup-command, Q-not-read, Q-false-name, Q-listed-name |
| SC-009 | T042 |
| SC-010 | T017-redacted-2, T043 |
| SC-011 | T004, T023, T038 |
| SC-012 | The self-test of `scripts/check-hf212-documents.py` |
| SC-013 | The gates above, and the trials that start with `R-`, which bind what the first review found untested, and with `Q-`, which do so for the second |

| Trial | Revision | Change | Crate and filter | Failing test | Assertion |
| --- | --- | --- | --- | --- | --- |
| T005-bytes | `55841ef` | comparison of the bytes removed | `handfest-pep` `hf212` | `hf212_a_reordered_member_is_not_canonical` and 2 more | handfest-pep/tests/hf212_record_tests.rs:161 {"usage":[],"chain":[{"actor_kind":"software","anchor_id":"ed25519","a |
| T005-size | `55841ef` | size bound removed | `handfest-pep` `hf212` | `hf212_the_size_is_bounded_and_holds_the_largest_trust_policy` | handfest-pep/tests/hf212_record_tests.rs:488 assertion left == right failed |
| T005-size-read | `55841ef` | size bound of the reader removed | `handfest-pep` `hf212` | `hf212_a_read_stops_one_byte_past_the_size_limit` and 1 more | handfest-pep/tests/hf212_record_tests.rs:958 assertion left == right failed |
| T005-depth | `55841ef` | depth bound removed | `handfest-pep` `hf212` | `hf212_nesting_is_bounded_at_six` and 1 more | handfest-pep/tests/hf212_record_tests.rs:481 assertion left == right failed |
| T005-count-facts | `55841ef` | count bound FACTS of the reader raised | `handfest-pep` `hf212` | `hf212_counts_are_read_at_their_bounds_and_refused_above` | handfest-pep/tests/hf212_record_tests.rs:497 assertion left == right failed: /inputs/facts |
| T005-count-usage | `55841ef` | count bound USAGE of the reader raised | `handfest-pep` `hf212` | `hf212_counts_are_read_at_their_bounds_and_refused_above` | handfest-pep/tests/hf212_record_tests.rs:497 assertion left == right failed: /usage |
| T005-count-sums | `55841ef` | count bound SUMS of the reader raised | `handfest-pep` `hf212` | `hf212_counts_are_read_at_their_bounds_and_refused_above` | handfest-pep/tests/hf212_record_tests.rs:497 assertion left == right failed: /usage/0/sums |
| T005-write-count | `55841ef` | count bounds of the encoder removed | `handfest-pep` `hf212` | `hf212_counts_are_read_at_their_bounds_and_refused_above` | handfest-pep/tests/hf212_record_tests.rs:488 assertion left == right failed |
| T005-write-sums | `55841ef` | sum bound of the encoder removed | `handfest-pep` `hf212` | `hf212_counts_are_read_at_their_bounds_and_refused_above` | handfest-pep/tests/hf212_record_tests.rs:488 assertion left == right failed |
| T005-presence | `55841ef` | sum presence dropped: a zero sum is not written | `handfest-pep` `hf212` | `hf212_a_reordered_member_is_not_canonical` and 6 more | handfest-pep/tests/hf212_record_tests.rs:247 assertion failed: DecisionRecord::decode(unpinned.as_bytes()).is_ok() |
| T005-version | `55841ef` | a later version is judged as version 1 | `handfest-pep` `hf212` | `hf212_only_a_later_version_is_unsupported` | handfest-pep/tests/hf212_record_tests.rs:454 assertion left == right failed: 2 |
| T006-marker | `55841ef` | exact shape of the marker not required | `handfest-pep` `hf212` | `hf212_a_value_that_resembles_the_marker_is_not_one` | handfest-pep/tests/hf212_record_tests.rs:693 assertion left == right failed: /chain/0 {"redacted":false} |
| T004-debug | `55841ef` | debug form of an observation shows its value | `handfest-pep` `hf212` | `hf212_debug_forms_and_errors_show_no_content` | handfest-pep/tests/hf212_record_tests.rs:737 acct in ProfiledRecordInputs { .. } [RecordedItem { .. }, RecordedItem |
| T008-link-dir | `55841ef` | a link to a directory accepted | `handfest-pep` `hf212` | `hf212_each_unusable_capture_directory_has_its_code` | handfest-pep/tests/hf212_record_tests.rs:842 capture_dir_not_directory: DirectoryRecords { directory: "/tmp/.tmpwla |
| T008-isdir | `55841ef` | directory kind not checked | `handfest-pep` `hf212` | `hf212_each_unusable_capture_directory_has_its_code` | handfest-pep/tests/hf212_record_tests.rs:843 assertion left == right failed: /tmp/.tmpqBHi68/file |
| T008-mode | `55841ef` | access of group and others not checked | `handfest-pep` `hf212` | `hf212_each_unusable_capture_directory_has_its_code` and 1 more | handfest-pep/tests/hf212_record_tests.rs:842 capture_dir_open: DirectoryRecords { directory: "/tmp/.tmpjkNsAY/real" |
| T008-missing | `55841ef` | missing directory not told apart | `handfest-pep` `hf212` | `hf212_each_unusable_capture_directory_has_its_code` and 1 more | handfest-pep/tests/hf212_record_tests.rs:843 assertion left == right failed: /tmp/.tmpFJeDkr/missing |
| T008-slash | `55841ef` | trailing separator kept | `handfest-pep` `hf212` | `hf212_each_unusable_capture_directory_has_its_code` | handfest-pep/tests/hf212_record_tests.rs:842 capture_dir_not_directory: DirectoryRecords { directory: "/tmp/.tmpghu |
| T008-probe | `55841ef` | probe removed | `handfest-pep` `hf212` | `hf212_each_unusable_capture_directory_has_its_code` | handfest-pep/tests/hf212_record_tests.rs:842 capture_dir_unwritable: DirectoryRecords { directory: "/tmp/.tmpJFDXLf |
| T008-recheck | `55841ef` | check before each write removed | `handfest-pep` `hf212` | `hf212_the_directory_is_checked_again_before_each_write` | handfest-pep/tests/hf212_record_tests.rs:892 assertion left == right failed |
| T008-owner | `55841ef` | file mode not restricted | `handfest-pep` `hf212` | `hf212_a_record_is_published_under_its_hash_for_the_owner_only` | handfest-pep/tests/hf212_record_tests.rs:793 assertion left == right failed |
| T007-skip | `55841ef` | taken temporary names not skipped | `handfest-pep` `hf212` | `hf212_two_writers_leave_two_whole_records` and 1 more | handfest-pep/src/record/store.rs:428 assertion left == right failed |
| T007-replace | `55841ef` | rename instead of link | `handfest-pep` `hf212` | `hf212_a_record_is_published_under_its_hash_for_the_owner_only` and 1 more | handfest-pep/tests/hf212_record_tests.rs:943 assertion left == right failed: link |
| T007-samebytes | `55841ef` | existing bytes not compared | `handfest-pep` `hf212` | `hf212_a_record_is_published_under_its_hash_for_the_owner_only` | handfest-pep/tests/hf212_record_tests.rs:799 assertion left == right failed |
| T007-linkrule | `55841ef` | a link at a record name is followed | `handfest-pep` `hf212` | `hf212_only_a_regular_file_is_read_or_counts_as_written` | handfest-pep/tests/hf212_record_tests.rs:941 assertion left == right failed: link |
| T007-opened | `55841ef` | opened file not checked | `handfest-pep` `hf212` | `record::store::tests::hf212_the_opened_file_is_checked_again` | handfest-pep/src/record/store.rs:452 assertion left == right failed |
| T007-nonblock | `55841ef` | record opened without the non-blocking flag | `handfest-pep` `hf212` | `record::store::tests::hf212_a_record_is_opened_without_blocking` | handfest-pep/src/record/store.rs:472 assertion left == right failed |
| T007-earlylink | `55841ef` | name given before the content is written | `handfest-pep` `hf212` | `record::store::tests::hf212_a_fault_at_any_step_leaves_no_partial_record` and 1 more | handfest-pep/src/record/store.rs:413 assertion left == right failed: Write |
| T007-bound | `55841ef` | read not bounded | `handfest-pep` `hf212` | `hf212_a_read_stops_one_byte_past_the_size_limit` | handfest-pep/tests/hf212_record_tests.rs:957 assertion left == right failed |
| T005-count-chain-2 | `adc8153` | count bound of chain removed in reader and encoder | `handfest-pep` `hf212` | `hf212_counts_are_read_at_their_bounds_and_refused_above` | handfest-pep/tests/hf212_record_tests.rs:488 assertion left == right failed |
| T005-count-revocations-2 | `adc8153` | count bound of revocations removed in reader and encoder | `handfest-pep` `hf212` | `hf212_counts_are_read_at_their_bounds_and_refused_above` | handfest-pep/tests/hf212_record_tests.rs:488 assertion left == right failed |
| T005-count-items-2 | `adc8153` | count bound of items removed in reader and encoder | `handfest-pep` `hf212` | `hf212_counts_are_read_at_their_bounds_and_refused_above` | handfest-pep/tests/hf212_record_tests.rs:488 assertion left == right failed |
| T012-stored | `adc8153` | stored revocations not returned | `handfest-ledger` `hf212` | `hf212_the_reading_entry_point_records_what_the_existing_ones_record` | handfest-ledger/tests/hf212_ledger_tests.rs:203 the reads differ |
| T012-prev | `adc8153` | previous receipt hash not returned | `handfest-ledger` `hf212` | `hf212_the_first_decision_reads_nothing_and_a_debug_form_shows_nothing` and 1 more | handfest-ledger/tests/hf212_ledger_tests.rs:226 assertion left == right failed |
| T012-binding | `adc8153` | trust binding dropped | `handfest-ledger` `hf212` | `hf212_the_reading_entry_point_records_what_the_existing_ones_record` | handfest-ledger/tests/hf212_ledger_tests.rs:199 assertion left == right failed |
| T014-stage | `adc8153` | the two forms of the error not told apart | `handfest-ledger` `hf212` | `hf212_content_that_fails_is_told_from_a_ledger_that_was_not_read` | handfest-ledger/tests/hf212_ledger_tests.rs:404 assertion failed: matches!(reader.replay_snapshot(), Err(ReplayReadErr |
| T014-auth | `adc8153` | stored revocations not authenticated | `handfest-ledger` `hf212` | `hf212_content_that_fails_is_told_from_a_ledger_that_was_not_read` | handfest-ledger/tests/hf212_ledger_tests.rs:380 assertion failed: matches!(reader.replay_snapshot(), |
| T014-presence | `adc8153` | a known zero of coverage taken for a carried row | `handfest-ledger` `hf212` | `hf212_a_snapshot_continues_from_the_carried_rows_of_a_transitioned_ledger` and 1 more | handfest-ledger/tests/hf212_ledger_tests.rs:311 assertion left == right failed |
| T014-calls | `adc8153` | a carried call count of zero taken for a row | `handfest-ledger` `hf212` | `hf212_a_snapshot_continues_from_the_carried_rows_of_a_transitioned_ledger` and 1 more | handfest-ledger/tests/hf212_ledger_tests.rs:311 assertion left == right failed |
| T014-order | `adc8153` | usage taken after the entry | `handfest-ledger` `hf212` | `hf212_a_snapshot_continues_from_the_carried_rows_of_a_transitioned_ledger` and 1 more | handfest-ledger/tests/hf212_ledger_tests.rs:311 assertion left == right failed |
| T017-name | `3dda716` | name comparison removed | `handfest-pep` `hf212` | `hf212_each_change_to_a_grant_record_has_its_cause` | handfest-pep/tests/hf212_replay_tests.rs:222 called Result::unwrap_err() on an Ok value: ReproducedReceipt { re |
| T017-predecessor | `3dda716` | predecessor comparison removed | `handfest-pep` `hf212` | `hf212_each_change_to_a_grant_record_has_its_cause` | handfest-pep/tests/hf212_replay_tests.rs:343 assertion left == right failed: no predecessor |
| T017-receipt | `3dda716` | receipt comparison removed | `handfest-pep` `hf212` | `hf212_absent_and_explicit_zero_records_reproduce_only_their_own_receipts` and 5 more | handfest-pep/tests/hf212_record_tests.rs:1036 assertion left == right failed: 0 1 |
| T017-trust-unpinned | `3dda716` | unpinned accepted without the caller's word | `handfest-pep` `hf212` | `hf212_only_a_trust_choice_that_the_caller_accepts_reproduces` | handfest-pep/tests/hf212_replay_tests.rs:415 assertion left == right failed |
| T017-trust-policy | `3dda716` | recorded policy accepted without the caller's word | `handfest-pep` `hf212` | `hf212_a_choice_that_does_not_bind_is_not_accepted` and 1 more | handfest-pep/tests/hf212_replay_tests.rs:444 assertion left == right failed |
| T017-postcondition | `3dda716` | post-verification check removed | `handfest-pep` `hf212` | `hf212_what_a_verifier_returns_is_checked_against_the_envelope` | handfest-pep/tests/hf212_replay_tests.rs:500 assertion left == right failed |
| T018-presence | `3dda716` | presence of a zero sum dropped when read | `handfest-pep` `hf212` | `hf212_a_reordered_member_is_not_canonical` and 8 more | handfest-pep/tests/hf212_record_tests.rs:251 assertion failed: DecisionRecord::decode(unpinned.as_bytes()).is_ok() |
| T018-presence-rebuild | `3dda716` | presence of a zero sum dropped when rebuilding | `handfest-pep` `hf212` | `hf212_absent_and_explicit_zero_records_reproduce_only_their_own_receipts` | handfest-pep/tests/hf212_record_tests.rs:1036 assertion left == right failed: 2 1 |
| T025-trust | `3dda716` | profiled record accepted without unpinned | `handfest-pep` `hf212` | `hf212_profiled_decisions_are_reproduced_from_their_records` | handfest-pep/tests/hf212_replay_tests.rs:635 called Result::unwrap_err() on an Ok value: ReproducedReceipt { re |
| T025-selfcheck | `3dda716` | check before a profiled record is returned removed | `handfest-pep` `hf212` | `hf212_no_record_is_returned_that_does_not_rebuild_its_receipt` | handfest-pep/tests/hf212_replay_tests.rs:704 assertion left == right failed |
| T025-usage | `3dda716` | usage of other grants recorded | `handfest-pep` `hf212` | `hf212_each_change_to_a_profiled_record_has_its_cause` and 1 more | handfest-pep/tests/hf212_replay_tests.rs:610 assertion left == right failed |
| T012-anchor-2 | `3dda716` | witnessed reading call passes the witness by | `handfest-ledger` `hf212` | `hf212_a_call_that_fails_returns_no_reads_and_records_nothing` and 1 more | handfest-ledger/tests/hf212_ledger_tests.rs:241 assertion failed: matches!(refused, Err(LedgerError::Witness(_))) |
| T017-redacted-2 | `3dc3f28` | redacted record judged further | `handfest-pep` `hf212` | `hf212_a_record_that_cannot_be_judged_has_its_cause` | handfest-pep/tests/hf212_replay_tests.rs:365 assertion left == right failed |
| T024-withhold | `3dc3f28` | permit returned although its record failed | `handfest-pep` `hf212` | `hf212_a_failed_write_withholds_a_permit_and_only_reports_a_denial` and 6 more | handfest-pep/tests/hf212_capture_tests.rs:274 the permit was not withheld: Ok(Permit { receipt: ReceiptV2 { .. } }) |
| T024-denial | `3dc3f28` | failed record of a denial returned as an error | `handfest-pep` `hf212` | `hf212_a_failed_write_withholds_a_permit_and_only_reports_a_denial` | handfest-pep/tests/hf212_capture_tests.rs:668 called Result::unwrap() on an Err value: Capture(CaptureFailure { |
| T024-report | `3dc3f28` | failed record of a denial not reported | `handfest-pep` `hf212` | `hf212_a_failed_write_withholds_a_permit_and_only_reports_a_denial` | handfest-pep/tests/hf212_capture_tests.rs:671 one failed denial record: [] |
| T024-chain | `3dc3f28` | envelopes not compared with the verified chain | `handfest-pep` `hf212` | `hf212_a_replaced_chain_is_recorded_with_its_own_envelopes` and 1 more | handfest-pep/tests/hf212_capture_tests.rs:274 the permit was not withheld: Ok(Permit { receipt: ReceiptV2 { .. } }) |
| T024-chain-words | `3dc3f28` | words of an envelope not compared | `handfest-pep` `hf212` | `hf212_a_replaced_chain_is_recorded_with_its_own_envelopes` and 1 more | handfest-pep/tests/hf212_capture_tests.rs:274 the permit was not withheld: Ok(Permit { receipt: ReceiptV2 { .. } }) |
| T024-chain-anchor | `3dc3f28` | anchor of an envelope not compared | `handfest-pep` `hf212` | `hf212_other_envelopes_than_the_verified_ones_are_not_recorded` | handfest-pep/tests/hf212_capture_tests.rs:508 assertion left == right failed: the decision is in the ledger either |
| T024-chain-assurance | `3dc3f28` | assurance of an envelope not compared | `handfest-pep` `hf212` | `hf212_other_envelopes_than_the_verified_ones_are_not_recorded` | handfest-pep/tests/hf212_capture_tests.rs:508 assertion left == right failed: the decision is in the ledger either |
| T024-chain-kind | `3dc3f28` | kind of an envelope not compared | `handfest-pep` `hf212` | `hf212_other_envelopes_than_the_verified_ones_are_not_recorded` | handfest-pep/tests/hf212_capture_tests.rs:508 assertion left == right failed: the decision is in the ledger either |
| T024-chain-signer | `3dc3f28` | signer of an envelope not compared | `handfest-pep` `hf212` | `hf212_other_envelopes_than_the_verified_ones_are_not_recorded` | handfest-pep/tests/hf212_capture_tests.rs:508 assertion left == right failed: the decision is in the ledger either |
| T024-chain-window | `3dc3f28` | window of an envelope not compared | `handfest-pep` `hf212` | `hf212_a_supplied_revocation_is_recorded_as_the_evaluation_selected_it` and 1 more | handfest-pep/tests/hf212_capture_tests.rs:508 assertion left == right failed: the decision is in the ledger either |
| T024-binding | `3dc3f28` | policy document not compared with the installed one | `handfest-pep` `hf212` | `hf212_another_policy_or_tenant_than_the_installed_one_is_not_recorded` and 1 more | handfest-pep/tests/hf212_capture_tests.rs:508 assertion left == right failed: the decision is in the ledger either |
| T024-supplied | `3dc3f28` | supplied envelope not compared | `handfest-pep` `hf212` | `hf212_a_supplied_revocation_is_recorded_as_the_evaluation_selected_it` | handfest-pep/tests/hf212_capture_tests.rs:274 the permit was not withheld: Ok(Permit { receipt: ReceiptV2 { .. } }) |
| T024-selection | `3dc3f28` | selection of the earliest cutoff removed | `handfest-pep` `hf212` | `hf212_a_supplied_revocation_is_recorded_as_the_evaluation_selected_it` | handfest-pep/tests/hf212_capture_tests.rs:622 called Result::unwrap() on an Err value: Capture(CaptureFailure { |
| T024-tie | `3dc3f28` | last instead of first on a tie | `handfest-pep` `hf212` | `hf212_a_supplied_revocation_is_recorded_as_the_evaluation_selected_it` | handfest-pep/tests/hf212_capture_tests.rs:622 called Result::unwrap() on an Err value: Capture(CaptureFailure { |
| T024-stored | `3dc3f28` | stored revocations not recorded | `handfest-pep` `hf212` | `hf212_a_record_holds_what_the_deciding_transaction_read` | handfest-pep/tests/hf212_capture_tests.rs:411 assertion left == right failed |
| T024-scope | `3dc3f28` | revocations of other grants recorded | `handfest-pep` `hf212` | `hf212_a_record_holds_what_the_deciding_transaction_read` and 1 more | handfest-pep/tests/hf212_capture_tests.rs:411 assertion left == right failed |
| T024-toolarge | `3dc3f28` | record over a bound has another code | `handfest-pep` `hf212` | `hf212_a_record_over_a_bound_withholds_a_permit_with_its_own_code` | handfest-pep/tests/hf212_capture_tests.rs:698 assertion left == right failed |
| T024-reload | `3dc3f28` | replaced envelopes not published | `handfest-pep` `hf212` | `hf212_a_replaced_chain_is_recorded_with_its_own_envelopes` | handfest-pep/tests/hf212_capture_tests.rs:456 called Result::unwrap() on an Err value: Capture(CaptureFailure { |
| T023-debug | `3dc3f28` | debug form of the policy document shows it | `handfest-pep` `hf212` | `hf212_debug_forms_and_errors_of_a_capture_show_no_input` | handfest-pep/tests/hf212_capture_tests.rs:756 assertion left == right failed |
| T021-off | `3dc3f28` | engine ignores an installed capture | `handfest-pep` `hf212` | `hf212_a_directory_store_serves_the_engine_and_the_replay` and 9 more | handfest-pep/tests/hf212_capture_tests.rs:787 assertion left == right failed |
| T034-off | `df18c16` | check writes a record although no capture was asked for | `handfest-cli` `decides_alike` | `hf212_check_decides_alike_with_capture_and_each_record_replays` | handfest-cli/tests/hf212_capture_cli_tests.rs:72 assertion left == right failed: working directory |
| T034-withhold | `df18c16` | check prints a permit whose record failed | `handfest-cli` `withholds` | `hf212_check_withholds_a_permit_and_keeps_a_denial_when_the_record_fails` | handfest-cli/tests/hf212_capture_cli_tests.rs:271 assertion left == right failed: permit_one |
| T034-line | `df18c16` | check reports nothing about a withheld permit | `handfest-cli` `withholds` | `hf212_check_withholds_a_permit_and_keeps_a_denial_when_the_record_fails` | handfest-cli/tests/hf212_capture_cli_tests.rs:259 called Result::unwrap() on an Err value: Error("EOF while parsing |
| T034-order | `df18c16` | check opens the ledger before it checks the directory | `handfest-cli` `refuses_a_directory` | `hf212_check_refuses_a_directory_before_the_ledger_exists` | handfest-cli/tests/hf212_capture_cli_tests.rs:326 "/tmp/.tmpSbeBYA/absent" |
| T034-order-trust | `df18c16` | check judges the directory before the trust choice | `handfest-cli` `refuses_a_directory` | `hf212_check_refuses_a_directory_before_the_ledger_exists` | handfest-cli/tests/hf212_capture_cli_tests.rs:334 assertion left == right failed |
| T035-withhold | `df18c16` | exec runs the command of a permit whose record failed | `handfest-exec` `runs_nothing` | `hf212_exec_runs_nothing_when_the_record_of_its_permit_fails` | handfest-exec/tests/hf212_capture_tests.rs:162 assertion left == right failed |
| T035-report | `df18c16` | exec does not report the failed record of a denial | `handfest-exec` `beside_it` | `hf212_exec_reports_the_failed_record_of_a_denial_beside_it` | handfest-exec/tests/hf212_capture_tests.rs:186 assertion left == right failed |
| T035-order | `df18c16` | exec opens the ledger before it checks the directory | `handfest-exec` `refuses_a_directory` | `hf212_exec_refuses_a_directory_before_the_ledger_exists` | handfest-exec/tests/hf212_capture_tests.rs:217 capture_dir_missing |
| T036-reload | `df18c16` | reloaded envelopes are not published | `handfest-mcp` `reloaded` | `hf212_mcp_records_a_reloaded_chain_with_its_own_envelopes` | handfest-mcp/tests/hf212_capture_tests.rs:223 assertion left == right failed: {"error":{"code":-32603,"data":{"cod |
| T036-exit | `df18c16` | mcp serves on after a record that cannot be written | `handfest-mcp` `ends_when` | `hf212_mcp_ends_when_the_record_of_a_permit_cannot_be_written` | handfest-mcp/tests/hf212_capture_tests.rs:259 assertion left == right failed |
| T036-large | `df18c16` | mcp ends after a record over a bound | `handfest-mcp` `too_large` | `hf212_mcp_serves_on_after_a_permit_that_is_too_large_to_record` | handfest-mcp/tests/hf212_capture_tests.rs:329 assertion left == right failed: Output { status: ExitStatus(unix_wai |
| T036-withhold | `df18c16` | mcp forwards a permit whose record failed | `handfest-mcp` `ends_when` | `hf212_mcp_ends_when_the_record_of_a_permit_cannot_be_written` | handfest-mcp/tests/hf212_capture_tests.rs:256 assertion left == right failed |
| T036-report | `df18c16` | mcp does not report the failed record of a denial | `handfest-mcp` `denial_without` | `hf212_mcp_serves_on_after_a_denial_without_a_record` | handfest-mcp/tests/hf212_capture_tests.rs:306 assertion left == right failed |
| T036-order | `df18c16` | mcp opens the ledger before it checks the directory | `handfest-mcp` `refuses_a_directory` | `hf212_mcp_refuses_a_directory_before_the_ledger_and_the_upstream` | handfest-mcp/tests/hf212_capture_tests.rs:361 capture_dir_missing |
| T037-exit | `df18c16` | http serves on after a record that cannot be written | `handfest-http` `ends_when` | `hf212_http_ends_when_the_record_of_a_permit_cannot_be_written` | handfest-http/tests/hf212_capture_tests.rs:207 assertion failed: answer.is_err() // answer.is_ok_and(/bytes/ bytes.is |
| T037-large | `df18c16` | http ends after a record over a bound | `handfest-http` `too_large` | `hf212_http_serves_on_after_a_permit_that_is_too_large_to_record` | handfest-http/tests/hf212_capture_tests.rs:180 called Result::unwrap() on an Err value: Os { code: 111, kind: Con |
| T037-answer | `df18c16` | http answers a withheld permit like any other error | `handfest-http` `ends_when` | `hf212_http_ends_when_the_record_of_a_permit_cannot_be_written` | handfest-http/tests/hf212_capture_tests.rs:325 assertion left == right failed |
| T037-report | `df18c16` | http does not report the failed record of a denial | `handfest-http` `denial_without` | `hf212_http_serves_on_after_a_denial_without_a_record` | handfest-http/tests/hf212_capture_tests.rs:360 assertion left == right failed |
| T037-order | `df18c16` | http opens the ledger before it checks the directory | `handfest-http` `refuses_a_directory` | `hf212_http_refuses_a_directory_before_the_ledger_exists` | handfest-http/tests/hf212_capture_tests.rs:423 capture_dir_missing |
| T038-mode | `df18c16` | record files keep the mode that the mask gives | `handfest-cli` `owner_only` | `hf212_check_writes_records_for_the_owner_only` | handfest-cli/tests/hf212_capture_cli_tests.rs:358 assertion left == right failed: 000 |
| T028-unused | `262d268` | a tenant that no policy can use is accepted | `handfest-cli` `hf212` | `hf212_trust_files_are_refused_before_the_ledger_is_read` | handfest-cli/tests/hf212_replay_cli_tests.rs:581 assertion left == right failed: ["--accept-trust-policy=/tmp/.tmpbVZ |
| T028-path | `262d268` | a refused policy file is not named | `handfest-cli` `hf212` | `hf212_trust_files_are_refused_before_the_ledger_is_read` | handfest-cli/tests/hf212_replay_cli_tests.rs:588 assertion left == right failed: ["--accept-trust-policy=/tmp/.tmpWYX |
| T029-usage | `262d268` | replay runs without any accepted trust choice | `handfest-cli` `hf212` | `hf212_unusable_arguments_are_usage_errors` | handfest-cli/tests/hf212_replay_cli_tests.rs:606 assertion left == right failed: [] |
| T029-content | `262d268` | the refusal line carries the message of the parser | `handfest-cli` `hf212` | `hf212_trust_files_are_refused_before_the_ledger_is_read` | handfest-cli/tests/hf212_replay_cli_tests.rs:588 assertion left == right failed: ["--accept-trust-policy=/tmp/.tmpDXC |
| T029-exit | `262d268` | every run exits 0 | `handfest-cli` `hf212` | `hf212_a_carried_sum_that_was_read_is_not_proven` and 14 more | handfest-cli/tests/hf212_replay_cli_tests.rs:163 assertion left == right failed: {"carried_unreconstructed_sums":0,"c |
| T039-named | `262d268` | a named receipt does not limit the entries | `handfest-cli` `hf212` | `hf212_a_carried_sum_that_was_read_is_not_proven` and 2 more | handfest-cli/tests/hf212_replay_cli_tests.rs:502 assertion left == right failed |
| T040-usage | `262d268` | recorded usage not compared with the history | `handfest-cli` `hf212` | `hf212_each_changed_input_is_a_mismatch_with_its_cause` and 1 more | handfest-cli/tests/hf212_replay_cli_tests.rs:369 assertion left == right failed |
| T040-reason | `262d268` | rebuilt reason not compared with the stored one | `handfest-cli` `hf212` | `hf212_a_moved_trust_choice_shows_in_the_report` and 2 more | handfest-cli/tests/hf212_replay_cli_tests.rs:426 assertion left == right failed: None |
| T040-name | `262d268` | record name not compared | `handfest-cli` `hf212` | `hf212_each_changed_input_is_a_mismatch_with_its_cause` and 1 more | handfest-cli/tests/hf212_replay_cli_tests.rs:369 assertion left == right failed |
| T040-predecessor | `262d268` | predecessor not compared | `handfest-cli` `hf212` | `hf212_each_changed_input_is_a_mismatch_with_its_cause` and 1 more | handfest-cli/tests/hf212_replay_cli_tests.rs:369 assertion left == right failed |
| T040-tenant | `262d268` | the tenant is left out of the report | `handfest-cli` `hf212` | `hf212_a_moved_trust_choice_shows_in_the_report` and 2 more | handfest-cli/tests/hf212_replay_cli_tests.rs:410 assertion left == right failed |
| T040-listing | `262d268` | the snapshot is taken before the listing | `handfest-pep` `hf212` | `hf212_a_decision_made_during_a_replay_is_no_mismatch` | handfest-pep/tests/hf212_replay_tests.rs:944 assertion left == right failed |
| T040-named-listing | `262d268` | a named record is looked up after the listing | `handfest-pep` `hf212` | `hf212_a_named_receipt_that_the_listing_did_not_hold_is_not_left_over` | handfest-pep/tests/hf212_replay_tests.rs:963 assertion left == right failed |
| T041-stage | `262d268` | an error of opening is judged by its variant | `handfest-cli` `hf212` | `hf212_a_ledger_that_is_not_read_is_told_from_one_that_fails` | handfest-cli/tests/hf212_replay_cli_tests.rs:754 assertion left == right failed: a directory |
| T041-redaction-name | `262d268` | the name is compared before redaction | `handfest-cli` `hf212` | `hf212_a_removed_input_is_insufficient_whatever_else_was_changed` and 1 more | handfest-cli/tests/hf212_replay_cli_tests.rs:850 assertion left == right failed: root grant |
| T041-predecessor-usage | `262d268` | usage is compared before the predecessor | `handfest-cli` `hf212` | `hf212_the_first_failed_comparison_names_the_cause` | handfest-cli/tests/hf212_replay_cli_tests.rs:987 assertion left == right failed |
| T041-usage-receipt | `262d268` | the receipt is compared before the usage | `handfest-cli` `hf212` | `hf212_each_changed_input_is_a_mismatch_with_its_cause` and 1 more | handfest-cli/tests/hf212_replay_cli_tests.rs:369 assertion left == right failed |
| T041-severity-Reproduced | `262d268` | Reproduced outranks Incomplete | `handfest-cli` `hf212` | `hf212_a_carried_sum_that_was_read_is_not_proven` and 10 more | handfest-cli/tests/hf212_replay_cli_tests.rs:163 assertion left == right failed: {"carried_unreconstructed_sums":0,"c |
| T041-severity-Incomplete | `262d268` | Incomplete outranks InsufficientCommitments | `handfest-cli` `hf212` | `hf212_the_most_severe_result_of_the_entries_is_that_of_the_run` | handfest-cli/tests/hf212_replay_cli_tests.rs:685 assertion left == right failed: ["redacted_input", "no_record"] |
| T041-severity-InsufficientCommitments | `262d268` | InsufficientCommitments outranks UnsupportedVersion | `handfest-cli` `hf212` | `hf212_the_most_severe_result_of_the_entries_is_that_of_the_run` | handfest-cli/tests/hf212_replay_cli_tests.rs:685 assertion left == right failed: ["unsupported_version", "redacted_in |
| T041-severity-UnsupportedVersion | `262d268` | UnsupportedVersion outranks Unreadable | `handfest-cli` `hf212` | `hf212_the_most_severe_result_of_the_entries_is_that_of_the_run` | handfest-cli/tests/hf212_replay_cli_tests.rs:685 assertion left == right failed: ["record_unreadable", "unsupported_v |
| T041-severity-Unreadable | `262d268` | Unreadable outranks Mismatch | `handfest-cli` `hf212` | `hf212_the_most_severe_result_of_the_entries_is_that_of_the_run` | handfest-cli/tests/hf212_replay_cli_tests.rs:685 assertion left == right failed: ["receipt_differs", "record_unreadab |
| T041-orphan | `262d268` | records without an entry are passed over | `handfest-cli` `hf212` | `hf212_an_edited_ledger_is_a_mismatch` | handfest-cli/tests/hf212_replay_cli_tests.rs:500 assertion left == right failed |
| T042-prerevocation | `262d268` | a ledger from before revocations fails the audit | `handfest-cli` `hf212` | `hf212_older_histories_are_not_called_a_mismatch` | handfest-cli/tests/hf212_replay_cli_tests.rs:775 assertion left == right failed |
| T042-count | `262d268` | carried sums of other mandates count for a named receipt | `handfest-cli` `hf212` | `hf212_a_carried_sum_that_was_read_is_not_proven` | handfest-cli/tests/hf212_replay_cli_tests.rs:925 assertion left == right failed |
| T042-v1 | `262d268` | a version 1 entry without a record is a mismatch | `handfest-cli` `hf212` | `hf212_a_carried_sum_that_was_read_is_not_proven` and 1 more | handfest-cli/tests/hf212_replay_cli_tests.rs:913 assertion left == right failed |
| T042-names-v1 | `262d268` | a record that names a version 1 entry is passed over | `handfest-cli` `hf212` | `hf212_older_histories_are_not_called_a_mismatch` | handfest-cli/tests/hf212_replay_cli_tests.rs:794 assertion left == right failed |
| T042-pregate | `262d268` | a pre-gate denial is judged as any other entry | `handfest-cli` `hf212` | `hf212_a_pre_gate_denial_has_no_record_and_none_can_vouch_for_it` | handfest-cli/tests/hf212_replay_cli_tests.rs:948 assertion left == right failed |
| T042-names-pregate | `262d268` | a record that names a pre-gate denial is passed over | `handfest-cli` `hf212` | `hf212_a_pre_gate_denial_has_no_record_and_none_can_vouch_for_it` | handfest-cli/tests/hf212_replay_cli_tests.rs:953 assertion left == right failed |
| T042-profiled | `262d268` | a missing profiled record is any missing record | `handfest-pep` `hf212` | `hf212_a_profiled_entry_needs_the_record_of_its_host` | handfest-pep/tests/hf212_replay_tests.rs:835 assertion left == right failed |
| T042-probe | `262d268` | a carried total that was read is not looked for | `handfest-cli` `hf212` | `hf212_a_carried_sum_that_was_read_is_not_proven` | handfest-cli/tests/hf212_replay_cli_tests.rs:913 assertion left == right failed |
| T042-probe-all | `262d268` | every carried total counts as read | `handfest-cli` `hf212` | `hf212_a_carried_sum_that_was_read_is_not_proven` | handfest-cli/tests/hf212_replay_cli_tests.rs:913 assertion left == right failed |
| T034-supplied-2 | `b615cb4` | check captures without the supplied revocations | `handfest-cli` `hf212` | `hf212_check_decides_alike_with_capture_and_each_record_replays` and 1 more | handfest-cli/tests/hf212_capture_cli_tests.rs:179 assertion left == right failed: revoked_static |
| T043-chain | `b615cb4` | a removed grant envelope is not seen | `handfest-cli` `removed_input` | `hf212_a_removed_input_is_insufficient_whatever_else_was_changed` | handfest-cli/tests/hf212_replay_cli_tests.rs:850 assertion left == right failed: root grant |
| T043-revocation | `b615cb4` | a removed revocation envelope is not seen | `handfest-cli` `removed_input` | `hf212_a_removed_input_is_insufficient_whatever_else_was_changed` | handfest-cli/tests/hf212_replay_cli_tests.rs:850 assertion left == right failed: revocation |
| T043-policy | `b615cb4` | a removed policy is not seen | `handfest-cli` `removed_input` | `hf212_a_removed_input_is_insufficient_whatever_else_was_changed` | handfest-cli/tests/hf212_replay_cli_tests.rs:850 assertion left == right failed: policy |
| T043-fact | `b615cb4` | a removed fact is not seen | `handfest-cli` `removed_input` | `hf212_a_removed_input_is_insufficient_whatever_else_was_changed` | handfest-cli/tests/hf212_replay_cli_tests.rs:850 assertion left == right failed: fact |
| T043-definition | `b615cb4` | a removed definition is not seen | `handfest-pep` `hf212` | `hf212_each_removed_input_of_a_profiled_record_is_insufficient` and 1 more | handfest-pep/tests/hf212_record_tests.rs:639 /inputs/definition |
| T043-blinding | `b615cb4` | a removed blinding value is not seen | `handfest-pep` `hf212` | `hf212_each_removed_input_of_a_profiled_record_is_insufficient` and 1 more | handfest-pep/tests/hf212_record_tests.rs:639 /inputs/blinding |
| T043-observed | `b615cb4` | a removed observed value is not seen | `handfest-pep` `hf212` | `hf212_each_removed_input_of_a_profiled_record_is_insufficient` and 1 more | handfest-pep/tests/hf212_record_tests.rs:639 /inputs/items/0/value |
| T038-debug-sources | `b615cb4` | the debug form of the capture sources shows a member | `handfest-pep` `hf212` | `hf212_debug_forms_and_errors_of_a_capture_show_no_input` | handfest-pep/tests/hf212_capture_tests.rs:752 assertion left == right failed |
| R-absent-total | `1a89e05` | a total that the record leaves out is not looked for | `handfest-cli` `hf212` | `hf212_a_sum_that_was_absent_after_a_version_1_permit_is_not_proven` | handfest-cli/tests/hf212_replay_cli_tests.rs:960 assertion left == right failed |
| R-root-key | `1a89e05` | the key that issued a grant is left out of the scope | `handfest-pep` `hf212` | `hf212_a_profiled_record_holds_the_revocations_that_can_apply` and 1 more | handfest-pep/tests/hf212_capture_tests.rs:670 assertion left == right failed |
| R-selects-nothing | `1a89e05` | a revocation without a held envelope is passed over | `handfest-pep` `hf212` | `hf212_a_supplied_revocation_is_recorded_as_the_evaluation_selected_it` | handfest-pep/tests/hf212_capture_tests.rs:508 assertion left == right failed: the decision is in the ledger either |
| R-supplied-proof | `1a89e05` | the proof of a held envelope is not compared | `handfest-pep` `hf212` | `hf212_a_supplied_revocation_is_recorded_as_the_evaluation_selected_it` | handfest-pep/tests/hf212_capture_tests.rs:274 the permit was not withheld: Ok(Permit { receipt: ReceiptV2 { .. } }) |
| R-unusable-words | `1a89e05` | held words that do not parse are not passed over | `handfest-pep` `hf212` | `hf212_a_supplied_revocation_is_recorded_as_the_evaluation_selected_it` | handfest-pep/src/capture.rs:207 called Result::unwrap() on an Err value: Syntax { line: 5, message |
| R-profiled-revocations | `1a89e05` | a profiled record leaves its revocations out | `handfest-pep` `hf212` | `hf212_a_profiled_record_holds_the_revocations_that_can_apply` | handfest-pep/tests/hf212_replay_tests.rs:808 called Result::unwrap() on an Err value: InputsUnavailable |
| R-scope | `1a89e05` | revocations of other grants are recorded | `handfest-pep` `hf212` | `hf212_a_profiled_record_holds_the_revocations_that_can_apply` and 1 more | handfest-pep/tests/hf212_capture_tests.rs:340 assertion left == right failed |
| R-item-state | `1a89e05` | unverified and unknown items are exchanged | `handfest-pep` `hf212` | `hf212_items_without_an_observation_are_recorded_as_they_were_supplied` | handfest-pep/tests/hf212_replay_tests.rs:784 called Result::unwrap() on an Err value: InputsUnavailable |
| R-trust-kind | `1a89e05` | an unknown kind of trust is read as unpinned | `handfest-pep` `hf212` | `hf212_another_type_or_an_invalid_profiled_value_is_unreadable` | handfest-pep/tests/hf212_record_tests.rs:433 assertion left == right failed |
| R-resolve | `1a89e05` | a chain that does not resolve is judged further | `handfest-pep` `hf212` | `hf212_a_chain_with_two_profiles_is_unresolved` | handfest-pep/src/replay/rebuild.rs:188 the same chain resolved when the record was verified: Structure(Attenu |
| R-code-unresolved | `1a89e05` | another code for an unresolved profile | `handfest-cli` `hf212` | `hf212_a_profiled_entry_has_its_own_causes_in_the_report` | handfest-cli/tests/hf212_replay_cli_tests.rs:1038 assertion left == right failed |
| R-code-no-profiled | `1a89e05` | another code for a missing profiled record | `handfest-cli` `hf212` | `hf212_a_profiled_entry_has_its_own_causes_in_the_report` | handfest-cli/tests/hf212_replay_cli_tests.rs:1029 assertion left == right failed |
| R-carried-none | `1a89e05` | a sum that was not carried is taken for zero | `handfest-ledger` `hf212` | `hf212_a_sum_that_was_not_carried_stays_absent` | handfest-ledger/tests/hf212_ledger_tests.rs:311 assertion left == right failed |
| R-carried-none-command | `1a89e05` | the same, seen by the command | `handfest-cli` `hf212` | `hf212_a_sum_that_was_absent_after_a_version_1_permit_is_not_proven` | handfest-cli/tests/hf212_replay_cli_tests.rs:960 assertion left == right failed |
| R-mcp-start | `1a89e05` | mcp starts without the capture that was asked for | `handfest-mcp` `without_signed_grants` | `tests::hf212_a_proxy_without_signed_grants_does_not_start_with_capture` | handfest-mcp/src/main.rs:455 assertion left == right failed |
| Q-link-error | `c803e2c` | a link that cannot be made counts as made | `handfest-pep` `hf212` | `record::store::tests::hf212_a_link_that_cannot_be_made_is_a_failed_write` | handfest-pep/src/record/store.rs:418 assertion left == right failed |
| Q-sync-file | `c803e2c` | the content is not synced | `handfest-pep` `hf212` | `record::store::tests::hf212_content_that_cannot_be_synced_is_a_failed_write` | handfest-pep/src/record/store.rs:433 assertion left == right failed |
| Q-sync-present | `c803e2c` | identical content that is present is not synced | `handfest-pep` `hf212` | `record::store::tests::hf212_content_that_cannot_be_synced_is_a_failed_write` | handfest-pep/src/record/store.rs:439 assertion left == right failed |
| Q-sync-directory | `c803e2c` | the directory is not synced | `handfest-pep` `hf212` | `record::store::tests::hf212_a_directory_that_cannot_be_synced_is_a_failed_write` | handfest-pep/src/record/store.rs:460 assertion left == right failed |
| Q-lookup | `c803e2c` | a failed lookup is an absent record | `handfest-pep` `hf212` | `record::store::tests::hf212_a_failed_lookup_is_not_an_absent_record` | handfest-pep/src/record/store.rs:487 assertion left == right failed |
| Q-lookup-command | `c803e2c` | the same, seen by the command | `handfest-cli` `hf212` | `hf212_records_that_cannot_be_looked_up_are_unreadable` | handfest-cli/tests/hf212_replay_cli_tests.rs:831 assertion left == right failed |
| Q-short-read | `c803e2c` | a read that fails gives what it had | `handfest-pep` `hf212` | `record::store::tests::hf212_a_record_that_is_not_read_to_its_end_is_unreadable` | handfest-pep/src/record/store.rs:471 assertion left == right failed |
| Q-not-read | `c803e2c` | a snapshot that cannot be started is judged by its variant | `handfest-pep` `hf212` | `replay::ledger::tests::hf212_a_snapshot_that_cannot_be_started_is_an_unread_ledger` | handfest-pep/src/replay/ledger.rs:266 assertion left == right failed |
| Q-false-name | `c803e2c` | a failed lookup counts as a record that names the entry | `handfest-cli` `hf212` | `hf212_records_that_cannot_be_looked_up_are_unreadable` | handfest-cli/tests/hf212_replay_cli_tests.rs:840 assertion left == right failed |
| Q-listed-name | `c803e2c` | a listed name is passed over when its lookup fails | `handfest-cli` `hf212` | `hf212_records_that_cannot_be_looked_up_are_unreadable` | handfest-cli/tests/hf212_replay_cli_tests.rs:854 assertion left == right failed |
| Q-not-admitted | `c803e2c` | a revocation that is not admitted is passed over | `handfest-pep` `hf212` | `hf212_a_revocation_that_is_not_admitted_is_invalid` | handfest-pep/tests/hf212_replay_tests.rs:546 called Result::unwrap_err() on an Ok value: ReproducedReceipt { re |
| Q-ledger-error | `c803e2c` | a ledger error under capture loses its type | `handfest-cli` `hf212` | `hf212_check_reports_a_ledger_that_refuses_alike_with_capture` | handfest-cli/tests/hf212_capture_cli_tests.rs:293 assertion left == right failed |
| Q-ledger-error-ots | `c803e2c` | the same with a witness | `handfest-cli` `hf212` | `hf212_check_reports_a_ledger_that_refuses_alike_with_capture` and 1 more | handfest-cli/tests/hf212_capture_cli_tests.rs:293 assertion left == right failed |
| Q-read-once | `c803e2c` | each revocation file is read a second time | `handfest-cli` `hf212` | `hf212_check_reads_each_revocation_file_once` | handfest-cli/tests/hf212_capture_cli_tests.rs:130 called Result::unwrap() on an Err value: Error("EOF while parsing |
| Q-unverified | `c803e2c` | a revocation that does not verify is passed over under capture | `handfest-cli` `hf212` | `hf212_check_refuses_an_unusable_revocation_alike_with_capture` | handfest-cli/tests/hf212_capture_cli_tests.rs:293 assertion left == right failed |
| Q-stderr | `c803e2c` | a line that cannot be written stops check | `handfest-cli` `hf212` | `hf212_check_delivers_a_denial_when_its_failed_record_cannot_be_reported` | handfest-cli/tests/hf212_capture_cli_tests.rs:389 assertion left == right failed |
| Q-mcp-ledger | `c803e2c` | mcp serves on after a ledger error | `handfest-mcp`, all tests | `a_stored_row_neither_admits_a_profiled_reload_nor_is_forgotten_after_it` and 6 more | handfest-mcp/tests/domain_profile_refusal_tests.rs:340 assertion left == right failed |
