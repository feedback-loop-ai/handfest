# Limits over a period: delivery record

HF-206 lets a signed grant limit calls or spending within any stretch of time of a stated length. The [reference](windowed-limits.md) describes the use. This record holds what was observed, which choices were made, what other stories must recheck and which documents are stale.

| Revision | SHA |
| --- | --- |
| Planning base | `7853add27e31511707a8bcc7044b64c310ae45e0` |
| Last change to production code on the story's own base (comments apart) | `a87ceb9` |
| Documents, their check and the source comments | `11bb09a` |
| Last change to tests, measured below unless a row says otherwise | `6b5e7f850817b02ba08c664a81ae882ac7232687` |

Every result was observed on 23 December 2026 by the implementer, with synthetic data, disposable keys and no network.

## Result

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `hf206_canonical_text_round_trips`, `hf206_non_canonical_spellings`, `hf206_built_limits_obey_the_text_rules`, `hf206_lifetime_values_are_the_bases` |
| SC-002 | Met | `scripts/check-hf206-prior-program.py` |
| SC-003 | Met | `hf206_closed_edge`, `hf206_generated_sequences_keep_every_window` |
| SC-004 | Met | `hf206_clock_rows`, `hf206_two_backwards_examples`, `hf206_far_ahead_permit_locks_then_leaves`, `hf206_offset_writers` |
| SC-005 | Met | `hf206_reads_history_after_taking_the_lock`, `hf206_concurrent_last_slot`, `hf206_siblings_share_one_slot`, `hf206_every_write_path_agrees`, `hf206_reopened_ledger_refuses`, `hf206_layout_and_frame_unchanged` |
| SC-006 | Met | `hf206_carried_mandate_is_unknown`, `hf206_gate_refuses_unsupplied_usage`, `hf206_contradicting_history_is_an_error`, `hf206_unlinked_chain_records_the_gate_denial` |
| SC-007 | Met | `hf206_delegation_rows`, `hf206_delegation_equals_exhaustive_search`, `hf206_unrepresentable_products_are_refused`, `hf206_full_ancestor_refuses_child` |
| SC-008 | Met | `hf206_combined_limits_report_the_first_failure`, `hf206_lifetime_values_are_the_bases` |
| SC-009 | Met | `hf206_replay_reproduces_every_frame`, `hf206_window_usage_changes_the_digest` |
| SC-010 | Met | `hf206_selection_skips_full_and_unknown`, `hf206_order_ignores_usage`, `hf206_contradiction_refuses_the_set`, `hf206_candidates_share_an_ancestor_window` |
| SC-011 | Met | `hf206_no_window_reads_no_history`, `hf206_one_pass_decodes_only_naming_receipts`, and the [measurement](#measurement) |
| SC-012 | Met | `scripts/check-hf206-documents.py` with `--self-test`, and the [search](#search-for-false-sentences) |
| SC-013 | Met | [Gates](#gates), [coverage](#coverage-of-changed-code) and [guard removals](#guard-removals), measured on the story's own base. What changed when it was joined with HF-203 and HF-212, and in the reviews, is under [Rechecks](#rechecks-for-other-stories) with a trial for each guard |
| SC-014 | Met | `hf206_fmt_sign_verify_check_audit`, `hf206_approver_signs_the_canonical_window`, `hf206_mcp_enforces_and_lists_as_before`, `hf206_exec_enforces`, `hf206_http_enforces`, `hf206_profile_checks_windowed_sum_unit` |

## Measurement

`hf206_decision_cost` in `crates/handfest-ledger/src/window_cost_tests.rs` builds a ledger, makes one decision to warm up, and then times one decision without a limit over a period and one with it on the same file. One receipt in ten names the limited grant. The test asserts verdicts and read counts, and no time. It ran once for each size with `HF206_RECEIPTS` set, in a release build.

| Receipts | File in bytes | Without | With |
| ---: | ---: | ---: | ---: |
| 1,000 | 581,632 | 11.28 ms | 16.24 ms |
| 10,000 | 5,201,920 | 18.95 ms | 21.02 ms |
| 100,000 | 51,396,608 | 55.15 ms | 126.31 ms |

The machine has an AMD Ryzen Threadripper PRO 3995WX, limited to 8 cores here. The ledger lay on an ext4 file system on a local logical volume. The largest time is about 2.5% of the 5 seconds that another writer waits for the lock. These are single readings and vary with the disk.

## Gates

| Command | Exit | Tests passed |
| --- | ---: | ---: |
| `cargo fmt --all -- --check` | 0 | |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | 0 | |
| The same with `--all-features` | 0 | |
| `cargo check -p handfest-core --no-default-features --locked --offline` | 0 | |
| The same with `--target thumbv7em-none-eabihf` | 0 | |
| `cargo test -p handfest-core --no-default-features --locked --offline` | 0 | 396 |
| `cargo test --workspace --locked --offline --no-fail-fast` at `6b5e7f8` | 0 | 2140 |
| The same with `--all-features`, at `11bb09a` | 0 | 2163 |
| `python3 -I scripts/check-hf206-prior-program.py` | 0 | |
| `python3 -I scripts/check-hf206-documents.py`, also with `--self-test` | 0 | |
| `python3 -I scripts/check-hf205-documents.py`, also with `--self-test` | 0 | |
| `python3 -I scripts/check-hf202-documents.py`, also with `--self-test` | 0 | |

Formatting, Clippy and the core checks were run at `11bb09a` too, and Clippy again on core after the last test change. The workspace runs include the focused commands of the quickstart. The change after `11bb09a` adds one test and moves one line link.

**Failures of existing tests.** Two tests that this story did not write or change failed once each, with the same message: `ledger busy: … could not be read within the 5 s wait for writers`.

| Test | When | Other runs |
| --- | --- | --- |
| `readers_beside_an_upgrade_wait_and_see_one_whole_format` in `handfest-ledger` | A default workspace run at `4fc292a` | Passed three times alone directly afterwards, and in both later workspace runs |
| `audit_snapshot_stays_consistent_under_concurrent_writes` in `handfest-ledger`, `ledger_tests` | The second all-features coverage build at `6b5e7f8` | Passed in all three workspace runs and in the coverage runs at `11bb09a` |

Both read a ledger beside writers, with grants that have no limit over a period. Such a decision reads no history. The product's 5 second wait ran out on a busy disk. It was not shown that the planning base fails in the same way under the same load. The wait came with `93dfd93`, before this story, so the finding belongs to the owner of the ledger's read path. No test, assertion or timeout was removed, relaxed, ignored, serialized or retried. `hf903_http_tests` of HF-103 passed in every run.

**Unchanged files.** `git diff --exit-code` from the planning base is empty for every Cargo file and for the fixture directories of core, ledger, `handfest-pep` and the command.

**File sizes.** The largest production file that this story changed is `crates/handfest-ledger/src/lib.rs` with 769 lines. The largest test file is core `window_limit_tests.rs` with fewer than 900.

**The review packet fails on both trees.** `scripts/check-review-packet.py` reports `passed=9 failed=1 not_verified=5` at the planning base and here, for the same seven files: `crates/handfest-anchors/src/lib.rs`, core `lib.rs`, `gate.rs`, `gate/evaluation.rs` and `gate_errors.rs`, `Cargo.toml` and `Cargo.lock`. This story moves core `lib.rs` and `gate.rs` further and adds no failing row.

## Coverage of changed code

Measured with `cargo +nightly-2026-10-22 llvm-cov --branch` in a disposable copy of `6b5e7f8`, with default and with all features, each with its own target directory. It ran the tests of `handfest-core`, `handfest-ledger` and `handfest-pep` and the example `domain_profile_migration`, which hold every production line that this story changed. The count takes the lines and branch arms that differ from the planning base. The all-features part stopped at the second failure listed above, so its later ledger tests did not run. The complete pair of runs at `11bb09a` missed the same four lines, and three arms that the test added since then reaches.

| | Changed | Reached |
| --- | ---: | ---: |
| Lines | 490 | 486 |
| Branch arms | 84 | 84 |

| Not reached | Reason |
| --- | --- |
| Core `gate/evaluation/quota.rs:145` | The refusal of a negative sum limit. No mandate with one can be built, and the check was there before |
| Ledger `window.rs:82` | The error of the query for a carried counter. The layout check at the start of the same transaction refuses a ledger in which that query fails |
| Example `walkthrough/review.rs:520-521` | The two match arms run only when the example reviews the guide's prepared inputs, which this measurement did not make. They name the new variants, and the code stays the same for the old ones |

## Search for false sentences

The command of the [quickstart](../../specs/079-hf-206/quickstart.md#search-again) ran on the delivered text. It printed 918 blocks in 282 files, 399 of them source comments. The 322 blocks outside the new files that name a quota, usage, a budget, a counter, a lifetime, a decision time, a sum or exhaustion were read. The other blocks matched only on words such as `count`, `total`, `prior` or `clock`. For 280 of them the text around the match was read, and none is about the usage of a limit in a way that this story makes false. The rest lie in the anchor and approver crates, the P-256 documents and test files. They were judged by their place and not read one by one.

All 18 rows of the [plan's table](../../specs/079-hf-206/plan.md#sentences-and-comments-that-become-false) are corrected. The search and the reading added these:

| File | What was changed |
| --- | --- |
| `docs/guides/embedding-facts.md` | The duty to pass true prior usage now says that a limit over a period needs its own usage |
| Core `gate.rs`, `QuotaSnapshot` | The summary now names both kinds of usage |
| `docs/reference/cli.md`, `fmt` | A draft may state a period in any unit |
| `specs/architecture.md` | The line link into ledger `write.rs` moved by two lines |

## Choices

| Choice | Alternative not taken |
| --- | --- |
| The spelling `in any 1 hour` | `per 1 hour`, which often means a fixed period |
| Units up to a day, from 1 second to 366 days | Seconds only, or hours as the largest unit |
| A zero limit, and two limits for one measure and period, are refused | Accept them as redundant text |
| A sliding window whose closed edge still counts | A period that starts on the hour or at signing, which allows twice the limit around a boundary. An open edge, which lets one more call into a true hour |
| The counted time never runs backwards, so a permit far ahead can lock a limit | Count each permit by its own time, which lets extra permits through after a clock goes back |
| The time is read before the ledger is locked | Read it inside. That tightens the guarantee in true time and changes the calls that two other stories also change |
| An earlier time than the newest charge is not refused | Refuse it. Honest callers that waited for the lock would be refused |
| Usage is derived from the receipts, so work grows with the ledger | A table of charges by time, which needs a new ledger layout |
| The two quota refusal codes are used again | New codes, which earlier readers reject |
| Unknown carried usage refuses the limit | Use the version 1 times for calls |
| No display of usage, no retry time, no judgment of limits in `audit` | Show them. A retry time tells when others used a shared grant |
| One child limit must satisfy each parent limit | Prove that two together do |

## Rechecks for other stories

The [spec](../../specs/079-hf-206/spec.md#integration-rechecks) and the [plan](../../specs/079-hf-206/plan.md#recheck-list) give the full list. Each row is for the tree that holds both changes.

| Story | Recheck |
| --- | --- |
| HF-203 | Done. The resource gate loads the usage of each period in its own transaction, at the time that it reads there, and returns it. `hf206_the_gate_holds_a_limit_over_a_period` covers the ledger with a witness and without |
| HF-205 | Done. A choice among several chains loads the usage of every candidate |
| HF-212 | Done. The record has the optional member `window_usage`, and replay counts the periods again with `WindowTally`. `hf206_decisions_under_limits_over_a_period_are_reproduced`, `hf206_a_refusal_for_unknown_usage_is_reproduced`, `hf206_a_profiled_record_holds_the_usage_of_its_periods` and `hf206_usage_over_periods_has_one_encoding` cover it |
| HF-207 | The lookup of an operation goes before the usage is read. A returned permit appends no receipt and uses no slot |
| HF-911 | No prompt code or statement changed here. Run the approver test of this story on the merged tree |
| HF-208 | A recheck during a wait must not charge. **Checked on the tree that holds both stories:** a check and the last judgment before a use charge nothing (`an_expiry_or_a_stored_revocation_ends_each_idle_wait_with_one_denial`, `each_event_has_its_own_receipt_and_charge_before_its_use`), and that judgment gets the usage that the committing transaction read (`a_limit_over_a_period_holds_on_a_stream`) |
| HF-210 | A profiled grant still needs an enforcement point that accepts it |
| HF-103 | It owns the load-sensitive HTTP tests. The new HTTP test has no time limit of its own |

**The record keeps version 1.** HF-212 planned a new version for this change. No release has written version 1 yet, and a record without a limit over a period keeps its exact bytes, so the member was added before the format is first released. A build of the source from between the two changes reports a record with the member as unreadable, and never as reproduced.

Each guard of the joined parts was broken alone on a disposable copy, and the named test failed:

| Guard broken | Test that failed |
| --- | --- |
| The gate loads the usage of a period | `hf206_the_gate_holds_a_limit_over_a_period` |
| The gate counts at the time of its decision | The same |
| Replay counts at the time of the decision | `hf206_decisions_under_limits_over_a_period_are_reproduced` |
| Replay counts only the receipts before the decision | The same |
| Replay states no count for a grant with version 1 permits | `hf206_a_refusal_for_unknown_usage_is_reproduced` |
| A profiled record holds only the grants of its chain | `hf206_a_profiled_record_holds_the_usage_of_its_periods` |
| A record names the usage of periods only when there is one | `hf206_usage_over_periods_has_one_encoding` |
| The rows of that usage and the entries of a row are bounded | `hf206_usage_over_periods_is_bounded` |

A review found that a sum over a period could outgrow the stored total of its grant. The request then failed with a ledger error, was not recorded, and stopped a selection before its next chain. The gate now refuses it. The same trials were made for this guard:

| Guard broken | Test that failed |
| --- | --- |
| The total of the grant must take the amount | `hf206_a_total_that_cannot_grow_refuses`, `hf206_a_total_that_cannot_grow_is_a_recorded_refusal` |
| The evidence states the total that refused | `hf206_a_total_that_cannot_grow_refuses` |
| Unknown usage refuses before the total is judged | The same |
| A tally that met a contradiction supplies nothing | `hf206_tally_reports_contradicting_receipts` |
| One ID finds the history of a linked chain | `hf206_a_linked_chain_is_found_by_one_id` |
| Replay refuses a history that contradicts the grant | `hf206_a_history_that_contradicts_its_grant_is_not_reproduced` |
| The gate decides nothing on a contradicting history | `hf206_the_gate_decides_nothing_on_a_contradicting_history` |

The refusal of a negative bound of a sum over a period, in `lattice/mod.rs`, has no test. No mandate with one can be built. The arm is there because the match names every kind of limit.

## Stale documents

These stay unedited until the refresh before the release rehearsal.

* `docs/product-brief.md`: the HF-206 roadmap row, the open question on issue 20, the member rows of `handfest-core`, `handfest-ledger`, `handfest-pep` and `handfest-cli`, the "Embedded resource authorization" gap row, and the line links into `gate.rs`, `write.rs` and the other files that this story moved.
* `docs/reference/p256-review-packet.md`: the digest rows and expected results of core `lib.rs` and `gate.rs`.

## Guard removals

Each row removed one guard in a disposable copy of the named revision with its own target directory, ran the numbered command and required the named test to fail. The copy was then deleted. The unchanged copy passed each command first. One guard needed a stronger test, and its two rows show both runs. The code under each guard had not changed when the story left its own base. Later changes and their trials are under [Rechecks](#rechecks-for-other-stories).

| Command | `cargo test --locked --offline` with |
| ---: | --- |
| 1 | `-p handfest-core --test window_limit_tests` |
| 2 | `-p handfest-core --test window_delegation_tests` |
| 3 | `-p handfest-core --test hf206_lifetime_vector_tests` |
| 4 | `-p handfest-ledger --lib window` |
| 5 | `-p handfest-ledger --test window_limit_tests` |
| 6 | `-p handfest-cli --test window_limit_cli_tests` |
| 7 | `-p handfest-mcp --test window_limit_mcp_tests` |
| 8 | `-p handfest-exec --test window_limit_exec_tests` |
| 9 | `-p handfest-http --test window_limit_http_tests` |
| 10 | `-p handfest-approver --test window_limit_approver_tests` |

| Criterion | Revision | Guard | Edit | Command | Failing test | Assertion |
| --- | --- | --- | --- | ---: | --- | --- |
| SC-001 | `6a07718` | largest unit | `window_length.rs`: `seconds.is_multiple_of(*unit)` becomes `*unit == 1` | 1 | `hf206_canonical_text_round_trips` | `window_limit_tests.rs:82` |
| SC-001 | `6a07718` | longest length | `window_length.rs`: `.filter(\|seconds\| *seconds <= MAX_SECONDS)` becomes `.filter(\|_\| true)` | 1 | `hf206_non_canonical_spellings` | `window_limit_tests.rs:173` |
| SC-001 | `6a07718` | shortest length | `window_length.rs`: `.and_then(NonZeroU32::new)` becomes `.and_then(\|seconds\| NonZeroU32::new(seconds.max(1)))` | 1 | `hf206_non_canonical_spellings` | `window_limit_tests.rs:173` |
| SC-001 | `6a07718` | two bounds for one measure and length | `mandate.rs`: `earlier.is_some_and(\|earlier\| earlier != quota)` becomes `earlier.is_some_and(\|_\| false)` | 1 | `hf206_non_canonical_spellings` | `window_limit_tests.rs:173` |
| SC-001 | `6a07718` | zero sum bound | `mandate.rs`: `if *max == Decimal::ZERO {` becomes `if *max == Decimal::ZERO && false {` | 1 | `hf206_non_canonical_spellings` | `window_limit_tests.rs:173` |
| SC-001 | `6a07718` | zero call bound | `mandate.rs`: `NonZeroU64::new(max).ok_or_else(zero_window_bound)?` becomes `NonZeroU64::new(max.max(1)).ok_or_else(zero_window_bound)?` | 1 | `hf206_non_canonical_spellings` | `window_limit_tests.rs:173` |
| SC-003 | `6a07718` | closed edge | `window.rs`: `counted_time >= now.saturating_sub` becomes `counted_time > now.saturating_sub` | 1 | `hf206_closed_edge` | `window_limit_tests.rs:393` |
| SC-003 | `6a07718` | counted time | `window.rs`: `history.counted_time.max(receipt.timestamp())` becomes `receipt.timestamp()` | 1 | `hf206_generated_sequences_keep_every_window` | `window_limit_tests.rs:448` |
| SC-003 | `6a07718` | newer charges count | `window.rs`: `counted_time >= now.saturating_sub(i64::from(window.seconds()))` becomes `counted_time <= now && counted_time >= now.saturating_sub(i64::from(window.seconds()))` | 1 | `hf206_generated_sequences_keep_every_window` | `window_limit_tests.rs:448` |
| SC-003 | `6a07718` | missing charge | `window.rs`: `.ok_or_else(\|\| WindowError::MissingCharge { mandate_id, unit: unit.clone(), field: field.clone(), })?;` becomes `.cloned(); let Some(charge) = charge else { continue };` | 1 | `hf206_tally_reports_contradicting_receipts` | `window_limit_tests.rs:500` |
| SC-004 | `ff87bd1` | count by the own time of a permit | `window.rs`: `history.counted_time.max(receipt.timestamp())` becomes `receipt.timestamp()` | 5 | `hf206_two_backwards_examples` | `window_limit_tests.rs:104` |
| SC-004 | `ff87bd1` | the same, far ahead | `window.rs`: `history.counted_time.max(receipt.timestamp())` becomes `receipt.timestamp()` | 5 | `hf206_far_ahead_permit_locks_then_leaves` | `window_limit_tests.rs:160` |
| SC-004 | `ff87bd1` | count only charges up to the time of the request | `window.rs`: `counted_time >= now.saturating_sub(i64::from(window.seconds()))` becomes `counted_time <= now && counted_time >= now.saturating_sub(i64::from(window.seconds()))` | 5 | `hf206_two_backwards_examples` | `window_limit_tests.rs:96` |
| SC-004 | `ff87bd1` | open edge, equal clocks and jumps | `window.rs`: `counted_time >= now.saturating_sub` becomes `counted_time > now.saturating_sub` | 5 | `hf206_clock_rows` | `window_limit_tests.rs:122` |
| SC-004 | `ff87bd1` | open edge, offset writers | `window.rs`: `counted_time >= now.saturating_sub` becomes `counted_time > now.saturating_sub` | 5 | `hf206_offset_writers` | `window_limit_tests.rs:178` |
| SC-005 | `ff87bd1` | counters and history read before the lock | `write.rs`: `self.write( \|tx, load_hashes, authenticator\| { let pre_state = before_insert(load_hashes)?; let tip = load_…` becomes `let early = { let (conn, _) = self.connection_mut()?; let tx = conn.transaction()?; let ids: Vec<MandateId> =…` (with 1 more to compile) | 4 | `hf206_reads_history_after_taking_the_lock` | `window_tests.rs:65` |
| SC-005 | `ff87bd1` | the same, last slot raced | `write.rs`: `self.write( \|tx, load_hashes, authenticator\| { let pre_state = before_insert(load_hashes)?; let tip = load_…` becomes `let early = { let (conn, _) = self.connection_mut()?; let tx = conn.transaction()?; let ids: Vec<MandateId> =…` (with 1 more to compile) | 5 | `hf206_concurrent_last_slot` | `window_limit_tests.rs:232` |
| SC-005 | `ff87bd1` | the root window is not judged | `quota.rs`: add `if hop == 0 { return Ok(()); }` | 5 | `hf206_siblings_share_one_slot` | `window_limit_tests.rs:246` |
| SC-005 | `ff87bd1` | no derivation in the selection transaction | `write_select.rs`: `load_window_usage(tx, chains, eval.now, &mut usage)?;` becomes `drop(chains);` | 5 | `hf206_every_write_path_agrees` | `window_limit_tests.rs:330` |
| SC-005 | `ff87bd1` | history not read after a restart | `window.rs`: `WHERE {filter} ORDER BY seq` becomes `WHERE ({filter}) AND 0 ORDER BY seq` | 5 | `hf206_reopened_ledger_refuses` | `window_limit_tests.rs:79` |
| SC-005 | `ff87bd1` | another column in the receipt table | `schema.rs`: `frame BLOB NOT NULL, detail TEXT,` becomes `frame BLOB NOT NULL, detail TEXT, note TEXT,` | 5 | `hf206_layout_and_frame_unchanged` | `window_limit_tests.rs:366` |
| SC-006 | `6a07718` | missing calls read as zero | `quota.rs`: `usage.window_calls(&mid, *window)` becomes `usage.window_calls(&mid, *window).or(Some(0))` | 1 | `hf206_gate_refuses_unsupplied_usage` | `window_limit_tests.rs:705` |
| SC-006 | `6a07718` | missing sum read as zero | `quota.rs`: `usage.window_sum(&mid, unit, field, *window)` becomes `usage.window_sum(&mid, unit, field, *window).or(Some(Decimal::ZERO))` | 1 | `hf206_gate_refuses_unsupplied_usage` | `window_limit_tests.rs:705` |
| SC-006 | `ff87bd1` | carried mandates are not left out | `window.rs`: `has_window(ast) && !has_carried_calls(tx, id)?` becomes `has_window(ast) && (has_carried_calls(tx, id)? \|\| true)` | 5 | `hf206_carried_mandate_is_unknown` | `window_limit_tests.rs:79` |
| SC-006 | `ff87bd1` | count not compared | `window.rs`: `if tally.permits(&id) != usage.calls_for(&id) {` becomes `if tally.permits(&id) != usage.calls_for(&id) && false {` | 4 | `hf206_contradicting_history_is_an_error` | `window_tests.rs:142` |
| SC-006 | `ff87bd1` | total not compared | `window.rs`: `if total != usage.sum_for(&id, unit, field) {` becomes `if total != usage.sum_for(&id, unit, field) && false {` | 4 | `hf206_contradicting_history_is_an_error` | `window_tests.rs:142` |
| SC-006 | `ff87bd1` | missing charge passed over | `window.rs`: `tally.observe(&receipt).map_err(contradiction)?;` becomes `let _ = tally.observe(&receipt).map_err(contradiction);` | 4 | `hf206_contradicting_history_is_an_error` | `window_tests.rs:141` |
| SC-006 | `ff87bd1` | undecodable frame passed over | `window.rs`: `let receipt = ReceiptV2::decode(&frame).map_err(\|err\| { LedgerError::Integrity(format!("receipts_v2 seq {se…` becomes `let _ = seq; let Ok(receipt) = ReceiptV2::decode(&frame) else { continue };` | 4 | `hf206_contradicting_history_is_an_error` | `window_tests.rs:159` |
| SC-006 | `ff87bd1` | only the first tracked mandate is a head | `window.rs`: `if !covered {` becomes `if !covered && heads.is_empty() {` | 4 | `hf206_unlinked_chain_records_the_gate_denial` | `window_tests.rs:181` |
| SC-007 | `6a07718` | the + 1 of k | `window_length.rs`: `(u64::from(self.seconds()) + 1) + 1` becomes `(u64::from(self.seconds()) + 1)` | 2 | `hf206_delegation_equals_exhaustive_search` | `window_delegation_tests.rs:225` |
| SC-007 | `6a07718` | the C + 1 of k | `window_length.rs`: `(u64::from(self.seconds()) + 1) + 1` becomes `u64::from(self.seconds()) + 1` | 2 | `hf206_delegation_equals_exhaustive_search` | `window_delegation_tests.rs:225` |
| SC-007 | `6a07718` | window child under a lifetime parent | `mod.rs`: `(Quota::Calls(_), Quota::WindowCalls { .. }) \| (Quota::Sum` becomes `(Quota::Calls(_), Quota::WindowCalls { .. }) => true, (Quota::Sum` | 2 | `hf206_other_pairs_never_narrow` | `window_delegation_tests.rs:152` |
| SC-007 | `6a07718` | unrepresentable product of calls | `mod.rs`: `.is_some_and(\|burst\| burst <= p_max.get())` becomes `.is_none_or(\|burst\| burst <= p_max.get())` | 2 | `hf206_unrepresentable_products_are_refused` | `window_delegation_tests.rs:190` |
| SC-007 | `6a07718` | unrepresentable product of sums | `mod.rs`: `.is_some_and(\|burst\| burst <= *p_max)` becomes `.is_none_or(\|burst\| burst <= *p_max)` | 2 | `hf206_unrepresentable_products_are_refused` | `window_delegation_tests.rs:190` |
| SC-007 | `ff87bd1` | the window of an ancestor is not judged | `quota.rs`: add `if hop == 0 { return Ok(()); }` | 5 | `hf206_full_ancestor_refuses_child` | `window_limit_tests.rs:495` |
| SC-008 | `6a07718` | window lines before lifetime lines | `mandate.rs`: `self.limits.sort();` becomes `self.limits.sort_by_key(\|quota\| (quota.window().is_none(), quota.clone()));` | 1 | `hf206_combined_limits_report_the_first_failure` | `window_limit_tests.rs:593` |
| SC-008 | `6a07718` | suffix on a lifetime reason | `quota.rs`: `None => Ok(()),` becomes `None => f.write_str(" in total"),` | 3 | `hf206_lifetime_values_are_the_bases` | `hf206_lifetime_vector_tests.rs:403` |
| SC-009 | `6a07718` | absent call value for a window | `quota.rs`: `ev.observe_call_prior(hop, ordinal, prior);` becomes `ev.observe_call_prior(hop, ordinal, None);` | 1 | `hf206_window_usage_changes_the_digest` | `window_limit_tests.rs:747` |
| SC-009 | `6a07718` | absent sum value for a window | `quota.rs`: `ev.observe_sum_prior(hop, ordinal, unit, field, prior);` becomes `ev.observe_sum_prior(hop, ordinal, unit, field, None);` | 1 | `hf206_window_usage_changes_the_digest` | `window_limit_tests.rs:747` |
| SC-009 | `ff87bd1` | receipts out of recorded order | `window.rs`: `ORDER BY seq` becomes `ORDER BY seq DESC` | 5 | `hf206_replay_reproduces_every_frame` | `window_limit_tests.rs:572` |
| SC-010 | `ff87bd1` | only the first candidate is tracked | `write_select.rs`: `set.candidates().iter().map(\|one\| one.chain());` becomes `set.candidates().iter().take(1).map(\|one\| one.chain());` | 5 | `hf206_selection_skips_full_and_unknown` | `window_limit_tests.rs:603` |
| SC-010 | `ff87bd1` | a contradiction is passed over | `write_select.rs`: `load_window_usage(tx, chains, eval.now, &mut usage)?;` becomes `let _ = load_window_usage(tx, chains, eval.now, &mut usage);` | 5 | `hf206_contradiction_refuses_the_set` | `window_limit_tests.rs:685` |
| SC-010 | `ff87bd1` | the least used candidate goes first | `select.rs`: `for candidate in set.candidates() {` becomes `let mut order: Vec<_> = set.candidates().iter().collect(); order.sort_by_key(\|one\| inputs.usage.calls_for(&…` | 5 | `hf206_order_ignores_usage` | did not fail; the test was made stronger and the row for `b057f6a` shows it failing |
| SC-010 | `ff87bd1` | the shared ancestor is not judged | `quota.rs`: add `if hop == 0 { return Ok(()); }` | 5 | `hf206_candidates_share_an_ancestor_window` | `window_limit_tests.rs:727` |
| SC-010 | `b057f6a` | the least used candidate goes first | `select.rs`: `for candidate in set.candidates() {` becomes `let mut order: Vec<_> = set.candidates().iter().collect(); order.sort_by_key(\|one\| inputs.usage.calls_for(&…` | 5 | `hf206_order_ignores_usage` | `window_limit_tests.rs:666` |
| SC-011 | `ff87bd1` | every mandate is tracked | `window.rs`: `.any(\|limit\| limit.window().is_some())` becomes `.any(\|_\| true)` | 4 | `hf206_no_window_reads_no_history` | `window_tests.rs:227` |
| SC-011 | `ff87bd1` | no filter by mandate | `window.rs`: `WHERE {filter} ORDER BY seq` becomes `WHERE ({filter}) OR 1 ORDER BY seq` | 4 | `hf206_one_pass_decodes_only_naming_receipts` | `window_tests.rs:264` |
| SC-014 | `6a07718` | profile checks ignore a windowed sum | `mandate.rs`: `Self::Calls(_) \| Self::WindowCalls { .. } => None, Self::Sum { unit, field, .. } \| Self::WindowSum { unit, …` becomes `Self::Calls(_) \| Self::WindowCalls { .. } \| Self::WindowSum { .. } => None, Self::Sum { unit, field, .. } =…` | 1 | `hf206_profile_checks_windowed_sum_unit` | `window_limit_tests.rs:788` |
| SC-014 | `4fc292a` | no derivation in write.rs | `write.rs`: remove `load_window_usage(tx, [eval.chain], eval.now, &mut usage)?;` (with 2 more to compile) | 6 | `hf206_fmt_sign_verify_check_audit` | `window_limit_cli_tests.rs:132` |
| SC-014 | `4fc292a` | no derivation in write.rs | `write.rs`: remove `load_window_usage(tx, [eval.chain], eval.now, &mut usage)?;` (with 2 more to compile) | 7 | `hf206_mcp_enforces_and_lists_as_before` | `window_limit_mcp_tests.rs:91` |
| SC-014 | `4fc292a` | no derivation in write.rs | `write.rs`: remove `load_window_usage(tx, [eval.chain], eval.now, &mut usage)?;` (with 2 more to compile) | 8 | `hf206_exec_enforces` | `window_limit_exec_tests.rs:79` |
| SC-014 | `4fc292a` | no derivation in write.rs | `write.rs`: remove `load_window_usage(tx, [eval.chain], eval.now, &mut usage)?;` (with 2 more to compile) | 9 | `hf206_http_enforces` | `window_limit_http_tests.rs:85` |
| SC-014 | `4fc292a` | a call window rendered without its clause | `render.rs`: `"{max} {word} in any {window}"` becomes `"{max} {word} in any 0{window}"` | 10 | `hf206_approver_signs_the_canonical_window` | `window_limit_approver_tests.rs:72` |

For SC-002, a copy of `4fc292a` rendered a call limit without its `in any` clause. `python3 -I scripts/check-hf206-prior-program.py` then exited 1 with `FAILED: not a denial by the window`. For SC-012, `scripts/check-hf206-documents.py --self-test` removes each of its 64 statements and puts back each of its 18 replaced sentences, one at a time, and each is noticed.
