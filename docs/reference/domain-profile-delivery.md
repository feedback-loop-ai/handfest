# Domain profile delivery record

HF-201 lets a mandate pin a versioned domain vocabulary. The [guide](../guides/domain-profiles.md) describes its use. This record holds what was observed on the merged tree, what stays uncovered and what is still unverified.

| Revision | Full SHA |
| --- | --- |
| Compatibility baseline, HF-905 | `fb754e0f003d5d3eb3245dfddefac0175f2a6125` |
| Delivery base, main | `dbc2824a124df42f990b80e2edd42c78339e1576` |
| Review packet content | `a5fadd82627fe6b41a3dfe00aec59f7898008591` |
| Measured revision | `0316ea5ef5f6e274129bce3d65ba3ac6dd06f372` |

Main was merged into HF-201 in `9a5a308` and `c8a635d`. Every result was observed on 23 December 2026 at the measured revision unless its row names another. Source reads were made at `8f6458452b28ba2489f82da699db14a112f415a0`. The results are the implementer's.

The code has changed since the measured revision:

| Revision | Change |
| --- | --- |
| `774186729d87a7f733b6bb227bf7ea21dc95a8b6` | Merge of main `0501436` with HF-108 and HF-902, product code included |
| `2bd175e78185e1fd7f78dcb15706d8e42b22416c` | Answers to the second review: the walkthrough and the text of one refusal in core `profile/validation.rs`, with tests and documents |
| `7a0c8abd58b8bd98c8d482f6812c8fb54a9d469a` | Merge of main `89f3662` with HF-903, product code included |
| The commit after it | Answers to the review of `2bd175e`: the walkthrough's rendering, a test and documents |

After each merge the workspace gates and [both replays](#replays) were repeated, and the [rechecks](#rechecks-after-hf-108-hf-902-and-hf-903) name the tests of each combination. The source reads, the write and winner observations, the coverage and the mutation runs below were not repeated as a whole. They describe the measured revision, and HF-108 and HF-903 have since changed files that they name. Files of the review packet have changed too, so its check fails until it is reissued.

A first independent review judged `cc4d3948d1983ad31e7aeada0f88f7a4d1a4c34e`, and [its findings](#review-findings) are answered here. A second one judged `5fa17447`, and its findings are [answered too](#findings-of-the-second-review). A third one judged `2bd175e`, and its [findings](#findings-of-the-third-review) are answered as well. The review of the merge with HF-903 at `dc616af` stopped before its last seat gave a verdict. Its two reviewers found one wrong statement about `handfest-mcp` in this record and small wording errors, which are corrected.

## Result

| Criterion | Outcome | Shown by |
| --- | --- | --- |
| SC-001 | Met | `checked_in_examples_authenticate_resolve_and_decide_offline`, `an_altered_binding_fails_at_the_anchor`, `checked_in_examples_format_sign_and_verify_with_their_exact_pin` |
| SC-002 | Met | `registry_resolves_only_the_exact_pinned_revision`, `every_stale_property_fails_its_pin_and_the_original_bytes_still_resolve`, `registry_checks_duplicates_then_digests_then_bodies_and_publishes_nothing_on_failure`, `a_catalog_is_accepted_or_refused_as_a_whole` |
| SC-003 | Met | `concrete_requests_must_use_the_declared_vocabulary`, `required_observations_need_trust_producer_value_type_and_unit`, `every_grant_term_must_fit_the_pinned_vocabulary` |
| SC-004 | Met | `links_require_the_same_pin_id_digest_and_presence`, `each_link_checks_budget_then_pin_then_terms_and_links_run_root_first`, `authentic_delegation_keeps_one_pin_and_narrows_every_term` |
| SC-005 | Met | [Both replays](#replays), the five filters on both revisions, the [write and winner observations](#write-and-winner-observations), and the workspace gates |
| SC-006 | Met | The 64 tests of the `domain_profile_migration` target, and the system-call observation of a three-hop release |
| SC-007 | Met | [Entry points](#entry-points) |
| SC-008 | Met | [Coverage](#coverage-of-changed-code) and [mutations](#mutations) |
| SC-009 | Every row observed. One change of meaning needs independent review | [Integration rechecks](#integration-rechecks) |

The tests named for SC-001 to SC-004 run in the workspace gates. These commands run their suites alone. The [quickstart](../../specs/074-hf-201/quickstart.md) has the commands of the other criteria.

```bash
cargo test --locked --offline -p handfest-core --test domain_profile_tests --test domain_profile_gate_tests
cargo test --locked --offline -p handfest-pep --test domain_profile_delivery_tests
cargo test --locked --offline -p handfest-cli --test domain_profile_cli_tests --test domain_profile_migration
```

## Workspace gates

All commands ran with `--locked --offline`, rustc 1.98.0 and temporary files in memory. Each exited 0. No test failed or was ignored.

| Command | Tests passed |
| --- | --- |
| `cargo fmt --all -- --check` | |
| `cargo clippy --workspace --all-targets -- -D warnings`, default and `--all-features` | |
| `cargo clippy -p handfest-core --all-targets --no-default-features -- -D warnings` | |
| `cargo check -p handfest-core --no-default-features`, native and `thumbv7em-none-eabihf` | |
| `cargo test --workspace` | 1266 |
| `cargo test --workspace --all-features` | 1279 |
| `cargo test -p handfest-core --no-default-features` | 268 |
| `cargo test -p handfest-ledger --features witness-ots` | 201 |
| `cargo test -p handfest-cli --features witness-ots` | 205 |
| `bash plugins/tests/test-hooks.sh` | 34 |

A source copy without Git history or an old binary passed four profile suites, two in `handfest-pep` and two in `handfest-cli`. A checkout with `core.autocrlf` kept the four example files byte for byte. Removing any one of the four rules in `docs/examples/domain-profiles/.gitattributes` made the check of that file fail.

## Entry points

No trial loads a definition. Chains have three hops, valid signatures and the same terms, and differ only in which hops pin the profile. "Mismatch 0→1" stands for `hop 0 -> 1: attenuation check failed: profile mismatch: ...`, the first broken link. The daemon, `sign` and `request` take one draft instead of a chain.

| Entry point | Pinned | Refusal | No effect | Unprofiled control |
| --- | --- | --- | --- | --- |
| Core `authorize`, `authorize_with_revocations` | all | `profile_context_required` | Usage input unchanged | Permit |
| Core `authorize`, `authorize_with_revocations` | root | mismatch 0→1, parent pinned | Usage input unchanged | Permit |
| Core `authorize`, `authorize_with_revocations` | middle | mismatch 0→1, child pinned | Usage input unchanged | Permit |
| Core `authorize`, `authorize_with_revocations` | leaf | mismatch 1→2, child pinned | Usage input unchanged | Permit |
| Core `authorize_v2`, `authorize_v2_with_revocations` | all | `InvalidMandate` (code 30 since HF-202) | No charges, receipt round trips | Permit, 3 charges |
| Core `authorize_v2`, `authorize_v2_with_revocations` | root | `Attenuation` | No charges, receipt round trips | Permit, 3 charges |
| Core `authorize_v2`, `authorize_v2_with_revocations` | middle | `Attenuation` | No charges, receipt round trips | Permit, 3 charges |
| Core `authorize_v2`, `authorize_v2_with_revocations` | leaf | `Attenuation` | No charges, receipt round trips | Permit, 3 charges |
| Ledger `evaluate_and_record`, `evaluate_and_record_with_revocations`, plain and anchored | all | `profile_context_required` | One denial receipt, no quota row, no anchor | Permit with quota rows, one anchor when anchored |
| Ledger `evaluate_and_record`, `evaluate_and_record_with_revocations`, plain and anchored | root | mismatch 0→1, parent pinned | One denial receipt, no quota row, no anchor | Permit with quota rows, one anchor when anchored |
| Ledger `evaluate_and_record`, `evaluate_and_record_with_revocations`, plain and anchored | middle | mismatch 0→1, child pinned | One denial receipt, no quota row, no anchor | Permit with quota rows, one anchor when anchored |
| Ledger `evaluate_and_record`, `evaluate_and_record_with_revocations`, plain and anchored | leaf | mismatch 1→2, child pinned | One denial receipt, no quota row, no anchor | Permit with quota rows, one anchor when anchored |
| Ledger `record_denial_with_revocations`, plain and anchored | all | The caller's reason | One receipt, no quota row, no anchor | Denied with the caller's reason |
| Ledger `record_denial_with_revocations`, plain and anchored | root | mismatch 0→1, parent pinned | One receipt, no quota row, no anchor | Denied with the caller's reason |
| Ledger `record_denial_with_revocations`, plain and anchored | middle | mismatch 0→1, child pinned | One receipt, no quota row, no anchor | Denied with the caller's reason |
| Ledger `record_denial_with_revocations`, plain and anchored | leaf | mismatch 1→2, child pinned | One receipt, no quota row, no anchor | Denied with the caller's reason |
| PEP `verify_mandate_chain`, `verify_mandate_chain_with`, `validate_verified_chain` | all | `ProfileContextRequired` at hop 0 | No chain returned | Chain of 3 loads |
| PEP `verify_mandate_chain`, `verify_mandate_chain_with`, `validate_verified_chain` | root | mismatch 0→1, parent pinned | No chain returned | Chain of 3 loads |
| PEP `verify_mandate_chain`, `verify_mandate_chain_with`, `validate_verified_chain` | middle | mismatch 0→1, child pinned | No chain returned | Chain of 3 loads |
| PEP `verify_mandate_chain`, `verify_mandate_chain_with`, `validate_verified_chain` | leaf | mismatch 1→2, child pinned | No chain returned | Chain of 3 loads |
| PEP `GateEngine::new`, `replace_verified_chain` | all | `ProfileContextRequired` at hop 0 | No engine, or the previous chain stays | Engine permits |
| PEP `GateEngine::new`, `replace_verified_chain` | root | mismatch 0→1, parent pinned | No engine, or the previous chain stays | Engine permits |
| PEP `GateEngine::new`, `replace_verified_chain` | middle | mismatch 0→1, child pinned | No engine, or the previous chain stays | Engine permits |
| PEP `GateEngine::new`, `replace_verified_chain` | leaf | mismatch 1→2, child pinned | No engine, or the previous chain stays | Engine permits |
| MCP `McpProxy::new`, `from_chain_files` | all | `ProfileContextRequired` at hop 0 | No proxy, no receipt | Call forwarded |
| MCP `McpProxy::new`, `from_chain_files` | root | mismatch 0→1, parent pinned | No proxy, no receipt | Call forwarded |
| MCP `McpProxy::new`, `from_chain_files` | middle | mismatch 0→1, child pinned | No proxy, no receipt | Call forwarded |
| MCP `McpProxy::new`, `from_chain_files` | leaf | mismatch 1→2, child pinned | No proxy, no receipt | Call forwarded |
| MCP reload before `tools/call` and `tools/list` | all | `profile_context_required` | Nothing forwarded. `tools/call` leaves one denial receipt without chain IDs | Both forwarded |
| MCP reload before `tools/call` and `tools/list` | root | mismatch 0→1, parent pinned | Nothing forwarded. `tools/call` leaves one denial receipt without chain IDs | Both forwarded |
| MCP reload before `tools/call` and `tools/list` | middle | mismatch 0→1, child pinned | Nothing forwarded. `tools/call` leaves one denial receipt without chain IDs | Both forwarded |
| MCP reload before `tools/call` and `tools/list` | leaf | mismatch 1→2, child pinned | Nothing forwarded. `tools/call` leaves one denial receipt without chain IDs | Both forwarded |
| `handfest-mcp` binary | all | `profile_context_required` | Exit 1 `chain_invalid`, upstream not spawned, no receipt | Upstream spawned |
| `handfest-mcp` binary | root | mismatch 0→1, parent pinned | Exit 1 `chain_invalid`, upstream not spawned, no receipt | Upstream spawned |
| `handfest-mcp` binary | middle | mismatch 0→1, child pinned | Exit 1 `chain_invalid`, upstream not spawned, no receipt | Upstream spawned |
| `handfest-mcp` binary | leaf | mismatch 1→2, child pinned | Exit 1 `chain_invalid`, upstream not spawned, no receipt | Upstream spawned |
| `handfest-exec` binary | all | `profile_context_required` | Exit 1 `chain_invalid`, command not run, no ledger file | Command ran, one permit receipt |
| `handfest-exec` binary | root | mismatch 0→1, parent pinned | Exit 1 `chain_invalid`, command not run, no ledger file | Command ran, one permit receipt |
| `handfest-exec` binary | middle | mismatch 0→1, child pinned | Exit 1 `chain_invalid`, command not run, no ledger file | Command ran, one permit receipt |
| `handfest-exec` binary | leaf | mismatch 1→2, child pinned | Exit 1 `chain_invalid`, command not run, no ledger file | Command ran, one permit receipt |
| `HttpProxy::new` | all | `ProfileContextRequired` at hop 0 | No request sent | One request, status 200 |
| `HttpProxy::new` | root | mismatch 0→1, parent pinned | No request sent | One request, status 200 |
| `HttpProxy::new` | middle | mismatch 0→1, child pinned | No request sent | One request, status 200 |
| `HttpProxy::new` | leaf | mismatch 1→2, child pinned | No request sent | One request, status 200 |
| `handfest-http` binary | all | `profile_context_required` | Exit 1 `chain_invalid` before listening, no ledger file | Listens |
| `handfest-http` binary | root | mismatch 0→1, parent pinned | Exit 1 `chain_invalid` before listening, no ledger file | Listens |
| `handfest-http` binary | middle | mismatch 0→1, child pinned | Exit 1 `chain_invalid` before listening, no ledger file | Listens |
| `handfest-http` binary | leaf | mismatch 1→2, child pinned | Exit 1 `chain_invalid` before listening, no ledger file | Listens |
| CLI `check --witness none` | all | `profile_context_required` | One denial receipt, no quota row | Permit |
| CLI `check --witness none` | root | mismatch 0→1, parent pinned | One denial receipt, no quota row | Permit |
| CLI `check --witness none` | middle | mismatch 0→1, child pinned | One denial receipt, no quota row | Permit |
| CLI `check --witness none` | leaf | mismatch 1→2, child pinned | One denial receipt, no quota row | Permit |
| CLI `check --witness ots` | all | `profile_context_required` | One denial receipt, no quota row, no `ots` call | Reaches the missing `ots` program, commits nothing |
| CLI `check --witness ots` | root | mismatch 0→1, parent pinned | One denial receipt, no quota row, no `ots` call | Reaches the missing `ots` program, commits nothing |
| CLI `check --witness ots` | middle | mismatch 0→1, child pinned | One denial receipt, no quota row, no `ots` call | Reaches the missing `ots` program, commits nothing |
| CLI `check --witness ots` | leaf | mismatch 1→2, child pinned | One denial receipt, no quota row, no `ots` call | Reaches the missing `ots` program, commits nothing |
| CLI `verify` without `--profile` | all | `profile_context_required` | Exit 1, empty standard output | `verified`, 3 hops |
| CLI `verify` without `--profile` | root | `profile_mismatch` | Exit 1, empty standard output | `verified`, 3 hops |
| CLI `verify` without `--profile` | middle | `profile_mismatch` | Exit 1, empty standard output | `verified`, 3 hops |
| CLI `verify` without `--profile` | leaf | `profile_mismatch` | Exit 1, empty standard output | `verified`, 3 hops |
| CLI `sign` without `--profile` | draft without `PARENT` | `profile_context_required`, also when the key file is missing | No output file, no signer resolved | Envelope written |
| CLI `sign` without `--profile` | draft with `PARENT` | `profile_context_required`, also when the key file is missing | No output file, no signer resolved | Envelope written |
| Approval daemon | draft without `PARENT` | `invalid_mandate`, `profile_context_required` | No prompt, no signature | One prompt, one signature |
| Approval daemon | draft with `PARENT` | `invalid_mandate`, `profile_context_required` | No prompt, no signature | One prompt, one signature |
| CLI `request` | draft without `PARENT` | The daemon's refusal | No output file, no prompt or signature | Envelope written |
| CLI `request` | draft with `PARENT` | The daemon's refusal | No output file, no prompt or signature | Envelope written |

The trials are in the `domain_profile_*` suites of each crate and in the approver's `daemon_tests.rs`. In disposable copies, removing one guard at a time made these trials fail:

| Guard removed | Trials that failed |
| --- | --- |
| First profiled hop in `evaluate_chain` | Core, ledger, CLI `check` and witnessed `check` |
| First profiled hop in `verify_legacy_chain_structure` | PEP, MCP, exec and HTTP |
| Daemon refusal | `profiled_drafts_are_refused_before_the_prompt_and_unprofiled_ones_still_sign`, `approval_requests_for_profiled_drafts_leave_no_envelope` |
| Missing definition in CLI `verify`, in `sign` and in both | The matching CLI refusal trial and tests in `profile_dispatch_tests.rs` |

`record_denial_with_revocations` always denies, so its trial depends on no profile guard. It fails when the runtime chain check is ignored or no receipt is written.

## Integration rechecks

Row names follow the [plan](../../specs/074-hf-201/plan.md#rechecks-on-the-merged-tree), with separate rows for the ledger audit and signing in place. The revision is `0316ea5ef5f6e274129bce3d65ba3ac6dd06f372` unless the row names another.

| Row | Command or source read | Result |
| --- | --- | --- |
| Shared gate | Entry-point trials, workspace gates, read of core `gate/evaluation.rs` | Main's shared evaluation and the profile checks are both present. A profiled hop is refused after the runtime and revocation checks and before the request is read. File lengths: `gate.rs` 548, `evaluation.rs` 582, `gate_errors.rs` 301, `lib.rs` 67 |
| Receipt and ledger formats | `the_versioned_receipt_gate_refuses_profiled_grants_and_charges_nothing`, read of core `receipt/evidence.rs` and the ledger sources | The profiled denial round trips with no charges. Its evidence digest covers the chain IDs and the runtime and revocation observations. It does not cover the request's action or resource, facts or quotas. The ledger has one `INSERT INTO receipts` and no version 2 path |
| Ledger audit | Ledger entry-point trials, and the two refusals of an unexpected call row and sum row in the ledger's `revocation_tests.rs` | The audit still refuses a quota row whose mandate has no permit. The schema still has two quota tables |
| HF-109's defensive code statement | `grep -rn InvalidMandate` over crates, specs and docs | No test or consumer relies on the code being unreachable. The HF-109 contract still implies that an honest gate never emits it, which is false here. The [receipt reference](decision-receipts.md) states the current behavior. This change of meaning needs independent review |
| Revocation selection | `profiled_decisions_use_the_earliest_admitted_revocation_from_insert_and_merge`, the ledger's `duplicate_cutoffs` tests, winner observations | The earliest cutoff wins, and the incumbent stays on a tie. Comparisons of retained records also compare `has_evidence_attachment()` |
| SC-005 names and counts | The five quickstart filters and the write observer, on `fb754e0f003d5d3eb3245dfddefac0175f2a6125` and on this revision | One test per filter, all passed. A denial writes one `receipts` row and no quota row. The observer reports a rewritten call or sum row when one is forced |
| Verified records on profiled grants | `verified_evidence_on_a_profiled_grant_does_not_supply_profile_context` | A profiled grant with verified evidence is still refused, with `profile_context_required` or, in version 2, `InvalidMandate` (code 30 since HF-202) |
| Migration operands and anchors | `a_source_with_verified_evidence_is_refused_before_any_signature`, `Bench::released` in the migration suite | A source with evidence stops with `signer mismatch at hop 0` and no signing call. No released envelope carries evidence |
| Signing in place | Read of `handfest-cli/src/sign.rs`, system-call observation of a release | Signing uses `fs::write` on the existing file. The only rename in the release was the final one of the directory |
| `verify` and revocation loaders | Comparison of the 11 old format strings with the sources, `dbc2824` replay, `legacy_commands_reproduce_the_frozen_baseline_whatever_the_catalog`, `one_invalid_revocation_discards_the_whole_collection` | Each text has a replacement, and every compared output is equal. The old "failed to hash mandate" text of `verify` has no reachable case |
| Paths, tests and line links | `git diff --name-only` from `dbc2824` against `repos.yaml`, `git ls-files -s`, comparison of test names | 92 changed paths, none unlisted. No symbolic link. No test function of `dbc2824` is missing. Two SSH tests of `48ec459` are gone because `33d1e71` replaced them. `main_tests.rs` declares both split test modules |
| Toolchain and dependencies | `cargo +1.89.0 check --workspace --all-targets --all-features --locked --offline`, read of rusqlite 0.41.1 `src/hooks/mod.rs` | The build passed. `update_hook` takes `&mut self` and returns a `Result`, and the observer was built for that. Versions are under [replays](#replays) |
| Merge commits | `git show --remerge-diff` for `9a5a308` and `c8a635d`, read of the resolved sources | No defect found. `c8a635d` has no manual resolution |
| Reviewed set of HF-106 | `cargo test --release -p handfest-anchors`, `check-review-packet.py`, `test-review-packet.py` | Before the reissue exactly the seven files of this story failed. The [packet](p256-review-packet.md) now names `a5fadd82627fe6b41a3dfe00aec59f7898008591`, where 212 release tests passed. At `3dccd7d5753a3676fc91c37f7ef03886907fb0c8` and at the measured revision the runner gave `passed=10 failed=0 not_verified=5` and its 37 tests passed. The 212 release tests also passed at the measured revision |

## Replays

The last replay is the one of `7a0c8ab` below. HF-110 moves the ledger to version 2, so the driver can no longer compare a new binary with the old ones: it writes no version 1 ledger and its receipts have other hashes. The frozen version 1 and version 2 hashes in `domain_profile_legacy_tests.rs` and `legacy_checks_reproduce_the_frozen_verdicts_and_receipts` take its place.

`replay_hf201_legacy.py` compared 255 results of the old and new binaries against each base and reported `equal` both times. The two runs are separate evidence, and neither replaces the other. All binaries were built with rustc 1.98.0.

| Checkout | rusqlite | libsqlite3-sys | serde_json |
| --- | --- | --- | --- |
| `fb754e0` | 0.32.1 | 0.30.1 | 1.0.154 |
| `dbc2824` | 0.41.1 | 0.39.1 | 1.0.157 |
| `0316ea5` | 0.41.1 | 0.39.1 | 1.0.157 |
| `7741867` | 0.41.1 | 0.39.1 | 1.0.157 |
| `7a0c8ab` | 0.41.1 | 0.39.1 | 1.0.157 |

The merge of main with HF-108 and HF-902, `774186729d87a7f733b6bb227bf7ea21dc95a8b6`, was replayed against both bases again, with the same compiler. Both runs compared 255 results and reported `equal`. The candidate ran `check` with `--unpinned`, which the older binaries do not know. The merge of main with HF-903, `7a0c8abd58b8bd98c8d482f6812c8fb54a9d469a`, was replayed in the same way, with the same counts and result.

Before running any binary, the driver refused each altered build record, a stale candidate and a base other than the two named ones.

## Write and winner observations

These counts come from the logs of 23 December 2026, for HF-905 at `fb754e0` and the candidate at `0316ea5`. The observer was a disposable patch of both and is not in the repository. It recorded each SQLite write on the decision connection and each revocation that was the winner for a time and then replaced. Every check in the log passed.

Decisions made directly on the ledger. The numbers are the same for the unprofiled chain on HF-905, the unprofiled chain on the candidate and the profiled chain on the candidate:

| Trial | Decisions | Replaced winners | Writes per denial |
| --- | --- | --- | --- |
| Unchanged | 32 | 0 | One insert into `receipts` |
| Control: revocations offered in reverse, for ordinary and for early denials | 32 each | 16 each | One insert into `receipts` |
| Control: revocations sorted by start, for ordinary and for early denials | 32 each | 4 each | One insert into `receipts` |
| Control: a call row rewritten with its own value | 16 | 0 | Also one update of `quota_calls` |
| Control: a sum row rewritten with its own value | 16 | 0 | Also one update of `quota_sums` |

The real `check` command on an unprofiled chain. The numbers are the same for both revisions:

| Trial | Denials | With the expected winner | Writes per denial |
| --- | --- | --- | --- |
| Empty ledger | 16 | 16 | One insert into `receipts` |
| Ledger with an earlier permit | 16 | 16 | One insert into `receipts` |
| Control: a call row or a sum row rewritten | 16 each | 16 each | Also one update of that table |
| Control: file operands reversed | 8 | 0 | One insert into `receipts` |
| Control: file operands sorted by start | 4 | 2 | One insert into `receipts` |

The unchanged trials passed again after the controls. `verify` kept the first file in every arrangement and left the ledger unchanged. The controls show that the observer sees a rewrite of the same value and a changed order.

## Coverage of changed code

The measurement counts the production lines and branch arms that HF-201 added or changed since `dbc2824a124df42f990b80e2edd42c78339e1576`, merge resolutions included. It used nightly-2026-10-22 with a default pass, an all-feature pass and real runs of the walkthrough. Every changed production file has a coverage record.

| | Changed | Uncovered |
| --- | --- | --- |
| Lines | 2450 | 11 |
| Branch arms | 302 | 2 |

| File | Line | Kind | Reason |
| --- | --- | --- | --- |
| [src/verify.rs](../../crates/handfest-cli/src/verify.rs) | 111 | line | The ledger read already ran the same insert over the same words and proof fields of every stored record and stops at the first one it refuses. |
| [src/verify.rs](../../crates/handfest-cli/src/verify.rs) | 112 | line | It wraps the error of the same insert, which every stored record has already passed in the ledger read. |
| [src/verify.rs](../../crates/handfest-cli/src/verify.rs) | 113 | line | It returns the error of the same insert, which every stored record has already passed in the ledger read. |
| [evaluation/predicate.rs](../../crates/handfest-core/src/gate/evaluation/predicate.rs) | 165 | line | Mandate validation refuses an empty `IN` set, so no built mandate reaches this refusal. |
| [evaluation/predicate.rs](../../crates/handfest-core/src/gate/evaluation/predicate.rs) | 166 | line | It passes the term of the same refusal, which needs an empty `IN` set. |
| [evaluation/predicate.rs](../../crates/handfest-core/src/gate/evaluation/predicate.rs) | 167 | line | It passes the version 2 code of the same refusal, which needs an empty `IN` set. |
| [evaluation/predicate.rs](../../crates/handfest-core/src/gate/evaluation/predicate.rs) | 168 | line | It formats the text of the same refusal, which needs an empty `IN` set. |
| [evaluation/quota.rs](../../crates/handfest-core/src/gate/evaluation/quota.rs) | 89 | line | Mandate validation refuses a negative sum bound, so no built mandate reaches this refusal. |
| [evaluation/quota.rs](../../crates/handfest-core/src/gate/evaluation/quota.rs) | 90 | line | It passes the profile code of the same refusal, which needs a negative bound. |
| [evaluation/quota.rs](../../crates/handfest-core/src/gate/evaluation/quota.rs) | 91 | line | It passes the version 2 code of the same refusal, which needs a negative bound. |
| [evaluation/quota.rs](../../crates/handfest-core/src/gate/evaluation/quota.rs) | 92 | line | It formats the text of the same refusal, which needs a negative bound. |
| [walkthrough/capture.rs](../../crates/handfest-cli/examples/domain_profile_migration/walkthrough/capture.rs) | 142 | arm (1,2) | Only another process that replaces the new directory between its opening and the comparison of its name takes this arm, and the design allows no hook there. |
| [walkthrough/release.rs](../../crates/handfest-cli/examples/domain_profile_migration/walkthrough/release.rs) | 46 | arm (0,0) | Only another process that replaces the output parent between its opening and the comparison of its name takes this arm, and the design allows no hook there. |

Of 3084 compiler regions on changed lines, 57 did not run. Apart from the lines above, most are the error exits of `?` on file calls that did not fail. SC-008 counts lines and arms, so they are not itemized here.

Older gaps in untouched code are a separate story after v0.2. They are not part of this change and are not a waived finding.

## Mutations

Each edit removed or changed one guard in a disposable copy of `0316ea5`. An edit is killed when a named test fails.

| Set | Edits | Killed |
| --- | --- | --- |
| Full set | 258 | 254 |
| Guard removals for the entry points | 6 | 6 |
| Added for changed and new checks | 20 | 19 |
| Added after the first review | 16 | 16 |

The five edits that survived:

- Two aimed at code that the merge had moved. Rewritten for the new place, both were killed by `old_and_new_grants_keep_separate_histories_and_share_their_keys`.
- Accepting a link as the output parent changes nothing alone, because the comparison of the opened directory with its name refuses a link too. Removing both checks is killed by `an_unsuitable_private_parent_is_refused_before_any_input_is_read`.
- Skipping the signer comparison of a source changes nothing alone, because the proof comparison of the same hop covers it. Removing both is killed by `a_source_with_verified_evidence_is_refused_before_any_signature`.
- Giving ties to the later record survived in the ledger fixture, which has no ties. Core and dispatch tests kill the same edit.

## Limits

- Until HF-202 adds a dedicated version 2 code and a profile-aware version 2 evaluator, a version 2 consumer cannot tell a missing profile context from an invalid mandate. **Resolved by HF-202,** which adds code 30, `ProfileContextRequired`.
- `verify_chain`, `verify_chain_structure` and `verify_chain_runtime` prove signatures, links and validity. Their success is not a permit.

Not verified: the external replay that the earlier reports of this story mention, a replay on another host, live and hardware signers, external witnesses and services, slow disks, and the independent review of the P-256 verifier.

## Review findings

The review of `cc4d3948d1983ad31e7aeada0f88f7a4d1a4c34e` found no security gap. None of its findings is waived.

| Finding | Severity | Answer |
| --- | --- | --- |
| The walkthrough copied the escaping of quoted text from core | medium | Removed. `ResourceSel` now displays itself in core `cnl/render.rs`, and the canonical text and the walkthrough both use that. The walkthrough also takes the `DELEGATION` member from the signed words. `a_selector_is_shown_as_the_signed_text_spells_it` fails when either place skips the escaping |
| Refusal checks without an exact error | low | The named checks and four more in the story's core and PEP tests now compare the error, code or kind |
| Wrong coverage reason for `verify.rs` 111 to 113 | low | Corrected [above](#coverage-of-changed-code) |
| The earlier external replay was missing from the unverified items | low | Added under [limits](#limits) |
| The inventory in `docs/status.md` named an older revision | info | It now names HF-201, as do the CLI reference and `ARCHITECTURE.md` |
| A meaning made only of invisible characters such as U+200B counts as text | info | Unchanged. This is the rule in the [data model](../../specs/074-hf-201/data-model.md), and a stricter one is a separate decision |
| `validate_profiled_grant` checks terms and cannot notice another pinned revision | info | Unchanged and documented. Its three production callers resolve the exact pin first |
| The HF-109 contract calls `InvalidMandate` a code that an honest gate never emits | info | That record stays as delivered. The [receipt reference](decision-receipts.md) states the current behavior, and HF-202 owns a dedicated code |

### Findings of the second review

The review of `5fa17447` found no security gap either. None of its findings is waived.

| Finding | Severity | Answer |
| --- | --- | --- |
| The walkthrough's review trusted the answer of the program given as `--handfest`. A false one could end it in a panic that left the private directory, or show a draft outside the definition as reviewed | low | Review and issue now also check the drafts in process, and the rendering returns an error for an undeclared resource kind or field. `a_preflight_that_approves_everything_decides_nothing` gives four such drafts a false approval and requires one line, no review, no signature and no private file. `a_draft_outside_the_definition_is_never_rendered` covers the rendering alone |
| `SelectorOutOfScope` spelled the selector itself, without escaping | low | It uses the `Display` of `ResourceSel`. `every_grant_term_must_fit_the_pinned_vocabulary` has a pattern with a quote and a backslash |
| A line link in the specification was four lines off | info | Corrected, with the links that the merge of main moved |
| The SC-005 observations had no counts | info | Added [above](#write-and-winner-observations) from the logs |
| The guide gave one refusal reason for all enforcement points | info | It names the mismatch of a mixed chain, the reason of an early denial and the version 2 code |
| Two CLI refusal tests compared only the code | info | Both compare the whole line, with message and hop |
| The HTTP refusal test releases its port before the proxy binds it | info | Open follow-up. Another listener could take the port and fail the test. `proxy_e2e_tests.rs` does the same, so both should change together |
| The HF-109 contract calls `InvalidMandate` a code that an honest gate never emits | info | Open follow-up for HF-109 or HF-202, as [above](#review-findings) |

### Findings of the third review

It judged `2bd175e` and found one low and six informational points.

| Finding | Severity | Answer |
| --- | --- | --- |
| The introduction of this record still said that only this file and the task marks change after the measured revision | low | It now lists what changed and what was not repeated |
| The guide and the CLI reference gave `profile_context_required` and `InvalidMandate` for chains that the structure check refuses first | info | Both name the mismatch of a chain with missing or different pins |
| The walkthrough's rendering showed an undeclared `ALLOW` term with an empty list. The checks before it already refuse such a draft | info | It returns the typed error. `a_draft_outside_the_definition_is_never_rendered` has the case |
| The CLI reference did not describe a suppressed message | info | Added under `verify`, unprofiled grants included |
| For values with a line feed, HF-902's test no longer tells the refused label apart | info | Accepted. The refusal, its code and the hop stay fixed, and the other values still name the label |
| A ledger test outside this story can fail with temporary files on a loaded disk | info | It belongs to HF-910 |

## Rechecks after HF-108, HF-902 and HF-903

Main `05014363f89208a31531108101d0687e7321a652` was merged after the second review, with the trust policy of HF-108 and the encoding tests of HF-902. The entry points, gates, observations, coverage and mutations above describe the tree before that merge. The write observer, coverage and mutation runs were not repeated after it.

| Story | Recheck | Result |
| --- | --- | --- |
| HF-108 | Every entry point refuses a profiled chain, whatever the trust choice | `check`, the ledger and the binaries of the three proxies refuse all four chain shapes with the same text when unpinned, under a policy that names the root's signer and under one that names another key. A chain reload in `handfest-mcp` does so without a policy and under the first one. Nothing is charged, anchored, forwarded or run, and the unprofiled controls show that each policy applies |
| HF-108 | Required evidence does not replace profile context | `hf201_a_policy_never_replaces_profile_context`: a root with verified user presence meets the policy's requirement and is still refused with `profile_context_required`, with no policy cause |
| HF-108 | Tool discovery | No proxy holds a profiled chain, so none is ever filtered. `TrustBinding::forecloses` also reports every tool of such a chain as refused, for callers that bring their own chain |
| HF-108 | Meaning of policy patterns, HF-108's own recheck of this story | `ActionRequest` is unchanged. A profile gives an action or resource another meaning only on grants that the gate refuses before a policy is read, so a policy pattern never meets one. HF-202 has to settle this before it lets a profiled grant through |
| HF-108 | Commands and tests | The profile tests and the replay driver now make the trust choice. The walkthrough and the guide call neither `check` nor a proxy |
| HF-108 | Review packet | Open. HF-108 changed files that the packet names, so its check fails until the one reissue planned before the rehearsal |
| HF-902 | One owner for each field spelling | Core `envelope.rs`. A search of `crates/*/src` and the walkthrough finds no second table. The walkthrough reads its records through the `handfest-anchors` functions that call it |
| HF-902 | Refusal text of `verify` | HF-902's test expected the refused value in every message. `verify` does not show a text with a line feed and prints its code instead, as [contracted](../../specs/074-hf-201/contracts/README.md). The test now requires that exact line for these values |
| HF-902 | SC-005 comparisons | [Both replays](#replays) were repeated on the merge and are equal |
| HF-902 | Earliest cutoff and incumbent | HF-902 changed no product source. HF-108 moved the merge of ordinary decisions to the ledger's `sqlite_eval.rs`, still after the stored snapshot is loaded and in the same transaction. The `duplicate_cutoffs` tests and `profiled_decisions_use_the_earliest_admitted_revocation_from_insert_and_merge` pass |

Main `89f36625ed24ba2af21a22095a77c3919b4ee652` brought in HF-903, which authenticates every stored revocation where it is used. HF-903's own recheck asks whether this story adds a decision or discovery path. It does not: a profiled chain meets the same two ledger transactions as any other, and `authorize_profiled` reads no ledger.

| Path | Order of refusals | Shown by |
| --- | --- | --- |
| Ledger decision and early denial, plain, witnessed and under a policy | Stored rows are authenticated, and a bad one ends the call with its ID and sequence number, no receipt, charge or anchor. Then a broken link, then a genuine revocation in force, then missing profile context or the caller's reason | ledger `stored_rows_are_authenticated_before_a_profiled_chain_is_judged` |
| `check` | Grant signatures and revocation files, then the ledger's order. The reason or the named row is the same under every trust choice | cli `check_authenticates_stored_rows_before_it_judges_a_profiled_chain` |
| `handfest-exec` and `handfest-http` at start | The chain is refused before the ledger is opened, so no row is read and nothing starts | The trials that find no ledger file |
| `handfest-mcp` at start | The ledger is opened first and created if it is missing. A ledger that cannot be opened is therefore reported before the chain. The chain is then refused before any row is read, and nothing starts | `the_binary_refuses_a_profiled_chain_before_it_reads_a_bad_row` shows that no row is read and nothing starts. The order before that was observed on the built program and has no test |
| `handfest-mcp` reload | The reload is refused with no chain available. As HF-903 documents, that denial reads no row and still leaves its receipt. When an unprofiled chain returns, the bad row ends the run | mcp `a_stored_row_neither_admits_a_profiled_reload_nor_is_forgotten_after_it` |
| `verify` | Signatures, structure and definition, then files, then stored rows. A bad row is named by its ID | cli `verify_without_a_definition_refuses_a_profiled_chain_before_it_reads_the_ledger`, `one_invalid_revocation_discards_the_whole_collection`, `verify_judges_every_stored_revocation_and_not_only_the_first` |
| `revoke` | An altered grant and an unusable output are refused before recording. A profiled grant needs no definition to be revoked | cli `revoke_checks_a_profiled_grant_and_its_output_before_it_records` |

The two stories' documents agree on these orders. In disposable copies, skipping a row that fails made the ledger, `check` and MCP reload tests fail. Removing the gate's profile guard made eleven tests of the workspace fail. Reading the ledger first in `verify` made its test fail. The CLI keeps one typed collection of revocations for `verify`. It checks stored rows with HF-903's adapter and keeps the ID in the message, unless the message is unsafe to show. In that case `audit` still names the ID, and so does `check` on a version 2 ledger.

## Rechecks when other stories merge

| Story | Recheck |
| --- | --- |
| HF-110 | A profiled refusal adds no charge, and the audit still refuses unexpected quota rows. Rechecked when HF-110 merged this story: both hold in the version 2 ledger, and the refusal has the code `InvalidMandate` or `Attenuation`. Since HF-202 the first is `ProfileContextRequired` |
| HF-904 | The guide and CLI reference name the right locations and commands |
| HF-907 | The approval daemon still refuses a profiled draft before any prompt |
| HF-910 | Workspace and replay results with temporary files on disk |
| HF-911 | The daemon still refuses a profiled draft before any prompt |
