# HF-205 design plan

## Approach

One pure rule in `handfest-core` orders the candidate chains and judges them one at a time with the existing gate. One new ledger operation runs that rule inside the ledger's exclusive write transaction and records one receipt. A library function and `handfest check --candidate` call it. The single-chain path keeps its behavior and bytes. [Spec](spec.md) · [Decision and alternatives](research.md) · [Data](data-model.md) · [Interface](contracts/README.md) · [Proof](quickstart.md)

The change is `078-hf-205`. The planning base is `30965c255a88e464cb2a617bd68793737eaaa050`. No schema, receipt field, refusal code, encoding or dependency changes. Statements about current behavior come from reading source at that base; no test or build ran while planning, because this phase has no Rust toolchain.

### What exists and what is new

Existing, at the base:

| Path | Symbols used |
| --- | --- |
| `crates/handfest-core/src/gate.rs` | `authorize_v2_with_reason`, `build_denial_receipt_v2`, `verify_legacy_chain_structure`, `QuotaSnapshot`, `VerifiedMandate` |
| `crates/handfest-core/src/trust.rs` | `TrustBinding::authorize`, `GateInputs`, `TrustRuling`, `TrustDenial` |
| `crates/handfest-core/src/exact_json.rs` | `write_json_string` |
| `crates/handfest-ledger/src/write.rs` | `SqliteLedger::write`, `evaluate_in_transaction`, `rule_unpinned`, `append_decision` |
| `crates/handfest-ledger/src/quotas.rs` | `load_quota_snapshot` (already deduplicates IDs), `compute_quota_updates`, `apply_quota_updates` |
| `crates/handfest-ledger/src/anchored.rs` | `Anchor::check_before_write`, `anchor_decision`, `settle` |
| `crates/handfest-pep/src/engine.rs` | `GateEngine::new`, `authorize_at_ruled`, the actor mismatch reason |
| `crates/handfest-cli/src/check.rs` | `CheckCliArgs`, `cmd_check`, `check_failure_message`, `print_decision` |
| `crates/handfest-cli/src/witness.rs` | `anchor_with_ots`, `validate_witness_mode` |

New files (none exists at the base):

| Path | Holds |
| --- | --- |
| `crates/handfest-core/src/select.rs` | Limits, `CandidateSet`, `SelectionError`, `judge_chain`, `select`, `Selection`, `RefusedCandidate`, the no-match reason, `actor_mismatch_reason` |
| `crates/handfest-core/tests/selection_tests.rs` | Order, admission, choice, reason vector, canaries |
| `crates/handfest-ledger/src/select.rs` | `AtomicSelectRequest`, `SelectError`, `SelectionLedger`, `TransactionalSelectionLedger` and their contracts |
| `crates/handfest-ledger/src/write_select.rs` | The SQLite selection transaction, a child module of `write.rs` |
| `crates/handfest-ledger/src/write_select_tests.rs` | Interleaving and injected failures |
| `crates/handfest-ledger/src/anchored_select.rs` | Witnessed selection, a child module of `anchored.rs` |
| `crates/handfest-ledger/tests/selection_tests.rs` | Record, charges, refusals, concurrency, audit, witness |
| `crates/handfest-pep/src/select.rs` | `authorize_candidates` |
| `crates/handfest-pep/tests/selection_tests.rs` | Entry point, clock, engine equality, replay |
| `crates/handfest-cli/src/check_candidates.rs` | `--candidate` operands, loading, output; a child module of `check.rs` |
| `crates/handfest-cli/tests/candidate_cli_tests.rs` | Command behavior |
| `crates/handfest-cli/tests/hf205_compat_tests.rs` | Frozen single-chain values |
| `crates/handfest-cli/tests/fixtures/hf205-base.json` | The values captured from the planning base |
| `scripts/check-hf205-prior-program.py` | Capture at the base and the base auditor |
| `scripts/check-hf205-documents.py` | The statements of FR-016 |
| `docs/reference/grant-selection-delivery.md` | Evidence for each criterion |

Edits to shared files, each kept to what is named here:

| Path | Edit |
| --- | --- |
| core `lib.rs` | `pub mod select;` |
| ledger `lib.rs` | `mod select;` and its `pub use` (the file has 765 lines, so no definition goes into it) |
| ledger `write.rs` | Declare `write_select.rs`. Move the lines of `evaluate_in_transaction` that compute charges, append the receipt and apply them into one private `record_ruling`, which both transactions call. Replace `rule_unpinned` and its dispatch with core `judge_chain`. Add one `#[cfg(test)]` fault step before `BEGIN EXCLUSIVE` |
| ledger `log_files.rs` | The test-only step `Step::Begin` |
| ledger `anchored.rs` | Declare `anchored_select.rs` |
| pep `engine.rs` | Format the mismatch reason with `actor_mismatch_reason`; same bytes |
| pep `lib.rs` | Declare and export the new module; re-export `SelectionLedger` and `SelectError` |
| CLI `check.rs` | The `--candidate` operand, the `grant` argument group in place of `required = true` on `--chain`, and helpers moved out of `cmd_check` so that both paths build the request and open the ledger alike. `CheckArgs` gains no member |
| CLI `witness.rs` | `anchor_with_ots` becomes `pub(crate)` |

Core `gate.rs`, `gate/evaluation.rs`, `gate_errors.rs`, `revocation.rs`, the CLI `main.rs`, the proxies and the approver are not edited.

### Order of work

1. Capture first: write `hf205_compat_tests.rs` against the base's public interface only, capture its values with the script from a program built at the base, and commit both before any product edit.
2. Core rule and its tests.
3. Ledger operation, `record_ruling`, witness wrapper and their tests.
4. Library entry point, then the command.
5. Documents, their check, coverage, guard trials and the delivery record.

Each finished group is committed, so that a coding attempt that ends at its time limit keeps its work.

### Requirements

| ID | How it is met |
| --- | --- |
| FR-001 | `CandidateSet::new` sorts by the vector of `MandateId` bytes from the root; `Vec` order puts a prefix first. Nothing else is read to order. No request member or option names a preference |
| FR-002 | `select` returns the `TrustRuling` of `judge_chain`, the function the single-chain transaction also calls, over a usage snapshot whose entry for each mandate is what that transaction would load. `record_ruling` records it |
| FR-003 | The whole of authenticate, read, choose, record and charge runs in the body passed to `SqliteLedger::write`, one `BEGIN EXCLUSIVE` transaction. The duties are written on `SelectionLedger` |
| FR-004 | `judge_chain` receives one chain. Counters are keyed by `MandateId`, so only a shared mandate shares one |
| FR-005 | `check_candidate_limits` and `CandidateSet::new` establish step 1 in the type, so the ledger operation cannot receive an unadmitted set. Each condition of the spec's first table has the error named in [the contract](contracts/README.md#refusal-of-the-whole-request) |
| FR-006 | A `Deny` ruling of one admitted candidate is the only thing that moves to the next. Every other fault is an error that leaves the function before or instead of the loop |
| FR-007 | After the loop, `build_denial_receipt_v2` with an empty ID list and the request |
| FR-008 | The reason is `no_eligible_grant` followed by a JSON array built from the typed `RefusedCandidate` list; the same list is returned and printed |
| FR-009 | For one candidate, `select` returns its ruling whatever the verdict |
| FR-010 | The chosen IDs are `receipt.chain_ids()`, printed as `chain_ids`. Nothing is added to a permit's record; the documents say what it does not show |
| FR-011 | On a mismatch the transaction authenticates revocations, loads no usage and judges nothing. One candidate: its IDs, and `resolve_pre_gate_denial_reason` with the mismatch text as fallback, as the engine does. More: no IDs and the mismatch text |
| FR-012 | `MAX_CANDIDATES` 16 and `MAX_CANDIDATE_MANDATES` 64. One `load_authenticated_revocations`, one `load_quota_snapshot` over all IDs, at most one `judge_chain` per candidate, one append |
| FR-013 | `handfest_core::select::select` takes every input as an argument. `handfest_pep::authorize_candidates` calls the ledger operation and its documentation says that the host chooses the set |
| FR-014 | A repeatable `--candidate` whose occurrences stay separate, handled in `check_candidates.rs` |
| FR-015 | Existing entry points keep their signatures; the frozen values and the base auditor prove the bytes |
| FR-016 | Four documents, held by `check-hf205-documents.py`. The security model also states that extra revocations, facts and the decision time are [host inputs](research.md#inputs-that-a-host-must-keep-from-the-caller) |

### Seams for later stories

HF-206 changes what `load_quota_snapshot` returns and what `SelectionInputs::usage` holds; the selection transaction has that one load, and the order never reads it. HF-207 puts its lookup in `write_select.rs` after the `before_insert` hook and before anything is judged, and adds its identity to `AtomicSelectRequest`. Neither is implemented and no unused member is added.

### Recheck list

The spec's [table](spec.md#integration-rechecks) applies. The concrete places on a merged tree:

| Story | Recheck |
| --- | --- |
| HF-203 | `write.rs`: `record_ruling`, `judge_chain`, the module line and the test step; `anchored.rs` and the hooks `anchored_select.rs` passes; ledger `lib.rs` exports; core `lib.rs`; `engine.rs`. A new step in the single-chain transaction must be added to `write_select.rs` or the two drift. Its contract must say that the host chooses the candidate set |
| HF-212 | Replay reports the choice behind a permit as incomplete and a no match as not evaluated. The entry hash of both stays |
| HF-206 | The one usage load and `SelectionInputs::usage`; selection still charges one chain |
| HF-207 | The lookup point in `write_select.rs`; a retry never chooses again |
| HF-907 | No approver code or approver statement changes here. Reread `security-model.md`, `status.md` and `cli.md` after the merge |
| HF-904 | It edits CLI `main.rs` and `cli.md`; this change does not edit `main.rs` and leaves the header lines of `cli.md` alone. Run its installer, hook and guidance checks on the merged tree; their `check --chain` argument lists stay valid |
| HF-911 | Not started. Nothing here to recheck beyond its statements staying as they are |
| HF-103 | `hf903_http_tests` and the other load-sensitive tests are its own. Record a failure with its output and name HF-103 |

### Stale documents

Left unchanged here, for the refresh before the release rehearsal: in `docs/product-brief.md` the HF-205 roadmap row, the issue 20 open question, the `handfest-core`, `handfest-ledger`, `handfest-pep` and `handfest-cli` member rows, the "Embedded resource authorization" gap row and each line link into `write.rs`, `engine.rs`, `check.rs` or another file that moves; in `docs/reference/p256-review-packet.md` the digest row and expected result of `crates/handfest-core/src/lib.rs`, the only reviewed file this design edits.

## House rules

| Rule | How this design meets it |
| --- | --- |
| Seams and composition | The rule is pure core; persistence is two new traits beside the existing ones; no adapter or harness name appears. Existing backends need no change |
| One home | One order, one limit check, one per-chain judgment (`judge_chain`), one record step (`record_ruling`), one mismatch text |
| YAGNI | No preference option, no configurable limit, no HF-206 or HF-207 member |
| Fail closed | Only a gate or policy denial of an admitted chain skips. No match and every fault charge nothing |
| Deterministic | No clock, randomness or input order in the choice |
| Typed errors | `SelectionError`, `SelectError`; no message is matched |
| Size and complexity | New modules; ledger `lib.rs` stays under 800 lines; no `#[allow]`, no `unsafe` |
| Dependencies | None added. `Cargo.toml` and `Cargo.lock` are unchanged |

Exceptions, to be written in the delivery record if they hold:

* The `--witness ots` arm of a build without `witness-ots` cannot be reached, because `validate_witness_mode` refuses first. It returns that refusal and is listed as unreached, as the existing arms in `witness.rs` are.
* No `SelectionError` exists for a malformed actor key: `KeyId` can only be built validated, so the type establishes that row of the refusal table.
* `scripts/check-review-packet.py` is expected to fail for core `lib.rs`.

## Verification

Commands are in the [quickstart](quickstart.md). Every test uses barriers or observed state, never a sleep or a short time limit. Each guard is removed on a disposable copy with its own target directory to see the test fail. `hf205_reads_usage_after_taking_the_lock` runs a whole second selection on another connection from the `Step::Begin` hook, before the first transaction takes its lock; a usage read placed before the transaction then sees stale counters.

| Criterion | Test (in the files named under new files) | Guard removed to make it fail |
| --- | --- | --- |
| SC-001 | `hf205_every_permutation_records_the_same_bytes` (CLI) and `hf205_order_is_by_ids_prefix_first` (core) | The sort in `CandidateSet::new` |
| SC-002 | `hf205_permit_equals_single_chain_permit` and `hf205_shared_ancestor_charged_once` (ledger), with and without a policy | Pass no trust binding to the judgment; charge the mandates of every candidate |
| SC-003 | `hf205_reads_usage_after_taking_the_lock` (ledger unit) and `hf205_concurrent_last_calls` (ledger, barrier threads) | Load usage before `write` |
| SC-004 | `hf205_each_skip_row` (ledger, table) | Return on the first ruling; report a fixed code |
| SC-005 | `hf205_each_refusal_row` (ledger and core) and `hf205_cli_refusals` (CLI), each in both orders; `hf205_limits_16_and_64` | Each admission check in turn; try the next candidate after a failed record; skip instead of refuse for a structure fault |
| SC-006 | `hf205_no_match_vector` (core), `hf205_no_match_is_one_uncharged_denial` and `hf205_no_match_leaks_no_value` (ledger) | Put the gate's reason in the list; record the first candidate's ruling |
| SC-007 | `hf205_set_of_one_equals_single_chain` (ledger) and `hf205_set_of_one_mismatch_equals_engine` (pep) | The `candidates().len() > 1` condition of the skip |
| SC-008 | `hf205_pure_rule_reproduces_ledger` (pep), `hf205_mismatch_judges_nothing` (ledger), `hf205_judges_each_candidate_at_most_once` (core unit), `hf205_one_authentication_pass` (ledger, counting authenticator) | Judge before the actor check; authenticate inside the loop; keep judging after a permit |
| SC-009 | `hf205_single_chain_values_are_those_of_the_base` (CLI) and `check-hf205-prior-program.py` | Change one byte of the single-chain path, for example the mismatch text |
| SC-010 | `hf205_two_roots_stay_refused` (CLI and pep), the existing suites, `hf205_witnesses_a_permit_and_not_a_no_match` (ledger and, with `witness-ots`, CLI) | Route a selection around `anchor_decision` |
| SC-011 | `check-hf205-documents.py` and its `--self-test`; review of every added line | Each statement in turn |
| SC-012 | The workspace gates, coverage and the delivery record | Not a guard; a gate |

For SC-012, coverage counts only lines and branch arms this change adds or edits, moved lines included.
