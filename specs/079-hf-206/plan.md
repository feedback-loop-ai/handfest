# HF-206 design plan

## Approach

`handfest-core` gets one new signed form, ` in any <count> <unit>`, and one counting rule over version 2 receipts. The pure gate judges a window limit only from usage that was supplied for it. `SqliteLedger` derives that usage inside the transaction that decides and charges. [Spec](spec.md) · [Decision and alternatives](research.md) · [Data](data-model.md) · [Interface](contracts/README.md) · [Proof](quickstart.md)

The change is `079-hf-206`. The planning base is `7853add27e31511707a8bcc7044b64c310ae45e0`. No schema, receipt field, frame, evidence scope, refusal code or dependency changes, so nothing here needs the stop that the commission orders for those. Statements about current behavior come from reading source; no build or test ran while planning, because this phase has no Rust toolchain.

The tradeoff to know: usage comes from the signed receipts, so there is no second record to drift and nothing to migrate, but the work of a windowed decision grows with the ledger while it holds the write lock. See [research](research.md#the-tradeoff).

### What exists and what is new

Existing, at the base:

| Path | Symbols used |
| --- | --- |
| `crates/handfest-core/src/ast/mandate.rs` | `Quota`, `HandfestAst::validate`, `canonicalize` |
| `crates/handfest-core/src/cnl.rs`, `cnl/render.rs` | `parse_quota_line`, `write_quota` |
| `crates/handfest-core/src/gate.rs` | `QuotaSnapshot`, `MandateUsage` |
| `crates/handfest-core/src/gate/evaluation/quota.rs` | `evaluate_quota`, `evaluate_call_quota`, `evaluate_sum_quota` |
| `crates/handfest-core/src/lattice/mod.rs` | `check_quotas`, `NarrowError::QuotaWidening` |
| `crates/handfest-core/src/receipt/mod.rs` | `ReceiptV2::decode`, `timestamp`, `charges` |
| `crates/handfest-ledger/src/write.rs`, `write_select.rs` | `evaluate_in_transaction`, `select_and_record_atomic` |
| `crates/handfest-ledger/src/quotas.rs` | `load_quota_snapshot` |

New files (none exists at the base):

| Path | Holds |
| --- | --- |
| `crates/handfest-core/src/ast/window_length.rs` | `WindowLength`: range, units, canonical spelling, the factor `k` of delegation |
| `crates/handfest-core/src/window.rs` | `WindowUsage`, the `QuotaSnapshot` methods for it, `WindowTally`, `WindowError` |
| `crates/handfest-core/tests/hf206_lifetime_vector_tests.rs` | Lifetime reasons and receipt bytes, written and committed against the base |
| `crates/handfest-core/tests/window_limit_tests.rs` | Text, rule, gate, evidence, profiles |
| `crates/handfest-core/tests/window_delegation_tests.rs` | Delegation |
| `crates/handfest-ledger/src/window.rs` | The derivation inside a transaction |
| `crates/handfest-ledger/src/window_tests.rs` | Interleaving, contradictions, unlinked chains, read counts |
| `crates/handfest-ledger/src/window_cost_tests.rs` | The measurement |
| `crates/handfest-ledger/tests/window_limit_tests.rs` | Clock rows, concurrency, restart, selection, replay |
| `crates/handfest-cli/tests/window_limit_cli_tests.rs` | `fmt`, `sign`, `verify`, `check`, `audit` |
| `crates/handfest-approver/tests/window_limit_approver_tests.rs` | Approval of a non-canonical draft |
| `crates/handfest-mcp/tests/window_limit_mcp_tests.rs` | Enforcement and discovery |
| `crates/handfest-exec/tests/window_limit_exec_tests.rs` | Enforcement |
| `crates/handfest-http/tests/window_limit_http_tests.rs` | Enforcement |
| `scripts/check-hf206-prior-program.py` | The base programs against a windowed mandate and ledger |
| `scripts/check-hf206-documents.py` | Required statements present, false sentences absent |
| `docs/reference/windowed-limits.md` | The one home of the rules for users and embedders |
| `docs/reference/windowed-limits-delivery.md` | Evidence, guard trials, measurements, coverage |

Edits to shared files, kept to what is named here:

| Path | Edit |
| --- | --- |
| core `lib.rs` | `pub mod window;` |
| core `gate.rs` | The `windows` member of `QuotaSnapshot` and its initial value |
| core `gate/evaluation/quota.rs` | Two arms. The room check and the sum-fact checks become helpers that lifetime and window limits share |
| core `ast/decimal.rs` | `checked_mul_u64`, sharing the normalization of `checked_add` |
| core `profile/validation.rs` | Both sites read `Quota::sum_key`, so a windowed sum is checked and collected |
| ledger `lib.rs` | `mod window;` and the contract documentation. The file has 767 lines, so no definition goes into it |
| ledger `write.rs`, `write_select.rs` | One call after `load_quota_snapshot` |
| ledger `sqlite.rs`, `select.rs`, core `select.rs`, pep `select.rs` | Documentation comments only, as in the [table below](#sentences-and-comments-that-become-false) |
| `walkthrough/review.rs` (CLI example), core `tests/common/profiled_oracle.rs` | The two new arms of an exhaustive `Quota` match |

Core `gate/evaluation.rs` and `gate_errors.rs`, the ledger layout, the rest of the PEP crate, the CLI commands, the proxies and the approver need no edit: they use the parser, the renderer, the gate and the ledger.

### Requirements

| ID | How it is met |
| --- | --- |
| FR-001 | `parse_quota_line` accepts the clause after either bound, `write_quota` renders it, `specs/grammar.ebnf` states it. `WindowLength` picks the unit. The order is the derived order of `Quota`. `validate` refuses a second bound for one measure and length |
| FR-002 | The clause is new text after a point where the base refuses any text. No existing variant, rendering, frame or evidence byte changes. The base-program script and the lifetime vectors prove it |
| FR-003 | `WindowTally` in core, pure, with the closed edge and the counted time; the ledger calls it and nothing else counts |
| FR-004 | The time stays the caller's argument. No new comparison refuses a time. The counted time and counting all newer charges give both guarantees |
| FR-005 | `ledger/src/window.rs`, called inside `evaluate_in_transaction` and `select_and_record_atomic`. Trust-policy and witnessed writes go through them. No state outside the transaction |
| FR-006 | A mandate in `carried_calls` gets no entry and the gate refuses it; a version 1 denial writes no carried call. The contradictions are typed `LedgerError`s, for an unlinked chain too, whose history is read through each [head](data-model.md#derivation-in-the-sqlite-ledger-srcwindowrs-new) so that consistent history raises none. Both traits document the duty |
| FR-007 | The table in [data model](data-model.md#delegation), with checked exact products |
| FR-008 | A permit already charges every mandate of its chain; each mandate's window is judged on its own history |
| FR-009 | Every line is judged as today, in canonical order, hops from the root. Reasons are those of the [contract](contracts/README.md#refusals); lifetime reasons keep their bytes |
| FR-010 | `observe_call_prior` and `observe_sum_prior` receive the window value, or nothing when unknown |
| FR-011 | `CandidateSet` order is untouched. One derivation over the mandates of all candidates, only for the matching actor |
| FR-012 | The early return for no windowed mandate; one filtered query; decode only selected frames. Measured by `window_cost_tests.rs` |
| FR-013 | The [surface table](contracts/README.md#surfaces) |
| FR-014 | `docs/reference/windowed-limits.md`, the edits below, held by `check-hf206-documents.py` |
| FR-015 | New modules beside the shared ones; the shared edits above are additive |

### Trust boundaries, errors, compatibility and migration

* **The signed text** is the only source of a limit. An actor cannot choose a length or a bound.
* **The decision time** is trusted input from the enforcement point or embedder, as for expiry. Whoever chooses it can empty a window in true time. The documents say who controls `--now` and that the proxies use the system clock unless the operator gives one.
* **The ledger file** is trusted as it is for counters today. The count and total checks catch a receipt or a counter changed alone; `audit` checks the chain.
* **Usage from an embedder** is trusted input. Absence refuses.
* **Errors** are `AstError::InvalidQuota` for text, `NarrowError::QuotaWidening` for delegation, the existing refusal codes for decisions, `WindowError` from the rule and `LedgerError::{Integrity, QuotaAccounting}` from the ledger. None is matched by message.
* **Compatibility and migration** are in the [contract](contracts/README.md#compatibility). There is no migration.

### Order of work

1. At the base, write `hf206_lifetime_vector_tests.rs` with literal values and commit it before any product edit.
2. Signed text, `WindowLength`, `Quota`, delegation and profile validation. The two new variants stop the build at every `Quota` match without a wildcard, so all of them change in one commit: `Quota::validate` (`ast/mandate.rs`), `write_quota` (`cnl/render.rs`), the gate arms (`gate/evaluation/quota.rs`), `check_quotas` (`lattice/mod.rs`), the sum fields that `profile/validation.rs` collects, the CLI example `walkthrough/review.rs` and the test oracle `profiled_oracle.rs`. The delegation table therefore arrives with the types and not after them. The gate arms refuse as unknown until step 3.
3. `WindowUsage`, gate judging, `WindowTally`.
4. Ledger derivation and its tests.
5. Surface tests and the base-program script.
6. Documents, their check, measurement, guard trials, coverage and the delivery record.

Each finished group is committed, so that an attempt that ends at its time limit keeps its work. A task is marked only when its proof passed.

### Sentences and comments that become false

**Search.** Run at the base over every tracked file of `README.md`, `ARCHITECTURE.md`, `docs/` (guides, references, the security model, status, house rules), `plugins/`, `specs/*.md`, `specs/grammar.ebnf`, and every comment block of the Rust files under `crates/*/src` and `crates/*/examples`, with the lines of a block joined so that a wrapped sentence matches. Terms: quota, usage, LIMIT, limit, budget, counter, count, prior, total, spent, used up, exhaust, lifetime, clock, decision time, replay. Records of past deliveries (`specs/NNN-*`, `docs/reference/*-delivery.md`), the papers, research evidence and backlog stories are not rewritten, and the two [stale documents](#stale-documents) are left alone. The [quickstart](quickstart.md#search-again) holds the command, which repeats the search on the delivered tree and fails when no source comment matches. In it `count` and `total` match only where a word starts, so that `account` is no hit.

A row is a sentence that is false once a window limit exists, or that says what a caller, a backend or a reader gets and leaves window usage out of it. `check-hf206-documents.py` holds every row, source comments included with their comment markers removed: it requires each correction, and the absence of the old sentence wherever the correction replaces it.

| # | Where | Sentence now | Correction |
| ---: | --- | --- | --- |
| 1 | `specs/grammar.ebnf`, rule `quota` | Only the two lifetime forms | The rule of the [contract](contracts/README.md#signed-text), with the canonical constraints |
| 2 | core `select.rs`, `SelectionInputs` | "A mandate without an entry counts as unused." | Unused for a lifetime limit; a window limit without supplied usage is refused |
| 3 | `decision-receipts.md`, evidence framing | "For scope 20 in an existing usage row, a missing sum slot encodes the absent tag ... Both priors act as arithmetic zero. Scope 18 depends on the separately observed call count" | Say that this is so for a lifetime limit. For a window limit the entry of scope 18 or 20 holds the window value, zero included, and the absent tag means unknown and refuses |
| 4 | `decision-receipts.md`, recorded inputs | "the prior usage, with absent rows and sums kept absent" | Add the window usage, presence included |
| 5 | `specs/architecture.md`, invariant 3 | "`child.limit <= parent.limit`, with runtime usage incremented atomically" | Each parent limit is implied by one child limit, by the delegation rule |
| 6 | `specs/architecture.md`, invariant 1 | "and prior quota counts enter as pure arguments" | Counts and window usage |
| 7 | `ARCHITECTURE.md`, `SqliteLedger` | "It loads persisted revocations and chain-wide quota usage, runs ..." | It also derives window usage from its receipts in the same transaction |
| 8 | `cli.md`, skipped chains | "a quota is used up" | A limit is used up, or its usage in a window is unknown |
| 9 | `cli.md`, refused requests | "or a counter of any candidate cannot be read" | Add that the history of a windowed mandate contradicts its counters or cannot be decoded |
| 10 | `security-model.md`, host inputs | "Whoever controls one of them can make an earlier chain ineligible." | Add that whoever controls the time can also make a full window free again |
| 11 | `security-model.md`, skip rule | "an unreadable counter or a failed write refuses the whole request" | Add the history of a windowed mandate that contradicts its counters or cannot be decoded |
| 12 | ledger `lib.rs`, `ReceiptLedger` contract | "`evaluate_and_record` atomically loads prior quotas, evaluates via ..." | Add the duty to derive window usage in the deciding transaction or to supply none |
| 13 | ledger `lib.rs`, `evaluate_and_record_with_revocations` | "loads prior quotas, merges `extra_revocations`" | Loads counters and window usage |
| 14 | ledger `sqlite.rs`, `evaluate_and_record` | "Atomically loads prior quotas, evaluates `chain` via ..." | Loads counters and window usage |
| 15 | ledger `sqlite.rs`, `evaluate_and_record_with_revocations` | "loads prior quotas, evaluates `chain` via" | Loads counters and window usage |
| 16 | ledger `select.rs`, `SelectionLedger` contract | "read the usage of every mandate of every candidate" | Lifetime and window usage, under the same duty |
| 17 | core `gate.rs`, `MandateUsage` and its setters and getters | "Prior quota consumption recorded for a single mandate.", "Records prior call count", "Records prior sum consumption", "Returns prior calls consumed", "Returns prior sum consumed" | Each says lifetime: none of them holds or returns window usage |
| 18 | pep `select.rs`, `authorize_candidates` | "Whoever controls one of them can make an earlier chain ineligible, and the next one is then charged." | Add that whoever controls the clock can also make a full window free again |

The specification's link `write.rs#L48-L260` in `specs/architecture.md` is rechecked against the moved lines.

**Examined and kept**, because each stays true: "equal-or-tighter quotas" (`ARCHITECTURE.md`, `security-model.md`); "True prior consumption of every mandate of the chain" (core `gate/profiled.rs`, pep `facts.rs`) and "true prior usage" (`embedding-facts.md`), since window usage is part of it and `check-hf202-documents.py` holds the guide's sentence; "resets every quota counter" and "has the older quota counters" (`cli.md`), since receipts go with the counters; "quota verification" of `audit` (`cli.md`), which reconciles counters and never judged a limit; "Delegating doesn't reset the budget" (`README.md`); "Quotas follow the grant, not the tenant" (`trust-policy.md`); "Quotas are counted per mandate ID" (`domain-profiles.md`); and every `LIMIT 5 calls` example of the guides and installed harness guidance, which keeps its meaning.

**New statements that FR-014 requires** go to `docs/reference/windowed-limits.md`: spelling; sliding window, closed edge, counted time and the boundary example; both clock guarantees, the excess, every clock row and who controls `--now`; that a window limit alone bounds no total; delegation; refusal order; carried history and contradictions; that a summed amount is published in the receipt; how decision work grows and what a busy ledger does. `cli.md`, `decision-receipts.md`, `embedding-facts.md`, `security-model.md`, `status.md`, `ARCHITECTURE.md` link to it, each with the one fact its reader needs: `cli.md` that `audit` judges no limit; `embedding-facts.md` that window usage is computed for a time no later than the decision; `security-model.md` also lists the clock, the unverified read of stored receipts and the growth of work as limits.

### Recheck list

The spec's [table](spec.md#integration-rechecks) applies. The concrete places on a merged tree:

| Story | Recheck |
| --- | --- |
| HF-203 | `ledger/src/write.rs`: the call after `load_quota_snapshot`. Its `write_resource.rs` must call the same derivation, with the decision time it reads inside the transaction, which means loading usage after the clock. Its `append_and_charge` and record split must not offer a path that charges without the gate's window check. `gate/resource.rs` passes `QuotaSnapshot` through; its returned prior usage must include `windows`. Core `gate.rs` and `evaluation.rs` merge. Its documents must not call quotas lifetime only |
| HF-212 | `pep/src/record/codec.rs` builds `MandateUsage` and `QuotaSnapshot` as literals, and `pep/src/capture.rs` and `ledger/src/replay_read.rs` build `QuotaSnapshot`: all three stop building. `pep/src/replay` matches `Quota` without a wildcard in `reads_carried_sum`. Until its record carries window usage, or it recomputes it with `WindowTally`, a windowed decision is incomplete and never reproduced. Recheck `engine.rs`, ledger `lib.rs`, `write.rs` and the record path |
| HF-207 | The lookup of an operation identity goes before `load_quota_snapshot` and the derivation, in `write.rs` and `write_select.rs`. A returned permit appends nothing, uses no slot and is not judged again |
| HF-203, HF-212 (both) | On the merged tree, compile all targets: any further exhaustive `Quota` match, test oracles included, needs the two arms |
| HF-911 | No prompt code or statement changes here. Run the approver test of this story on the merged tree |
| HF-208 | A recheck during a wait must not charge |
| HF-210 | A profiled grant still needs an enforcement point that accepts it |
| HF-103 | `hf903_http_tests` and the other load-sensitive HTTP tests are its own. Record a failure with its output and name HF-103. The new HTTP tests add no time limit of their own |

### Stale documents

Left unchanged, for the refresh before the release rehearsal: in `docs/product-brief.md` the HF-206 roadmap row, the issue 20 open question, the `handfest-core`, `handfest-ledger`, `handfest-pep` and `handfest-cli` member rows, the "Embedded resource authorization" gap row and each line link into `write.rs` or another file that moves; in `docs/reference/p256-review-packet.md` the digest rows and expected results of `crates/handfest-core/src/lib.rs` and `gate.rs`. This design edits neither `gate/evaluation.rs` nor `gate_errors.rs`.

## House rules

| Rule | How this design meets it |
| --- | --- |
| Seams and composition | The rule is pure core; the ledger only reads and feeds it. No trait changes, no adapter or harness name in core |
| One home | One unit table (`WindowLength`), one counting rule (`WindowTally`), one derivation for both transactions, one room check for lifetime and window limits, one decimal normalization, one user document for the rules |
| Closed sets | The two new `Quota` variants are named in every match; no wildcard |
| YAGNI | No counter, index, cache, retry time, usage display or configurable bound. No HF-207 or HF-208 member |
| Fail closed | Unknown usage, a contradiction and an unrepresentable product all refuse |
| Deterministic | The rule takes the time and the receipts as arguments |
| Typed errors | As listed above; no `LedgerError` variant is added and none is matched by message |
| Size and complexity | New modules; no production file passes 800 lines (`cnl.rs` is at 672, ledger `lib.rs` at 767); no `#[allow]`, no `unsafe` |
| Dependencies | None. `handfest-core` stays `no_std` with `sha2` and `serde` |

Exceptions, to be recorded in the delivery record if they hold:

* `scripts/check-review-packet.py` is expected to fail for core `lib.rs` and `gate.rs`.
* The measurement test builds its large ledger through the crate's own `append_decision`, because a ledger grown decision by decision would take quadratic time. Every frame still comes from the core gate.
* The base cannot run a test of the new types, so the proof against earlier programs is a script that builds them.

## Verification

Commands are in the [quickstart](quickstart.md). Tests use fixed clocks and synthetic keys. Concurrent tests are ordered by barriers, test hooks or observed state, never by a sleep or a short time limit. Each guard is removed on a disposable copy with its own `CARGO_TARGET_DIR` to see the named test fail.

`hf206_reads_history_after_taking_the_lock` uses the ledger's existing `Step::Begin` hook, which `write` passes just before it opens the transaction, to run a whole second decision on another connection. Its guard trial moves the load of the counters together with the derivation that is compared with them to before the call of `write`, so ahead of the hook. The first decision then sees neither the other permit nor its count and grants the last slot twice. Moving only the reading of the receipts grants nothing: the permits found no longer number the stored count, which is `LedgerError::QuotaAccounting`.

| Criterion | Test | Guard removed to make it fail |
| --- | --- | --- |
| SC-001 | `hf206_canonical_text_round_trips`, `hf206_non_canonical_spellings` in core `window_limit_tests` | The largest-unit choice; each length bound; the conflicting-bound check |
| SC-002 | `scripts/check-hf206-prior-program.py`: base `fmt`, `sign`, `verify`, `check` refuse with the ledger unchanged, base `audit` accepts windowed permits | Render a window limit without its clause |
| SC-003 | `hf206_closed_edge` for calls and sums at 1 s and 366 d; `hf206_generated_sequences_keep_every_window` (a fixed generator, an independent count) | `>=` to `>`; drop the counted time |
| SC-004 | `hf206_clock_rows`, `hf206_two_backwards_examples`, `hf206_far_ahead_permit_locks_then_leaves`, `hf206_offset_writers` in ledger `window_limit_tests` | Count by the permit's own time; count only charges up to the request's time |
| SC-005 | `hf206_reads_history_after_taking_the_lock`; `hf206_concurrent_last_slot`, `hf206_siblings_share_one_slot` (two connections, a barrier); `hf206_every_write_path_agrees`, `hf206_reopened_ledger_refuses`, `hf206_layout_and_frame_unchanged` | Load the counters and derive before the call of `write`; remove the call from `write_select.rs` |
| SC-006 | `hf206_carried_mandate_is_unknown`, `hf206_gate_refuses_unsupplied_usage`, `hf206_contradicting_history_is_an_error` (count, total, missing charge, undecodable frame); `hf206_unlinked_chain_records_the_gate_denial` in ledger `window_tests` (a second windowed mandate that does not link, with history under its real parent, gets the pure gate's denial and no error; with that history contradicted, the typed error) | The `carried_calls` filter; read a missing entry as zero; each comparison; make only the first tracked mandate a head |
| SC-007 | `hf206_delegation_rows`, `hf206_delegation_equals_exhaustive_search` in core `window_delegation_tests`; `hf206_full_ancestor_refuses_child` | The `+ 1` of `k`; accept a window child under a lifetime parent; accept an unrepresentable product |
| SC-008 | `hf206_combined_limits_report_the_first_failure`; `hf206_lifetime_values_are_the_bases` in core `hf206_lifetime_vector_tests` | Sort window lines before lifetime lines; add the length suffix to a lifetime reason |
| SC-009 | `hf206_replay_reproduces_every_frame` in ledger `window_limit_tests`; `hf206_window_usage_changes_the_digest` in core | Observe an absent value for a window entry |
| SC-010 | `hf206_selection_skips_full_and_unknown`, `hf206_order_ignores_usage`, `hf206_contradiction_refuses_the_set`, `hf206_candidates_share_an_ancestor_window` | Track the first candidate only; skip on a ledger error |
| SC-011 | `hf206_no_window_reads_no_history`, `hf206_one_pass_decodes_only_naming_receipts` (test counters) in ledger `window_tests`; `hf206_decision_cost` in `window_cost_tests` records times | The early return; the `instr` filter |
| SC-012 | `check-hf206-documents.py` and its `--self-test` | Each required statement in turn; restore an old sentence |
| SC-013 | The gates, coverage and guard trials of the quickstart | Not a guard: the recorded commands and results |
| SC-014 | `hf206_fmt_sign_verify_check_audit` (CLI, with `check --chain` of an unlinked windowed pair recording its denial), `hf206_approver_signs_the_canonical_window`, `hf206_mcp_enforces_and_lists_as_before`, `hf206_exec_enforces`, `hf206_http_enforces`, `hf206_profile_checks_windowed_sum_unit` (core, also a profiled decision) | `sum_key` ignores `WindowSum`; remove the derivation call, so that the first call of each proxy is refused |

Measurable checks beside the tests: `git diff` of `Cargo.toml`, `Cargo.lock` and the frozen fixtures against the base is empty; the earlier document checks still pass; `cargo check` of core without default features passes; each production file stays within 800 lines.
