# Plan: HF-212 replay of recorded decisions

Base `30965c255a88e464cb2a617bd68793737eaaa050`. [Specification](spec.md) · [research](research.md) · [data model](data-model.md) · [contracts](contracts/README.md) · [quickstart](quickstart.md) · [paths](repos.yaml)

## Approach

A program given `--capture <DIR>` writes one owner-only, canonical record for each evaluated decision, after the ledger commit and before the decision takes effect. `handfest replay` audits the ledger, rebuilds each receipt from its record with the existing pure evaluators and reports one of six results. A library host builds and replays profiled records. The replay reference is added, and the documents that would become false or incomplete are [corrected with it](#documents). No ledger schema, receipt field, ruling, charge or existing byte changes, and no dependency is added.

**The tradeoff.** Capture follows the commit. When records cannot be written, a permit is withheld but stays charged: once for each `check` or `handfest-exec` run, once for each start of a proxy. In return, no record exists without a committed decision, refusals stay in the audit trail and capture leaves the ledger as it would be. **The simpler alternative**, a library replay function with no capture and no command, avoids this but leaves no shipped program able to replay anything. It and the other alternatives are compared in [research.md](research.md#alternatives). The evidence for the choice is in [its evidence table](research.md#evidence).

### The eight design questions

| Question | Answer | Where |
| --- | --- | --- |
| 1. Record of inputs | One canonical JSON document, version 1 | [data model](data-model.md#record-version-1) |
| 2. Storage, writer, failure | One file per decision, written by the deciding process after the commit; a permit is withheld if that fails | [contracts](contracts/README.md#capture-failure) |
| 3. Binding and attacker | The receipt hash chooses the entry and the whole receipt is rebuilt. No entry commits a trust choice, except in the stored reason of a policy refusal, so the auditor states accepted trust | [specification](spec.md#3-what-binds-a-record-to-a-ledger-entry-and-what-can-an-attacker-do) |
| 4. Results | Six results with own exit status; a shortfall never succeeds | [contracts](contracts/README.md#handfest-replay) |
| 5. Redaction | Explicit marker; always `insufficient_commitments` | [data model](data-model.md#redaction) |
| 6. Confidentiality | `0600` files in a directory closed to others and able to publish, or no capture | [data model](data-model.md#files) |
| 7. History | Version 1, pre-gate, unrecorded and carried-sum entries are `incomplete` | [data model](data-model.md#precedence) |
| 8. Order and amounts | Audit first, then rebuild totals along ledger order | [data model](data-model.md#replay-entry) |

`check`, `handfest-exec`, `handfest-mcp` and `handfest-http` capture. `handfest replay` is the one command that replays. The Claude Code hook does not capture and is not changed.

The specification records the safer choice and the alternative for each user-visible question. This design adds five:

* `capture_inputs_unavailable` also stops a proxy, because it would recur and charge every permit. The alternative, serving on, spends quota with no action run.
* `profiled_record` rebuilds the receipt once before returning a record, because the blinding value cannot be read from `ProfiledInputs`. The alternative, an accessor in core, weakens that type.
* A `--tenant` that no accepted policy uses is [refused](contracts/README.md#trust-refusals). The alternative, ignoring it, hides a mistake in what the auditor accepts.
* A reproduced entry under a multi-tenant policy [names its tenant](contracts/README.md#handfest-replay) beside the policy identity. A records editor can move a permit between two accepted tenants, and the identity alone would not show which one it was rebuilt under. The alternative is the identity alone.
* The library replay of a policy refusal [does not show which accepted policy or tenant refused](contracts/README.md#library), because no receipt commits it and the library call has no stored reason. A host with a ledger uses `replay_ledger`, which compares the reason. The alternative, a reason argument on `replay_receipt`, goes beyond replay against a held receipt.

### Existing code used

| Path | Symbols | Use |
| --- | --- | --- |
| `crates/handfest-core/src/gate.rs`, `gate/profiled.rs`, `trust.rs` | `authorize_v2_with_reason`, `authorize_profiled_v2`, `TrustBinding::authorize` | Rebuild; unchanged |
| `crates/handfest-core/src/exact_json.rs` | `parse_exact_json_with_max_depth`, `ExactJson` | Codec; unchanged |
| `crates/handfest-anchors` | `SignedMandate`, `SignedRevocation`, `verify_verifier_postconditions`, `verify_revocations_with` | Envelopes and signatures; unchanged |
| `crates/handfest-pep/src/engine.rs` | `GateEngine::authorize_at_ruled`, `InstalledTrust` | Capture installed as the trust policy is |
| `crates/handfest-ledger/src/lib.rs`, `anchored_trust.rs` | `TrustPolicyLedger`, `TransactionalTrustPolicyLedger` | The pattern of the two reading traits |
| `crates/handfest-ledger/src/write.rs` | `evaluate_in_transaction` | Returns its reads with its ruling |
| `crates/handfest-ledger/src/reconcile.rs`, `audit.rs`, `quotas.rs` | `reconcile`, `run_full_audit_with`, `compute_quota_updates` | Replay snapshot |

### Proposed paths

| Path | Holds |
| --- | --- |
| `crates/handfest-pep/src/record/mod.rs` | Typed record, redaction, bounds, errors, redacted `Debug` |
| `crates/handfest-pep/src/record/codec.rs` | Encode, decode, the canonical comparison |
| `crates/handfest-pep/src/record/store.rs` | `RecordStore`, `DirectoryRecords`, directory check, publication |
| `crates/handfest-pep/src/capture.rs` | `Capture`, `ChainEnvelopes`, guards, `profiled_record` |
| `crates/handfest-pep/src/replay/mod.rs` | Results, causes, precedence, report |
| `crates/handfest-pep/src/replay/rebuild.rs` | One record to verdict and receipt; `replay_receipt` |
| `crates/handfest-pep/src/replay/ledger.rs` | `replay_ledger`, comparisons, carried-sum probe |
| `crates/handfest-ledger/src/reads.rs` | `DecisionReads`, `DecisionReadsLedger`, `TransactionalDecisionReadsLedger`, the `SqliteLedger` implementations |
| `crates/handfest-ledger/src/anchored_reads.rs` | The `AnchoredLedger` implementation, a child module of `anchored.rs` |
| `crates/handfest-ledger/src/replay_read.rs` | Entries with prior usage in one read transaction, its error that tells not read from failed, a child module of `sqlite.rs` |
| `crates/handfest-cli/src/replay.rs` | The `replay` subcommand |
| `docs/reference/decision-replay.md`, `decision-replay-delivery.md` | Reference; delivery record |
| `scripts/check-hf212-documents.py` | [Document check](#documents) with `--self-test` |

Test files and fixtures are listed in [repos.yaml](repos.yaml).

### Changes to existing files

| Path | Change and limit |
| --- | --- |
| pep `engine.rs` (341 lines) | `with_capture` keeps the capture with the ledger's reading entry point. With it, the decision is made through that entry point, under the installed trust binding if any, then captured. Without it the present calls run. `authorize_at_ruled` keeps its signature |
| pep `error.rs`, `lib.rs`, `trust.rs` | `PepError::Capture`; exports; `resolve_trust_inputs` returning the bytes it bound, read once |
| ledger `write.rs`, `sqlite_trust.rs` | `evaluate_in_transaction` also returns usage, stored records and tip; its two present callers drop them. Same statements, same order, no new failure point |
| ledger `revocations.rs` | A function beside `load_authenticated_revocations` also returns the records it authenticated; the present one keeps its signature |
| ledger `sqlite.rs`, `anchored.rs`, `lib.rs` | Module and export lines only. No struct gains a field: `sqlite_tests.rs` builds `SqliteLedger` by naming every field. `lib.rs` is 765 lines |
| mcp `reloader.rs`, `proxy.rs`, `adapters.rs`, `main.rs` | Keep the envelopes of the last good load (`load_initial` and `reload_if_changed` keep their signatures); publish them on reload; `with_capture`; error arm. `handle_tools_call` is 94 lines, so the authorize-error arms move to a helper |
| http `proxy.rs`, `main.rs` | `with_capture`; `serve_connection` answers a capture failure and returns the error only for the two fatal codes. The flag is parsed by a struct that flattens `Cli` |
| exec `main.rs`, `executor.rs` | Flag, engine capture, `receipt_hash` in the error line |
| cli `check.rs`, `witness.rs`, `main.rs` | Flag on `CheckCliArgs` beside `CheckArgs`; `cmd_check` keeps its signature for its tests; a function beside `evaluate_with_witness` rules through the reading entry point; add `Replay` |
| `docs/reference/cli.md`, `decision-receipts.md`, `docs/security-model.md`, `docs/status.md` | Added sections, `replay` in the command lists and the lines that become false |
| `ARCHITECTURE.md`, `specs/architecture.md`, `packaging/README.md`, `plugins/README.md` | [Command lists, the replay sentence, the crate table and one line link](#documents) |

### Flows

**Capture.** At start: trust flags, directory check, then the existing start, keeping the envelopes and policy bytes it verified. At each decision the engine (or `check`) calls `evaluate_and_record_with_reads`, which runs the same transaction as today and returns its ruling with what it read, then checks the [guards](data-model.md#guards-at-capture), encodes and publishes. A permit returns only after publication; its failure is `PepError::Capture`. A denial's failure goes to the reporter and the decision returns unchanged. Pre-gate and chain-unavailable denials are not captured. A call made on `ledger_mut()` bypasses capture as it bypasses trust, and the documents say so.

**Replay.** Load trust files. List the record names. Take the ledger snapshot (schema, history, counters, revocations). For each entry in order, open its record and apply the [precedence](data-model.md#precedence): parse, redaction, name, each envelope's signature, trust, profile, predecessor, usage, receipt bytes, reason, carried-sum probe. Records with no entry are mismatches and are not read. Envelopes are verified one by one and chain rules are left to the evaluator, so that a recorded refusal of a bad chain or of a profiled chain (code 30) rebuilds.

### Documents

| Document | Change |
| --- | --- |
| `docs/reference/decision-replay.md` | New. Every statement of FR-017, the binding limits included: no receipt commits a trust choice; a denial by the grants shows nothing about the policy; the library cannot tell two refusing policies or tenants apart |
| `docs/reference/cli.md` | `replay` in the binaries table, a `handfest replay` section, `--capture` on the four programs, exit statuses 10 to 14 beside the opening exit rules |
| `docs/reference/decision-receipts.md` | The three places that leave storage and replay to HF-212 |
| `docs/security-model.md`, `docs/status.md` | What capture and replay give and do not give; `replay` in the status command list |
| `ARCHITECTURE.md` | `replay` in the command list; record, capture and replay in the `handfest-pep` row, the reading entry point and replay snapshot in the `handfest-ledger` row; the sentence on HF-212 |
| `specs/architecture.md` | The sentence on HF-212, and the range of the `write.rs` link |
| `packaging/README.md`, `plugins/README.md` | `replay` in the `handfest` command list |

Both architecture pages say instead of the proposal that, with `--capture`, Handfest keeps the inputs of each evaluated decision and `handfest replay` repeats it, that nothing is kept unless capture is on, and link to the replay reference.

The one line link of those four pages into a file that this story edits is `specs/architecture.md` to `crates/handfest-ledger/src/write.rs#L48-L260`. The reading entry point moves its end. The new range covers the same code: the line two below its start declares `evaluate_and_record_atomic`, and its last line is the commit of the branch of `write` without a pending checkpoint. Their other line link points into `handfest-anchors`, which does not change.

The check script holds each FR-017 statement in its document. It finds each command list by the start of its line and requires `replay` in it, not the whole line, so that a list merged with HF-904 still passes. It requires the replay sentence and its link on both architecture pages and the absence of the proposal wording, the crate rows, and the link range as described above. `--self-test` removes each statement, and moves each end of the range by one line, on a temporary copy and requires a failure.

### Interfaces, errors, compatibility and migration

Commands, codes, exit statuses, messages and library items are in [the contracts](contracts/README.md). Errors are typed enums; no ledger or parser text is copied into a report or an added line. [Behaviour](contracts/README.md#compatibility) with capture off is unchanged, there is no migration, and the one source break is a new `PepError` and `ProxyError` variant.

### Trust boundaries

| Input | Trusted for | Not trusted for |
| --- | --- | --- |
| Record file | Nothing; every member is compared | Verifier settings, trust choice, order, identity |
| Ledger | Order, amounts and reasons, after it passes audit | That it is the only or true history |
| Trust files, `--tenant` and `--accept-unpinned` | What the auditor accepts | That the policy was in force for a permit; anything about the policy of a denial by the grants |
| Records directory | Private storage checked at capture | Completeness |
| Host's blinding bytes and envelopes | Nothing until the rebuilt receipt equals the decided one | |

### Build order

Commit each group when its tests pass, so that an attempt that ends keeps finished work: record codec and store; ledger reads and replay snapshot; capture in the engine and library; the four programs; replay library and command; documents, check script and delivery record. The `write.rs` link is set once that file is final.

## Integration rechecks

Read at `refs/operator/hf-907` (`09dfeb0`) and `refs/operator/hf-904` (`cc90a34`); nothing is copied. HF-203 and HF-205 cannot be read. Check each row on the tree that holds both changes.

| Story | Places and what to check |
| --- | --- |
| HF-203 | ledger `write.rs::evaluate_in_transaction` and what it returns, its caller `sqlite_trust.rs`, the `revocations.rs` loader, the module lines of `sqlite.rs`, `anchored.rs` and `lib.rs`; pep `engine.rs` hook, `error.rs`, `lib.rs`; core `gate.rs`, `gate/evaluation.rs`; security model, status, `cli.md`, `decision-receipts.md`, `ARCHITECTURE.md`, `specs/architecture.md` and the range of its `write.rs` link. Its profiled write path must return its reads with its ruling and write a profiled record under FR-005 and FR-006, without the self-check if it holds the blinding bytes itself; codes 31 to 47 must then replay |
| HF-205 | Same files, both architecture pages included. Version 1 holds one chain: capture must refuse a decision with more than one candidate until a new record version holds every candidate and its usage |
| HF-904 | CLI `main.rs` (`Commands`; `write_secret_file` moves to `secret_file.rs`), `cli.md` opening exit codes and command table. Both add a command to the lists in `ARCHITECTURE.md`, `packaging/README.md` and `plugins/README.md`: each merged list names `preview-revocation` and `replay`. Decide whether record publication shares the writer without weakening either. No installed guidance claims capture it does not set up |
| HF-907 | No code overlap. Keep both sets of statements in the security model, status, `cli.md` and `ARCHITECTURE.md`, where it changes the prompt modes and this story the command list, crate table and replay sentence |
| HF-911 | No prompt code here. Keep its statements in the same four documents |
| HF-103 | It owns the load-sensitive `hf903_http_tests`. New HTTP tests depend on no time or order; record an older failure under HF-103 |

HF-206 and HF-207 change what a decision reads: each needs a new record version and a recheck of the running totals.

## Stale documents

Listed, not edited. In `docs/product-brief.md`: the limit in the HF-109 roadmap row; the HF-212 roadmap row; the sentence on which stories HF-212 needs and the evidence decision row that leaves replay to it; the "inputs" and "offline replay" gaps of the `handfest-core` and `handfest-cli` rows; the "Repeating a decision offline" gap row; the HF-410 sentence that waits for HF-212; line links into moved source. Dated delivery and research records describe their own revisions and are not listed. In `docs/reference/p256-review-packet.md`: nothing from this design, because no path in [repos.yaml](repos.yaml) is among the files it lists. `python3 -I scripts/check-review-packet.py` already fails at the base for seven files changed earlier; this story must not add to them. If implementation has to edit a listed file, such as core `lib.rs`, it lists that row and expected result in the delivery record.

## Requirements

| Requirement | Design |
| --- | --- |
| FR-001 | Typed record, members and bounds in the [data model](data-model.md#record-version-1) |
| FR-002 | Regular files only, opened without blocking; bounded read, `exact_json`, re-encode and compare |
| FR-003 | Flag on four programs and `with_capture`; without it no path changes; the hook reads after the ruling |
| FR-004 | Engine and `check` capture every evaluated ledger result, witnessed or not, from the reads returned with that result and the current envelopes; pre-gate paths are untouched |
| FR-005 | Publication by temporary file, sync, link, directory sync; identical bytes count; then the decision takes effect |
| FR-006 | Directory checked and probed before the ledger opens; codes, withheld permit, unchanged denial, proxy exit |
| FR-007 | `profiled_record`; no command captures or enforces a profiled grant |
| FR-008 | `replay.rs` flags and [trust refusals](contracts/README.md#trust-refusals); read-only snapshot with authentication; names listed first; default registry |
| FR-009 | The comparison list of the [contracts](contracts/README.md#causes) |
| FR-010 | Ledger audit for order; rebuilt charges and prior usage for amounts; `checks` in the report |
| FR-011 | `replay_receipt` returns `ReproducedReceipt`, a type the ledger report is not built from; no order, reason, total or ledger check |
| FR-012 | Closed `ReplayResult` with code, cause, exit and severity order; trust choice and tenant on a reproduced entry |
| FR-013 | Precedence rows 1, 2 and 7; codes 29 and 30 rebuild; 31 to 47 need a profiled record |
| FR-014 | `Redactable<T>` in the listed places only |
| FR-015 | Name check, orphan rule, other files counted |
| FR-016 | Directory and mode rules; only inputs have members; errors carry codes; no deletion |
| FR-017 | `decision-replay.md`, the eight [updated documents](#documents), the check script, stale list and rechecks |

## House rules

* New production files stay under 800 lines and test files under 2,000; functions under 100 lines, nesting at most 5, at most 7 parameters (`profiled_record` takes a struct), complexity at most 15.
* No new dependency, no `unsafe`, no `#[allow]`; typed errors; `ExactJson` stops at the codec; storage and ledger reads sit behind `RecordStore` and `DecisionReadsLedger`.
* One evaluator: replay calls core and adds no rule beyond comparison.
* Nothing is added for a later story except the version in `schema`.
* Exceptions: capture is refused without owner and mode permissions, so those branches are unreached on Linux; macOS extended ACLs are not examined and are a documented limit; `scripts/check-review-packet.py` already fails at the base and is not a CI gate.

## Verification

### Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo clippy -p handfest-core --all-targets --no-default-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
cargo check -p handfest-core --no-default-features --locked
cargo check -p handfest-core --no-default-features --locked --target thumbv7em-none-eabihf
cargo test -p handfest-core --no-default-features --locked
bash plugins/tests/test-hooks.sh
python3 -I scripts/check-hf212-documents.py --self-test
python3 -I scripts/check-hf212-documents.py
python3 -I scripts/check-hf202-documents.py
```

### Criteria and the guard each test protects

Each guard is removed on a disposable copy, its test must fail, and the copy and its own `CARGO_TARGET_DIR` outside this checkout are deleted. The delivery record names test, mutation and observed failure for each row.

| Criterion | Test | Guard removed |
| --- | --- | --- |
| SC-001 | Same sequence with capture off and on, fixed clock: output, receipt frames, ledger rows and counters equal; no file when off; existing tests unedited | Writing a record only when capture is installed |
| SC-002 | Each program: one permit, one denial, both replay; `check` with the fake `ots` of the witness tests; `handfest-mcp` reload between calls; stored and supplied revocations | Publishing envelopes on reload; recording stored revocations |
| SC-003 | Frozen fixtures; each non-canonical edit; each bound and one above; absent against zero | The re-encode comparison; each bound; sum presence |
| SC-004 | A different file pre-created at the known receipt name (fixed clock) and a directory removed between proxy requests; each refused directory, the probe included; a leftover at the next temporary name; an injected fault at each publication step; two writers released by a barrier; a link to a record and a FIFO at a record name; the flags of an opened record descriptor, read from `/proc/self/fdinfo` on Linux; a library host with other envelopes, or other policy bytes or tenant than installed | Withholding the permit; proxy exit; each directory rule; the probe; skipping a taken name; link instead of replace; the link rule; the check of the opened file; opening without blocking; each capture guard |
| SC-005 | Command run over the two-hop history with exact decimals, a revocation and codes 29 and 30; a single receipt beside unreplayable entries | The named-receipt selection |
| SC-006 | One change at a time to inputs and name; a trust choice moved to one not accepted; a policy refusal moved to each other accepted choice; a permit moved between two accepted policies and between two tenants, which stays reproduced and reports the new one; altered counter; rewritten reason or frame with recomputed hashes; removed last entry; unauthentic stored revocation; a named receipt with a record and no entry; a `RecordStore` that waits at a barrier before and again after it reads the directory, with a decision captured at each; for one receipt, a store that makes the decision when asked to read a name that its listing did not hold. The library test shows that two refusing policies both reproduce one code 29 receipt | Each comparison in turn; listing before the snapshot, which only the capture at the first barrier can show; the listing rule for one receipt; the tenant member |
| SC-007 | Embedding call, `profiled_record`, `replay_receipt`; changed item, definition and blinding | The receipt comparison; the self-check |
| SC-008 | Each result with code, cause and exit; each adjacent pair of both orders that can occur together; a ledger with a journal that needs recovery, one in WAL mode and a file that is no database, each unreadable; an empty database and one with another program's schema, each a mismatch | Each precedence step; the stage rule for ledger errors |
| SC-009 | Each history kind, a ledger from before revocation history and an empty ledger; one named entry with and one without carried sums in the same ledger | Each classification; the variant rule for a ledger from before revocation history; the entry scope of the carried-sum count |
| SC-010 | Each redactable input replaced and restored | The redaction check for that input |
| SC-011 | Canaries in values, blinding, key file and credential; raw and hex search of reports, `stderr` and records; `sh -c 'umask 000; ...'` then a mode check | Redacted `Debug`; code-only errors; explicit mode |
| SC-012 | The [check script](#documents) and its `--self-test`; added lines read for HF-907 and HF-911 | Each required statement, `replay` in each command list, each architecture sentence and each end of the link range |
| SC-013 | The commands above; branch coverage of changed lines as in the [HF-202 record](../../docs/reference/embedded-facts-delivery.md#coverage-of-changed-code) | Not a mutation: counts, line limits and the unreached list are recorded |

Tests are deterministic: fixed clocks, synthetic data, disposable keys, barriers for order, no sleeps and no network. A test that fails outside this story is recorded with its output and owner and is not changed.

### Measurable checks

`git diff --name-only` from the base lists only paths of repos.yaml and this change. `git diff --exit-code` from the base shows no change to Cargo files, `crates/handfest-ledger/src/schema.rs`, `crates/handfest-core` or existing tests and fixtures. Every changed line and branch is covered or listed with a reason. No production file exceeds 800 lines.
