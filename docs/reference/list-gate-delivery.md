# List gate delivery record (HF-204)

What the list gate delivery proves, what it leaves open, and what other stories must check again. The [guide](../guides/embedding-facts.md#10-list-and-search-your-own-resources) describes the use.

## What stays unproved

* That the candidates of a server are the rows of the named collection, chosen without regard to the term and the cursor.
* That a server's state stayed the same during a call, and that no row depends on another.
* That an answer was made for the action that was asked about. An observation names no action.
* That a row-count field is one for every row, where only a sum limit reads it.
* That the time of a call does not depend on hidden rows. It does.
* That no other path reaches the rows.

## Checks

Run at the revision that holds this record, or as named:

| Command | Result |
| --- | --- |
| `cargo test --workspace --locked --offline` | Passed at `02d87c19` with the example and the command-line test of `9b73d5e7`: 162 test binaries, no failure |
| `cargo test --workspace --locked --offline --all-features --no-fail-fast` | Passed at `9b73d5e7`: 162 test binaries, no failure |
| The same without `--no-fail-fast`, one run earlier | One failure outside this story, in `hardening_and_denial_tests.rs`, a file that this story does not change: `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors` stopped at line 860 with "ledger busy: could not be read within the 5 s wait for writers". No test was changed for it. It is load-sensitive, as the tests that HF-103 owns are |

## Rechecks with other stories

Read from the unmerged refs at the revisions that the table names. No code was copied.

| Story | Files both touch or must agree on | What the ref does today, and the recheck |
|---|---|---|
| HF-103 | theirs: `crates/handfest-http/tests/hf903_http_tests.rs`; ours: `write_list_tests.rs`, `list_ledger_tests.rs`, `list_gate_tests.rs`, `list_action_facts_tests.rs`, `list_order_tests.rs`, `list_paired_tests.rs`, `list_example_tests.rs`, `list_audit_cli_tests.rs` | No ref. It owns the load-sensitive HTTP tests. Repeat the concurrent and busy-ledger list tests under its deadline changes |
| HF-206 | theirs: core `ast/mandate.rs` (declares `Quota::sum_key`), `ast/window_length.rs`, `window.rs`, `profile/validation.rs` (uses `sum_key`), `gate.rs` (`QuotaSnapshot.windows`), `gate/evaluation/quota.rs`; ledger `lib.rs`, `window.rs`, `write.rs`, `write_resource.rs`, `write_select.rs`; pep `lib.rs`, `select.rs` and the files of HF-212, which it holds; docs `embedding-facts.md`, `decision-receipts.md`, `security-model.md`, `status.md`, `ARCHITECTURE.md`, `specs/architecture.md`; `scripts/check-hf206-documents.py`. Ours: `write_resource.rs`, `write_list.rs`, `list.rs`, `list/record.rs`, `profile/validation.rs`, `gate/list/` and the same documents | At `3546176c`, all its tasks marked. It holds this story's base, so HF-203, and HF-212 at `163e0abd`. It adds `Quota::WindowCalls` and `WindowSum`, and reads window usage with `load_window_usage` in `crates/handfest-ledger/src/window.rs`, after the lifetime snapshot, in `write.rs`, `write_resource.rs` and `write_select.rs`; in `write_resource.rs` with the decision time read inside the transaction, before `authorize_resource` judges. There it edits a caller of `Read::take`; this story moves the body of `take` into `take_with` and leaves that caller alone. Recheck: the window read still follows the read and the resource record step still compiles; the list totals match both new variants; `write_list.rs` runs the same derivation at the same place, or window limits refuse every list; no append charges without the window check; the call record and replay carry window usage; the sum keys name the fields totalled and the fields that must agree across sets, and `RowCount` takes "a sum limit reads the field" from them, so that a sum over a period counts; no document calls quotas lifetime only; its check requires a sentence of line 5 of `specs/architecture.md` and its line 12 is rewritten there, so the list sentence is added after what line 5 says and keeps that sentence. No signed limit may be ignored |
| HF-207 | theirs: core `operation.rs`, `lib.rs`, `trust.rs`, `receipt/codec.rs`, `receipt/evidence.rs`; ledger `lib.rs`, `write.rs`, `write_select.rs`, `write_operation.rs`, `anchored.rs`, `anchored_operation.rs`, `operations.rs`, `operation_read.rs`, `schema.rs`, `history.rs`, `audit.rs`, `reconcile.rs`, `transition.rs`, `upgrade.rs`; pep `lib.rs`, `operation.rs`; cli `upgrade.rs`, `main.rs`, `witness.rs`; docs `ARCHITECTURE.md`, `decision-receipts.md`, `trust-policy.md`, `security-model.md`, `status.md`, `specs/architecture.md`; `scripts/check-hf207-documents.py`. Ours: `write_list.rs`, `list.rs`, `receipt/codec.rs`, `receipt/evidence.rs` and the same six documents | At `cd4c2cde`. **Present in the ref:** the core module with a private `hmac_sha256`; the operations table layout and `SqliteLedger::upgrade`; the `upgrade-ledger` command; identified calls and fresh checks in the library, whose write path is `crates/handfest-ledger/src/write_operation.rs`; a record step in `write.rs` split into `record_ruling_under` and `insert_entry`; a shared `choose` in `write_select.rs`; wider codec writers and a crate-visible `encode_scalar`. In the shared documents it edits the header lines `ARCHITECTURE.md:3`, `security-model.md:3` and `status.md:3`, the first sentence and the history list of `decision-receipts.md` and the "Library use" part of `trust-policy.md`. In `specs/architecture.md` it edits line 14, the first sentence of which gains the check for fresh authority, and line 15, the kinds of write transaction. Its delivery record is `docs/reference/operation-delivery.md`. **Open there:** no task; it is not merged. Its base `7853add` precedes HF-203, and neither the resource gate nor a list call takes an identity. Recheck: compare `write_list.rs` with `write_operation.rs`; keep one `hmac_sha256`; compile the list append against the split record step; `write_list.rs` accepts the upgraded layout; audit and reconcile pass list receipts and charges; the header lines, the first sentence of `decision-receipts.md` with its history list, line 14 of `specs/architecture.md` and "Library use" keep the text of both stories, and line 15 there stays true of a list commit |
| HF-208 | pep `list.rs`; core `gate/list.rs`, `gate/list/`, `gate/resource.rs` | No ref. A wait or stream must not treat a cursor, returned page, fact set or verdict as authority. A recheck of a page must ask and judge every judged action of each row again, and must not charge. This story adds no event |
| HF-211 | pep `list.rs`, `resource.rs` | No ref. A broker must decide lists through `ListGate` or refuse them, never through `ResourceGate`, which filters no row |
| HF-212 | theirs: ledger `lib.rs`, `reads.rs`, `replay_read.rs`, `anchored_reads.rs`, `write.rs`, `anchored.rs`, `revocations.rs`, `sqlite.rs`, `sqlite_trust.rs`; pep `lib.rs`, `capture.rs`, `engine.rs`, `error.rs`, `trust.rs`, `record/`, `replay/`; cli `check.rs`, `check_candidates.rs`, `main.rs`, `replay.rs`, `revoke.rs`, `witness.rs`; docs `decision-replay.md`, `decision-replay-delivery.md`, `cli.md`, `decision-receipts.md`, `security-model.md`, `status.md`, `ARCHITECTURE.md`, `specs/architecture.md`; `scripts/check-hf212-documents.py`. Ours: `write_list.rs`, `list.rs`, `list/record.rs` | At `163e0abd`, on a base with HF-203, with document corrections since the last reading. It commits the decision first and then writes a record file; a permit is withheld if the record fails. It captures no resource gate decision, and its `decision-replay.md` says so under "Who captures". Recheck: add list decisions to that bullet (replay would report `no_record`, `no_profiled_record` or `pre_gate_denial`), or capture them with call record, secret and cursor key, redacted, keeping each fact set under its action; its `ARCHITECTURE.md` sentence that `--capture` keeps each evaluated decision's inputs must not be read to cover the gates; `write_list.rs` compiles with its changed revocation load; its sentence of the embedding guide on records says that there is none for "the gate", which must name neither gate as captured; its check requires its own sentence of line 5 of `specs/architecture.md`, so the list sentence is added after it; status line 3 and the crate rows of `ARCHITECTURE.md` are edited by both |

## Stale documents, left unchanged

- `docs/product-brief.md` rows at lines 137 (HF-204 proposed), 252 (contract question), 272, 274 and
  275 (core, ledger and gate members name no list support), 278 (list filtering proposed), 287 and
  288 (embedded authorization).
- The same file's links to source lines that move: line 272 to
  `crates/handfest-core/src/gate.rs#L344-L364` and `receipt/mod.rs#L300-L312`, and line 287 to
  `crates/handfest-core/src/gate.rs#L247`. The implementing tasks check every `#L` link into a
  touched file and report each that moved.
- `docs/reference/p256-review-packet.md` checksum rows for `crates/handfest-core/src/gate.rs` (lines
  172 and 218) and `crates/handfest-core/src/gate/evaluation.rs` (lines 173 and 219). It has no
  checksum row for any other file this story changes. Its lines 59 and 63 name
  `profile/mod.rs`, and stay true.
