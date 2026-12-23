# HF-903 plan: authenticate stored revocations at enforcement

## Approach

Base: `a193aac` (main `096e087` plus HF-902). Today `verify_and_load_revocations` ([revocations.rs](../../crates/handfest-ledger/src/revocations.rs)) checks columns, encoding and the unkeyed hash chain, and returns rows as `VerifiedRevocation::legacy`. `SqliteLedger::evaluate_and_record_atomic`, `record_denial_with_revocations_atomic` and `load_revocations` use that snapshot. Signatures are checked only by CLI `verify`, `audit` and `init` through `verify_stored_revocations_signatures`.

What an unauthenticated row changes today:

- **Forged row denies.** Whoever can write the database file, and any caller of `record_revocation` with a placeholder signature, can add a row with a recomputed chain. It denies the named mandate or key on `check`, the hosted paths, early denials and discovery (the tool disappears), and writes denial receipts that look genuine. It cannot widen authority.
- **Altered or removed row no longer denies.** Rewriting a row's target or cutoff and rehashing the chain stops it denying; the decision permits, charges quota and seals a receipt. Removing a row and rehashing has the same effect.

This story closes the forged and altered cases: a row that the verifier does not accept stops the operation. It does **not** detect removal, or replacement by an older genuine history; only an external witness or a retained checkpoint can, and that stays a stated limitation.

### Design

1. **Contract** in `handfest-core` (new `revocation_auth.rs`): `RevocationAuthenticator`, `RevocationAuthError` and `NoRevocationAuthenticator`. It takes `RawEnvelopeFields` plus the signature text, so it adds no dependency edge and no I/O.
2. **Adapter** in `handfest-anchors` (new `revocation_authenticator.rs`): `AnchorRevocationAuthenticator<V: AnchorVerifier = AnchorRegistry>`, the one place that turns stored fields into a `SignedRevocation` and calls `verify_revocation_with`.
3. **Ledger type**: `SqliteLedger<A = NoRevocationAuthenticator>`. `open*` and `init` return the default. `with_revocation_authenticator` consumes the ledger and returns `SqliteLedger<B>`. Recording and structural reads exist for every `A`; enforcing operations exist for `A: RevocationAuthenticator`. A host's declared return type says which it has.
4. **One producer of snapshots**: the structural loader returns rows only. The only ledger function that returns a `RevocationSnapshot` built from rows takes the deciding `&Transaction` and an authenticator, finishes all structural checks first, authenticates every row in sequence, and admits the verifier's result only if its statement and proof equal the row's (and any attached evidence binds the stored envelope). `extend_from(extra)` then applies HF-102 as before. Code that expects a snapshot from the structural loader stops compiling.
5. **Error**: `LedgerError::RevocationAuthentication { revocation_id, seq, source }`, raised for the first failing row. Nothing is skipped; the transaction rolls back. Every `RevocationAuthError` variant has a fixed text and source rule in the [contracts](contracts/README.md). The three CLI classifiers give it their integrity code. No shipped command reaches those arms (opening a ledger and the witness audit never authenticate), so a small unit module declared from `witness.rs` asserts all three codes exactly.
6. **CLI**: `check` attaches the default adapter. `verify`, `audit` and `init` call the same adapter and keep their codes, messages and `AnchorError` source.
7. **Hosts** (MCP, HTTP, exec) attach an adapter over the registry they already use for startup files.
8. **Trait contract**: the authentication duty is written on `ReceiptLedger`, `TransactionalLedger` and `load_revocations`, with the structural methods named, so that another backend cannot satisfy the written contract and decide on structural rows (house rule 1, substitution). The exact clauses are in the [contracts](contracts/README.md).
9. **No cache** and no schema change.

Signatures, state rules and errors are in [contracts](contracts/README.md) and [data model](data-model.md); choices and rejected alternatives in [research](research.md).

### Files

The exact list is [repos.yaml](repos.yaml).

- **Existing, changed**: core, anchors and ledger `lib.rs`; ledger `revocations.rs`, `sqlite.rs`, `audit.rs` (new loader shape) and `anchored.rs` (bounds); pep `engine.rs` and MCP `proxy.rs` (documentation); CLI `main.rs`, `witness.rs`, `revoke.rs`, `init.rs`; the three host `main.rs` files; `paper2_bench.rs`; the existing tests named below; `docs/security-model.md`, `docs/status.md` and the CLI, verified-evidence and field-encoding references.
- **Proposed, new**: `handfest-core/src/revocation_auth.rs`, `handfest-anchors/src/revocation_authenticator.rs`, `handfest-ledger/src/sqlite_rows.rs`, `handfest-ledger/tests/support/unverified_stand_in.rs`, `handfest-cli/src/hf903_classifier_tests.rs`, one `hf903_*` test file per affected crate, `handfest-cli/examples/hf903_revocation_cost.rs` and `docs/reference/revocation-authentication.md`.

### Statements the change makes stale

Line numbers are those of the prepared revision.

- [revocation-field-encoding.md](../../docs/reference/revocation-field-encoding.md) leaves verifier selection open for HF-903 in three places: line 24 (the criterion 1 outcome, "Met. Verifier selection stays open for HF-903."), line 81 (the A31 limitation, which C8 takes over) and line 619 (limits). Each keeps its HF-902 record and gains that HF-903 settles it, with a link to the new reference. The C8 limitation and line 618, on rows that load without authentication, gain that structural reads still do not authenticate while `load_revocations` and enforcing operations now do. The quoted review observations stay as quoted.
- The consumer map in the same file changes in two rows. The ledger row adds `StoredRevocation::with_envelope_fields` as a writer of both labels. The CLI `revoke.rs` row keeps its `--by-kind` read and loses the label write, because `verify_stored_revocations_signatures` now takes its fields from that method. The anchor adapter copies label text unchanged and needs no row. A note under the map says that these two rows describe the code after HF-903; the rest was read on the earlier revision the record names.
- [verified-evidence.md](../../docs/reference/verified-evidence.md) says at lines 37 and 61 that callers of `SqliteLedger` and `SqliteLedger::open` continue unchanged. Both gain the exception: a caller that enforces against stored revocations must attach an authenticator.

### The five design questions

1. **Where the verifier enters.** At the ledger value, through a type parameter. A caller who supplies none holds `SqliteLedger<NoRevocationAuthenticator>`: it records and audits, behaves as before while there are no stored rows, and refuses every enforcing operation once there is one, with `RevocationAuthError::NoAuthenticator` naming the record.
2. **Same transaction.** The authenticating loader requires `&Transaction` and is called where the unauthenticated loader is called now: after `BEGIN EXCLUSIVE`, or inside the read transaction for `load_revocations`.
3. **Failure.** Closed, typed, naming revocation ID and sequence. Operator options are under "Refused ledger".
4. **Cost.** No cache; measured as under "Cost".
5. **Structural audit.** `verify_integrity`, `list_stored_revocations`, the audit snapshots, track record, receipt listing and chain hashes keep their names and values; their docs say "structural, signatures not checked".

### Every requirement

| Requirement | How the design meets it | Proof (new unless said) |
| --- | --- | --- |
| FR-001 ordinary decisions | Both decision methods are bounded on `A: RevocationAuthenticator`; `AnchoredLedger` delegates to them, so witnessed decisions are covered | Ledger, engine, CLI `check`, MCP, HTTP, exec refusal cases, with and without witness |
| FR-002 early denial and discovery | Early denial uses the same loader; discovery reaches `load_revocations` through `GateEngine::is_chain_active` | Early-denial and discovery cases |
| FR-003 same transaction, atomic | Loader takes `&Transaction`; evaluation, quota and receipt follow in it | Three competing-writer tests |
| FR-004 typed error, no effects | New variant; existing host boundaries surface it, MCP and HTTP then ending as they do for any ledger error | Exact host texts and exit; receipt, quota, tool-list, upstream and credential assertions; classifier codes |
| FR-005 no verifier | Default type parameter and `NoRevocationAuthenticator` | Refusal on all three kinds; recording and audit still succeed |
| FR-006 one contract, no fallback | One trait and adapter; the ledger never constructs a verifier; result must match the row; the ledger traits state the duty for other backends | Refusing and mismatching custom authenticators, file and stored input |
| FR-007 structural operations | Unbounded impl block, documented as structural | Structural audit succeeds on a ledger enforcement refuses |
| FR-008 HF-102 and HF-107 | Admission order and `extend_from` direction unchanged; authenticated rows may now carry their evidence in memory, an intended and recorded difference that no ruling or receipt reads | Existing `duplicate_cutoffs`, `hf107_cli_cutoffs*`, plus the same outcomes on authenticated rows and the decision path's combined snapshot |
| FR-009 operator options | CLI reference section | Text checked against "Refused ledger" |
| FR-010 cost | Measurement example and record | Recorded figures; no cache in the diff |
| FR-011 traceability | New `docs/reference/revocation-authentication.md` | One row per criterion and named review line |
| FR-012 target, verifier, ledger failures | Existing typed refusals plus the new variant | Host-boundary cases |
| FR-013 flags and unwritable output | Existing argument rules and output-before-record order | Re-run existing flag tests; add the ordinary unwritable `--out` case |
| FR-014 merge lists and rechecks | "Unmerged stories" below | Lists refreshed against main at delivery |
| FR-015 contention test | Test-only busy handler | Repeated run under load plus read-before-lock control |

| Success criterion | Measurable check |
| --- | --- |
| SC-001 genuine rows | Identical rulings before and after reopen via `check`, mapped, unmapped and discovery; unrevoked requests permit and charge as before |
| SC-002 bad rows | Forged, altered-proof, altered-target and unrelated bad row: each enforcing path returns the typed error with 0 receipts, 0 quota change, 0 listed tools, 0 tool calls upstream, 0 credential loads |
| SC-003 rows used | On decision, early denial and discovery, an authenticator that records what it saw shows exactly the competing writer's committed row, and the result uses it |
| SC-004 cost | Times for 10, 100, 1,000 and 10,000 rows with machine, profile and scheme, and the row count that exceeds 5 s |
| SC-005 no verifier | Missing-verifier error on all three kinds; recording and structural audit work; a refusing custom verifier is honored for files and rows |
| SC-006 refusals | Invalid target, verifier failure, ledger failure, `init` on a bad ledger, bad flags and unwritable output each assert refusal and unchanged state; `init` accepts a genuine row |
| SC-007 structural audit | Succeeds where enforcement refuses; docs and doc comments say what it does not assert |
| SC-008 concurrent test | Passes repeatedly under load; the control fails for the missing revocation alone |
| SC-009 cutoffs | Both orders, between cutoffs and the tie give the recorded rulings through CLI and the combined decision snapshot |
| SC-010 gates | Format, Clippy, default and all-feature tests pass; every base test still present and passing |

### Already on the base (keep, do not redo)

Both-order cutoff, tie and HF-107 flag tests; migrated legacy fixture literals; CLI test files within limits (`main_tests.rs` 1,991, `revocation_cli_tests.rs` 1,693, so new cases go in new files); stored-signature refusal in `verify` and `audit`. Missing: refusal on `check`, decisions, early denials and discovery; `init` accept and refuse tests for `init.rs:415-437`; the ordinary unwritable-output case; contention synchronization.

### Refused ledger

Documented for operators: (1) keep the database and signed revocation files as evidence; `audit` also refuses and names the record; (2) if the verifier was wrong, run with the right one; (3) restore a copy that verifies, compare with a retained checkpoint and re-record revocations made since; (4) start a new ledger, which resets quota counters and loses every revocation not re-recorded, so consider revoking and reissuing grants. There is no repair or delete command. Recording stays available and does not authenticate.

The text also says what an operator sees from a running host: MCP and HTTP answer the first request that meets the row with the error naming it and then exit; a restart starts, because startup reads no stored rows, and exits again at the next enforcing request until the ledger or the verifier is changed. One bad row therefore stops the whole host, not only the chain it names. Keeping the host alive would change how every ledger error is handled and is not done here.

One narrow exception: a chain-unavailable denial (`record_denial`) reads no stored rows, so it still appends a denial receipt to such a ledger.

### Cost

Nothing was built or measured in design: this seat has no Rust toolchain. The delivery therefore measures first, before building further on the design. A new example, `hf903_revocation_cost.rs`, times a whole decision transaction over 10, 100, 1,000 and 10,000 genuine Ed25519 rows, then per-verification time for each of the seven shipped schemes using signed samples from the existing test fixtures; the total per scheme is structural load plus rows times per-verification time. Release build, machine recorded; the record states where writers would exceed the 5 s busy wait. If 100 rows of any shipped scheme take more than 1 s, report to the operator before shipping.

### Contention test

In `sqlite_tests.rs`, keep the existing assertions. A `busy_handler` installed only on the worker connection, with its channels in a thread local, signals "blocked" on the first busy call and waits at most 5 s for "committed"; later calls sleep briefly within the same bound. The main thread takes `BEGIN IMMEDIATE`, waits for "blocked", records and commits the revocation, then signals. The worker returns its `Result` over a channel; the main thread uses `recv_timeout`, then joins. Add a check that the stored row is the one committed and that the authenticator saw exactly it. The same pattern covers early denial and discovery (for discovery the writer holds an exclusive transaction so the reader blocks). Control, on a disposable copy: read revocations before `BEGIN EXCLUSIVE`; the test must fail on the missing-revocation assertion, ordered first.

### Test authenticators

Both kinds live in test files only, and `handfest-ledger` gets no anchor dev-dependency, so neither verifies a signature.

- The **stand-in** (`tests/support/unverified_stand_in.rs`) accepts every row as written. It keeps existing tests with placeholder signatures running and proves no refusal. The contention tests wrap it to record what it was given.
- The **listed-pair authenticator** (in `hf903_authentication_tests.rs`) holds an explicit list of accepted pairs of envelope fields (all seven) and signature text, each with the value to return. It records every call and refuses any other input with `RevocationAuthError::Refused` around a test error type. So each altered-signature, altered-target and altered-window case first records the unaltered pair in a fresh ledger and shows that the operation passes, then records the altered one, which differs in that respect alone, and expects the refusal. A forged row and an unrelated bad row are pairs that are not listed. An authenticator that refused everything would fail the first step.

Proof that real signatures are checked comes from the anchor, CLI, engine, MCP, HTTP and exec test files, which use genuine envelopes and the real adapter.

### Existing tests that need a test-only stand-in

Tests that store placeholder signatures and then decide (`revocation_tests.rs`, `witness_tests.rs`, `hf902_encoding_tests.rs`, `sqlite_tests.rs`) attach a small authenticator from one new test support file; `revocation_mcp_tests.rs` has genuine signatures and attaches the real adapter. Only ledger construction and its type annotations change; no assertion, expectation or timeout does. `witness_rollback_tests.rs` is listed in case a run shows a stored row reaching a decision there. `paper2_bench.rs` records genuine revocations and attaches the adapter. `tests/common/` is not used, since HF-110 adds it.

### Unmerged stories

None is copied or merged. Because the structural loader no longer yields a snapshot, a missed site either fails to compile or refuses with the missing-verifier error; it cannot skip authentication. After each merge, attach or bound at:

| Story (ref) | Places to repeat |
| --- | --- |
| HF-108 (`refs/operator/hf-108`), **merged** in main `0501436` and [applied](../../docs/reference/revocation-authentication.md#integration-with-main-0501436) | `sqlite_eval.rs` (`evaluate_in_transaction`, `TrustPolicyLedger` and `TransactionalTrustPolicyLedger` impls, `&mut SqliteLedger` parameters); `sqlite.rs` early denial and `load_revocations`; `anchored_trust.rs`; `anchored.rs`; trust-policy evaluation entry points; CLI `witness.rs`, `check.rs`; host `main.rs` files; engine `InstalledTrust` path and `check_revocation_status`; the MCP proxy with a trust policy |
| HF-110 (`refs/operator/hf-110`) | `write.rs` (decision and early denial snapshot); `sqlite.rs` (`read_revocations` and `LoadedRevocations.snapshot` removed, impls); `transition.rs` (its caller-supplied revocation check must be this contract); `witness_audit.rs`; CLI `revoke.rs` (`open_present_ledger`), `witness.rs`, `transition.rs`, `repair.rs`, `check.rs`; new error variants in the doc snippet and classifiers; `reconcile.rs` stays structural. Check whether authenticated evidence changes its v2 evidence digests; stop and report if a format would change |
| HF-910 (`refs/operator/hf-910`) | `sqlite_read.rs` (`load_revocations`; read-only open stays without authenticator); `sqlite.rs` decision, early denial, impls; `anchored.rs`; CLI `witness.rs`; its busy handler `wait_for_lock` against the test hook; its read wait budget excludes verification time, so re-measure |

Rechecks: HF-201 (any new decision or discovery path); HF-904 (overlap with installed guidance and plugin text); HF-907 and HF-911 (files both touch; keep their fixes intact). The delivery record re-lists HF-108, HF-110 and HF-910 as they then stand on main, and names the revision it read. This checkout's local `main` is `f49a673`, older than the prepared revision, so it cannot by itself show that a story is unmerged: where no newer main is available, the record says so and lists the story as its `refs/operator` ref has it.

### Product brief rows made stale (not edited here)

In `docs/product-brief.md`: the open limit saying enforcement does not re-verify stored revocation signatures (line 71); the sentence before the v0.2 story table saying HF-203, HF-205 and HF-212 need the HF-903 correction (123); the Delivery table's `Limit` sentence on the HF-102 row (108), the HF-903 row (207), the "HF-903 waits for it" note on the HF-902 row (206, already stale) and "Four verified integrations" (229); source-line citations for "One ledger" (43), the handfest-ledger capability row, the "separate exclusive transactions" row (320) and the "Audit refuses a forged stored revocation" row (326).

## House rules

- **Dependency inversion**: ledger depends on a core trait; anchors implements it; hosts compose. No new crate edge, no external dependency.
- **One home**: one trait, one adapter, one authenticating loader, one row-to-fields rebuild on `StoredRevocation`.
- **Type safety and errors**: absence of a verifier is a type; errors are typed across crates and asserted by exact variant.
- **Fail closed**: no skip, no structural fallback, no cache, no production accept-all.
- **Size limits**: `sqlite.rs` is 789 lines, so `load_latest_receipt_hash` and `insert_receipt` move to `sqlite_rows.rs`; `main.rs` is 797, so `load_verify_revocations` moves to `revoke.rs` and is imported back; new tests go in new files.
- **Coverage**: every new guard has a test that fails when it is removed.
- **Exceptions**: none requested. The test-only stand-in authenticator lives in test files only.

## Verification

Order of work: contract, adapter and ledger; then measurement; then callers, tests and documents. Commit each proven group.

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --locked -- -D warnings`, and again with `--all-features`
3. `cargo test --workspace --locked` and `cargo test --workspace --all-features --locked`
4. Test inventory before and after (`cargo test --workspace --all-features --locked -- --list`): no base name missing.
5. Negative controls on disposable copies with a separate `CARGO_TARGET_DIR`, each failing for its own reason only: (a) loader skips authentication; (b) loader drops a failing row; (c) result-match check removed; (d) revocations read before the lock; (e) one host's attach step removed (return type adjusted), so its genuine-row case fails with the missing-verifier error.
6. The measurement run and the load repetition of the concurrent test, per [quickstart](quickstart.md).

A failure outside this story is recorded with its output and owner, never retried or ignored. The gate keeps temporary files in memory, so it says nothing about slow disks (HF-910).
