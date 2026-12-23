# HF-903 · Authenticate stored revocations at the enforcement boundary

Story: **HF-903**. Change: `126-hf-903`. Base: `a193aac4cb8b1d4d0c9b2a0747eec88780feac08`, which is main `096e08746ea79b0a279100f48628b1ef6c7570bf` plus HF-902 (tests and documents only).

[Source brief](../../.brokkr/state/tasks/handfest-roadmap/HF-903.md) · [Revocation review](../../.brokkr/state/tasks/handfest-roadmap/REVOCATION-REVIEW.md) · [Transport review](../../.brokkr/state/tasks/handfest-roadmap/TRANSPORT-REVIEW.md) · [Lock-ordering comparison](../../.brokkr/state/tasks/handfest-roadmap/HF-903-CONTENTION.md)

Current behaviour below was established by reading the source. Nothing was built or run for this specification.

## Scope

**User outcome.** An operator, or a caller that embeds the ledger, can rely on this: every stored revocation that a decision, an early denial or a discovery answer used had its signature verified, by the verifier that host selected, on the rows read in that same transaction. If that cannot be shown, the request is refused with an error that names the record.

**In scope.**

* Authentication of stored revocation rows in every ledger operation whose result enforces: ordinary decisions, early denials and discovery reads, in the CLI, the MCP, HTTP and command-execution hosts, and the public gate engine.
* One verifier contract for signed revocations from files and from the ledger.
* An explicit, documented boundary between structural reads and authenticated results.
* Proof that the concurrent-revocation snapshot test establishes its ordering from a real lock event.
* Evidence for each review line and acceptance criterion of the brief, keeping proof that already exists.

**Non-goals.** New receipt formats, any schema change, history retention, repair or deletion of stored rows, external infrastructure, detecting removed history without an independently retained checkpoint, changes to revocation authority or to HF-102 precedence, and signature checks when a revocation is recorded. If design shows that a schema change is needed, work stops and the operator is told. None is expected.

**Splitting.** One story. No prerequisite contradicts the brief.

## Current behaviour

A stored row is checked for sequence, hash chain, identifier, canonical text, labels, signer KeyId syntax and signature *hex syntax*. Its signature is not verified. The row hashes are unkeyed, so anyone who can write the database file can rewrite rows and recompute them.

| Path | Verifies stored signatures today |
| --- | --- |
| CLI `verify` (`main.rs:656`), `audit` (`witness.rs:341`), `init` on an existing ledger (`init.rs:433`) | Yes, default registry |
| Ordinary decisions (`sqlite.rs:249`), early denials (`sqlite.rs:454`), discovery (`engine.rs:197` through `load_revocations`) | No |
| CLI `check`, which decides through the ledger decision path | No |
| Chain-unavailable denial (`record_denial`) | Uses no stored rows |

What an unauthenticated row can change today, on the paths marked "No":

* **A forged row denies.** An appended row with a meaningless signature, naming the public KeyId of a principal in the chain and a target that principal may revoke, makes `check` and hosted calls refuse, records the refusal as a revocation, and empties discovery. CLI `verify`, `audit` and `init` refuse the same ledger.
* **An altered row no longer denies.** A genuine row whose target or signed envelope fields are changed (for example `valid_from` moved into the future), with identifiers and hashes recomputed, still loads. The withdrawn mandate or key is permitted again, quotas are charged, tools are listed and calls reach upstream or load credentials.
* **A planted row blocks the genuine one.** A different envelope stored under a real revocation's identifier makes recording the genuine envelope fail as conflicting metadata.
* **A removed row no longer denies.** Deleting rows and rewriting the chain and sequence mark, or replacing a row with another genuinely signed envelope, is **not** something signature verification can detect. Only an independently retained checkpoint or witness can. HF-903 does not close this.

## Design decisions

### Q1. Where the verifier enters

The ledger boundary states a small revocation-verifier contract that the caller supplies. `handfest-ledger` gains no dependency on `handfest-anchors`, and `handfest-core` stays free of I/O. The adapter to the anchor verifiers has one home, shared by every host and the CLI; design places it.

A caller that supplies no verifier gets a ledger that refuses every decision, early denial and discovery read once any stored revocation row exists, with a typed *missing verifier* error naming the first such record. With no stored rows it behaves as before. The absence is visible in the public type or name and in its documentation, never silent. There is no production option that accepts stored rows by structure for a decision.

Why: structural acceptance as the default is what makes the gap. Recording and structural reads need no verifier.

Alternatives: (a) keep structural acceptance as the default and add opt-in verification: less disruptive to embedding callers and tests, but fail-open; rejected. (b) require a verifier to open a ledger: visible at compile time, but it breaks every caller that only records or audits and collides with unmerged stories; design may still choose a type-level form that meets FR-005.

The selected registry or supplied verifier authenticates both file and stored revocations, with no fallback to the default registry. A verifier passed to the MCP proxy authenticates the files it loads. It authenticates stored rows too when the caller attaches it to the ledger; a ledger without one refuses to decide once it holds a stored revocation. Shipped programs select the default registry and say so. A verifier's result is accepted only if its statement and proof equal the stored row's.

`load_revocations`, the snapshot read that discovery consumes, is an enforcing read: it authenticates, and refuses stored rows when no verifier is supplied. `list_stored_revocations` stays structural. Alternative: keep `load_revocations` structural and add a second, authenticated read. Rejected, because an existing caller of `load_revocations` would go on enforcing unverified rows without noticing.

**Visible change:** an embedding caller that relies on stored rows, including through `load_revocations`, must now supply a verifier. A ledger holding a row that does not verify stops deciding. A custom verifier that does not implement revocation verification (the `AnchorVerifier` default refuses the scheme), such as one passed to the MCP proxy, now refuses stored rows.

### Q2. The rows verified are the rows used

Authentication happens on the rows loaded by the deciding transaction (exclusive for decisions and early denials, the read transaction for discovery), and the authenticated values are what that evaluation consumes. An earlier check, a second read or a check of a separately listed copy does not satisfy this. Existing precedence is kept on each path: the earliest eligible cutoff among copies of one revocation wins, and a tie keeps the copy that path holds first today.

### Q3. A row that fails authentication

The whole operation fails with a typed error that names the revocation identifier and its sequence position, and distinguishes a missing verifier, an unsupported scheme, a failed signature and a result that does not match the row. No row is dropped, including one that seems irrelevant to the chain, because an altered target is exactly what would make it look irrelevant. No receipt, quota charge, listed tool, credential load or upstream call results, even for a request that would have been denied anyway.

What an operator can do with such a ledger:

1. Keep the database and the signed files as evidence. `audit` refuses it and names the record.
2. If the cause is a missing or wrong verifier, or a scheme the host lacks, run with the right one. Nothing in the ledger needs to change.
3. Otherwise restore a copy that verifies, comparing it with an independently retained checkpoint where one exists, then re-record genuine revocations issued since.
4. Or start a new ledger. **This resets quota counters and loses every revocation that is not recorded again**, so re-record them all and consider revoking and reissuing affected grants.

Enforcement errors carry the identifier and the sequence position. The existing messages and codes of CLI `verify`, `audit` and `init`, which name the identifier, stay as they are, because tests assert them exactly.

There is no repair or removal command, and recording a further revocation does not unblock the ledger. Recording stays available. Verifying signatures at recording time is an alternative not taken: it is not requested and a recorded row can only refuse, so an in-process caller that records an invalid one puts its own ledger into refusal.

### Q4. Cost and caching

No cache. Every decision verifies every stored row, under the lock (discovery under a read lock, which also delays writers). The delivery measures that time for realistic counts (10 and 100 rows) and large ones (1,000 and 10,000), including the slowest shipped scheme, against the 5 s lock wait, and records the figures and the point at which waiting writers would time out. That is a documented limit, not a cap, and nothing is skipped to meet it. If 100 rows of any shipped scheme take more than 1 s in a release build, report it to the operator before shipping.

Alternative: a cache keyed on the exact row bytes and the verifier. Adding one needs a new decision with proof that it cannot serve an altered row.

### Q5. The structural audit

`verify_integrity`, the snapshot audits, track record, receipt listing, chain hashes and stored-revocation listing stay available and keep their structural meaning and HF-107 values (no evidence attached). Their names or documentation say that they are structural and do not assert signature verification. An authenticated result is obtainable only through an operation that takes the verifier. CLI `audit`, `verify` and `init` keep authenticating through the shared contract. Renaming the existing fields and methods was considered and rejected as a needless break.

## What the base already proves

Keep this proof; add only what is in the last column.

| Item | Already on the base | Missing |
| --- | --- | --- |
| Earlier cutoff in both source orders, between cutoffs, after reopen; HF-102 tie; HF-107 flags and binding; the intentional difference from HF-107's earlier behaviour ([record](../../docs/reference/verified-evidence.md)) | `duplicate_cutoffs` in ledger, CLI and MCP tests; `hf107_cli_cutoffs*`, including the actual combined snapshot | The same outcomes with stored rows authenticated, including the combined snapshot of the decision path |
| Legacy fixture literals in ledger `revocation_tests.rs` | Already use legacy constructors | Nothing; check the test inventory before and after |
| CLI test file over 2,000 lines | Within the limit (`main_tests.rs` 1,991, `revocation_cli_tests.rs` 1,693) | Split only if new cases would exceed it |
| Stored-signature refusal in `verify` and `audit` | CLI and witness tests | Same refusal on `check`, decisions, early denials, discovery |
| Stored-signature refusal in `init` | Code at `init.rs:427-437`; no test found | Tests that `init` accepts a ledger with a genuine stored row and refuses a bad one (review `04c55403`, correctness line 19) |
| `revoke --out` failure leaves the ledger unrecorded | Alias and sidecar refusals | An ordinary unwritable-output case |
| Concurrent denial ordering | Test orders by a signal and an 80 ms sleep (`sqlite_tests.rs:1127`), with an inauthentic stored signature | Criterion 5 in full |

Review `04a41978` (observations from event 163, before the high ruling at 164) and the transport review; A is adversarial, C is correctness:

| Review line | Disposition in this story |
| --- | --- |
| A7, C4 | Open. FR-001 to FR-004, SC-001, SC-002 |
| A11 | CLI `verify` and `audit` check what they load; decision paths open. FR-003, SC-003 |
| A15 | Keep the happy path; add an invalid signed target at the host boundary. FR-012, SC-006 |
| A19 | Typed MCP errors exist; prove discovery for a failed stored row. FR-004, SC-002 |
| A27 | Add the ordinary output failure. FR-013, SC-006 |
| A31 | Encoding closed by HF-902 ([record](../../docs/reference/revocation-field-encoding.md)); verifier selection closes here. FR-006, SC-005 |
| A35 | Keep registry postconditions; recheck flag and target controls on the host path. FR-012, FR-013, SC-006 |
| C9 | Open. FR-003, FR-015, SC-003, SC-008 |
| Transport snapshot group (`4a01C2`, `2cadA12`, `2cadC2`, `2cadC3`, `7a14A18`, `7a14C7`, `5e66C5`, `9386A12`) | Open. FR-015, SC-008 |

## Unmerged stories

The design must apply to these if they merge first. Their states were read at `refs/operator/`, compared with `096e087`; no code is copied or merged, and until they merge the comparison base is this checkout. Line numbers are approximate and must be rechecked.

| Story | Places where authentication must be repeated |
| --- | --- |
| HF-108 (`86442f6`), **merged** in main `0501436` and [applied](../../docs/reference/revocation-authentication.md#integration-with-main-0501436) | `sqlite_eval.rs` `evaluate_in_transaction` (about line 75), used by the plain and trust-policy entry points; anchored trust entry points; early denial (`sqlite.rs`, about 420) and `load_revocations` (about 295); the engine's trust entry-point selection and `check_revocation_status` (about 276); MCP proxy with trust policy; CLI `check.rs`; `witness.rs` evaluation under trust |
| HF-110 (`9b9a4bf`) | `write.rs` decision (about 69) and early denial (about 172); `sqlite.rs` `read_revocations` (about 336); `SqliteLedger::transition`, whose caller-supplied authentication must use the same contract; `reconcile.rs` stays structural; CLI `transition.rs`, `repair.rs`, `check.rs`; a new `LedgerError` variant in every classification match; version 2 evidence digests observe revocation matches, so check whether authenticated evidence changes a receipt and stop if it would change a format |
| HF-910 (`56b2c9d`) | `sqlite_read.rs` `load_revocations` (about 93); `sqlite.rs` decision (about 246) and early denial (about 423); engine merge (about 197); its custom busy handler, which the contention test must coexist with; its read-only wait budget, which does not count verification time |

Recheck after each merge: the table above, plus **HF-201** (does domain vocabulary add a decision or discovery path), **HF-904** (installed guidance and plugin text overlap), **HF-907** and **HF-911** (files both may touch; keep their fixes intact).

## Product brief rows made stale

`docs/product-brief.md` is not edited here. Refresh it before the release rehearsal:

* Open limits: "Enforcement does not re-verify the signatures of stored revocations".
* The sentence before the v0.2 story table that says HF-203, HF-205 and HF-212 need the HF-903 correction.
* Delivery table: the `Limit` sentence on the HF-102 row; the HF-903 row; the "HF-903 waits for it" note on the HF-902 row (already stale).
* The "Four verified integrations" row, which says HF-903 is not delivered.
* Source-line citations that move with this change: the "One ledger" paragraph, the `handfest-ledger` capability row, the "separate exclusive transactions" evidence row and the "Audit refuses a forged stored revocation" evidence row.

The delivery does update the documents that describe this behaviour: security model, status, CLI reference, verified-evidence reference and the two statements in the field-encoding reference that leave verifier selection open for HF-903.

## User scenarios

### US1 Stored revocations are authenticated wherever they enforce (P1)

An operator trusts that a decision, a refusal and a tool list reflect only signed revocations.

* **Given** a ledger with one genuine stored revocation of the chain, **when** the ledger is reopened and `check`, a mapped call, an unmapped call and discovery run, **then** each denies or hides for that revocation, with the same reason and usage as before this change.
* **Given** an unrevoked chain and genuine unrelated rows, **when** the same operations run, **then** they permit, charge and list tools as before.
* **Given** a genuine row and a file copy of the same revocation with different cutoffs, **when** either order is evaluated at an instant between them, **then** the earlier cutoff decides and keeps its own evidence.
* **Given** a concurrent writer committing a genuine revocation, **when** an early denial is waiting for that transaction, **then** the denial verifies and uses the committed row.

### US2 An unauthenticated row stops the operation and is named (P1)

An operator learns that the ledger can no longer be relied on, and nothing happens on its strength.

* **Given** a forged row with coherent hashes, **when** `check`, a hosted call or discovery runs, **then** it fails with a typed authentication error naming the record, records no receipt, charges nothing, lists no tool and reaches no upstream or credential.
* **Given** a genuine revocation whose stored proof or target was altered and rehashed, **when** the withdrawn chain is used, **then** the request is refused with that error and is never permitted.
* **Given** a failing row unrelated to the chain, **when** any enforcing operation runs, **then** it still refuses.
* **Given** a refused ledger, **when** the operator runs `audit`, **then** the same record is named and the database is unchanged.

### US3 The verification boundary is explicit to an embedding caller (P1)

A developer can tell from the API which results are authenticated.

* **Given** a caller that supplies no verifier and a ledger with a stored row, **when** it asks for a decision, an early denial or a discovery answer, **then** it gets a typed missing-verifier error and no effect.
* **Given** a caller that supplies its own verifier or registry, **when** file and stored revocations are evaluated, **then** that selection alone accepts or refuses both.
* **Given** a caller that supplies no verifier, **when** it calls `load_revocations` on a ledger with a stored row, **then** it gets the missing-verifier error, while `list_stored_revocations` still returns the row.
* **Given** a structural read or audit, **when** its result is used, **then** its name or documentation says it does not assert signature verification, and it keeps working on a ledger that enforcement refuses.

### US4 The delivery is proven and traceable (P2)

A reviewer can check each claim and each earlier finding.

* **Given** the concurrent denial test, **when** the writer is allowed to commit, **then** that happens only after the denial is observed blocked on the writer's lock, every wait is bounded and a worker failure is reported.
* **Given** a disposable copy that reads revocations before taking the write lock, **when** the test runs, **then** it fails on the missing revocation and for no other reason.
* **Given** the finished delivery, **when** a reviewer follows the evidence, **then** each acceptance criterion and named review line has a test or a stated limitation.

## Failure cases

* Invalid signature; altered statement, proof field or target; signer not matching the stored key; scheme the selected verifier does not support; verifier that returns an error or a result differing from the row.
* No verifier supplied.
* Structurally broken chain, storage failure or lock timeout: the existing ledger error, unchanged, with no effect.
* Several bad rows: the operation fails and names one deterministically, the first in sequence.
* Invalid signed revocation target in a supplied file, invalid flag combinations, unwritable `--out`: refused before anything is recorded.
* A removed row or a genuine replacement envelope: **not detected** without a retained checkpoint or witness.

## Limitations to record

* Removal, rollback and genuine replacement of history need an independently retained checkpoint or witness.
* A trusted in-process caller can build a snapshot from structural data, implement the ledger traits itself or supply a verifier that accepts anything; none of this is prevented.
* Older ledgers holding a row without a genuine signature, or signed with a scheme the host lacks, now refuse.
* Verification proves the signature over the statement, not that the signer had authority; the existing revocation rules still decide authority.
* Verification cost grows with every stored row and is spent under the lock.

## Assumptions

* Signature verification of a stored revocation does not depend on the current time; eligibility still does.
* Shipped programs keep the default registry and gain no new trust flag.
* Existing tests that store meaningless signatures and then decide may supply a test-only stand-in verifier. That is API adaptation: no assertion, timeout or expectation changes, and no such stand-in is reachable from production code.

## Delivery constraints

No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. Negative controls run on disposable copies with their own `CARGO_TARGET_DIR` outside this checkout's target, and each fails for its intended reason only. A failing test outside the story is recorded with its output and owner. The gate keeps temporary test files in memory, so its results say nothing about slow disks (HF-910). Commit finished task groups and mark a task only when proven. No medium or higher finding stays open. Commits are local only.

## Functional requirements

- **FR-001** (US1) Every ordinary decision must authenticate every stored revocation row it uses, including decisions made by CLI `check`, the hosted paths and the public gate engine, with and without witnessing.
- **FR-002** (US1) Every early denial that consults stored revocations and every discovery answer must do the same.
- **FR-003** (US1) The authenticated rows must be those read by the same transaction that produces the result; the decision, quota update and receipt stay atomic.
- **FR-004** (US2) A row that fails authentication must fail the operation with a typed error naming the record and the kind of failure, with no dropped row, receipt, charge, listed tool, credential load or upstream effect; hosts must surface it at their existing error boundary.
- **FR-005** (US3) Without a supplied verifier, enforcing operations, including `load_revocations`, on a ledger with stored rows must refuse with a typed missing-verifier error; the absence must be explicit in the type or name and documented, and no production path may decide on structure alone.
- **FR-006** (US3) Explicit and stored revocations must be verified through one contract honoring the selected registry or supplied verifier without fallback, with the default documented, and a result accepted only if it matches the stored row.
- **FR-007** (US3) Structural audit and read operations must remain available and be identified as structural; an authenticated result must be obtainable only with a verifier.
- **FR-008** (US1) HF-102 precedence, its tie rule and HF-107 evidence and binding must be preserved in both source orders, with intended differences recorded and no expectation taken from an observed winner.
- **FR-009** (US2) The operator options for a refused ledger, including the loss of quota counters and revocations on starting a new one, must be documented where operators read about revocation.
- **FR-010** (US4) The delivery must record verification time under the lock for 10, 100, 1,000 and 10,000 rows including the slowest shipped scheme, with no cache and the resulting limit stated.
- **FR-011** (US4) Each acceptance criterion and named review line must be traced to existing or new proof or a stated limitation.
- **FR-012** (US2) An invalid signed revocation target, a verifier failure and a ledger failure must each have a typed refusal proven at the host boundary.
- **FR-013** (US2) Flag validation and an output file that cannot be written must refuse before anything is recorded.
- **FR-014** (US4) The delivery must list the places repeated for HF-108, HF-110 and HF-910 as they then stand on main, and the rechecks for HF-201, HF-904, HF-907 and HF-911.
- **FR-015** (US4) The concurrent denial test must synchronize on observed lock contention from a test-only hook, keep its independent check of the actual denial, bound every wait and report worker failures.

## Success criteria

- **SC-001** (US1) Genuine stored revocations deny identically before and after reopen through `check`, a mapped call, an unmapped call and discovery, and unrevoked requests permit and charge as before: no ruling on a genuine ledger changes.
- **SC-002** (US2) For forged, altered-proof, altered-target and unrelated bad rows, each enforcing path (decision, early denial, discovery, CLI and each host) returns the typed error naming the record, with 0 new receipts, 0 quota change, 0 listed tools, 0 upstream calls and 0 credential loads.
- **SC-003** (US1) A test on each of the three transaction kinds shows that the verified rows are the rows the result used, including a revocation committed by a competing writer.
- **SC-004** (US4) Measured verification times for 10, 100, 1,000 and 10,000 rows are recorded with machine, build profile and scheme, together with the row count at which the 5 s wait would be exceeded.
- **SC-005** (US3) With no verifier, a stored row gives the missing-verifier error on all three transaction kinds while recording and structural audit still work; a refusing custom verifier is honored for both file and stored input.
- **SC-006** (US2) Invalid target, verifier failure, ledger failure, `init` on a bad ledger, bad flags and unwritable output each have a passing test asserting the refusal and unchanged ledger state, and `init` accepts a ledger with a genuine stored revocation.
- **SC-007** (US3) Structural audit succeeds on a structurally coherent ledger that enforcement refuses, and its documentation and names say what it does not assert.
- **SC-008** (US4) The clean concurrent test passes repeatedly under load; the read-before-lock control fails for the missing revocation alone.
- **SC-009** (US1) Both cutoff orders, the instant between cutoffs and the tie case give the previously recorded rulings through CLI and the combined decision snapshot.
- **SC-010** (US4) Formatting, Clippy and default and all-feature workspace tests pass, with every test present on the base still present and passing.

## Clarifications

No question is left open and no operator ruling was needed or assumed. Where more than one answer was defensible, the commission's rule applies (take the safer one, record the alternative). Those choices are this specification's, not the operator's, and are marked **choice**. Sources: the commission, the [brief](../../.brokkr/state/tasks/handfest-roadmap/HF-903.md) and the code at the base. Nothing was built or run.

| Question | Answer | Source |
| --- | --- | --- |
| Where does the verifier enter? | A contract supplied by the caller; no new ledger dependency (Q1). | Commission question 1 |
| What does a caller without a verifier get? **Choice** | Refusal once a stored row exists; unchanged behaviour with none. Alternatives: structural acceptance by default (fail-open); require a verifier even with no rows (breaks callers that have nothing to authenticate). Consequence of the choice: such a caller first sees the refusal when a revocation is stored. | Commission: explicit, never silent; brief criterion 1 |
| Does `load_revocations` authenticate? **Choice** | Yes; `list_stored_revocations` stays structural (Q1). The HF-902 test that loads an inauthentic row uses the latter and keeps passing unedited. | `engine.rs:197`; `hf902_revocation_cli_tests.rs:233` |
| Which rows are verified, and when? | All rows read by the deciding transaction (Q2). | Commission question 2; brief criterion 2 |
| May an irrelevant bad row be skipped? | No. The whole operation fails (Q3). | Commission question 3 |
| What can an operator do afterwards? | The four options in Q3. No repair command. | Commission question 3; non-goals |
| Are signatures also checked when recording? **Choice** | No. A bad row can only refuse, and CLI `revoke` already verifies before it records. Alternative: verify at recording, which would stop an in-process caller from blocking its own ledger; it is outside the enforcement boundary and an existing HF-902 test records an inauthentic signature through the public call. | `revoke.rs`; brief outcome; `hf902_revocation_cli_tests.rs:249-255` |
| Is a cache needed? **Choice** | None (Q4). The 100-row, 1 s reporting trigger is a threshold set here, not an operator limit. | Commission question 4 |
| How does the structural audit say it is structural? **Choice** | Documentation of the existing names (Q5). Alternative: rename them, which breaks callers. | Brief criterion 1: preserve the distinction |
| Do existing CLI refusals change text? | No (Q3). | `main_tests.rs:1507`; `hf902_revocation_cli_tests.rs:290` |
| Is a schema change needed? | No. The signing payload binds the statement, anchor, assurance, actor kind, signer and both times; the table stores each of these and the signature. | `revocation.rs:49` in anchors; `schema.rs:44` |
| Can authentication depend on the clock or configuration outside the registry? | The shipped verification takes no time argument, and no clock, environment or process call was found in the verifier sources searched. Eligibility by time is still decided in core. | `handfest-anchors` sources |
| Does the lock notification for criterion 5 still fit? | Yes. The current tests already install `busy_handler` on the ledger connection. The comparison used an older rusqlite, so the delivery must show it on the pinned one. | `sqlite_tests.rs:1392`; `HF-903-CONTENTION.md` |
| Is the base proof for precedence, fixtures and file size enough? | Kept as listed under "What the base already proves"; only the last column is added. | Base sources and tests |
