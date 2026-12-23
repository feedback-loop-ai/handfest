# HF-208 design · Recheck revocation for waits, streams and final handoff

## Approach

Add a `WaitGate` in `handfest-pep` beside the resource gate. It owns one `ResourceGate` and a table of open registrations in memory. Every delivery and handoff runs the resource gate's own order, and one added step judges the committed inputs again with the core function `authorize_resource` before the use. An idle check judges with `screen_resource` on a reading of the stored revocations that takes no exclusive lock. There is no core code change, ledger schema change, receipt field, refusal code, dependency, thread or network access. [Specification](spec.md) · [Alternatives](research.md) · [Data](data-model.md) · [Interfaces](contracts/README.md) · [Proof](quickstart.md)

This design rests on source reading at `271049b`, whose files outside this change directory are those of the base `0c6879fb957f544b66edcb10811ffd7184ab5341`. This phase has no Cargo toolchain (`cargo` is not found), so no statement here is a build or test result. No requirement defect was found. The design needs no operator decision under the commission's stop rule, because it changes no schema, receipt field or evidence byte.

### Current behavior (existing files)

| Path | Symbols and present behavior |
| --- | --- |
| [pep `resource.rs`](../../crates/handfest-pep/src/resource.rs) | `ResourceGate::enforce` holds the whole order: screen, open, observe, commit, use. It takes `&mut self`. All fields are private. `with_revocations` sets the server's own revocations once. Nothing runs between the commit and the use. |
| [pep `clock.rs`](../../crates/handfest-pep/src/clock.rs) | `Clock::now_unix` gives whole seconds. There is no monotonic clock. |
| [pep `facts.rs`](../../crates/handfest-pep/src/facts.rs) | `FactProvider`, `FactsUnavailable`. A failed source makes each needed field unknown; grants that need none are decided as if it had answered. |
| [core `gate/resource.rs`](../../crates/handfest-core/src/gate/resource.rs) | `screen_resource` (rows 1 to 8), `authorize_resource` (the only judgment that permits), `ResourceQuestion`, `ResourceState`, `RefusalCause`. All public and pure. |
| [ledger `resource.rs`](../../crates/handfest-ledger/src/resource.rs) | `ResourceLedger`: each method is one exclusive transaction. `ResourceCall` carries `extra_revocations` and a clock function. `Recorded` returns the usage and revocations of the judgment. The contract does not say when the clock is read. |
| [ledger `write_resource.rs`](../../crates/handfest-ledger/src/write_resource.rs) | `Read::take` authenticates stored revocations, reads the tip and, last, the clock. |
| [ledger `sqlite_read.rs`](../../crates/handfest-ledger/src/sqlite_read.rs) | `SqliteLedger::load_revocations` authenticates every stored row in a read transaction, which takes SQLite's SHARED lock. |
| [ledger `lib.rs`](../../crates/handfest-ledger/src/lib.rs), [`anchored.rs`](../../crates/handfest-ledger/src/anchored.rs) | `ReceiptLedger::load_revocations` is implemented for `SqliteLedger` and, by forwarding, for `AnchoredLedger`. `ResourceLedger` has no read method. |

### Design answers

The specification's [clarifications](spec.md#clarifications) give the choices for the ten commissioned questions. In the design they become:

1. **What stays open.** A table entry: an ID that carries the wait gate's own number and a sequence, the caller, an owned copy of the chain, action, kind, watched resource and opening time. No permit, view, fact or event. `WaitLimits` has no default for the two numbers or the lifetime.
2. **Recheck.** A delivery calls the crate-private `run_order`, which is today's body of `enforce`. The wait gate builds the `ResourceCall` with its own clock function and with the revocations of this delivery, and gives a use closure that runs step 6 and only then the server's use.
3. **Latency.** `WaitLimits` holds the maximum revocation age, one second by default. Ages are computed in one function from a wall and a monotonic reading.
4. **Clock.** `Clock` as today and a new `MonotonicClock`. A high-water mark of both is kept. Every reading, the one inside the ledger transaction included, passes through it.
5. **Loss of contact.** Typed outcomes. Only standing refusals, lifetime, cancellation, a clock that went back and a handoff remove an entry.
6. **Cancellation.** A `Canceller` handle shares the table behind a mutex and nothing else. The mutex is never held while the ledger or server code runs.
7. **Charges and receipts.** Only the four `ResourceLedger` methods write. No new record.
8. **Irreversible effect.** Step 6 ends by taking the table lock once: an entry that was cancelled withholds, any other is marked in use. That is the last point at which anything in Handfest can stop the effect.
9. **Races.** Listed under [races](#races).
10. **Single calls.** `enforce` delegates to `run_order` with the same statements. Frozen values captured at the base prove it.

### Design

**Changes to shared code** are these and no others. None changes a verdict or a byte.

* `resource.rs`: the body of `enforce` moves into `pub(crate) fn run_order(ledger, resource_call, operation, open, use_view)`. Its use closure also receives `Committed { facts, usage, revocations }`, borrowed from the committing call. `enforce` builds the same call and passes a closure that ignores it. The five members of `ResourceGate`, `request` and `RefusedCall::new` become `pub(crate)`. `refs/operator/hf-212` at `1250612` does not change this file; `hf-206` and `hf-207` are based before HF-203.
* Ledger: one new module `revocation_read.rs` with `StoredRevocationReader`, implemented for every `ReceiptLedger`, two lines in `lib.rs`, and one added contract bullet on `ResourceLedger`: the clock is read after the stored revocations are authenticated, inside that transaction. `SqliteLedger` and `AnchoredLedger` already do this.

**New module `crates/handfest-pep/src/wait/`.**

| File | Holds |
| --- | --- |
| `mod.rs` | `WaitGate`, `new`, `register`, `canceller`, the `Drop` that empties the table |
| `attempt.rs` | `deliver`, `handoff` and the private steps 1 to 5 |
| `confirm.rs` | Step 6 as a function of the committed inputs and one clock reading; the classification of refusals |
| `check.rs` | `check` |
| `table.rs` | The entries, `RegistrationId`, `Canceller`, the guard that settles an entry on every way out, a panic included |
| `time.rs` | `MonotonicClock`, `SystemMonotonicClock`, the high-water mark and the one age function |
| `source.rs` | `RevocationSource`, `SourceReading`, `ServerRevocations` |
| `limits.rs` | `WaitLimits` |
| `outcome.rs` | The result types and their redacted debug forms |

**Delivery and handoff.** One private function serves both.

1. Look the ID up.
2. Read both clocks. A reading below the high-water mark ends every entry. A passed lifetime ends this one.
3. Compare the event's resource with the watched resource: a byte prefix if the watched ID ends in `/`, else equality.
4. Read the revocation source, if there is one. It is unavailable if it fails, if it states a time later than the wall clock or if its age is over the maximum.
5. Call `run_order`. Its extra revocations are the gate's `with_revocations` set, every set the source has ever answered and this answer. The server's view is wrapped, so that a `FactsUnavailable` is noted. For a handoff the guard now removes the entry on every way out.
6. In the use closure: read both clocks once; check clocks, lifetime, the age of the source reading, the age of the stored revocations (from the reading that the clock function took inside the committing transaction), a noted source failure, and `authorize_resource` on the registration's question with the committed facts, usage and revocations at this wall time. Then take the table lock: a missing entry withholds as cancelled, whatever else failed; otherwise, if all passed, mark it in use and release the lock.
7. Run the server's use.

If the ledger never called the clock function, step 6 withholds: the age is unknown. The receipt that the step 6 judgment computes is dropped.

**The revocation source is remembered.** A revocation in Handfest is permanent. The wait gate keeps the union of all answers for its life, so a source that wrongly omits one in a later answer cannot withdraw it. This is stricter than the specification asks and is visible to embedders; it is stated in the guide.

**Register.** Clocks, then removal of lapsed entries, then the two bounds, with no ledger access up to here. Then the source and `screen_resource` in the ledger. A refusal is a `RefusedCall`. A screening reading below the mark ends everything and opens nothing.

**Check.** Read the clocks, end lapsed entries, read the stored revocations once through `StoredRevocationReader` and the source once, and read the clocks again. A failure of either reading ends nothing more. Each entry is judged in memory by `screen_resource` with a blinding value that the server's closure supplies for it. For each that is not clear, `ResourceLedger::screen_resource` judges again in its exclusive transaction and records. A recorded refusal ends the entry. If that transaction finds nothing to refuse, the entry stays. If it fails, the entry ends unrecorded, the error is reported and the check writes nothing more: the other refused entries end unrecorded too. So one busy ledger costs a check one bounded wait and not one for each waiter. The report states the next due time as the monotonic reading at its start plus the maximum age.

**Standing and event refusals.** One exhaustive match, with no wildcard. Standing: `TenantMismatch`, `ChainUnverified`, `Grants`, `Proof`, `Revoked`, `Trust`, and `Profile` with `CallsExhausted` or `CallsOverflow`. Event: `Operation`, `ResourceUnavailable` and every other profile code, each named.

**Every ending is reported.** `register`, `deliver`, `handoff` and `check` each return the registrations that the call ended, with a cause, so that the server can wake their callers. A cancellation answers for itself.

**Example.** `crates/handfest-pep/examples/wait_server/`: a queue of synthetic items behind locks, a definition with `item.read` and `item.send`, fixed seeds for disposable keys, and one function that returns the lines of the flow: two deliveries, a revocation before a matching event, a check that ends an idle wait, and a queued send that stays unsent. It prints outcomes and counts and no item content. It uses a maximum age of 60 seconds so that a loaded machine does not change its output; the guide says that the default is one.

### Races

Each is ordered by a barrier or by a call made from inside the server's own callback.

| Event, relative to one delivery | Result |
| --- | --- |
| A revocation commits before the screening or the committing transaction takes the lock | That transaction refuses |
| A revocation commits after the committing transaction releases the lock, before or during the use | Not seen. The use runs. The next delivery or check refuses |
| The source learns of a revocation after it answered at step 4 | Not seen by this delivery |
| A window passes, a revocation in the committed set takes effect or an observation ages, before step 6 | Withheld; permit and charge stand |
| Cancellation before the table lock of step 6 | Withheld |
| Cancellation after it | The use runs; the answer says that it may be running |
| A second delivery of the same wait gate | Cannot start: the first holds `&mut` |
| A pause of the host between step 6 and the first instruction of the use | Not seen |

### Trust boundaries, errors, compatibility, migration

The wait gate trusts the server as the resource gate does, and also its two clocks, its revocation source (authentication, completeness at the first report and an honest reading time) and its routing of events to registration IDs. It does not trust event resource IDs. The clock function, now with the monotonic clock, still runs inside the ledger transaction and must return promptly and never wait for the view or the ledger. The revocation source is read outside every transaction.

No error of an existing type changes. New: `LimitsError`, `RevocationSourceUnavailable` and the typed results in the [contracts](contracts/README.md). A `LedgerError` never claims that nothing was recorded. All public additions are additive. There is no migration.

Cost: a delivery takes the same two exclusive transactions as a gate call. A check takes one read transaction that authenticates every stored revocation ([cost per row](../../docs/reference/revocation-authentication.md)), whatever the number of registrations, and one exclusive transaction for each ending that it records.

### Sentences and comments that this story makes false

Found by these searches at the base, over all tracked guides, references, architecture pages and source comments. `specs`, `backlog`, the papers and research pages are records and are left out; the product brief and review packet are under [stale documents](#stale-documents-left-alone).

```bash
X=(':!specs' ':!backlog' ':!docs/paper' ':!docs/paper2' ':!docs/research' ':!docs/product-brief.md')
git grep -niE 'HF-208|revalidat|recheck|in.?flight|long.?(running|lived)|queued|hand.?off|revocation latency' -- '*.md' '*.rs' "${X[@]}"
git grep -niE 'revok' -- '*.md' "${X[@]}" | grep -iE 'next|after|before|during|immediat|once|later|take effect|applies'
git grep -niE 'takes effect|immediately|at once|next (request|call|decision)|no restart|hot.?reload' -- '*.md' '*.rs' "${X[@]}"
git grep -niE 'a permit (is|means|shows|does not)|one (ledger )?transaction|each (method|call|decision) (is|runs)|load_revocations|inside (its|the) (exclusive )?transaction' -- '*.md' 'crates/*.rs' "${X[@]}"
git grep -niE 'resource gate|ResourceGate|FactsUnavailable|added since' -- '*.md' 'crates/*.rs' "${X[@]}"
```

| File | Base text | Why, and the restatement |
| --- | --- | --- |
| core `gate/resource.rs`, module comment | "An enforcing ledger calls them inside its exclusive transaction, and a replay calls them again with the recorded inputs." | The wait gate also calls two of them outside a transaction. Add that it does so to end or to withhold and never to permit. |
| pep `facts.rs`, `FactsUnavailable` | "Grants that need no field are decided as if the source had answered, so this alone does not stop their permit." | True of the permit, no longer of every use. Add that a wait gate withholds the use. |
| pep `lib.rs`, crate documentation | "and beside it the gate of a server that enforces profiled grants on its own resource" | The crate has a further entry point and clock. Add `WaitGate` and `MonotonicClock` to the lead and the list. |
| [embedding guide](../../docs/guides/embedding-facts.md), section 9 outcomes | "**It can be a permit** \| As the receipt says \| Runs once after a permit" | Not so for a delivery. The row stays for single calls (the HF-203 check requires it); a sentence below the table states the wait gate's rule. |
| [`ARCHITECTURE.md`](../../ARCHITECTURE.md), section 4 lead | "and beside it a gate for servers that embed Handfest" | There are two entry points. Name the wait gate and add its item. |
| [status page](../../docs/status.md), lead | "and the choice of one grant among several chains (HF-205) added since" | The list of added stories is short by one. Add HF-208. |

The searches showed no other statement that becomes false. These gain an addition: `ARCHITECTURE.md` (section 3, the read used by a check; the crate table), the [security model](../../docs/security-model.md) (an item with the promises and limits), the [status page](../../docs/status.md) (a row), the [guides index](../../docs/guides/README.md) and [profile guide](../../docs/guides/domain-profiles.md) (a row each), the embedding guide (a new section 10) and ledger `resource.rs` (the clock bullet). The statement in [HF-203's contracts](../076-hf-203/contracts/README.md) that rechecks are not implemented is a record of that story and stays. Proposed `scripts/check-hf208-documents.py` requires the new statements and the absence of the base forms, with `--self-test`; proposed `docs/reference/wait-gate-delivery.md` records the evidence.

### Recheck list

Each row is repeated on the tree that holds both changes, whichever merges first. No code of another story is copied.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-206 (`551613f`) | core `gate.rs`, `gate/evaluation/quota.rs`, `window.rs`; ledger `window.rs`, `write_resource.rs` (`Read`, `record_resource_decision_atomic`); pep `wait/confirm.rs`, `resource.rs` (`Committed`) | The commit must load window usage into the usage that `Recorded` returns, and step 6 must get that same snapshot; without it both refuse the limit as unknown. Decide whether an exhausted window still ends a registration: this design keeps it standing, because the code is shared. Test a window limit on a stream. |
| HF-207 (`1a16e17`) | pep `wait/attempt.rs`, `resource.rs` (`run_order`); ledger `upgrade.rs`, `lib.rs`; core `operation.rs` | An identified handoff is a new entry point beside `handoff` that keeps step 6 and the single attempt. A replayed record gives no authority. A ledger after `upgrade-ledger` accepts unidentified deliveries. |
| HF-212 (`1250612`) | pep `resource.rs`, `wait/attempt.rs`, `wait/check.rs`, `lib.rs`; ledger `write_resource.rs`, `anchored.rs`, `anchored_resource.rs`, `lib.rs`; `docs/status.md`, `docs/security-model.md`, `docs/reference/decision-receipts.md` | Capture covers denials of registration and check and permits of deliveries and handoffs in the recording transaction. `GateRecord.revocations` holds the remembered source set. Replay reports a withheld permit as permitted and not as delivered. |
| HF-204 | pep `resource.rs` (`run_order`), `wait/attempt.rs` | A delivery of a set filters its rows under its own decision. No filter is kept in an entry. |
| HF-211 | The broker's own code; pep `wait/` | A call kept open uses `deliver` or `handoff` for what it sends later, or states that it does not wait. |
| HF-103 | `hf903_http_tests`; the `wait_gate_*` targets, `revocation_read_tests`, `wait_gate_ledger_tests` | It owns the load-sensitive HTTP target, which this story does not change. Recheck this story's barrier tests under its changes. |

### Stale documents, left alone

* [Product brief](../../docs/product-brief.md): lines 141, 252, 275 and 288. No line link of the brief points into a file that this story edits.
* [P-256 review packet](../../docs/reference/p256-review-packet.md): it lists no file that this story edits, so this story makes no digest row stale. `scripts/check-review-packet.py` already fails at the base.

### Order of work

Commit each group when its tests pass: (1) the frozen-value test, run and filled **before** any source edit; (2) the ledger reader and contract bullet; (3) `run_order`, with every existing test unchanged; (4) time, limits, table and register; (5) delivery, handoff and step 6; (6) check; (7) example; (8) documents, check script, CLI ledger test, delivery record, coverage and guard trials.

### Requirements

| ID | Design decision |
| --- | --- |
| FR-001 | `register` stores owned values in an entry; the wait gate takes the `ResourceGate` and the monotonic clock by value and gives no way to reach or replace them. `register` has no `open` or use argument. |
| FR-002 | `ResourceLedger::screen_resource` on the watched ID. |
| FR-003 | `run_order` with a `ResourceCall` for the event's ID; one use for one call; the watched-resource test first. |
| FR-004 | The gate's ledger methods; no other writer; no refund. |
| FR-005 | `deliver` and `handoff` take `&mut self`; redacted debug forms; no new text holds a value. |
| FR-006 | Full order on every delivery; nothing cached but revocations, which can only refuse; `authorize_resource` at step 6. |
| FR-007 | `WaitLimits::with_max_revocation_age`, default 1, zero refused; the age function; a later reading time is unavailable. |
| FR-008 | `check` as above; `StoredRevocationReader`. |
| FR-009 | The classification match; entries are removed, and the sequence never repeats. |
| FR-010 | `LedgerUnknown`, `NotAttempted`, row 9, and the noted `FactsUnavailable`. |
| FR-011 | An entry holds no event, content or permit; no thread. |
| FR-012 | `Canceller`; caller equality on actor key and tenant; no ledger handle in it. |
| FR-013 | The guard removes a handoff's entry once `run_order` is entered. |
| FR-014 | `Outcome` variants. |
| FR-015 | `WaitLimits::new` refuses zero; bounds before any ledger call; lapsed entries removed first. |
| FR-016 | `Clock`, `MonotonicClock`, greater elapsed time, high-water mark. |
| FR-017 | `examples/wait_server`. |
| FR-018 | Additive modules; the `run_order` move; unchanged Cargo and schema files. |
| FR-019 | Guide section 10, the pages above, the table of false sentences and the document check. |

## House rules

| Rule | How the design meets it |
| --- | --- |
| Sound abstractions, dependency inversion | The wait gate depends on `ResourceLedger`, `StoredRevocationReader`, `Clock`, `MonotonicClock`, `FactProvider` and `RevocationSource`. No SQLite in pep. |
| Interface segregation | A one-method reader, so that a resource backend need not implement `ReceiptLedger`. |
| DRY, one judgment | One order (`run_order`), one judgment (core), one age function, one classification. |
| YAGNI | No identity argument, stored registration, timer, waker or accessor on the wrapped gate. |
| Complexity and size | Nine small files; every function within 100 lines, nesting 5, 7 parameters and complexity 15; ledger `lib.rs` (771 lines) gains two. |
| Pure core, fail closed | No core code changes. Every unknown (age, clock, source, ledger) withholds. |
| Deterministic, AI-native | Typed causes; test clocks; agents are ordinary actor keys. |
| Zero new dependencies | None. |

Exceptions to a house rule: none. Two points a reviewer should see. The shared function `enforce` is split, because a second copy of the order would break the one-home rule. SC-005 is proved in two parts, because `handfest-pep` has no SQLite test dependency and a new one would change a Cargo file (SC-013).

## Verification

Commands and the guard-trial procedure are in the [quickstart](quickstart.md); paths are in [repos.yaml](repos.yaml). Each guard is removed alone on a disposable copy and the named test must fail. A trial that can hang runs under an outer `timeout`, and a hang is its failure; no test itself depends on a time limit. Coverage counts only lines and branch arms that this story adds or changes. All test targets below are proposed files in `crates/handfest-pep/tests/` unless named.

| ID | Deterministic evidence | Guard removed on the copy |
| --- | --- | --- |
| SC-001 | `wait_gate_delivery_tests`: register leaves an empty ledger and zero counters; two events; a read-only handle inside each use finds the receipt; counters at each hop equal the sum of the charges, the USD sum included. | Run the server's use before the commit; keep the first permit for the second event. |
| SC-002 | Same target: registrations refused at rows 1 to 8, each with its code, one receipt and no charge; unwatched, uncovered and condition-failing events; canaries raw and hex in results, debug forms, receipts and reasons. A `compile_fail` pair on `deliver` (a use that delivers again). | Skip the screen at registration; skip the watched test; derive `Debug` on the outcome. For the pair, give `deliver` `&self` over cells on the copy, and the rejected program compiles. |
| SC-003 | `wait_gate_revocation_tests`: expiry and revocation before the event, during observation and before a check, each with exact code and ended entry; a revocation committed by a second thread between two barriers inside the use lets it run and stops the next event. | Keep the entry after a standing refusal; reuse the registration's screen for the delivery. |
| SC-004 | Same target: a ledger double advances the clocks after the commit: age exactly 1 s delivers, more withholds with receipt and charge; the same for the source reading with only the monotonic clock moved; with age 60 s, an expiry, a later effective revocation and a stale observation withhold; a future reading time is unavailable; zero age is refused and the default is 1. Source answers that drop an earlier revocation still refuse. A double that never calls the clock function withholds; a unit test in `src/wait/confirm.rs` reaches `Judgment(None)`. | Each term of step 6 in turn; `>=` for `>`; drop the future-time test; drop the remembered union; treat a missing commit reading as fresh. |
| SC-005 | `wait_gate_check_tests`: a counting double shows one reader call, no write when nothing ends, one record for each ended entry, none on a repeat, the due time; the real ledger ends nothing while another handle holds a lock (`with_read_snapshot`) that an exclusive transaction cannot pass; a double that passes at the recording keeps the entry; a failed record ends all refused and calls no further write. `handfest-ledger` `revocation_read_tests`: the reader returns while a raw connection holds the write lock of `BEGIN IMMEDIATE`, and an exclusive write on the same file fails. | Judge each entry by `screen_resource` in the ledger; take an exclusive transaction in the reader; keep the ended entry; stop on an error without ending. |
| SC-006 | `wait_gate_outage_tests`: ledger error at each method, source unavailable and too old, view unavailable, fact source failing with and without needed fields; the entry stays; a later offer is judged anew; a revocation recorded during the outage refuses it. `revocation_read_tests`: the clock is read after the authenticator ran. | Remove the noted source failure; end on an error; deliver on a remembered permit. |
| SC-007 | `wait_gate_bounds_tests`: cancel from a second thread while observe waits at a barrier; cancel inside the use; another actor and another tenant; cancel while a screen on a second handle waits inside its exclusive transaction. | Skip the presence test at step 6; drop the caller comparison; hold the table lock across `run_order` (trial under `timeout`). |
| SC-008 | `wait_gate_handoff_tests`: a revoked queued send leaves a fake provider untouched; a permitted one calls it once; a second handoff after success, use error, panic, withholding, refusal and ledger error calls nothing; a commit that persists and errs runs no use. | Remove the guard's removal; arm it only after a permit. |
| SC-009 | Same target and `wait_gate_outage_tests`: each variant of `Outcome` asserted with its content; on equal fresh ledgers a withheld permit and a used one leave equal receipts and counters. | Return `Used` where step 6 refused; record something after the use. |
| SC-010 | `wait_gate_bounds_tests`: n and n + 1 in total and per caller, a counting double shows no call; lifetime at one second before and at the boundary; a lapsed entry frees its place and is reported. | Each comparison off by one; count lapsed entries. |
| SC-011 | Same target: monotonic clock still while wall jumps; wall back; monotonic back; no registration below the mark. No sleeps. | Use one clock for elapsed time; drop each back test. |
| SC-012 | `wait_example_tests` includes the example's `server.rs` and asserts every line of the flow under test clocks and that no item content occurs; `cargo run --example wait_server`. | Remove the revocation step; print an item. |
| SC-013 | `wait_compat_tests`: receipt bytes, entry hashes, verdicts, reasons and counters of a resource gate permit and denial, `GateEngine` and `evaluate_and_record` equal constants taken at the base. CLI `wait_gate_ledger_tests`: `handfest audit` passes, plain and witnessed, on deliveries, refusals and a withheld permit. `git diff --exit-code` on Cargo and schema files. | Change the blinding, reason or charge of the shared path on the copy. |
| SC-014 | `check-hf208-documents.py` and `--self-test`; the HF-202, HF-203 and HF-205 checks; format, lint and tests for default and all features; branch coverage; no existing test edited, removed, relaxed, ignored, serialized or retried. | The self-test removes each statement and restores each base form. |

Outside failures are recorded with their output and owner and are not retried into success. `hf903_http_tests` belongs to HF-103.
