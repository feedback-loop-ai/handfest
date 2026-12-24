# HF-208 design · Recheck revocation for waits, streams and final handoff

## Approach

Add a `WaitGate` in `handfest-pep` beside the resource gate. It owns one `ResourceGate` and a table of open registrations in memory. Every delivery and handoff runs the resource gate's own order, and one added step judges the committed inputs again with the core function `authorize_resource` before the use. An idle check judges with `screen_resource` on a reading of the stored revocations that takes no exclusive lock. There is no core code change, ledger schema change, receipt field, refusal code, dependency, thread or network access. [Specification](spec.md) · [Alternatives](research.md) · [Data](data-model.md) · [Interfaces](contracts/README.md) · [Proof](quickstart.md)

This revision follows the amended specification: the ending on a standing refusal at step 6, the clocks read after a source's answer, the report of every ending and a check during a source outage. It also closes three gaps of the first design: a panic in a handoff before the gate was asked left it open, an ending could be lost in a panic, and a check had one field for two failures. A later revision, after the tasks phase returned the design, adds three restatements to the [table of false sentences](#sentences-and-comments-that-this-story-makes-false) and states where a check reads the clocks before it asks the source. It changes no behavior, interface or task path.

A further revision, after the analysis returned the design, searches the maintained pages directly under `specs` too, adds five restatements and two planned paths ([`specs/architecture.md`](../architecture.md) and the [receipt reference](../../docs/reference/decision-receipts.md)), and names the shared files in the [recheck list](#recheck-list). It changes no behavior or interface. The task list must take up the two paths.

Source was read at `a5e5e6f` and searched again at `a5a7733` and `a7478f0`. Outside this change directory both hold the files of the base `0c6879fb957f544b66edcb10811ffd7184ab5341`. This phase has no Cargo toolchain (`cargo` is not found), so no statement here is a build or test result. No requirement defect was found. The design needs no operator decision under the commission's stop rule, because it changes no schema, receipt field or evidence byte.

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
2. **Recheck.** A delivery calls the crate-private `run_order`, which is today's body of `enforce`. The wait gate builds the `ResourceCall` with its own clock function and with the revocations of this delivery, and gives a use closure that runs step 6 and only then the server's use. Step 6 evaluates every cause, so that a standing refusal ends the registration also behind another cause.
3. **Latency.** `WaitLimits` holds the maximum revocation age, one second by default. Ages are computed in one function from a wall and a monotonic reading. A source's answer is judged on readings taken after it answered.
4. **Clock.** `Clock` as today and a new `MonotonicClock`. A high-water mark of both is kept. Every reading, the one inside the ledger transaction included, passes through it. A backward reading stays noted until a call has ended every registration for it.
5. **Loss of contact.** Typed outcomes. Only standing refusals, lifetime, cancellation, a clock that went back and a handoff remove an entry. A check judges on what it can read.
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
| `table.rs` | The entries, `RegistrationId`, `Canceller`, the endings not yet reported, the guard that settles an entry on every way out, a panic included |
| `time.rs` | `MonotonicClock`, `SystemMonotonicClock`, the high-water mark and the one age function. It subtracts with a check: a difference that overflows counts as over every bound, never as young |
| `source.rs` | `RevocationSource`, `SourceReading`, `ServerRevocations` |
| `limits.rs` | `WaitLimits` |
| `outcome.rs` | The result types and their redacted debug forms |

**Entry and exit of every call.** `register`, `deliver`, `handoff` and `check` end every entry if a backward reading is noted, on entry and again before they return, and each returns the endings not yet reported. So a reading that went back inside the ledger ends every entry in the call that read it, also where the gate then refused or the ledger failed.

**Delivery and handoff.** One private function serves both.

1. Look the ID up.
2. Read both clocks. A reading below the high-water mark ends every entry. A passed lifetime ends this one.
3. Compare the event's resource with the watched resource: a byte prefix if the watched ID ends in `/`, else equality.
4. With no source, nothing. Else ask it, read both clocks again and apply step 2 to that reading. Then judge the answer on it: unavailable if the source failed, from the future if it states a time later than the wall clock, too old if the greater elapsed time is over the maximum. Wall time counts from the stated time, monotonic time from the step 2 reading, taken just before asking. The revocations of every answer join the remembered set, those of an answer refused here included: a revocation is permanent, and the age rules only decide whether an answer counts as current.
5. Call `run_order`. Its extra revocations are the remembered set, which starts as the gate's `with_revocations` set. The server's view is wrapped, so that a `FactsUnavailable` is noted. A recorded standing refusal ends the entry.
6. In the use closure, read both clocks once and evaluate **every** cause, none skipped because an earlier one holds: a backward clock, lifetime, the age of the source reading, the age of the stored revocations, a noted fact source failure, and `authorize_resource` on the question of this delivery (the registration's caller, chain, action and kind on the event's resource, with the event's blinding value), with the committed facts, usage and revocations, the previous receipt hash of the committed receipt and this wall time. That judgment's receipt is dropped. `Err` from it is `Judgment(None)` and is not standing. The stored age counts from the last reading of the clock function, which a conforming ledger takes inside the committing transaction; with none, step 6 withholds. Then take the table lock once. A missing entry withholds as cancelled, whatever else holds. Otherwise an ending cause, in the order backward clock, lifetime, standing refusal, removes the entry and lists it, and a backward clock removes every other entry too. With no cause at all, mark the entry in use. The withholding reports the first cause in the order of `Withholding`.
7. Run the server's use.

The causes of step 6 are one pure function in `confirm.rs` that returns the reported cause and the ending, apart from the table operation, so that a unit test reaches `Judgment(None)`. A handoff's guard removes its entry on the way out once step 5 is entered, and on a panic at any point. So a source that panics before the gate is asked leaves no handoff open, and one that only fails leaves it open.

**Register.** Clocks, then removal of lapsed entries, then the two bounds, with no ledger or source access up to here. Then the source, the clocks after it and the judgment of its answer as in step 4, and `screen_resource` in the ledger. A refusal recorded there is a `RefusedCall`, also when that transaction read a backward clock. A clear screen after a backward reading opens nothing. Lifetime counts from the first reading of the call.

**Check.**

1. Read both clocks. A backward reading ends every entry, and the check reads nothing more. End lapsed entries.
2. Read the stored revocations once through `StoredRevocationReader`. Then read both clocks and ask the source once. This reading, taken just before asking, is the monotonic start of the answer's age.
3. Read both clocks after both readings and apply step 1 to them. Judge the source's answer as in step 4 of a delivery and remember its revocations. A failed or refused answer is reported and stops nothing.
4. If the stored revocations could not be read, report that and judge no entry.
5. Else judge each open entry in memory with `screen_resource` on the stored and remembered revocations, at the wall time of step 3, with the blinding value that the server's closure supplies for it. A clear entry stays. A `ReceiptError` cannot arise for inputs that passed registration and is taken with the clear arm: a check permits nothing and the next delivery judges in full.
6. For each refused entry that is still there, `ResourceLedger::screen_resource` judges again in its exclusive transaction and records. Its call carries the remembered set as `extra_revocations`, as step 5 used it, so that a revocation which only the source reported is refused there too. Registration passes the remembered set in the same way. A recorded refusal ends the entry. If that transaction finds nothing to refuse, the entry stays. If it fails, the entry ends unrecorded, the error is reported and the check writes nothing more: the other refused entries end unrecorded too. So one busy ledger costs a check one bounded wait and not one for each waiter. A recording transaction that reads a backward clock ends every entry.

The report names the source's failure and the ledger's failure in two fields, because both can occur in one check. The next due time is the monotonic reading of step 1 plus the maximum age.

**Standing and event refusals.** One exhaustive match, with no wildcard, used for a recorded refusal and at step 6. Standing: `TenantMismatch`, `ChainUnverified`, `Grants`, `Proof`, `Revoked`, `Trust`, and `Profile` with `CallsExhausted` or `CallsOverflow`. Event: `Operation`, `ResourceUnavailable` and every other profile code, each named.

**Every ending is reported.** The table keeps each ending other than a cancellation until a `register`, `deliver`, `handoff` or `check` returns it, with a cause: `Refused` for a denial in the ledger, `Unrecorded` for a standing refusal that has none (step 6 or a failed record), `Lapsed`, `ClockWentBack` or `HandedOff`. A panic in server code after an ending therefore loses none: the next call reports it. A cancellation answers for itself.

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
| A standing refusal appears between the commit and step 6 | Withheld; the registration ends and the ledger holds no denial |
| The wall clock passes into the next second, or the monotonic clock passes the maximum age, while the source answers | Judged after the answer: the first is accepted, the second is too old and nothing is charged |
| Cancellation while a check records that entry | The denial stands; the cancellation answers and the check does not list the entry |
| A second delivery of the same wait gate | Cannot start: the first holds `&mut` |
| A pause of the host between step 6 and the first instruction of the use | Not seen |

### Trust boundaries, errors, compatibility, migration

The wait gate trusts the server as the resource gate does, and also its two clocks, its revocation source (authentication, completeness at the first report and an honest reading time) and its routing of events to registration IDs. It does not trust event resource IDs. The clock function, now with the monotonic clock, still runs inside the ledger transaction and must return promptly and never wait for the view or the ledger. The revocation source is read outside every transaction.

No error of an existing type changes. New: `LimitsError`, `RevocationSourceUnavailable` and the typed results in the [contracts](contracts/README.md). A `LedgerError` never claims that nothing was recorded. All public additions are additive. There is no migration.

Cost: a delivery takes the same two exclusive transactions as a gate call. A check takes one read transaction that authenticates every stored revocation ([cost per row](../../docs/reference/revocation-authentication.md)), whatever the number of registrations, and one exclusive transaction for each ending that it records.

### Sentences and comments that this story makes false

Found by these searches, run at `a7478f0` with the source of the base, over all tracked guides, references, architecture pages and source comments. The maintained pages directly under `specs`, the [architecture notes](../architecture.md) among them, are searched. The numbered change directories, `backlog`, the papers and research pages are records and are left out; the product brief and review packet are under [stale documents](#stale-documents-left-alone).

```bash
X=(':!specs/[0-9]*' ':!backlog' ':!docs/paper' ':!docs/paper2' ':!docs/research' ':!docs/product-brief.md')
git grep -niE 'HF-208|revalidat|recheck|in.?flight|long.?(running|lived)|queued|hand.?off|revocation latency' -- '*.md' '*.rs' "${X[@]}"
git grep -niE 'revok' -- '*.md' "${X[@]}" | grep -iE 'next|after|before|during|immediat|once|later|take effect|applies'
git grep -niE 'takes effect|immediately|at once|next (request|call|decision)|no restart|hot.?reload' -- '*.md' '*.rs' "${X[@]}"
git grep -niE 'a permit (is|means|shows|does not)|one (ledger )?transaction|each (method|call|decision) (is|runs)|load_revocations|inside (its|the) (exclusive )?transaction' -- '*.md' 'crates/*.rs' "${X[@]}"
git grep -niE 'resource gate|ResourceGate|FactsUnavailable|added since' -- '*.md' 'crates/*.rs' "${X[@]}"
git grep -niE 'source that fails|source fails' -- '*.md' 'crates/*.rs' "${X[@]}"
git grep -niE 'one moment|transaction that records|recorded beside' -- '*.md' 'crates/*.rs' "${X[@]}"
git grep -niE '(every|each) .{0,40}(ruling|decision|refusal|permit|denial|judg)' -- '*.md' 'crates/*.rs' "${X[@]}"
```

| File | Base text | Why, and the restatement |
| --- | --- | --- |
| core `gate/resource.rs`, module comment | "An enforcing ledger calls them inside its exclusive transaction, and a replay calls them again with the recorded inputs." | The wait gate also calls two of them outside a transaction. Add that it does so to end or to withhold and never to permit. |
| core `gate/resource.rs`, comment of `ResourceState` (line 111) | "What one moment reads. An enforcing ledger reads it in the transaction that records the result." | Step 6 judges the committed usage and revocations at a later wall time and records nothing. Restate: "What one judgment reads. An enforcing ledger reads it in the transaction that records the result. A wait gate judges once more on the usage and revocations that this transaction read, at a later time, and records nothing." |
| core `gate/resource.rs`, comment of `ResourceRefusal::reason` (line 83) | "The text recorded beside the receipt. It may quote the request's own identifiers." | A wait gate returns the refusal of step 6 in `Withholding::Judgment` and `EndCause::Unrecorded` and drops its receipt, so no ledger records that text. Restate: "The reason of this judgment. A ledger that records its receipt records this text beside it. It may quote the request's own identifiers." |
| pep `facts.rs`, `FactsUnavailable` | "Grants that need no field are decided as if the source had answered, so this alone does not stop their permit." | True of the permit, no longer of every use. Add that a wait gate withholds the use. |
| pep `lib.rs`, crate documentation | "and beside it the gate of a server that enforces profiled grants on its own resource" | The crate has a further entry point and clock. Add `WaitGate` and `MonotonicClock` to the lead and the list. |
| [embedding guide](../../docs/guides/embedding-facts.md), section 9 outcomes | "**It can be a permit** \| As the receipt says \| Runs once after a permit" | Not so for a delivery. The row stays for single calls (the HF-203 check requires it); a sentence below the table states the wait gate's rule. |
| [embedding guide](../../docs/guides/embedding-facts.md), section 9, the paragraph below the outcomes (line 217) | "so a source that fails does not stop them" | True of a single call, false of a wait gate delivery, which withholds (FR-010). State both: "so a source that fails does not stop a single call; a wait gate delivery is withheld, and its permit and charge stand". Keep the paragraph's first sentence, which the HF-203 check requires. `check-hf208-documents.py` requires the new words and refuses the base form. |
| [`ARCHITECTURE.md`](../../ARCHITECTURE.md), section 4 lead | "and beside it a gate for servers that embed Handfest" | There are two entry points. Name the wait gate and add its item. |
| [status page](../../docs/status.md), lead | "and the choice of one grant among several chains (HF-205) added since" | The list of added stories is short by one. Add HF-208. |
| [status page](../../docs/status.md), the HF-903 row | "Every decision, with or without a trust policy, every early denial and `load_revocations` authenticates every stored row in its own transaction." | Step 6 is a further judgment, on rows that the committing decision authenticated and in no transaction. Restate: "Every recorded decision, with or without a trust policy, ..." with the rest unchanged. |
| [security model](../../docs/security-model.md), property 4 | "A stored revocation counts only after its signature is authenticated inside the transaction that uses it (HF-903): every decision, early denial and `load_revocations` authenticates every stored row" | The twin of the status row above. Step 6 and the judgment that a check makes in memory use rows that a finished transaction authenticated. Restate: "A stored revocation counts only after a ledger transaction has authenticated its signature (HF-903): every recorded decision, early denial and `load_revocations` authenticates every stored row in its own transaction, and a wait gate judges further only on stored revocations that such a transaction authenticated, together with those that the server itself supplies and has authenticated" with the rest unchanged. |
| [architecture notes](../architecture.md), invariant 5 | "Every `Permit` or `Deny` ruling produces a hash-chained version 2 receipt (`ReceiptV2`) in `handfest-ledger`." | The ledger holds no receipt of the ruling of step 6, also where its refusal ends a registration, nor of a judgment that a check makes in memory. The sentence was already too wide for `decide_profiled`. Restate: "Every `Permit` or `Deny` decision that a ledger records is a hash-chained version 2 receipt (`ReceiptV2`) in `handfest-ledger`. A ruling made only in memory, such as a wait gate's further judgment before a use, leaves no receipt there and charges nothing." |
| [architecture notes](../architecture.md), invariant 6 | "A decision reads the stored revocations inside its own transaction." | Step 6 judges on what an earlier transaction read, and a check reads without the exclusive lock. Restate: "A recorded decision reads the stored revocations inside its own transaction. A wait gate judges once more on what that transaction read, and its check also reads them without the exclusive lock; neither adds a permit or a charge." |
| [receipt reference](../../docs/reference/decision-receipts.md), lead | "Handfest emits deterministic, hash-chained decision receipts for every authorization ruling." | The receipt of step 6 is dropped. Restate: "Handfest emits deterministic, hash-chained decision receipts for every recorded authorization decision." |
| [security model](../../docs/security-model.md), Proposition 4 | "Every `Permit` increments `quota_calls` for **every** `MandateId` in the chain" | The passing ruling of step 6 is a further permit of the core function and charges nothing. Restate: "Every recorded `Permit` increments ..." with the rest unchanged. |

The searches also hit sentences that stay true.

* The fact source sentences of `decide_profiled` and of the guide's section 2 speak of the decision, which a wait gate does not change.
* The [trust policy reference](../../docs/reference/trust-policy.md) says that the gate judges a policy again in the transaction that records the decision, which the resource gate still does; step 6 is a further judgment. Its sentence that a policy denial is written as a receipt stands under an order that it gives for `TrustBinding::authorize` and the shipped programs.
* The comment of core `DecisionReceipt`, the comments on the receipt that a judgment seals and the sentences of `ARCHITECTURE.md` on replay and on typed refusals speak of what a core function returns or repeats. Step 6 gets such a receipt too and drops it.
* The sentences that ask for a fresh blinding value for each decision hold: step 6 judges with the value of its delivery and drops the receipt, so it adds no second published receipt with that value.
* The hits in the CLI reference and CLI comments, the quickstart, the plugin pages, pep `engine.rs` and `trust.rs` and the `GateEngine` item of `ARCHITECTURE.md` speak of shipped programs or `GateEngine`. Those of the revocation authentication reference speak of the decisions of a ledger with its verifier. Its sentence on the one loader (line 54) and the comment on `load_authenticated_revocations` in ledger `revocations.rs` stay as they are: both say in which transaction the loader runs and what it returns to it, which this story does not change. A wait gate only receives what such a transaction returned.
* The other core comments, on the one seal of a profiled permit, the observed fields, the selection and the policy's identity, hold for step 6 too, which goes through the same functions.
* The hits in ledger comments and audit sentences, the other sentences of the receipt reference, embedding guide, `ARCHITECTURE.md`, security model and status page speak of recorded decisions, of audit or of what step 6 does not change. Those in tests, house rules, approver code and delivery records make no statement that a wait gate touches, and the delivery records under `docs/reference` state what was observed of their own stories.
* The file name that the third search finds in `specs/coverage.md` is part of a retrospective list.

These searches, and a reading of the source comments on the resource gate, of the embedding guide's section 9, of the architecture notes and of the architecture, security model and status entries that name the gate, showed no other statement that becomes false. That is not proof that none exists. These gain an addition: `ARCHITECTURE.md` (section 3, the read used by a check; the crate table), the [security model](../../docs/security-model.md) (an item with the promises and limits), the [status page](../../docs/status.md) (a row), the [guides index](../../docs/guides/README.md) and [profile guide](../../docs/guides/domain-profiles.md) (a row each), the embedding guide (a new section 10) and ledger `resource.rs` (the clock bullet). The statement in [HF-203's contracts](../076-hf-203/contracts/README.md) that rechecks are not implemented is a record of that story and stays. Proposed `scripts/check-hf208-documents.py` requires each new statement and refuses each base form that a restatement replaces, with `--self-test`; proposed `docs/reference/wait-gate-delivery.md` records the evidence.

### Recheck list

Each row is repeated on the tree that holds both changes, whichever merges first. No code of another story is copied. For every document or source comment that a row names, the recheck is also that the statements of both stories stay and that the document checks of both pass on the merged tree. The shared files of HF-206, HF-207 and HF-212 come from their manifests and changed files at the named refs, compared with [repos.yaml](repos.yaml).

| Story | Places | Recheck |
| --- | --- | --- |
| HF-206 (`551613f`) | core `gate.rs`, `gate/evaluation/quota.rs`, `window.rs`; ledger `window.rs`, `lib.rs`, `write_resource.rs` (`Read`, `record_resource_decision_atomic`); pep `wait/confirm.rs`, `resource.rs` (`Committed`); `ARCHITECTURE.md`, `specs/architecture.md`, `docs/guides/embedding-facts.md`, `docs/reference/decision-receipts.md`, `docs/security-model.md`, `docs/status.md` | The commit must load window usage into the usage that `Recorded` returns, and step 6 must get that same snapshot; without it both refuse the limit as unknown. Decide whether an exhausted window still ends a registration: this design keeps it standing, because the code is shared. Test a window limit on a stream. |
| HF-207 (`1a16e17`) | pep `wait/attempt.rs`, `resource.rs` (`run_order`), `lib.rs`; ledger `upgrade.rs`, `lib.rs`; core `operation.rs`; `ARCHITECTURE.md`, `specs/architecture.md`, `docs/reference/decision-receipts.md`, `docs/security-model.md`, `docs/status.md` | An identified handoff is a new entry point beside `handoff` that keeps step 6 and the single attempt. A replayed record gives no authority. A ledger after `upgrade-ledger` accepts unidentified deliveries. |
| HF-212 (`1250612`) | pep `resource.rs`, `wait/attempt.rs`, `wait/check.rs`, `lib.rs`; ledger `write_resource.rs`, `anchored.rs`, `anchored_resource.rs`, `lib.rs`; `ARCHITECTURE.md`, `specs/architecture.md`, `docs/status.md`, `docs/security-model.md`, `docs/reference/decision-receipts.md` | Capture covers denials of registration and check and permits of deliveries and handoffs in the recording transaction. `GateRecord.revocations` holds the remembered source set. Replay reports a withheld permit as permitted and not as delivered. Its ref already rewrites the status lead, the two `ARCHITECTURE.md` crate rows and the line of invariant 6 (a link range), which this story also edits: keep both. |
| HF-204 (no ref) | pep `resource.rs` (`run_order`), `wait/attempt.rs`. Compare every shared file below | A delivery of a set filters its rows under its own decision. No filter is kept in an entry. |
| HF-211 (no ref) | The broker's own code; pep `wait/`. Compare every shared file below | A call kept open uses `deliver` or `handoff` for what it sends later, or states that it does not wait. |
| HF-103 | `hf903_http_tests`; the `wait_gate_*` targets, `revocation_read_tests`, `wait_gate_ledger_tests` | It owns the load-sensitive HTTP target, which this story does not change. Recheck this story's barrier tests under its changes. |

The shared files that this story edits, to compare with HF-204 and HF-211: core `gate/resource.rs`; ledger `lib.rs`, `resource.rs`; pep `lib.rs`, `resource.rs`, `facts.rs`; `ARCHITECTURE.md`, `specs/architecture.md`, `docs/guides/embedding-facts.md`, `docs/guides/README.md`, `docs/guides/domain-profiles.md`, `docs/reference/decision-receipts.md`, `docs/security-model.md`, `docs/status.md`.

### Stale documents, left alone

* [Product brief](../../docs/product-brief.md): lines 141, 252, 275 and 288. No line link of the brief points into a file that this story edits.
* [P-256 review packet](../../docs/reference/p256-review-packet.md): it lists no file that this story edits, so this story makes no digest row stale. `scripts/check-review-packet.py` already fails at the base.

### Order of work

Commit each group when its tests pass: (1) the frozen-value test, run and filled **before** any source edit; (2) the ledger reader and contract bullet; (3) `run_order`, with every existing test unchanged; (4) time, limits, table and register; (5) delivery, handoff and step 6, with `Committed`, which arrives with step 6, its first reader; (6) check; (7) example; (8) documents, check script, CLI ledger test, delivery record, coverage and guard trials.

### Requirements

| ID | Design decision |
| --- | --- |
| FR-001 | `register` stores owned values in an entry; the wait gate takes the `ResourceGate` and the monotonic clock by value and gives no way to reach or replace them. `register` has no `open` or use argument. |
| FR-002 | `ResourceLedger::screen_resource` on the watched ID. |
| FR-003 | `run_order` with a `ResourceCall` for the event's ID; one use for one call; the watched-resource test first. |
| FR-004 | The gate's ledger methods; no other writer; no refund. |
| FR-005 | `deliver` and `handoff` take `&mut self`; redacted debug forms; no new text holds a value. |
| FR-006 | Full order on every delivery; only revocations are kept, which can only refuse; `authorize_resource` at step 6 on the committed inputs; a standing refusal there ends. |
| FR-007 | `WaitLimits::with_max_revocation_age`, default 1, zero refused; the age function; an answer judged on readings taken after it at registration, delivery, handoff and check; a later stated time is unavailable. |
| FR-008 | `check` as above; `StoredRevocationReader`; a failed source removes nothing from the judgment on stored revocations; two failure fields. |
| FR-009 | The classification match at steps 5 and 6; every cause evaluated; endings listed by the table until a call returns them; the sequence never repeats. |
| FR-010 | `LedgerUnknown`, `NotAttempted`, row 9, and the noted `FactsUnavailable`. |
| FR-011 | An entry holds no event, content or permit; no thread. |
| FR-012 | `Canceller`; caller equality on actor key and tenant; no ledger handle in it. |
| FR-013 | The guard removes a handoff's entry once `run_order` is entered, or on a panic. |
| FR-014 | `Outcome` variants. |
| FR-015 | `WaitLimits::new` refuses zero; bounds before any ledger call; lapsed entries removed first. |
| FR-016 | `Clock`, `MonotonicClock`, greater elapsed time, high-water mark, a noted backward reading settled by every call. |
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
| SC-002 | Same target: registrations refused at rows 1 to 8, each with its code, one receipt and no charge; unwatched, uncovered and condition-failing events; canaries raw and hex in results, debug forms, receipts and reasons. A `compile_fail` pair on `deliver` (a use that delivers again). | Skip the screen at registration; skip the watched test; derive `Debug` on the outcome. For the pair, give `deliver` a shared receiver and an unimplemented body on the copy, and the rejected program compiles. |
| SC-003 | `wait_gate_revocation_tests`: expiry and revocation before the event, during observation and before a check, each with exact code and ended entry; a revocation committed by a second thread between two barriers inside the use lets it run and stops the next event. | Keep the entry after a standing refusal; reuse the registration's screen for the delivery. |
| SC-004 | Same target, with a ledger double and a source double that move the clocks. Age exactly 1 s delivers. A longer stored age, with no source, moved after the commit, and a longer source age, moved before the commit's clock reading, each withhold with receipt and charge, also with only the monotonic clock moved. With age 60 s, an expiry, a later effective revocation and a stale observation withhold. A future stated time is unavailable; zero age is refused and the default is 1. A source that states the time of its answer, after the wall clock passed into the next second during it, is accepted, and an answer during which only the monotonic clock passed the age is too old, at registration, delivery, handoff and (in the check target) check. A passed expiry and an effective revocation at step 6 end the registration, also with the reading too old in the same delivery, add no record and leave `NotOpen`; an observation limit alone and an old reading alone keep it open for a new decision. A later answer that drops a revocation, one first given in a refused answer included, still refuses. A double that never calls the clock function withholds. A unit test in `src/wait/confirm.rs` reaches `Judgment(None)`, which ends nothing. An elapsed time that overflows, such as a stated time of `i64::MIN` beside a present wall clock, is never taken as young, in a unit test of the age function in `src/wait/time.rs` and at a delivery. The unit test also shows that equal readings, at the ends of the range too, have age zero. | Subtract with wrapping; each term of step 6 in turn; `>=` for `>`; judge an answer on the readings taken before asking; drop the future-time test; keep only the latest answer; treat a missing commit reading as fresh; stop step 6 at its first cause; end nothing on a standing refusal of step 6. |
| SC-005 | `wait_gate_check_tests`: a counting double shows one reader call, no write when nothing ends, one record for each ended entry, none on a repeat, the due time; the real ledger ends nothing and reports no failure while another handle holds a lock (`with_read_snapshot`) that an exclusive transaction cannot pass; a source that fails, answers too old or states a later time is reported while a stored revocation still ends one registration and a permitted one stays; a revocation that only the source reports ends its registration as `Refused` with the exact code, one denial and no charge, and refuses a new registration in the same way; a double that passes at the recording keeps the entry; a failed record ends all refused, calls no further write and is reported beside a source failure. `handfest-ledger` `revocation_read_tests`: the reader returns while a raw connection holds the write lock of `BEGIN IMMEDIATE`, and an exclusive write on the same file fails. | Leave the remembered set out of the judgment in memory; leave it out of the recording call; leave it out of the screen at registration; judge each entry by `screen_resource` in the ledger; take an exclusive transaction in the reader; keep the ended entry; stop on an error without ending; return on a source failure. |
| SC-006 | `wait_gate_outage_tests`: ledger error at each method, source unavailable and too old, view unavailable, fact source failing with and without needed fields; the entry stays; a later offer is judged anew; a revocation recorded during the outage refuses it. `revocation_read_tests`: the clock is read after the authenticator ran. | Remove the noted source failure; end on an error; deliver on a remembered permit. |
| SC-007 | `wait_gate_bounds_tests`: cancel from a second thread while observe waits at a barrier; cancel inside the use; another actor and another tenant; cancel while a screen on a second handle waits inside its exclusive transaction. | Skip the presence test at step 6; drop the caller comparison; hold the table lock across `run_order` (trial under `timeout`). |
| SC-008 | `wait_gate_handoff_tests`: a revoked queued send leaves a fake provider untouched; a permitted one calls it once; a second handoff after success, use error, panic, withholding, refusal and ledger error calls nothing; a source that panics before the gate is asked leaves the handoff closed; a commit that persists and errs runs no use. | Remove the guard's removal; arm it only after a permit; drop its panic term. |
| SC-009 | Same target and `wait_gate_outage_tests`: each variant of `Outcome` and each `EndCause` asserted with its content; on equal fresh ledgers a withheld permit and a used one leave equal receipts and counters. | Return `Used` where step 6 refused; record something after the use. |
| SC-010 | `wait_gate_bounds_tests`: n and n + 1 in total and per caller, a counting double shows no call; lifetime at one second before and at the boundary; a lapsed entry frees its place, and `register`, `deliver`, `handoff` and `check` each report the one they find. | Each comparison off by one; count lapsed entries; drop the report from one call. |
| SC-011 | Same target: monotonic clock still while wall jumps; wall back; monotonic back, also when only the reading inside a ledger transaction went back; each ending is in the call's report; no registration below the mark; a panic after a backward reading leaves the ending for the next call. No sleeps. | Use one clock for elapsed time; drop each back test; settle a noted reading only on entry; forget it when a call unwinds. |
| SC-012 | `wait_example_tests` includes the example's `server.rs` and asserts every line of the flow under test clocks and that no item content occurs; `cargo run --example wait_server`. | Remove the revocation step; print an item. |
| SC-013 | `wait_compat_tests`: receipt bytes, entry hashes, verdicts, reasons and counters of a resource gate permit and denial, `GateEngine` and `evaluate_and_record` equal constants taken at the base. CLI `wait_gate_ledger_tests`: `handfest audit` passes on deliveries, refusals and a withheld permit written plainly and through a test witness, and the library verifies the checkpoints of the second file with that witness. `git diff --exit-code` on Cargo and schema files. | Change the blinding, reason or charge of the shared path on the copy. |
| SC-014 | `check-hf208-documents.py` and `--self-test`; the HF-202, HF-203 and HF-205 checks; format, lint and tests for default and all features; branch coverage; no existing test edited, removed, relaxed, ignored, serialized or retried. | The self-test removes each statement and restores each base form. |

Outside failures are recorded with their output and owner and are not retried into success. `hf903_http_tests` belongs to HF-103.
