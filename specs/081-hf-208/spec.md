# HF-208 · Recheck revocation for waits, streams and final handoff

## Scope

A server that keeps a request open, to deliver later events or to hand one action over at the end, discloses or does nothing for a caller whose grant no longer covers it: each delivery and the final handoff need their own recorded and charged decision on current state. [HF-208 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-208.md) · [Public story](../../backlog/stories/HF-208.md) · [Issue 55](https://github.com/feedback-loop-ai/handfest/issues/55) · origin: swarmail [#448](https://github.com/feedback-loop-ai/swarmail/issues/448) and [#464](https://github.com/feedback-loop-ai/swarmail/issues/464)

In scope: a registration for a wait, a stream or a queued handoff, with its bounds; the recheck at each delivery and at the handoff through the [resource gate](../076-hf-203/spec.md); the recheck of idle registrations; cancellation; a configured maximum age of the revocation state; the clock rules; loss of contact with the ledger, the revocation source and the fact source; charges and receipts; the boundary of an irreversible effect; a generic local wait example; and the documents that state all of this.

Non-goals:

* A second judgment. Grants, revocations, expiry, trust policy, facts and quotas are judged by the resource gate.
* A ledger schema change, a new receipt field, frame version or refusal code, a change to any existing evidence byte, a new dependency, an async runtime, a thread of its own or network access. If design finds that one is needed, it stops and reports it with the alternatives and their costs.
* Registrations that survive the process, a queue of events or an outbox, and operation identities (HF-207). The handoff leaves room for an identity and takes none.
* Row filtering of a result set (HF-204), coverage of every disclosure path (HF-209) and the pilots (HF-210).
* Waits, streams or handoffs on unprofiled grants, `GateEngine`, any shipped command, proxy or hook, and several chains for one registration (HF-205).
* Proof that a server implements the contract, that an event reached its reader or that an effect happened.

## Terms

* **Wait gate:** the new library entry point beside the resource gate. It uses one resource gate and holds that gate's open registrations.
* **Registration:** what a server opens for one caller who will be served later. It permits nothing.
* **Watched resource:** the one resource ID a registration names. An ID that ends in `/` covers every ID that begins with it, byte for byte. Any other ID covers itself alone.
* **Delivery:** one gate decision for one event, followed, on a permit, by the server's use that discloses that event. A **stream** is several deliveries on one registration.
* **Handoff:** the one delivery whose use has an effect that cannot be taken back, such as sending a queued message. It ends its registration.
* **Check:** the recheck of all open registrations while they wait. It discloses nothing.
* **Revocation source:** the server's own source of revocations besides those stored in the ledger, or the server's explicit statement that it has none. Each answer is the source's whole set of revocations, already authenticated by the server, never only the news, with the wall time at which it was read.
* **Reading:** the revocations taken at one moment, from the ledger or from the revocation source.
* **Maximum revocation age:** the configured bound, in whole seconds, on the age of a reading.
* **Standing refusal:** a refusal for the caller's tenant, the grants, a proof or its time window, the acting key, a revocation, the trust policy or an exhausted or unusable call counter, whether the gate records it or the judgment at step 6 returns it.
* **Event refusal:** a refusal for the event's resource, its facts, a condition, an amount limit or a resource that could not be opened.

## Assumptions

* The base is `0c6879fb957f544b66edcb10811ffd7184ab5341`: main with HF-203, HF-205, HF-202, HF-110, HF-108 and HF-201.
* The server is the trusted synchronous Rust embedder of [HF-203](../076-hf-203/spec.md#assumptions), and owes the [duties of the resource gate](../../docs/guides/embedding-facts.md#your-duties-to-the-gate). It produces the events, calls the wait gate and wakes its own waiting callers.
* Times in mandates, revocations and receipts are whole UTC seconds. The host has a wall clock and a monotonic clock. The monotonic one may stand still while the host is suspended.
* Issue 55 and the two swarmail issues could not be read. Their requirement is taken from the commission: after a revocation an open wait discloses nothing at the next matching event, and a queued send stays unsent.
* HF-212, HF-206 and HF-207 were read at their operator refs (`1250612`, `551613f`, `1a16e17`) and are not merged. HF-204 and HF-211 are planned in parallel and could not be read.
* Tests use synthetic data, disposable keys and ledgers, deterministic clocks and barriers. No live mailbox, service, signing or publication is used.

## User scenarios

### US1 Receive each event only after its own recorded and charged decision (P1)

Given a grant with `LIMIT 3 calls` over the codes of a mailbox folder, when the holder registers to wait on that folder, then the registration is open, nothing is recorded or charged and no permit exists. When a matching message arrives, then a permit and its charge are committed before the code is disclosed. When a second message arrives, then it takes a second decision and a second charge.

Given an open registration, when an event's message is outside the watched resource, then nothing is judged or disclosed. When the message is inside it but the grant's condition does not hold for it, then a denial is recorded, nothing is charged or disclosed and the registration stays open.

### US2 Disclose nothing after a revocation and end the idle wait (P1)

Given an open registration, when a revocation of a grant in its chain is committed and then a matching event arrives, then nothing is disclosed, the denial names the revocation and the registration has ended.

Given an idle registration, when the grant is revoked or expires and the server runs a check, then the registration is reported as ended with the cause, one denial is recorded and nothing is charged.

Given a revocation committed while the server observes an event, when the delivery commits, then it is refused as revoked.

Given a grant that expires, or a recorded revocation that takes effect, after a delivery has committed its permit and before its use, when step 6 judges again, then nothing is disclosed, the charge stands and the registration has ended.

### US3 Stop while contact is lost and resume with a new decision (P1)

Given an open registration, when the revocation source cannot be read, or its reading is older than the maximum age, then the event is withheld, nothing is charged and the registration stays open. When the source returns and the server offers an event again, then it is judged from the start, and nothing that was withheld is disclosed without that new decision.

Given a ledger that cannot be read, when an event is offered, then it is withheld and no result says that nothing was recorded. Given a grant revoked during the outage, when contact returns, then the next delivery or check refuses it.

### US4 Cancel a wait at once (P2)

Given an open registration, when its caller cancels it, then it has ended when the cancellation returns, also while another delivery or an outage holds the ledger. A later event discloses nothing. Given another caller, when they cancel that registration, then they learn nothing and it stays open.

### US5 Keep a queued send unsent after revocation (P1)

Given a queued send that is registered for handoff, when the grant is revoked and the server then hands off, then the provider is not called, the denial is recorded and the registration has ended.

Given a permitted handoff, when the use has run, then a second handoff of the same registration does nothing. Given a host that stops after the commit, when the ledger is read, then it shows a permit and its charge and says nothing about whether anything was sent.

### US6 Stay bounded and trust no clock that goes back or stands still (P2)

Given a wait gate that allows two registrations for each caller, when a third is asked for, then it is refused without touching the ledger. Given a registration older than its lifetime, when an event arrives, then nothing is disclosed.

Given a monotonic clock that stood still while the wall clock moved past a bound, when an event arrives, then the bound applies. Given a clock that reads earlier than before, when an event arrives, then nothing is disclosed and every open registration ends.

### US7 Follow a runnable example and keep single calls as they were (P2)

Given the generic wait example, when it runs offline, then it shows a delivery, a revocation, a withheld event and an ended wait, and prints no confidential value.

Given the same inputs as at the base, when a single gate call, `GateEngine`, a shipped command or an existing ledger method decides, then its verdict, reason, receipt bytes, entry hash and counters are unchanged.

## The order of a delivery

The handoff follows the same order. The first step that fails ends the delivery, and the use does not run.

| Step | Condition that stops it | Recorded | Charged | Registration |
| --- | --- | --- | --- | --- |
| 1 | The registration is unknown or has ended | Nothing | Nothing | Unchanged |
| 2 | Its lifetime has passed, or a clock went back | Nothing | Nothing | Ends |
| 3 | The event's resource is outside the watched resource | Nothing | Nothing | Stays |
| 4 | The revocation source cannot be read, or its answer is too old or states a time later than the wall clock, both judged on clocks read after it answered | Nothing | Nothing | Stays |
| 5 | The resource gate refuses, at any of its [rows](../076-hf-203/spec.md#the-order-of-checks) | The denial | Nothing | Ends on a standing refusal, stays on an event refusal |
| 5 | The ledger returns an error | Unknown | Unknown | Stays |
| 6 | After the committed permit: cancellation, lifetime, a clock that went back, a reading that has grown too old, a fact source that failed, or the gate's judgment, asked again at the present time, that no longer permits | The permit, already committed | As the receipt says, with no refund | Ends on cancellation, lifetime, clock and a standing refusal of the judgment. Stays otherwise |
| 7 | None. The use runs, once | | | Stays |

The clocks that step 4 reads after the answer are also subject to step 2. Where several causes hold at step 6, one that ends the registration does so, whichever cause is reported.

A handoff differs in one respect: it ends its registration as soon as the resource gate has been asked at step 5, whatever follows.

## Latency of a revocation

**What is promised.**

* A revocation that is in effect at the decision time and was recorded in the ledger before the delivery's committing transaction took the ledger's lock refuses that delivery, at any configured age.
* No use starts on a reading whose age, measured as below at step 6, is over the maximum revocation age.
* No use starts when, at step 6, a grant or proof window of the chain has passed, a revocation that the committing transaction read has taken effect or an observation is no longer current.
* If the server checks at least once in each maximum revocation age, and the check can read the ledger, an idle registration ends at the first such check after a revocation is recorded and effective, so within that age and the duration of one check. The same holds for a revocation that the revocation source reports, where the check can also read the source.

**What cannot be promised.**

* A revocation recorded after the delivery's committing transaction released the ledger's lock does not stop that delivery. The window runs from there to the end of the use. The use starts within the maximum age; how long it runs is the server's.
* A revocation that the revocation source has not reported, or reported with a wrong reading time, is not seen. One that was signed and never recorded or reported is not seen. One with a later effective time applies from that time.
* A revocation that the revocation source learns of after it answered for a delivery does not stop that delivery. The use still starts within the maximum age of that answer.
* A pause of the host between step 6 and the first instruction of the use is not seen.
* A wait gate that is busy with a delivery cannot check. A server that does not bound each observation and use can be late with every other registration of that wait gate.
* What was disclosed or done cannot be called back.
* A server that does not check leaves idle callers waiting. It still discloses nothing without a decision.
* The wall clock counts whole seconds, so across a suspend an age can be understated by less than one second.
* Two wrong clocks that agree with each other are not detected.

**How age is measured.** The age of the stored revocations counts from the clock reading that the committing transaction takes after it has authenticated them, while no other writer can record. The age of a reading of the revocation source counts on the wall clock from the time at which the server says it read it, and on the monotonic clock from the moment the wait gate asked for it. It is first taken at step 4, from clocks read after the source answered, so a source that states the time at which it answered is not later than the wall clock, however long the answer took, and an answer that took longer than the maximum age is too old. It is taken again at step 6, the last moment before the use, from both the monotonic and the wall clock, and the greater counts.

The maximum revocation age is stated in whole seconds. Its default is one second, and no smaller value is accepted. Where the delivery takes longer than the age, it is withheld after its permit was charged.

## Failure cases

* **Registration refused and recorded:** any refusal of rows 1 to 8 of the gate's order for the watched resource. Nothing is charged and nothing is opened.
* **Registration refused and not recorded:** a bound on number is reached, a clock went back, the revocation source cannot be read or its answer is too old or states a later time than the wall clock. A ledger error gives no registration and claims nothing about what was recorded.
* **Unverified envelopes:** they never become a registration. The server records them as for any gate call.
* **A check that cannot read** the ledger or the revocation source reports the error. No registration ends for that reason, and nothing can be disclosed while deliveries meet the same failure. Without the ledger it judges no registration. Without the source, also where its answer is too old or states a later time than the wall clock, it still judges every registration on what the ledger holds and ends what is refused. Lifetime and a clock that went back end registrations in either case.
* **A check that cannot record** the refusal of a registration still ends it and reports the ledger error.
* **A panic** in the server's view or source before the commit records and charges nothing. After a committed permit, the receipt and charge stay. A panic in a handoff does not leave its registration open.
* **Host death.** Before the commit nothing is recorded and nothing was done. During it, the record may or may not exist and nothing was done. After it and before the use, the ledger shows a permit and charge and nothing was done. During the use, whether the effect happened is unknown. The ledger does not tell the last two apart, and Handfest repeats none of them.

## Functional requirements

- **FR-001** (US1) A registration must bind the caller's actor key and tenant, the verified chain exactly as presented, the wait gate with its trust policy, definition, ledger and clocks, one action, one resource kind and one watched resource. None of these can change afterwards. It must permit nothing: no permit, view or use may come from registering.
- **FR-002** (US1) Before a registration opens, the watched resource must pass rows 1 to 8 of the gate's order in the ledger, as a gate call would for an operation on that ID. A refusal is recorded as the gate records it. A clear result writes and charges nothing.
- **FR-003** (US1) A delivery must name the resource of its one event, which the watched resource covers, and run the whole resource gate call for the registration's caller, chain, action and kind on that resource: screen, a new view of that event, a fresh observation, one committing transaction, then the use with the view and the permit. Nothing may be disclosed without a committed permit of that delivery. One delivery discloses one event.
- **FR-004** (US1) A permitted delivery or handoff must charge exactly what a single gate call charges, the call and every sum. Registration, check, cancellation and every refusal or withholding before the commit charge nothing. A permit that is withheld or whose use fails keeps its charge. Records must be ordinary version 2 receipts.
- **FR-005** (US1) One registration must have at most one delivery or handoff in progress. No observed value, blinding value or value or error of a use may appear in any result, error, display or debug form that this story adds, or in a receipt or reason beyond what the gate already records.
- **FR-006** (US2) Every delivery and handoff must judge again, from the start, the grants and their time windows, the actor, stored revocations authenticated in its committing transaction, a reading of the revocation source taken for this delivery, the trust policy, the vocabulary, the signed terms, freshly observed facts and the quotas. Nothing judged at registration or at an earlier delivery may be reused as a result. The judgment must be the resource gate's. At step 6 that judgment must be asked once more, on exactly what the committing transaction read and at the present wall time. It reads no ledger and records nothing, and unless it permits the delivery is withheld. A standing refusal there ends the registration, as FR-009 states.
- **FR-007** (US2) The wait gate must take a maximum revocation age in whole seconds, default one and never less, and must withhold at step 6 of [the order](#the-order-of-a-delivery) when a reading is older, measured as [stated](#latency-of-a-revocation). A reading of the revocation source that states a later time than the wall clock counts as unreadable. The stated time and the age of a source's answer must be judged on clocks read after it answered, at registration, delivery, handoff and check alike.
- **FR-008** (US2) A check must recheck all open registrations from one reading of the stored revocations that does not take the ledger's exclusive lock, and one reading of the revocation source, with the gate's judgment at the current time. It must end each registration that no longer passes rows 1 to 8, record that refusal once in the ledger, disclose and charge nothing, report which registrations ended and why, and state when the next check is due, which is no later than the maximum revocation age. It must also end each registration whose lifetime has passed, and all of them when a clock went back, with no record. A revocation source that cannot be read must not stop the recheck: the check judges each registration on every revocation that it can read, ends and records what is refused, and reports the failure. Where the stored revocations cannot be read, it judges none.
- **FR-009** (US2) A standing refusal, recorded by the gate or returned by the judgment at step 6, must end its registration for good. At step 6 it does so also when the delivery is withheld for another cause that alone would leave the registration open, and the ending adds no record. An event refusal of either kind, and a judgment that gives no answer, must leave a wait or stream open. An ended registration can never deliver again, and its ID is never used again by that wait gate. A registration, delivery, handoff or check that ends a registration, its own or another, must tell the server which and why.
- **FR-010** (US3) When the ledger, the revocation source or the fact source cannot be read, delivery must stop: a ledger error, an unavailable or too old reading, a resource that cannot be opened and a fact source that fails each prevent the use, the last one also where no grant needs a fact. These failures alone do not end a wait or stream, which ends at its lifetime if nothing else ends it.
- **FR-011** (US3) Resumption must be a new delivery that rechecks from the start. The wait gate must store no event, content or earlier permit, and must deliver nothing on its own.
- **FR-012** (US4) The caller who registered and the server itself can cancel. A cancellation by anyone else must change nothing and answer as for an unknown registration. A cancellation must not read or write the ledger and must not wait for a delivery in progress. It ends the registration at once, withholds any delivery that has not passed step 6 and tells the server whether a use may already be running. It is not recorded in the ledger.
- **FR-013** (US5) A handoff must be attempted at most once for each registration: once the resource gate has been asked, the registration ends, whatever the outcome. The effect must be possible only inside the use of its own committed permit, after step 6.
- **FR-014** (US5) The result of a delivery or handoff must tell apart, as types: not attempted, refused and recorded, ledger outcome unknown, permitted and withheld with its receipt, and use run with its own success or error. No result or document may claim that a permit shows delivery, sending or completion.
- **FR-015** (US6) The server must state, with no default, the highest number of open registrations in total and for each caller, and the longest lifetime of a registration; zero is refused. A registration over a number is refused without reading or writing the ledger. Lifetime counts from registration, and reaching it ends the registration. An ended registration, also one whose lifetime has just passed, counts against neither number.
- **FR-016** (US6) Time must come from clocks that the server supplies, a wall clock and a monotonic clock, so that tests control both. Every age and lifetime uses the greater of the two elapsed times. An elapsed time that cannot be computed exceeds every bound. A reading of either clock below an earlier one must end every open registration and withhold the delivery that read it. While a clock reads below the highest reading seen, no registration may open and no use may start.
- **FR-017** (US7) A generic local wait example, tied to no service, must show registration, deliveries, a revocation before a matching event, a check that ends an idle wait and a handoff that stays unsent, with synthetic data, offline, with no async runtime and without printing a confidential value.
- **FR-018** (US7) Existing single gate calls, `GateEngine`, `decide_profiled`, ledger entry points and shipped commands must keep their verdicts, reasons, receipt bytes, entry hashes, counters and tests. The ledger layout, the receipt format and the dependency files stay unchanged, and a ledger written by deliveries passes the existing audit.
- **FR-019** (US7) The embedding guide must state the order, the outcomes, the standing and event refusals, the latency promises and their limits, the clock and contact rules, the irreversible boundary and the server's duties: check at least once in each maximum revocation age; bound every observation and use so that checks can run; cancel a registration when the caller's session or authentication ends; wake callers whose registrations ended; offer only events of the watched resource, one for each delivery; show a caller no difference between a withheld event and none; disclose no withheld event without a new delivery; state honest reading times of the revocation source; supply honest clocks; and keep the effect of a handoff inside its use. The architecture page, security model, status page and every other sentence or source comment that this story makes false must be found by a search of all guides, references, architecture pages and source comments, corrected, listed in one table of the plan and held by a reproducible check. No tracked file may describe how an open prompt defect works.

## Success criteria

Every criterion is shown by a deterministic test or reproducible check that fails when its guard is removed on a disposable copy. Concurrent cases are ordered by barriers or observed state.

- **SC-001** (US1) A permitted control registers and receives two events. Registration leaves no receipt and no charge. At each use a second read-only handle already finds that delivery's receipt, and the counters at every hop equal the sum of the receipts' charges, with a sum limit among them.
- **SC-002** (US1) Each refusal of rows 1 to 8 at registration records its exact code and no charge and opens no view. An event outside the watched resource, a narrowed grant that does not cover the watched resource and an event whose resource the grant does not allow disclose nothing with the stated record. A second delivery of a busy registration cannot run, and canaries in facts, blinding, use values and errors appear in no output.
- **SC-003** (US2) With the deterministic clock, expiry and a revocation committed before a matching event, during its observation and before a check each disclose nothing, give the exact code and end the registration. A revocation committed from inside the use, ordered by a barrier, does not stop that use and stops the next event, which shows the stated window.
- **SC-004** (US2) A clock advanced during the commit beyond the maximum age withholds a committed and charged permit; one advanced to exactly the age discloses. The same holds for a reading of the revocation source, also where only the monotonic clock moved since it was asked for. With a larger maximum age, a clock advanced during the commit past a grant's expiry, a later effective revocation or an observation's limit withholds a committed permit. A reading that states a later time than the clock is unavailable. At registration, delivery and handoff, a source that states the time at which it answered, after the wall clock passed into the next second while it answered, is accepted, and an answer during which only the monotonic clock passed the maximum age is too old. A check accepts and refuses such answers in the same way. A judgment at step 6 that gives no answer withholds and leaves the registration open. Where step 6 withholds for a passed expiry or an effective revocation, the registration has ended, also where the reading has grown too old in the same delivery, no further record exists and a later event is not attempted. Where it withholds for an observation's limit or an old reading alone, the registration stays open and a newly offered event gets a new decision. Zero is refused and the default is one second. An elapsed time that overflows, such as that of a stated time at one end of the number range beside a wall clock far from it, is never taken as young. Equal readings have age zero, wherever they lie.
- **SC-005** (US2) A check over several registrations reads stored revocations once without the exclusive lock, shown by a check that ends nothing while another handle holds a write lock that an exclusive transaction could not pass, records one denial for each ended registration and none on a repeat, and reports a next due time within the maximum age. A check whose source is unavailable reports that, still ends a registration that a stored revocation refuses and leaves a permitted one open. A revocation that only the source reports ends an idle registration with one recorded denial and no charge, and refuses a new one.
- **SC-006** (US3) An unreadable ledger, an unavailable and a too old revocation source, a view that cannot open and a failing fact source, with and without needed fields, each prevent the use and leave a wait open. After recovery only a newly offered event is delivered, with its own receipt. A revocation recorded during an outage refuses it.
- **SC-007** (US4) A cancellation during the observation of a delivery withholds it; one during the use reports a running use; another caller's cancellation changes nothing and reads as unknown; a cancellation returns while another handle holds the ledger's exclusive lock.
- **SC-008** (US5) A revoked queued send leaves a fake provider untouched. A permitted one calls it once, and a second handoff, after success, use error, panic, withholding, refusal or ledger error, calls it not at all. A failure injected at the commit runs no use and claims no absence of a record.
- **SC-009** (US5) Each result of FR-014 is produced and asserted as a type, and a permit left by a host that stopped before its use is, to the ledger, the same as one whose use ran.
- **SC-010** (US6) Both numbers of registrations and the lifetime are shown at their exact boundaries, with no ledger read or write for a refused number, and a registration whose lifetime has passed frees its place and is reported as ended by the call that found it.
- **SC-011** (US6) A monotonic clock that stands still while the wall clock jumps, a wall clock that goes back and a monotonic clock that goes back each withhold, and the last two end every open registration, which the call reports. No test sleeps.
- **SC-012** (US7) The example runs offline and its output is checked. A test drives the same flow.
- **SC-013** (US7) Verdicts, receipt bytes, entry hashes and counters of single calls through the resource gate, `GateEngine` and the existing ledger methods equal values frozen at the base. Cargo and schema files are unchanged, and `handfest audit` passes on a ledger with deliveries, refusals and a withheld permit, plain and witnessed.
- **SC-014** (US7) A document check fails when a required statement is removed or a corrected sentence is restored on a disposable copy. Format, lint and tests pass for default and all features; line and branch coverage counts only code this story adds or changes, with a written reason for anything unreached. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried.

## Integration rechecks

Each row is repeated on the tree that holds both changes, whichever merges first. No code of another story is copied. Design names the files of each row.

| Story | Recheck |
| --- | --- |
| HF-206 | A limit over a period can free up again: decide whether an exhausted window still ends a registration. A delivery must read window usage inside its committing transaction, and the judgment at step 6 must get that same usage. |
| HF-207 | A handoff can take an operation identity. A replayed record must give no authority to hand off, and the identified call must keep step 6 and the single attempt. A ledger after its upgrade accepts unidentified deliveries. |
| HF-212 | Capture must cover the denials of registration and check and the permits of deliveries and handoffs, in the transaction that records them. Replay must not report a withheld permit as delivered. |
| HF-204 | A delivery of a set must filter its rows under that delivery's own decision, and a stream must not reuse a filter from an earlier one. |
| HF-211 | A broker that keeps a call open must use a delivery or handoff for what it discloses or does later, or state that it does not wait. |
| HF-103 | It owns the load-sensitive target `hf903_http_tests`, which this story does not change. Recheck this story's concurrent tests under its changes. |

## Stale documents

These are refreshed once before the release rehearsal and are not edited by this story.

* [Product brief](../../docs/product-brief.md): the HF-208 row (line 141), the open question on the embedded contract (252), the `handfest-pep` row (275) and the "Embedded resource authorization" gap row (288).
* [P-256 review packet](../../docs/reference/p256-review-packet.md): the digest rows and expected results of any listed file that this story edits. Design names them. `scripts/check-review-packet.py` already fails at the base.

## Clarifications

Answers to the commission's design questions. Where more than one answer is defensible, the safer one is taken and the other recorded. These are planning choices and not operator approvals.

**What may stay open?** (question 1) A registration in the memory of one wait gate, bound as FR-001 states. It holds no permit, no view, no lock and no content, so it permits nothing by itself. It is bounded in number, in total and for each caller, and in age. The server states these three bounds because no value suits every server, and an absent one would leave the number open. It ends with its process or its wait gate; a server that changes its trust policy or definition builds a new wait gate, discards the old one, and callers register again. Handfest sees the actor's key and tenant and not the caller's session, so ending a registration with the session is the server's duty. Alternative: registrations stored in the ledger, which survive a restart and can be audited. It needs a new record and so a ledger schema change, and a stored wait gains nothing in safety, because no delivery rests on it.

**What does a registration name as its resource?** A watched resource, with each event judged on its own resource ID (FR-002, FR-003). A wait for a new message cannot know its ID in advance, and judging the message itself gives each event the same `ON`, policy, facts and conditions as a direct read of it: a wait discloses nothing that a direct read at that moment would refuse. The watched resource is also judged when it is registered, so a caller can watch only an ID that their grants and the policy accept, and an event outside it is never judged for that registration. A grant or policy pattern that covers events and not the watched ID, such as one that ends in `msg-*` under a watched folder, refuses that registration. That is the safe side; such a caller can watch exact IDs. Alternatives: one exact resource for the registration and all its events, which is narrower to state but judges a container instead of what is disclosed, and is still available by naming an ID without a final `/`; a pattern in the form of `ON`, which adds matching rules beside the gate's; or no resource binding, which lets a routing fault hand an event to the wrong wait.

**Which checks run again, and where?** (question 2) All of them, by the resource gate, at every delivery and handoff (FR-006). Stored revocations, usage and the clock are read in the transaction that records the permit and its charges. The revocation source and the facts are read for this delivery before it. Nothing is disclosed until the commit is known to have succeeded and step 6 has passed. Step 6 asks the gate's judgment once more in memory, because a window can pass or an observation can age while the commit runs, and a configured maximum age can be long. A single gate call does not do this. Alternative: trust the decision time as a single call does, which can disclose after a grant has expired, for up to the maximum age. Envelope signatures are verified once, before registration: a signature does not change, and its time window is judged again each time. Alternative: a cheaper revocation-only recheck for later events, which is a second judgment and misses expiry, facts and limits.

**What latency is promised?** (question 3) See [Latency of a revocation](#latency-of-a-revocation). One second is the default and the smallest value: receipts, grants and revocations count whole seconds, and only the wall clock sees a suspend, so a smaller bound could not be held across one. Both clocks are needed for a reading of the revocation source too: the server states only a wall time, so the monotonic age starts when the wait gate asks, and a cached answer is covered by the stated time alone. A stated time in the future would keep a reading young for ever, so it counts as unreadable. Alternatives: a finer default from the monotonic clock alone, which fails across a suspend and withholds already charged permits on a loaded host; or zero, which no delivery could meet.

**Why no second transaction after the commit?** The exclusive lock orders every writer, so of the stored revocations only one recorded after the permit's transaction can be missed. Step 6 therefore reads nothing again from the ledger. A further recheck before the use would move the start of that window by the time between releasing the lock and starting the use, cost another exclusive transaction for each event and leave the window open. Holding the lock through the use would close it, but would run the server's effect under the ledger lock and stop every writer, the revoker included.

**Which clock?** (question 4) Both. The wall clock decides grant windows and receipt times as today. The monotonic clock is not moved by clock settings, and the wall clock keeps counting through a suspend, so the greater elapsed time counts (FR-016). A clock that goes back ends every registration, because an expired grant could otherwise read as valid. Alternative: withhold until the clock has caught up, which keeps waits across a small correction and relies on the later readings being right. A forward jump only ends things early. A clock that was already wrong when the wait gate was built is not detected.

**When does a registration end, and when may it resume?** (question 5) It ends for good on a standing refusal, its lifetime, a cancellation, a clock that goes back, the end of its wait gate and, for a handoff, the attempt. It stays open after an event refusal or a loss of contact, and the next delivery starts from the beginning (FR-009 to FR-011). A standing refusal of the judgment at step 6 ends it as a recorded one does. The ledger then holds the permit and no denial for that ending, as for a lifetime or a cancellation. Alternative: keep it open until the next delivery or check records the denial, which gives audit that record and leaves a registration that can no longer be served open and unreported until then. A trust refusal ends it also where only one event's resource met a stricter rule; registering again is cheap and ending is the safe side. Alternatives: end on every refusal or outage, which makes every short outage a lost wait; or keep it open after any refusal, which records a denial for each later event of a revoked caller.

**On which clock reading is the revocation source's answer judged?** (questions 3 and 4) One taken after it answered, at registration, delivery, handoff and check alike (FR-007). On a reading taken before the call, an honest source that states the time of its answer would name a later time whenever the wall clock passed into the next second, and a slow answer would pass as young. Alternative: allow a stated time somewhat later than the wall clock, which lets a source keep a reading young for that much longer.

**How does the server learn that a registration ended?** (questions 5 and 6) From the call that ended it (FR-008, FR-009), or from the answer to its cancellation. The library calls nobody, and the server cannot wake a caller that it does not know about. Alternative: the server finds out when a later delivery answers that the registration is unknown, which leaves an idle caller waiting.

**What does a check do when the revocation source cannot be read?** (questions 5 and 6) It judges on what it can read and ends what that refuses (FR-008). Fewer revocations can only end fewer registrations, a check permits nothing, and a revocation that the ledger already holds need not wait for another source to return. This is the safer side. Alternative: judge nothing until both can be read, which is one rule for the whole check and leaves a revoked caller waiting through the outage. Without the ledger nothing is judged, because no ending could be recorded and the stored revocations are unknown.

**Does a failed fact source stop a delivery that needs no fact?** Yes (FR-010). The resource gate alone would permit, because no fact enters the decision. The commission requires delivery to stop, so the wait gate withholds; the permit and its charge stand. Alternative: the gate's own rule, which charges the same and discloses.

**Who cancels, and how fast does a wait end?** (question 6) The caller and the server (FR-012). A cancellation acts in memory and at once. A revocation ends an idle wait at the next check. The library starts no thread and calls nobody: the server runs the check and wakes its waiters, and the check says when it is due. One check reads the ledger once, without the exclusive lock, whatever the number of registrations, and writes only to record an ending (FR-008). Its reading is not compared with a witness. It can only end a registration or fail to, and permits nothing; the record of an ending and every delivery go through the witness as any write does. A check reads no usage, so an exhausted call counter ends a registration at the next delivery that it refuses, not at a check. Alternatives: a blocking wait with a timer inside the library; a check that screens each registration in the ledger, which takes the exclusive lock once for each waiter on every round; or ending idle waits only when an event arrives, which leaves a revoked caller waiting.

**What is charged and recorded?** (question 7) Registration charges nothing and records only a refusal. Each permitted delivery and handoff is one ordinary decision with its receipt and charges. A recheck that the gate refuses in the ledger records one denial and charges nothing. A judgment that withholds at step 6 adds no record, also where it ends the registration. So a grant of one call gives a stream one event. Cancellation, lifetime, a bound on number, an unreadable source and a withholding after commit add no record, because none is a decision. No event is disclosed without a committed receipt. Audit therefore cannot tell a delivery from a single call, a withheld permit from a disclosed one, or show registrations. Alternatives: charge a stream once at registration, which needs permits without charge and breaks the reconciliation that audit performs; or a new record or receipt field for registrations, cancellations and outcomes, which changes the ledger layout or evidence bytes and needs the operator's decision.

**Where is the irreversible effect?** (question 8) The last revocation that stops a handoff is one recorded before its committing transaction takes the lock. Cancellation, age and clocks can still stop it until step 6. Once the use has started, nothing in Handfest stops it. A permit says that the handoff was allowed at its decision time, never that anything was sent, and after a host death during the use nobody can say from the ledger whether it was. A queued send stays unsent in every case that does not reach the use. Its registration does not survive a restart, and nothing here prevents a host from queueing the same message again; that needs HF-207's identities and an outbox.

**May a refused or failed handoff be tried again?** Not on the same registration. The server registers again and gets a new decision and, on a permit, a new charge. Alternative: keep the registration after an event refusal or a ledger error, which is convenient and makes "at most once" depend on knowing that no use ran.

**Which races remain?** (question 9) A revocation recorded in the ledger during observation is seen by the commit. One recorded after the permit's transaction is not seen by that delivery, and neither is one that the revocation source learns of after it answered for that delivery, as stated above. A cancellation that arrives after step 6 does not stop the use. Two deliveries of one registration cannot overlap. Each is shown with barriers (SC-003, SC-007).

**Do single calls change?** (question 10) No. The wait gate is added beside them, with no new rule, byte or schema (FR-018, SC-013).

**Why does this need no ledger change?** Every disclosure rests on an ordinary gate permit, and every registration, cancellation and bound lives in the server's process. The only things that a ledger change would add are audit facts about registrations and outcomes, listed above as not shown.

**What was checked, and from which sources?** The ten questions, the boundaries and the safer-choice rule come from the commission; no operator ruling on this story exists. The repository facts were read at the base:

* The gate's rows, the judgment and its recording of refusals: `crates/handfest-core/src/gate/resource.rs`, `crates/handfest-pep/src/resource.rs` and the [HF-203 contracts](../076-hf-203/contracts/README.md). `ResourceGate::enforce` takes the gate exclusively, so a delivery and a check of one wait gate take turns.
* The committing transaction authenticates the stored revocations and then reads the clock: `crates/handfest-ledger/src/write_resource.rs`.
* Stored revocations can be read and authenticated in a read transaction: `SqliteLedger::load_revocations` in `crates/handfest-ledger/src/sqlite_read.rs`. The `ResourceLedger` seam has no such method, so design adds one beside it.
* The clock seam counts whole seconds and has no monotonic reading: `crates/handfest-pep/src/clock.rs`.
* The server's duties and the view that holds a resource still: the [embedding guide](../../docs/guides/embedding-facts.md#9-enforce-on-your-own-resource).

The requirements were read again after the analysis returned them, which added the ending on a standing refusal at step 6 and the clock reading taken after a source's answer. The same sources were used. The three questions above on the source's answer, the report of an ending and a check during a source outage were answered then. No question stays open, and none of these answers needs a ledger schema change, a new receipt field or a change of evidence bytes.
