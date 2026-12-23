# HF-207 · Idempotent authorization and durable operation receipts

## Scope

A host that sends one authorization request again, after a timeout, a restart or a crash, gets back the operation that was already committed, with exactly one charge, and cannot take that old result for permission to act now. [HF-207 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-207.md) · swarmail [#460](https://github.com/feedback-loop-ai/swarmail/issues/460) and [#462](https://github.com/feedback-loop-ai/swarmail/issues/462)

Today no request carries an identity. Every repeat is a new decision: it records another receipt and, while quota remains, charges and permits again. A repeat that is refused because the quota is used up says nothing about the first attempt.

**The operator decided the storage after the first design.** No column of the version 2 ledger can hold an identity, and a file beside the ledger can be separated from the charges. The safe design changes the ledger layout and adds no receipt field. The operator ruled on 23 December 2026: an opt-in upgrade after 0.1. Design follows that ruling and may return `drafted`. See [Storage decision](#storage-decision).

In scope: the operation identity and the request commitment; one exclusive transaction for the lookup, the choice of chain, the receipt, the identity record and the charges; replay of a committed result; refusal of a different request under one identity; a check for fresh authority; retention; audit; the upgrade of a ledger; a library entry point; and a local outbox fixture.

Non-goals:

* Calling a provider, an outbox as a product, or any claim of exactly-once delivery.
* The embedded server contract (HF-203), time windows (HF-206), rechecks during waits and streams (HF-208), the pilots (HF-210) and offline replay (HF-212).
* An identity for `handfest check`, the proxies, the hooks, `handfest request`, `verify`, the approver, or decisions on profiled grants.
* Refunds, cancellation, expiry of identities, and identities shared between ledger files.
* A new receipt field, frame version, refusal code or dependency, and any change to the version 1 or version 2 evidence framing.

Terms used below:

* **Operation:** one action that a host intends to take for one actor. The host names it with an **operation identity**.
* **Identified call:** an authorization that takes an identity.
* **Commitment:** a keyed digest of the request, kept with the identity.
* **Record:** what an identified call committed: the receipt, the reason of a denial, the identity and the commitment.
* **Fresh authority:** the statement that an operation may be handed to its provider now. An old receipt is not one.

## Assumptions

* The host, never the requesting actor or a model, supplies the identity, actor key, facts, payload digest, commitment key, candidate chains, revocations, trust policy and clock. A host may take the identity from a client, inside the scope of that client's authenticated actor.
* The host's clock is called while the ledger is locked. It returns promptly and never waits for the ledger.
* One ledger file is the scope of quotas today and of identities here.
* The host keeps the identity and the inputs of the commitment durably before its first call.
* The planning base is `7853add27e31511707a8bcc7044b64c310ae45e0`, with HF-108, HF-110, HF-201, HF-202, HF-205 and HF-903. HF-203 was last read at `refs/operator/hf-203` (`12d1066`) and HF-212 at `refs/operator/hf-212` (`ee1a8c8`). Neither is merged. HF-911 and HF-206 could not be read.
* No release tag for version 0.1 exists at the base. The operator is about to release it.
* Tests use synthetic values, disposable keys and ledgers, and fixed clocks.

## User scenarios

### US1 A retry returns the same operation with one charge (P1)

Given a grant with a limit of one call and an upgraded ledger, when a host sends an identified request, loses the answer and sends it again from a new process, then it gets the recorded receipt byte for byte, marked as replayed. The ledger holds one entry and each hop's counter is 1.

Given two programs, when they send the same identified request at the same moment, then one gets the decision and the other the replay, and there is one charge.

Given a denial recorded by the trust policy, when the operator then admits the request and the host sends the same identity again, then it gets the recorded denial. The same request under a new identity is a new operation and is permitted.

### US2 A different request cannot take over an identity (P1)

Given a committed send with payload digest A, when the same actor sends that identity with payload digest B, or with another resource, fact, tenant or candidate set, then it is refused as a conflict. Nothing is recorded or charged, and the refusal says nothing about the recorded operation.

Given two actors, when both use the identity `op-1`, then each has its own operation, and neither can learn whether the other has one.

### US3 An old receipt is not permission to act (P1)

Given a permitted operation that the host has not handed off, when the grant is revoked and the host sends the request again, then it gets the old permit, marked as replayed, which carries no authority. When it asks for fresh authority, the answer is a refusal that names the revocation.

Given the same operation without a revocation and with the quota now used up, when the host asks for fresh authority, then it gets it, and nothing is recorded or charged.

Given an identified call that has to wait for the ledger, when the grant expires or a revocation takes effect before the call judges, then it records a denial and gives no authority, although the grant was good when the call was made.

Given an outbox that shows a claimed handoff with no result, when the host restarts, then the fixture does not call the provider again and reports the outcome as unknown.

### US4 An auditor sees one charge for one identity (P2)

Given an upgraded ledger with identified operations, when it is audited, then the audit passes and counts them. Given a copy in which one identity record was removed or altered, when it is audited, then the audit fails and names that entry.

Given a ledger that was not upgraded, when a host makes an identified call, then it is refused with the name of the upgrade. Given the upgrade, when it has run, then every earlier record, hash and counter is unchanged.

### US5 Nothing changes for a call without an identity (P2)

Given the same inputs as at the planning base, when `handfest check`, a proxy or an existing library call decides, then verdict, reason, output, receipt bytes, entry hash and counters are unchanged, on an upgraded ledger and on one that was not upgraded.

## Identity and commitment

**Identity.** 1 to 128 bytes of ASCII letters, digits, `.`, `_`, `:` and `-`, compared byte for byte. The host chooses it, one for each intended provider action. Its scope is one ledger file and one actor key, that of the actor the host authenticated. The ledger keeps a digest of the identity and not its text.

**Commitment.** One versioned, domain-separated, length-prefixed encoding in `handfest-core`, keyed with a 32-byte secret that the host holds.

| Bound | Not bound |
| --- | --- |
| Encoding version | Decision time |
| Actor key | Usage and counters |
| Tenant of the trust policy, or that there is none | Trust policy rules, and whether a policy is used at all without a tenant |
| Action, resource kind and resource ID, byte for byte | Stored and extra revocations |
| Every fact the host supplied: name, type and canonical value | Envelope signatures and validity windows |
| The payload: a 32-byte digest, or the explicit statement that there is none | File names and input order |
| Every candidate chain as its mandate IDs, root first, the chains in selection order. One chain is a set of one | Previous receipt hash |

## Failure cases

**Nothing is recorded, charged or bound to an identity** when:

| Condition | Note |
| --- | --- |
| The identity does not have the form above | |
| The ledger was not upgraded | The call never falls back to a call without an identity |
| The identity is recorded with another commitment | Operation conflict |
| Any refusal of the whole request by [HF-205](../078-hf-205/spec.md#failure-cases) | Bounds, duplicate or unsound chains, a pinned profile, a bad signature |
| A stored revocation does not authenticate, the ledger fails its checks or is busy past its wait, or a witnessed ledger needs repair | A replay and a check for fresh authority are refused too |
| The receipt, identity record or charge cannot be written | All three or none |

**Recorded as today and bound to no identity:** a request that names another actor than the host authenticated. It is denied before the identity is looked up.

**Recorded and bound:** a permit, a denial by the gate, a denial by the trust policy and a no match of several chains.

**Time passes before the judgment.** A call can wait for the lock and then verifies the whole ledger, which takes longer as the history grows. A grant that has expired by the time of judgment, or a revocation that has taken effect by then, gives the recorded and final denial. It never gives a permit at the time the call was made (FR-021).

**Time passes after the judgment.** The commit and, on a witnessed ledger, the publication of the checkpoint follow the judgment, as for every decision today. A permit and a fresh check say what held at the judged time, not at the time the caller receives them.

A commit that fails, or whose outcome is unknown, is an error and never a permit. The record may exist. The next identical call replays it or decides.

**The check for fresh authority refuses** an identity with no record, a conflict, a recorded denial, and any refusal of the recorded chain by the gate or the trust policy at the time of the check. It refuses a request that names another actor, without looking up an identity and without recording a denial. It refuses whatever refuses a replay: a stored revocation that does not authenticate, a ledger that fails its checks and, on a witnessed ledger, every condition on which a witnessed write is refused.

## Functional requirements

- **FR-001** (US1) An identified call must take an identity of the form and bounds in [Identity and commitment](#identity-and-commitment) and refuse any other with a typed error before it records anything. Handfest must never make up, change or default an identity.
- **FR-002** (US2) The scope of an identity must be one ledger and the authenticated actor key. A request that names another actor must be denied without looking up or binding any identity. On a ledger that passes its checks, no result of one actor's call may depend on another actor's identities.
- **FR-003** (US2) The commitment must bind exactly the items in the table above, in one canonical versioned encoding with one home, pinned by frozen vectors. Two requests that differ in a bound item must not share an encoding. A call must state the payload as a digest or as none.
- **FR-004** (US2) The commitment must be keyed with a 32-byte secret that the host supplies with every attempt. The ledger must not store the key, and no result, error or debug form may show it. A reader of the ledger without the key must not be able to confirm a guess at a bound value from the commitment.
- **FR-005** (US2) A recorded identity with another commitment must give a typed conflict. It must record and charge nothing, judge no chain and disclose nothing of the record.
- **FR-006** (US1) The lookup of the identity, the choice of the chain, the receipt, the identity record and every charge must belong to one exclusive write transaction. The lookup comes after the authentication of stored revocations and before anything is judged. All of it persists or none of it, whatever step fails or wherever the process stops. No configuration, copy or restore of a part of the ledger may keep a charge and lose its identity without the loss being refused.
- **FR-007** (US1) The same identity and commitment must return the recorded decision: the same receipt bytes, chain IDs and denial reason. It writes nothing, charges nothing and never chooses a chain again. Current usage, revocations, expiry and policy rules must not change it.
- **FR-008** (US1) A recorded permit or denial must be final for its identity. Another attempt at a denied action needs a new identity. A call that recorded nothing under the identity must leave it free.
- **FR-009** (US3) The type of a result must say whether this call committed the decision or found an earlier record. Only a permit that this call committed, and a successful check for fresh authority, may give a value that stands for authority to dispatch. A program that uses a replayed record as that value must not compile.
- **FR-010** (US3) The check for fresh authority must take the same identity and commitment inputs and a recorded permit. It judges only the recorded chain, with the committed request and facts, at the time that FR-021 names, with current stored and extra revocations and the current trust policy, and with usage less the operation's own charge. It reads the record, the stored revocations and the usage from one state of the ledger, and it records and charges nothing, also where the request names another actor. It authenticates the stored revocations, and on a witnessed ledger it must give no authority where a witnessed write would be refused for a retained copy, an unpublished checkpoint or the checkpoint log. Revocation, expiry and a policy that no longer admits the request refuse it with a typed cause. Quota that the operation's own charge or later operations used up does not.
- **FR-011** (US3) Handfest must not call a provider. The outcome of an operation that it can state is: no record, denied or permitted. A local outbox fixture must show the host duties of [Operation states and the outbox](#operation-states-and-the-outbox), a host death after each step, and that a claimed handoff without a result is never sent again.
- **FR-012** (US1) Handfest must never expire, delete or reuse a recorded identity while its ledger exists, and must offer no operation that does.
- **FR-013** (US4) The audit of an upgraded ledger must verify, in its one read snapshot, that every identity record belongs to exactly one decision of the same actor, that no actor has one identity twice and that no decision has two identities. The ledger's entry hash of an identified decision must commit its identity and commitment, so that the ledger tip and every later checkpoint cover them. A read by actor and identity, without the key, must give the one recorded decision and no authority.
- **FR-014** (US4) A ledger must take identified calls only after an explicit upgrade. The upgrade is one transaction that keeps every record, hash, link and counter, is refused on a ledger that fails its audit or holds a revocation that does not authenticate, and has no way back. A program that does not know the upgraded layout must refuse the ledger whole. A ledger that was not upgraded must behave as at the planning base.
- **FR-015** (US5) Every existing entry point must keep its behavior, output, reasons, receipts, entry hashes and counters on both layouts. The receipt of an identified decision must have the bytes that the same decision without an identity, judged at the same time, would have at that position.
- **FR-016** (US1) `handfest-pep` and the ledger must offer the identified call over one or more chains, with the choice of HF-205, with and without a trust policy and a checkpoint witness. With one chain it records what the single-chain path records. No other entry point takes an identity.
- **FR-017** (US4) The documents must state, at the delivered revision: the identity form and scope; what the commitment binds and does not, and the duties for its key; replay and the finality of a denial; what a check for fresh authority does and what refuses it; the time at which a decision and a check are judged, what can still pass between the judgment and the dispatch, and the duties for the clock and for the values that the host reads before the call; the operation states, the host duties and what stays unknown, with no claim of exactly-once delivery; retention and the duties after a restore or a new ledger; what an audit can and cannot show; the upgrade; and which entry points take an identity.
- **FR-018** (US1) Every identified call and every check for fresh authority must verify the whole ledger, in its own exclusive transaction, before it records a decision or returns a record, a conflict or authority. This includes a replay and a call that names another actor. A ledger that fails is refused, and nothing is recorded or charged. A call without an identity must not gain this verification.
- **FR-019** (US1) The delivery must measure the time of an identified call, a replay and a check for fresh authority at stated ledger sizes and report it, with the effect on a writer that waits meanwhile and the measured size, if any, at which that writer's busy wait ran out. The documents must state that this time grows with the history and can make other writers fail as busy.
- **FR-020** (US4) The read of FR-013 must verify the whole ledger in its one read snapshot before it answers with a record or with no record. A ledger that fails is refused with the integrity error.
- **FR-021** (US3) The identified call and the check for fresh authority, plain and witnessed, must take the host's clock and never a time that was read before the call. A call that judges must read it exactly once inside its exclusive write transaction, after the verification of the ledger and, where it looks an identity up, after the lookup, just before the choice or judgment. On a witnessed ledger the checks that a witnessed write makes before it writes also come before that reading. That one reading decides every expiry and effective time and dates the receipt, also of a denial for another actor. A call that replays, gives a conflict or is refused before the judgment must not read the clock.

## Success criteria

Every case below is a deterministic test that fails when its guard is removed on a disposable copy. Concurrent cases are ordered by barriers or observed lock state, never by sleeps or short time limits.

- **SC-001** (US1) After a reopen in a new process, a second identical call returns the recorded receipt bytes, chain IDs and reason, and every ledger row is unchanged. Cases: a permit, a gate denial, a trust denial, a no match, and a permit that used the last quota. Each permit has exactly one charge at every hop.
- **SC-002** (US1) Separate connections or processes that send one identity together give one decision, only replays beside it, one entry and one charge. With different requests under that identity they give one decision and only conflicts. A lookup moved outside the deciding transaction fails at least one case.
- **SC-003** (US1) For a fault or process death after each step of the transaction, at the commit, after the commit and, on a witnessed ledger, around staging and publishing, the next identical call ends with exactly one entry, one identity record and one charge, or with the existing repair refusal and then exactly those.
- **SC-004** (US2) Changing any one bound item alone gives a conflict and leaves the ledger unchanged. Changing only an unbound item gives the replay. Frozen vectors pin the encoding, and another key gives a conflict.
- **SC-005** (US2) Two actors use one identity without effect on each other. A request that names another actor looks up and binds none. Identities of 1 and 128 bytes are accepted. An empty one, 129 bytes and each other character class are refused. The key and, after a conflict, the recorded operation appear in no result, error or debug form.
- **SC-006** (US3) After a revocation, an expiry and a policy change the replay still returns the record and the check for fresh authority refuses with the exact cause. After the quota is used up it succeeds. A recorded denial, an unknown identity, a conflict, another actor, a stored revocation that does not authenticate, a witnessed ledger with an unpublished checkpoint and one with a permit that its witness policy requires a checkpoint to cover and none covers never give authority. A compile-failure test shows that a replayed record cannot be used as authority.
- **SC-007** (US3) The outbox fixture stops after each host step and restarts. The fake provider is called at most once in every case, never after a revocation that preceded the fresh check, and a claimed handoff without a result is reported as unknown.
- **SC-008** (US1) No path of the delivered code removes or rewrites an identity record, and a retry made after many later decisions, revocations and expiry of the grant still finds it.
- **SC-009** (US4) An audit passes on identified permits and denials and fails when an identity record is removed, altered, added, copied or moved to another entry. An editor who also recomputes the later hashes is caught against a checkpoint retained from after the record.
- **SC-010** (US4) The upgrade keeps every earlier row, hash and counter and existing checkpoints verify. Each refused case changes no row and no checkpoint, and nothing else except that a ledger in write-ahead-log mode can stay in rollback mode. A fault at each step leaves the old layout or the new one, and a program built from the planning base refuses the upgraded ledger without writing.
- **SC-011** (US5) Values captured by running the planning base are committed: command output, exit status, receipt frames, stored reasons, entry hashes and counter rows for single-chain and candidate decisions. They reproduce unchanged on both layouts, as do the existing vectors and suites. The receipt of an identified decision equals that of the same decision without an identity at the same time.
- **SC-012** (US1) The identified call, with one chain and with several, gives the record and charges of the existing paths at the same time, with and without a trust policy and a witness. A chain with a pinned profile is refused and binds nothing.
- **SC-013** (US4) A document check fails when any statement of FR-017 is removed on a disposable copy.
- **SC-014** (US5) Format, lint and tests pass for default and all features. Line and branch coverage of the code this story adds or changes is 100%, with a written reason for anything unreached. Disposable copies use their own `CARGO_TARGET_DIR` outside this checkout's target directory and are deleted afterwards. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. A failure of a test outside the story is recorded with its output and owner.
- **SC-015** (US1) On an upgraded ledger with an identified permit and later entries, the identity record of that permit is removed and its entry and charge are kept. The next identified call, with that identity, with another one and with another actor, and the next check for fresh authority, for that operation and for an intact one, each fail with the integrity error and leave every row unchanged. A call without an identity still decides on that ledger.
- **SC-016** (US1) The delivery record holds the measured times by ledger size and the effect on a waiting writer, with no pass or fail time. A document check fails when either, or the statement of FR-019 in the documents, is removed on a disposable copy.
- **SC-017** (US4) On a ledger with the removed identity record of SC-015, the read of FR-013 fails with the integrity error, both for that operation and for an intact one, and does not answer that there is no record.
- **SC-018** (US3) The named test `identified_call_reads_its_clock_after_the_lookup` uses a clock that fails the case unless a second connection without a busy wait cannot take the write lock, that gives a time before the expiry until the identity has been looked up and a time past it from then on, and that counts its readings. On a grant that is good at the first of the two times, the identified call records a denial for the expiry, dates it with the second, reads the clock once, gives no authority and charges nothing. The same holds for a stored and for an extra revocation that takes effect between the two times, with one chain and with several, and with and without a witness. With several chains, each of them faulted, the denial is the no match of HF-205. The check for fresh authority refuses with the same causes under such a clock. A denial for another actor carries a time that the clock gives only after the verification. A replay and a conflict give their result with a clock that fails when read. On disposable copies, reading the clock before the transaction, before the verification or before the lookup each makes a named case fail, and so does making the witnessed checks of FR-021 after the reading.

## Storage decision

**Ruling, 23 December 2026.** The operator approved two decisions:

1. **C1.** The identities go into one new table that an explicit, opt-in upgrade adds after 0.1. There is no receipt field. 0.1 ships unchanged and does not wait for this story.
2. **Full verification.** Every identified call and every check for fresh authority verifies the whole ledger before it decides, so that a lost identity record is refused and not charged again (FR-006). Calls without an identity do not gain this check. The delivery measures the time by ledger size and reports it, with the effect on other writers.

FR-006, FR-013, FR-014, the upgrade scenario of US4 and SC-010 are approved as written. The delivery review of 24 December 2026 later added the journal mode to SC-010. FR-018, FR-019, SC-015 and SC-016 state the second decision. The comparison below is kept as the reason.

The facts come from the source at the planning base: the ledger refuses any object it does not know ([schema](../../crates/handfest-ledger/src/schema.rs)); a permit must have no reason text and a denial must have one ([history](../../crates/handfest-ledger/src/history.rs)); audit reconciles every counter row with receipts ([reconcile](../../crates/handfest-ledger/src/reconcile.rs)); and a receipt frame is closed and holds no nonce or identity ([codec](../../crates/handfest-core/src/receipt/codec.rs)).

| Alternative | What a crash between two steps leaves | Cost and verdict |
| --- | --- | --- |
| **A. Existing columns** | There is no sound write to interrupt | Not possible. A permit's reason column must stay empty, and a permit is the case that matters. An extra counter or carried row fails audit. A value hidden in the action or resource changes what grants judge and what receipts say. A new frame member is D |
| **B1a. File beside the ledger, two commits, identity first** | An identity with no known outcome. The receipt names no identity, and a request with another payload at the same position and second has the same bytes, so matching them can report an operation as charged when it was not | Unsafe. No schema change |
| **B1b. The same, ledger first** | A charge with no identity, so the retry is charged and permitted again | Unsafe. No schema change |
| **B2. Second SQLite file attached to the ledger connection, one commit** | Both or neither. SQLite documents this for the rollback journal the ledger uses. Not tried here | No schema change, and earlier programs keep writing the ledger. But the ledger cannot know that the file exists. If it is lost, left behind by a copy, restored from an older backup or configured with another path, the counters stay and the identities are gone: the retry is charged and permitted again with no error. A file that is behind cannot be detected. Audit and checkpoints do not cover it unaided. The ledger's open and recovery code assumes one database. Fails FR-006 and FR-013 |
| **C. Ledger layout change, explicit upgrade** (recommended) | Before the commit nothing, after it everything | New layout and upgrade command. All programs that use an upgraded ledger are upgraded together; 0.1 programs and auditors refuse it and never write it. The audit, the entry hash of identified decisions, the documents and the release notes change. HF-203 and HF-212 also edit the ledger, so the merge needs care |
| **D. New receipt field** | As C, which it also needs for uniqueness | A new frame version that every existing reader and auditor refuses, and a change to the receipt contract of HF-109 and HF-205. It buys that a holder of receipts alone sees the identity. Not recommended |

**When, under C, was the second question.** The ruling takes C1.

* **C1, recommended:** after 0.1, as an opt-in upgrade. 0.1 ships unchanged and is not held up. A ledger that takes no identity stays readable by 0.1. There are two current layouts to maintain.
* **C2:** put the identity records into version 2 before 0.1 is released. One layout for every released user and no upgrade of a released ledger. It holds 0.1 until this story ships, changes the format that the release rehearsal tests, and pre-release version 2 ledgers need an upgrade or are refused. FR-014's upgrade then applies to pre-release ledgers only.

If HF-206 also needs a layout change, one upgrade for both is cheaper than two. If the operator rejects any layout change, B2 is the only candidate. FR-006, FR-013 and FR-014 then need the operator's written change, together with a duty to keep and restore both files as one.

## Operation states and the outbox

Handfest knows three states of an identity: **no record**, **denied** and **permitted and charged**. It does not know whether anything was sent. The host keeps the rest, and the fixture shows it:

| Host step | Durable before the next step | If the host dies here |
| --- | --- | --- |
| 1. Prepare: identity, request, facts, payload, candidates, reference to the key | Yes, before the first call | Nothing happened. Start again |
| 2. Authorize | Handfest commits | The host may not know whether it was committed. The same call replays or decides |
| 3. Note the result | A denial ends the operation | Call again. Replay |
| 4. Get authority: the permit of the committing call, or a fresh check | Nothing to keep | Nothing was handed off. Ask again |
| 5. Claim the handoff: one claimant only | Yes, before the provider call | Once claimed, whether the provider got or did the action is **unknown** |
| 6. Call the provider with the committed payload, and with its own idempotency key if it has one | | Unknown. Do not send again without proof from the provider or a person's decision |
| 7. Record the provider's answer | | As step 6 until recorded |

The host must get authority just before the claim, compare the payload it sends with the committed digest, and never send a claimed operation again on its own. Authority says what held when it was judged. A host that lets time pass before the claim asks again. Two retries can both get fresh authority, so only the claim keeps them from sending twice. Handfest cannot enforce any of this. It never claims exactly-once delivery. A permitted operation that is never sent keeps its charge.

## Integration rechecks

Each row is checked on the tree that holds both changes, whichever merges first. The design adds the exact symbols.

| Story | Recheck |
| --- | --- |
| HF-203: resource gate | It has its own transactions and takes no identity, so a server that uses it gets no replay. A later change must add one, with a commitment that leaves out observation times. Its refactor of the append-and-charge step and HF-205's `record_ruling` are the same step: keep one. Changes to the judgment in core `gate.rs` and `gate/evaluation.rs` apply to the fresh check. A shared step must not move the late clock reading of FR-021, nor put the witnessed checks of an identified call or a fresh check after it. Its gate at `12d1066` makes its witnessed check after its clock reading: the owner of HF-203 decides whether that stays |
| HF-203: documents and exports | Merge ledger and pep `lib.rs`, `ARCHITECTURE.md`, `security-model.md`, `status.md` and the receipt reference so that statements about who enforces what stay true |
| HF-212: replay and capture | An identified call passes its capture by unless it is wired: replay then reports `no_record`. A replayed operation must capture nothing. Its ledger reads and audit must use the entry hash of identified entries and accept the new layout. Both edit ledger `lib.rs`, `write.rs`, `anchored.rs` and pep `engine.rs` |
| HF-206: windows | A denial by a window stays final for its identity. A window is judged at the one late reading of FR-021, and usage that depends on the time is loaded for that reading. The fresh check must say which window counts the operation's own charge. A layout change of HF-206 should share the upgrade |
| HF-103 | It owns `hf903_http_tests` and the other load-sensitive tests. Record a failure with its output and name HF-103 |
| HF-911 | This story changes no prompt code or statement about a prompt. Reread the merged documents |
| HF-208 and HF-210 | The fresh check is one look at one moment, not a recheck during a wait or a stream. The pilots use the identified call, the payload digest and the claim |

The plan must hold one table of every document sentence and source comment that this story makes false, found by a search of all guides, references, architecture pages and source comments. It is in the [plan](plan.md#sentences-and-comments-this-story-makes-false).

## Stale documents

Refreshed once before the release rehearsal and left unchanged by this story.

* [Product brief](../../docs/product-brief.md): the HF-207 roadmap row; the `handfest-ledger`, `handfest-pep` and `handfest-cli` member rows; and every line link into a source file that this story moves.
* [P-256 review packet](../../docs/reference/p256-review-packet.md): the digest row and expected result of `crates/handfest-core/src/lib.rs`, which a new core module changes, and of any other listed file that the design edits.

## Clarifications

Answers to the commission's design questions. Where another answer is defensible and visible to users or embedders, the safer one is taken and the other recorded.

**1. Who chooses the identity, and what is its scope?** The host, because only it knows that two attempts are one action. Scope is the ledger and the authenticated actor, so a caller cannot probe or block another actor's identities: the actor comes from the host and never from the request. The chain is not part of the scope, since a retry through another chain would be charged again. The tenant is bound in the commitment and is not part of the scope, so a retry under another tenant is refused and not charged. The cost is that callers who share one actor key, in one tenant or several, share one scope, and the host must keep their identities apart, for example by a prefix. Alternatives: scope by tenant and actor, which isolates tenants and charges twice when a host changes the tenant between attempts; one scope for the whole ledger, which lets one actor block another. A new actor key is a new scope: finish or give up open operations before a key rotation. The alphabet and bound keep identities printable and small. The ledger keeps a digest so that an identity taken from a message ID is not stored as text. That digest is unkeyed and hides nothing that can be guessed. It is unkeyed so that the lookup never depends on the commitment key: a changed key must give a conflict, not a missed record and a second charge. Alternative: keep the text, which a person can read in the ledger. Sources: commission question 1; [candidate set](../../crates/handfest-core/src/select.rs) and [engine](../../crates/handfest-pep/src/engine.rs), which take the actor key from the host.

**2. What is bound, and why is another payload always refused?** The [table](#identity-and-commitment). The record is looked up and compared inside the deciding transaction, and there is no way to write a second record for an identity, so a differing payload digest always gives a conflict. Handfest sees only the digest: the host must compute it from the bytes it will send. A digest of a value with few possibilities can be guessed, so the commitment is keyed with the host's secret, as profiled decisions require a blinding value. A changed or lost key turns every retry into a conflict, which charges and permits nothing. The key protects the commitment only. The receipt's unkeyed evidence digest still covers the facts that the gate consulted, and whoever can call as the actor can test guesses by watching for a replay or a conflict. Alternative: an unkeyed commitment, which an auditor could recompute from the inputs alone. Facts are all bound: a host must send the facts it first sent, so a live value that moved gives a conflict. Alternative: bind only facts that describe the request, which would let a host's marking decide what counts as the same request. The candidate set is bound: a retry that offers more or other authority is not the same request. Renewed envelopes keep their mandate IDs. Sources: commission question 2; [evidence digest](../../crates/handfest-core/src/receipt/evidence.rs); [selection order](../078-hf-205/spec.md#selection-rule).

**3. Where is it stored?** [Storage decision](#storage-decision). Decided by the operator: a ledger layout change with an explicit, opt-in upgrade after 0.1 (C1) and no receipt field. The ruling also has each identified call and fresh check verify the whole ledger (FR-018), at a cost that grows with the history (FR-019). Alternative, not taken: verify only the entry that was found, which is faster and leaves a lost identity record to the audit, so that a retry before the audit is charged again. Sources: commission question 3; [storage ruling](#storage-decision); [schema](../../crates/handfest-ledger/src/schema.rs), [history](../../crates/handfest-ledger/src/history.rs), [reconcile](../../crates/handfest-ledger/src/reconcile.rs) and the [rollback journal](../../crates/handfest-ledger/src/sqlite.rs).

**4. What does a replay return, and may a denial be tried again?** The committed decision, whatever has changed since, with one charge. A denial is final for its identity: otherwise one operation could be reported as denied and then as permitted. Alternative: leave a denied identity free, which spares the host a new identity after a passing cause. A conflict records nothing, so one identity keeps one record. Alternative: record a denial for each conflict, which shows an auditor the attempts and lets a caller grow the ledger. Sources: commission question 4; the HF-207 row of the [HF-205 rechecks](../078-hf-205/spec.md#integration-rechecks), that a retry never chooses again.

**5. Old receipt or fresh authority?** A replayed permit proves what was decided then and never gives authority. Authority comes from the committing call, or from an explicit check that judges the recorded chain now. After a revocation or an expiry that reaches the chain the check refuses. After a policy change it follows the new policy. An exhausted quota does not refuse it, because the operation already holds its charge. The replayed receipt is the same in all cases. The check judges the committed facts, so it cannot see that a live condition has changed: a host whose conditions rest on live state must check that itself. Alternatives: no fresh check, which never acts on an old record and makes a host that died before the handoff start a new operation and pay again; and a claim recorded in the ledger that gives authority once, which needs more state and still cannot make the provider call happen once. The check applies the trust policy and extra revocations that the host passes with it: the record of a permit does not say whether a policy ruled, so a host that passes none gets none. Sources: commission question 5; [gate](../../crates/handfest-core/src/gate.rs); [quota evaluation](../../crates/handfest-core/src/gate/evaluation/quota.rs).

**At which time is a decision judged?** At the clock reading that the call takes itself, under the write lock, after the verification and the lookup (FR-021). The first design gave the identified call a time read before the call, as other calls take it. The analysis found that the wait for the lock and the full verification would then lie between the clock and the judgment, so that an expired grant could give authority. The operator ruled for the late reading; the early clock is not an option. Embedders therefore pass a clock, which runs while the ledger is locked, and the receipt's time can be later than the time of the request. Source: analysis finding of the previous run and the operator's ruling in the commission of 23 December 2026.

**Which other values are read before the lock?** The request, facts, payload digest, identity, key, candidate chains, extra revocations, trust policy and, for the fresh check, the recorded permit. None is a clock reading. Envelope verification takes no current time, so validity windows are judged by the gate at the late reading, and so are time conditions on facts and the effective time of an extra revocation. The recorded permit is compared with the record read under the lock, and a record never changes. Stored revocations, usage, the previous hash, the layout, retained copies and the checkpoint log are read under the lock. What remains is the host's: it does not learn of a revocation or a changed policy that arrives during the wait unless the revocation is recorded in the ledger, and facts are as old as their observation. Facts cannot be observed later, because the commitment binds them and is computed before the call. Alternative: let the host supply revocations and policy through calls made under the lock, which runs more host code there, for what a stored revocation already does; rechecks during a wait belong to HF-208.

**Which time do the witnessed form and HF-203's profiled path use?** The witnessed form of an identified call or a fresh check uses the one reading of FR-021. The checks that precede a witnessed write grow with the history, so they come before that reading, as the lock wait and the verification do. The anchoring of a permit by the witness and the publication of its record follow the judgment and are part of the time that passes after it. The checkpoint takes the receipt's time, and no check requires checkpoint times to rise. At `12d1066` the resource gate of HF-203, which decides profiled grants, reads its clock inside its transaction, after it has authenticated the stored revocations and read the previous entry, so the wait for the lock does not lie before the reading. Its witnessed check runs after the judgment, so the time of that check lies between the judged time and the commit and use. That belongs to HF-203 and is left to it. `decide_profiled`, at the planning base and there, takes no ledger and records nothing. Sources: [witnessed writes](../../crates/handfest-ledger/src/anchored.rs), [checkpoint store](../../crates/handfest-ledger/src/checkpoint_store.rs); `write_resource.rs`, `anchored_resource.rs` and pep `facts.rs` at `refs/operator/hf-203`.

**Do the existing calls have the same gap?** Yes, in part. They read their clock before they wait for the lock, which can take 5 seconds. A witnessed write then also verifies the ledger before it judges, so its gap grows with the history too. This story does not change them (FR-015). Whether they should read the clock late is a separate story for the operator to decide.

**May the check give authority on a witnessed ledger that needs repair?** No. A permit whose checkpoint was not published reaches its caller as an error and nothing runs. The record is nevertheless committed, so a check that only read it would hand out what the witnessed path withheld. The check therefore refuses on the conditions on which a witnessed write refuses. A policy that batches checkpoints leaves permits uncovered by design, and those are not refused for that. Sources: [witnessed writes](../../crates/handfest-ledger/src/anchored.rs); [CLI reference](../../docs/reference/cli.md).

**6. What happens between commit and dispatch?** [Operation states and the outbox](#operation-states-and-the-outbox). Sources: commission question 6; [HF-207 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-207.md), that the provider call stays outside authorization.

**7. How long is an identity remembered?** As long as its ledger. An identity that could be pruned would make a late retry a new operation, charged and permitted again. The operator keeps the ledger, and the host its outbox and key, as long as anyone can retry. A new ledger, or an older copy restored, forgets identities as it forgets charges. Before work resumes, the host must compare its outbox with the ledger and must not call again for an operation that it claimed or sent. Growth is one record for each identified decision. Alternative: expiry with a marker that refuses late retries, which saves little and adds a clock to the rule. Sources: commission question 7; quota counters, which the [ledger](../../crates/handfest-ledger/src/quotas.rs) likewise keeps with no expiry.

**8. How does an auditor verify it?** FR-013: the audit proves one identity, one entry, and the existing reconciliation charges each permit entry once. A removed or altered record breaks the entry hash at its position. Someone who can write the file can recompute unkeyed hashes, so only a retained checkpoint from a later permit or revocation shows that; denials write no checkpoint. An audit cannot show that a host did not use two identities, or none, for one real action, or how often a provider was called. A replay under HF-212 does not cover the identity. Sources: commission question 8; [entry hash](../../crates/handfest-ledger/src/history.rs); [witnessed writes](../../crates/handfest-ledger/src/anchored.rs), where denials write no checkpoint.

**9. What keeps its behavior, and what takes an identity?** Everything that exists today keeps its behavior, shown by frozen values (SC-011). Only the new library call and its ledger operations take an identity, beside the read of FR-013 and the upgrade. Alternative: `handfest check` with an identity, for hosts that are not written in Rust. It was left out because it must take a key and a payload digest on a command line and print a result that a script could mistake for authority. The operator may ask for it. Sources: commission question 9; [CLI reference](../../docs/reference/cli.md).

**What was checked in this pass?** The claims about the ledger layout, decision transaction, audit and receipt frame were read in the source at the planning base, and the HF-203 and HF-212 effects at their refs. No build or test was run. The atomic commit of two attached SQLite files is documented behavior that was not tried.

**What did the clarify pass check?** Actor and authority, trust inputs, permit, denial, conflict and refusal paths, bounds, concurrency, compatibility, delivery prerequisites and measurable success, against the nine commission questions. The claims about the schema, denial reasons, audit, decision and selection transactions, witnessed writes, journal mode and the engine's routing of `upstream` were read in the source. Neither HF-203 nor HF-212 changes the ledger schema file at the refs named above, and no `refs/operator/hf-911` or version 0.1 tag exists. The pass added the fresh check's refusals on another actor, on unauthenticated revocations and on a witnessed ledger, the condition under which design may return `drafted`, and sources. The one open choice then was the storage decision, which the commission reserves for the operator after design. No build or test was run.

**What did the pass after the ruling check?** The second decision of the ruling had no requirement or criterion of its own: FR-018, FR-019, SC-015 and SC-016 add them, and FR-002 now speaks of looking an identity up, because the verification reads every record. FR-018 also covers a call that names another actor, which the first design recorded without verifying, so the design follows. The ruling does not mention the other choices that the first design listed for confirmation. They stand as the safer answers above. At this pass no release tag for version 0.1 existed, the HF-203 and HF-212 refs named above had not moved and no HF-206 or HF-911 ref existed. No build or test was run.

**What did the clarify pass before this design check?** The same list again, against the spec as it stands with the ruling: actor and authority, trust inputs, normal and refusal paths, bounds, concurrency, compatibility, delivery prerequisites and measurable success. It was compared with the decision and selection transactions, the witnessed write checks, the ledger's reads and the envelope verification at the planning base. It needed no new operator decision. It settled these points from the repository:

* **May the read by actor and identity answer from a damaged ledger?** No (FR-020, SC-017). A host compares its outbox with this read after a restore. An unverified lookup would answer "no record" for a lost identity record whose charge is kept. The existing reads that project over receipts verify the whole ledger first. The read gives no authority. Like an audit, it holds the read lock while it verifies, so a writer waits for it meanwhile. Alternative: look up only the one row, which is faster and can give that wrong answer. Sources: [ledger reads](../../crates/handfest-ledger/src/sqlite_read.rs), [audit](../../crates/handfest-ledger/src/audit.rs).
* **Which permits does a witnessed ledger withhold authority for?** Those on which a witnessed write is refused (FR-010). SC-006 said "uncovered permit" without the policy, which a batching policy leaves by design; it now says so. A ledger is witnessed for a call that reaches it through the witnessed ledger under a policy other than disabled. The ledger does not remember this, so a fresh check made on the plain ledger checks no checkpoint, as a plain write does not. That is a host duty to document under FR-017. Sources: [witnessed writes](../../crates/handfest-ledger/src/anchored.rs), [witnessed selection](../../crates/handfest-ledger/src/anchored_select.rs), [policy coverage](../../crates/handfest-ledger/src/witness_audit.rs).
* **Can a retry be replayed after its grant has expired?** Yes (FR-007). Envelope verification takes no current time, so a host can still build the candidate set, and only the gate judges expiry. Source: [chain verification](../../crates/handfest-pep/src/chain.rs).
* **Does the audit output keep its bytes (FR-015)?** On every ledger without identified decisions. On a ledger with them the audit also reports their count, as US4 says.

The HF-203 and HF-212 refs named above had not moved and neither changes the ledger schema file. No HF-206 or HF-911 ref and no version 0.1 tag existed. No build or test was run.

**What did the pass after the analysis check?** The one security finding against the plan that this phase owns: the time of the identified call. FR-021 and SC-018 add it, FR-010, FR-015, FR-017, SC-011 and SC-012 follow it, and the design, tasks and checklist must follow. The values read before the lock were compared with the single-chain, selection and witnessed write paths at the planning base and with the gate of HF-203 at `12d1066`, which reads its clock inside its transaction. `refs/operator/hf-203` and `refs/operator/hf-212` have moved since the first design, to `12d1066` and `ee1a8c8`; neither changes the ledger schema file. The design must reread its recheck list against them. No HF-206 or HF-911 ref existed. No build or test was run.

**What did the clarify pass after the analysis check?** The same list once more, against the spec with FR-021 and SC-018. The claims about where each path reads its clock were read in the engine, selection, single-chain and selection transactions and witnessed writes at the planning base and in the gate of HF-203 at `12d1066`; the claim that only the gate judges validity windows, in chain verification and the gate. It needed no new operator decision and settled two points from the commission and these sources: the witnessed checks come before the late reading (FR-021, SC-018), and what HF-203's gate does, which the recheck list now states. The three other findings of the analysis concern the file that the base program compiles (SC-011), a sentence missing from the plan's table and the encoding helpers of core. No requirement changes for them: the design and the tasks own them. No build or test was run.
