# HF-211 · Decide a run broker's operations with the same grants, policy and receipts

## Scope

An operator can give a worker host less than the operator's own authority, for one realm and a number of claims, and a run broker that uses Handfest decides every operation on that grant under the same owner policy, ledger and receipts as other enforcement points. [HF-211](../../backlog/stories/HF-211.md) · [HF-211 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-211.md) · [Issue 61](https://github.com/feedback-loop-ai/handfest/issues/61) · origin: [brokkr issue 1463](https://github.com/feedback-loop-ai/brokkr/issues/1463)

**The server in that proposal does not exist. Brokkr supports nothing described here.** This story is the Handfest side only, run against a synthetic broker that lives in memory. **Broker** below means the proposed server in front of the run stores of several hosts, or its synthetic stand-in. It names no existing Brokkr component.

In scope: a versioned mapping from four broker operations to Handfest actions, resources and facts; the names of realms, queues and runs; which facts the broker establishes; one domain profile; the use of HF-203's resource gate; narrowing to a worker host; a runnable offline example with its tests; the proposed minimal contract for the Brokkr side; and a record that separates what ran here from what a real integration still has to show.

Non-goals:

* Any server, transport, network access or authentication of callers. The fixture states who is calling.
* Brokkr code, run records, host names or paths of real Brokkr instances.
* Operation identities and retries (HF-207), rechecks while a run is followed or streamed (HF-208), the mail pilots (HF-210), listing or filtering runs (HF-204), a choice among several chains for a profiled grant (HF-205), limits over a period of time (HF-206) and storage or replay of decision inputs (HF-212).
* Operations of the proposal that are not in the version 1 table, among them enqueue, reindex and migrate. The broker refuses them.
* New grammar, a new crate, a public library interface, a dependency, a ledger schema change, a new receipt field or refusal code, or a change to any existing receipt, digest or evidence byte. **If design finds that the safe design needs one, it stops and reports it with the alternatives and their costs.**

## Terms

* **Realm:** the broker's unit of isolation. It is the tenant of the trust policy. A caller has exactly one.
* **Caller:** the actor key and realm that the broker established by its own authentication.
* **Mapping:** the table that gives, for each broker operation, its action, resource kind, resource ID, facts and broker preconditions.
* **Precondition:** a rule of the broker's own that holds for every grant. It can only refuse.
* **Gate:** HF-203's [resource gate](../../docs/guides/embedding-facts.md#9-enforce-on-your-own-resource).

## The version 1 mapping

The table is representative and proposed. The action names, resource kinds, resource forms and the fact field are what a signer reads and signs, so they are part of this specification.

| Broker operation | Proposed scope | Action | Resource kind | Resource ID | Broker precondition |
| --- | --- | --- | --- | --- | --- |
| View a run | read | `broker.run.view` | `run` | `realm/<realm>/run/<run>` | The run exists in the caller's realm |
| Claim the next entry of a queue | worker | `broker.queue.claim` | `queue` | `realm/<realm>/queue/<queue>` | The queue exists in the caller's realm and has a waiting entry. The broker's own rule picks the entry and reads no grant |
| Append to an assigned run | worker | `broker.run.append` | `run` | `realm/<realm>/run/<run>` | The run exists in the caller's realm, is not cancelled, is assigned to the caller's key, and the head the client states is the stored head |
| Cancel a run | admin | `broker.run.cancel` | `run` | `realm/<realm>/run/<run>` | The run exists in the caller's realm and is not cancelled |

Every operation offers one fact to a grant's conditions: `work.platform`, the platform label that the broker's own store holds for the run, or for the entry that the claim would take. Where the store holds none, the field is unknown, which refuses only a grant that has a condition on it.

`<realm>`, `<queue>` and `<run>` each have the form of a tenant name: an ASCII letter or digit, then at most 127 ASCII letters, digits, `.`, `_` or `-`. So none holds `/` or `*`. A successful claim takes one entry, which becomes a run assigned to the caller.

## Assumptions

* The proposal is as the commission summarizes it: scopes to read (view runs), to work (claim queue entries and append to assigned runs) and to administer (enqueue, cancel, reindex, migrate), with Handfest verification as an optional later way to authorize. Issues 61 and 1463 could not be read from this phase, which has no network access.
* The three scopes are not Handfest roles. A grant names actions.
* The broker is trusted as HF-203's embedding server is: it authenticates callers, holds its store still, does only what was decided and is the only path to the store. Handfest checks none of this.
* The broker writes one ledger file for all the hosts it serves. The ledger is not the broker's own store.
* Tests use synthetic data, disposable keys, fixed or controlled clocks and local temporary files. No live service, signing or publication.

## User scenarios

### US1 Act on the run store only after a recorded, charged permit (P1)

Given a caller with a grant that covers one operation of the mapping in its realm, when it asks for that operation and the broker's preconditions hold, then the permit, its charge and its receipt are committed before the broker changes or discloses anything, and the broker does exactly that operation on exactly that resource.

Given any grant, when a caller asks for an operation that is not in the table, or names a realm, queue or run that has not the stated form, then the broker refuses before the gate, opens nothing and charges nothing, and the ledger holds a denial with fixed words and none of the request's text.

Given a grant signed for the version 1 definition, when the broker's gate holds another definition revision, then the call is refused because the gate holds no definition for the pinned revision, and the grant permits nothing there.

### US2 Give a worker host less than your own authority (P1)

Given a realm owner's grant to an operator that covers view, claim, append and cancel in realms `alpha` and `beta`, and the operator's child grant to a worker host for claims in the queues of `alpha` alone with a limit of two calls, when the host claims in `alpha` twice, then both claims are permitted and each is counted at both grants.

Given the same chain, when the host claims a third time, then it is refused as calls exhausted and the entry stays in the queue. When it claims in `beta`, asks to cancel a run, presents a child that widens the realm, actions or limit, or claims after the grant was revoked, then each is refused with its own reason, nothing is charged and the store does not change.

Given the operator's second child grant to the same host for appending to runs of `alpha`, when the host appends to the run it claimed, then the append is permitted, and it uses none of the claim grant's count.

### US3 Decide on what the broker knows, not on what the client says (P1)

Given a run assigned to another host, when a caller with an append grant for its realm appends and states in its request that the run is assigned to it, then it is refused and nothing is appended.

Given a grant with `WHERE work.platform == "linux"`, when the stored label differs and the request says `linux`, then the call is refused on that condition.

Given a caller of realm `alpha`, when it names a run of realm `beta`, then it is refused, also when its grant was written with a pattern that covers both realms.

Given an append that states an older head than the store holds, then it is refused, nothing is charged and nothing is appended.

Given a cancelled run, when the assigned host appends with the stored head, or an administrator cancels it again, then it is refused, nothing is charged and the store does not change. Viewing it stays permitted.

### US4 Know what a failure between the gate and the broker leaves (P2)

Given a committed permit for a claim, when the broker's own change then fails, then the receipt and the charge stand, the entry stays in the queue, the caller gets the broker's error and a repeated request is a new decision with a new charge.

Given a ledger write that returns an error, when the call ends, then the broker has changed nothing, and the answer does not claim that nothing was recorded.

Given one waiting entry, when a second claim arrives while the first holds the queue, then the entry is taken once and the refused claim is not charged.

### US5 Adopt the contract knowing what is proposed and what ran (P2)

Given the documents of this story, when a reader looks for what a server must do, then they find what it must supply, hold and never do, marked as proposed, and no sentence says or implies that Brokkr supports any of it.

Given the delivery record, when a reader looks for evidence, then what ran against the offline fixture is listed apart from what a real integration still has to show.

## Failure cases

The gate's order of checks and its reasons are those of [HF-203](../076-hf-203/spec.md#the-order-of-checks). The broker adds no code and no row. The cases that the fixture must show:

| Case | Refused by | Reason | Version 2 code | Store looked up |
| --- | --- | --- | --- | --- |
| Operation not in the table, or a name of the wrong form | The adapter, before the gate | `unmapped_operation` | 1 | No |
| A signature or envelope that does not verify | The gate | `chain_unverified` | 1 | No |
| Another definition revision than the gate's | The gate | HF-201's profile code | 1 | No |
| A child that widens its parent | The gate | `attenuation_failed` | 1 | No |
| A revoked grant of the chain, child or parent | The gate | The evaluator's revocation reason | 9 | No |
| An action that the narrowed grant does not allow, such as cancel | The gate | `profile_action_not_allowed` | 14 | No |
| Another realm than the narrowed grant's | The gate | `profile_resource_not_matched` | 15 | No |
| Another realm than the caller's, under a grant whose pattern covers it | The gate, trust policy | The policy's `no_applicable_rule` denial | 29 | No |
| Unknown run or queue, nothing to claim, a cancelled run at an append or cancel, a run assigned to another key, a stale head, or another realm under a policy written too broadly | The broker's precondition | `resource_unavailable` | 1 | Yes, unchanged |
| A condition on `work.platform` that the stored label does not meet | The gate | `profile_predicate_failed` | 19 | Yes, unchanged |
| No claim left | The gate | `profile_calls_exhausted` | 21 | Yes, unchanged |

Every refusal is recorded, charges nothing and changes nothing in the store. A ledger error is not a refusal: the broker does not act. A caller that the broker cannot authenticate is turned away before Handfest, which has no key to record. A refused caller learns only that it was refused. The reason is in the ledger.

## Functional requirements

- **FR-001** (US1) The mapping must be a closed, versioned table with the four rows of [the version 1 mapping](#the-version-1-mapping). It is the only way from a broker operation to an action. An operation that is not in it, and a realm, queue or run name of another form, must be refused before the gate opens anything, and recorded in the same ledger as a denial that charges nothing, names the caller's key and no mandate, and holds no text from the request.
- **FR-002** (US1) One version of the table must belong to exactly one definition revision, named by ID and SHA-256. Adding, removing, renaming or repointing an operation, or changing a resource form, fact or precondition, must take a new revision of the definition, which the issuer signs into new grants. The definition must declare exactly the actions of its table, and the meaning of each action must state the operation and its preconditions. A gate must refuse a chain that pins another revision. Nothing in a request chooses the table.
- **FR-003** (US1) Every mapped operation must go through the gate under a trust policy, one ledger and one definition, in this order: map and check the names; verify the envelopes; let the gate judge without the store; take the broker's hold on the queue or run and check the preconditions under it; observe; let the ledger decide, record and charge; only after a committed permit make the broker's own change or disclosure; release. The broker must not commit a change before the permit and must not keep the permit for a later call.
- **FR-004** (US1) The example must use the policy format, ledger and receipts of the other enforcement points unchanged: on its ledger, a revocation recorded by `handfest revoke` refuses the next operation, and `handfest audit` verifies its receipts and reconciles its charges.
- **FR-005** (US2) The definition and the narrowing must use only the profiles of HF-201 and the delegation checks that exist, those of HF-104 among them, with no new grammar. The documents must show how an operator narrows its own grant to one host, one realm and a number of claims: a child grant for claims alone, whose `LIMIT` in calls is the number of claims, and a separate child grant for appending. They must state that one grant with both actions and one call limit counts appends as claims, and that a limit is for the lifetime of the grant. They must also state that a call limit of a parent grant counts the calls of all its children, appends included, and obliges every child to carry a call limit no higher; and that each action a grant allows applies to every resource of its kind that the grant selects.
- **FR-006** (US2) Another realm, an administrative operation, a widened child, a revoked grant and a used-up limit must each be refused as [the failure cases](#failure-cases) state, with a permitted control that differs in that respect alone.
- **FR-007** (US2) Realms, queues and runs must be named so that a grant pattern without `*` covers one resource; a pattern that writes a whole realm name and the `/` after it before any `*` covers no other realm; and a grant for a queue never covers a run, or the reverse. The documents must state that a pattern whose `*` comes before that `/`, such as `realm/*` or `realm/alpha*`, covers more than one realm, because the signed text says so.
- **FR-008** (US2) Isolation of realms must not rest on the wording of grants. The caller's realm must be the tenant of the policy that judges the call, the example's rules for a realm must name only that realm's resources, and the broker must look a name up only within the caller's realm. Each of these two guards must refuse by itself.
- **FR-009** (US3) The broker must establish the caller's key and realm from its own authentication, and assignment, stored head, cancellation and platform label from its own store under its hold. A claim takes the entry that the broker's own rule picks, whatever the caller's grant says. Nothing in a request may become a fact, a caller or a caller's realm. The client's operation name only selects a row, its names only address a lookup, and the head it states is only compared with the stored one. The grants it presents count only after their envelopes verify, and the gate judges exactly that one chain. Assignment, head and cancellation must be preconditions, so that they hold for every grant.
- **FR-010** (US4) The documents must state the order of the gate and the broker's own transaction and what each failure leaves: before the ledger commit, nothing permitted, charged or changed; a ledger error, no change to the store and an unknown ledger state; after a committed permit, a failed, unconfirmed or interrupted broker change leaves a charged permit and a store that is unchanged or unknown to the caller, with no refund and nothing that reconciles the two. A receipt shows that an operation was permitted, not that it took effect, which entry was claimed or what was appended.
- **FR-011** (US4) The example must show that a failing broker change after a permit keeps the charge, that a ledger error leaves the store unchanged and that concurrent claims take one entry once.
- **FR-012** (US5) The minimal contract for the Brokkr side must be documented and marked as proposed: what a server would have to supply, to hold and never to do, including that it authenticates each caller, that clients and worker hosts have no other path to the store and cannot write its policy, definition, mapping or ledger, that it keeps one ledger for all writers of a grant, apart from the transaction of its own store, that it never uses a realm, queue or run name again for something else, compares names byte for byte, takes no assignment or platform label from the request it is deciding and refuses an append or cancel on a run that has ended, and that it keeps every duty of HF-203's embedding guide.
- **FR-013** (US5) A delivery record must list, for each acceptance criterion, what ran here against the synthetic fixture, apart from what a real integration still has to show and apart from outstanding operator decisions.
- **FR-014** (US5) The code must be a runnable example with its mapping and tests in an existing crate. No library behavior, existing test or shipped command changes. No statement in a changed file may say or imply that Brokkr supports the mapping, the contract or any Handfest check. The plan must list in one table every document sentence and source comment that the story makes false, found by a search of all guides, references, architecture pages and source comments, and each must be restated.

## Success criteria

Every criterion is shown by a deterministic test or a reproducible check that fails when its guard is removed on a disposable copy. Concurrent cases are ordered by barriers or observed state, never by sleeps or short time limits.

- **SC-001** (US1) Each of the four operations has a permitted control that records the order: hold, observe, commit, change or disclosure, release. During the broker's change a second read-only ledger handle finds the receipt and the charges.
- **SC-002** (US1) Enqueue, reindex, migrate, an invented name, and realm, queue or run names that are empty, start with `.` or hold `/`, `*` or a control character are each refused with no store lookup and no charge, under a grant that allows every action of the definition. The ledger holds the fixed denial and none of the request's text.
- **SC-003** (US1) A check fails when a row of the table changes while the definition's digest does not, and when the definition declares an action that the table lacks, or the reverse. A grant pinned to a synthetic second revision is refused by the version 1 gate, and a version 1 grant by a gate of that revision, each recorded without a charge.
- **SC-004** (US1) On the example's ledger, `handfest revoke` refuses the next broker operation and `handfest audit` passes over the broker's permits and denials, the unmapped ones included.
- **SC-005** (US2) With a limit of two, two claims succeed with the charges at both grants, and the third is refused as exhausted with the entry still waiting. The host then appends to a claimed run under the append grant without changing the claim count.
- **SC-006** (US2) Another realm, cancel, each widening of the child (realm, action and limit) and a revocation of the child and of the parent give the exact reason and code of [the failure cases](#failure-cases), charge nothing and leave the store unchanged.
- **SC-007** (US2) Grant patterns for one run, one queue and one realm are checked against a realm whose name extends theirs, such as `alpha` and `alpha-2`, against the other resource kind and against a longer run name: none covers it. The stated broad patterns do cover two realms, and are still refused for a caller of the other realm by the trust policy, and under a deliberately broad policy by the broker's own lookup. Removing either guard fails its own case.
- **SC-008** (US3) Claims in a request about the worker, realm, platform, assignment and head change no outcome. A run assigned to another key, an unassigned run, a cancelled run at an append and at a second cancel, a stale head, an absent head and an empty queue are refused with no charge and no change. A platform condition is decided on the stored label when the request states another.
- **SC-009** (US4) A failing broker change after a permit leaves one receipt and charge and an unchanged store, and the repeated request is charged again. A ledger error at the decision leaves the store unchanged. With one waiting entry, a second claim made while the first holds the queue is refused without a charge, and the entry is taken once.
- **SC-010** (US5) A reproducible document check fails when a required statement of the proposed contract, of the failure order or of the evidence record is removed, or a sentence of the plan's table is restored. It also checks that the contract page says that it is proposed and that Brokkr does not support it.
- **SC-011** (US5) The example runs offline with synthetic data and opens no socket. Format, lint and tests pass for default and all features. Coverage counts only code that this story adds or changes, with a written reason for anything unreached. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried, the lock file gains no dependency, and no library source changes except comments that the story makes false.
- **SC-012** (US5) Disposable copies use their own `CARGO_TARGET_DIR` outside this checkout's target directory and are deleted. A failure of a test outside the story is recorded with its output and owner. Every medium or higher finding is resolved.

## Integration rechecks

The planning base is `0c6879fb957f544b66edcb10811ffd7184ab5341`, which holds HF-108, HF-110, HF-201, HF-202, HF-203 and HF-205. HF-206, HF-207 and HF-212 were read at `refs/operator/` and are not merged. HF-204 and HF-208 are planned in parallel and have no ref. No code of another story is copied. Each row is checked on the tree that holds both changes, whichever merges first. The plan names the files.

| Story | Recheck |
| --- | --- |
| HF-103 | It owns `hf903_http_tests`, which is sensitive to load on main. A failure there is recorded as HF-103's. Recheck this story's concurrent cases under its changes. |
| HF-204 | If it adds an operation that returns a set of runs, a list operation is a new row and so a new definition revision. |
| HF-205 | The choice among several chains refuses profiled grants. If that changes, a host's claim and append grants could be chosen by the gate, and the one-chain statement of the documents changes. |
| HF-206 | A limit over a period would allow "claims per hour". The statements that a limit is for the lifetime of the grant change. The example's grants keep their meaning. |
| HF-207 | It gives profiled decisions no identity, so a repeated claim is charged again. It adds an opt-in ledger layout: the example must run on a ledger before and after that upgrade. |
| HF-208 | Following a run is a stream. Version 1 decides one read at the time it is made. |
| HF-212 | A replay of a broker refusal needs to know that a precondition refused, and the unmapped denial has no recorded inputs. Recheck both against its capture and its statements about what is replayed. |

## Stale documents

These are refreshed once before the release rehearsal and are not edited by this story: the [product brief](../../docs/product-brief.md)'s HF-211 row, its "Brokkr as a capability broker" gap row and the sentence of its `handfest-mcp` row that calls the adapter proposed. The plan adds any row of the [P-256 review packet](../../docs/reference/p256-review-packet.md) that lists a file this story edits.

## Clarifications

Answers of the specify and clarify phases to the commission's design questions and to points found on review. Where more than one answer is defensible, the safer one is taken and the other recorded. These are planning choices and not operator approvals.

**1. How is the mapping versioned without changing a signed grant?** A grant signs the definition's digest and nothing about the server's table. So the table is frozen for a digest: one revision, one table (FR-002). A new version is a new definition revision, new grants and, while old grants live, a second gate with the old table. Retiring the old gate makes the old grants permit nothing, which is safe. Because the definition declares exactly the table's actions, a new operation cannot reach an old grant through a wildcard such as `ALLOW broker.*`. Alternatives: version the table apart from the definition, so that a new row can point at an old action without new signatures, which changes what a signed grant permits; or put the table into the definition or the grant, which needs a new schema member or new grammar. Handfest cannot make a foreign server keep this rule. It is a duty of the contract.

**2. How are a run, a queue and a realm named?** As in [the mapping](#the-version-1-mapping): the realm name is a whole path segment followed by `/`, names hold no `/` or `*`, and run and queue are different resource kinds (FR-007). No naming can stop a signer from writing a `*` that spans realms, and a definition's ID scope cannot require a literal realm. So isolation also rests on the policy's tenant and the broker's lookup (FR-008). No realm resource kind is declared, because no version 1 operation acts on a whole realm; reindex or migrate would add one in a new revision. Alternatives: a realm condition in every grant, which a grant can leave out; or one policy without tenants and with owners for each realm, under which one owner's `realm/*` grant works across its realms for any caller.

**3. Which facts does the broker establish?** All four that the commission names: the assigned worker, the realm, the head and the platform label (FR-009). The platform label is a fact that grants can condition on. The realm is the caller's tenant and part of the resource name. Assignment and head are preconditions of the broker and not facts of the definition, so no grant can leave them out. The commission's "expected head" is read as the stored head, which the broker expects a client to state. The client supplies the operation name, the names, the head it states and the content it appends, and none is trusted. Alternative: declare assignment and head as facts, so that the reason in the ledger names them and a grant can condition on them; a grant without the condition would then allow appending to an unassigned run.

**4. Does a domain profile express it?** Yes, with HF-201's definitions and the existing delegation checks, those of HF-104 among them, and no new grammar. Two limits of the grammar shape the design. A condition cannot compare a fact with the acting key, which is why assignment is a precondition. A call limit counts every operation the grant allows, which is why claims get their own grant (FR-005). Alternative for the second: one grant with a sum limit over a claim count that the broker reports as 1 for a claim and 0 otherwise. It keeps one chain to revoke and rests the limit on a broker value.

**5. In what order do the gate and the broker's transaction run?** As FR-003 and FR-010 state: the broker's hold begins after the gate has judged without the store, the ledger commits while it is held, and the broker changes its store only afterwards. A crash between the two leaves a charged permit with no effect, which is the safer error: the other order can leave an effect without a record or beyond a limit. Preconditions are checked before the decision, so a claim on an empty queue or a stale append costs nothing. Their refusals record only `resource_unavailable`; the broker logs the cause on its side. Alternative: reserve, act and confirm, which needs an operation identity and expiry and belongs with HF-207.

**6. How is a worker host's grant narrowed?** By a child grant under the operator's own, addressed to the host's key, with no further delegation: claims only, the queues of one realm, a limit in calls. The refusals are those of [the failure cases](#failure-cases). Revoking the child, the parent or the host's key ends it. A revocation does not release a claim the host already holds.

**7. Where does the code live?** In an example of an existing crate, beside HF-203's resource server, with its definition, table, policy, synthetic store and tests (FR-014). Alternatives: a library module or a new crate, which would publish an interface for a server that does not exist.

**8. What is the contract for the Brokkr side?** FR-012. It is proposed and nothing consumes it.

**9. What is evidence?** A run of the example and its tests shows that Handfest decides, records and charges as stated against a fixture that behaves. It shows nothing about authentication of real callers, the isolation of a real run store, a real broker's transaction or crash behavior, the freshness of its labels and assignment, the absence of another path to its runs, clocks or a shared ledger on a real host, or whether these four operations fit Brokkr's (FR-013).

**Is an unmapped operation recorded?** Yes, as the shipped proxies record an unmapped call, but with fixed words instead of the client's name (FR-001). Alternative: refuse without a record, as for a framing error, which leaves an auditor no trace of the attempt.

**Do receipts name the realm or the mapping version?** The resource ID in the receipt begins with the realm. The mandate IDs name grants whose text pins the definition and so the table. No receipt field is added.

**What does the parent's limit mean for a worker host's grants?** A permit counts one call at every grant of its chain, and a child of a grant with a call limit must carry one no higher. So the operator's grant bounds all the hosts below it together, appends and claims alike, and the append grant carries a limit too when the operator's grant has one. The example's operator grant has a limit above what its cases use, so that a widened child limit can be shown. `ALLOW` and `ON` of one grant combine freely within the definition's pairings, so a grant that allows view and cancel over runs of two realms allows both in both; different actions for different realms take separate grants (FR-005). Sources: [delegation checks](../../crates/handfest-core/src/lattice/mod.rs), [charges](../../crates/handfest-core/src/receipt/codec.rs), [scope check](../../crates/handfest-core/src/gate/evaluation/scope.rs).

**How can a child widen the actions when the operator holds all four?** By an action pattern that the parent's list does not contain, such as `broker.*`. The delegation check refuses it as `attenuation_failed` even though the definition declares nothing more today (SC-006). Sources: the delegation checks above and the [action patterns](../../crates/handfest-core/src/ast/mod.rs).

**May a cancelled run still be appended to or cancelled?** No. Both are preconditions of the broker, and viewing stays open. The commission does not say what cancelling leaves; refusing is the safer answer, because otherwise the assigned host keeps writing to a run that an administrator stopped. Alternative: cancellation only as a note on the run, which a server may still extend.

**Whose platform label is `work.platform`?** The label of the run or entry that is acted on, so that a grant limits which work a host may touch. The grant's grantee key already names the host. Alternative: the label of the calling host, which the broker would have to take from its own authentication of that host and which a grant could condition on as a second fact. Version 1 has no such fact. The label is only as good as whoever set it in the broker's store, which the contract and the evidence record state.

**Which entry does a claim take?** The one the broker's own rule picks, without reading the grant. A grant with a platform condition that the next entry does not meet is therefore refused, and that entry keeps blocking the queue for this host until another host takes it. Alternative: search the queue for the first entry the grant allows. That judges a grant against many rows, tells the holder which entries exist and belongs with [HF-204](../../backlog/stories/HF-204.md).

**May a name be used again?** No. A grant names a resource by its ID alone, so a run, queue or realm that took an old name would inherit every grant for it (FR-012). The embedding guide already asks for one stable form of an ID. Sources: [embedding guide](../../docs/guides/embedding-facts.md#4-your-duties).

**Can the adapter record an unmapped operation without a library change?** Yes. The gate offers no entry for it and no access to its ledger, so the adapter writes the denial through the public `record_denial` on a handle of its own on the same ledger file, with no mandate ID, fixed request words and the caller's authenticated key. Its code is 1. Sources: [ledger interface](../../crates/handfest-ledger/src/lib.rs), [pre-gate builder](../../crates/handfest-core/src/gate.rs), [gate](../../crates/handfest-pep/src/resource.rs).

**Where is the proof with the shipped commands?** `handfest revoke` and `handfest audit` can only be run as a command from the tests of `handfest-cli`, as HF-203 does in [its shared-ledger test](../../crates/handfest-cli/tests/resource_gate_ledger_tests.rs). The broker's case of SC-004 is a test there on the example's own code. It adds no command and changes no existing test.

**Is there one gate for all realms?** No. A gate holds a trust policy bound to one tenant, so the broker has one gate for each realm it serves, on the same ledger file, and chooses it by the authenticated caller's realm, never by the realm the request names. A caller whose realm has no gate is turned away before Handfest, like one the broker cannot authenticate. Sources: [gate](../../crates/handfest-pep/src/resource.rs), [trust policy](../../crates/handfest-core/src/trust.rs).

**What was checked, and from which sources?** The product files are those of the planning base. No question is left that needs an operator's ruling before design, and no answer needs a schema change, a receipt field or a change of evidence bytes.

| Subject | Finding | Source |
| --- | --- | --- |
| Actor and authority | The last grant's grantee must be the caller's key; the policy names owner keys by tenant and only refuses; a child only narrows. | [evaluation](../../crates/handfest-core/src/gate/evaluation.rs), [trust policy](../../crates/handfest-core/src/trust.rs), [delegation checks](../../crates/handfest-core/src/lattice/mod.rs) |
| Trust inputs | The operation has no member for a caller, a tenant or a fact. Observations come from the view. | [gate](../../crates/handfest-pep/src/resource.rs), [embedding guide](../../docs/guides/embedding-facts.md) |
| Profile | Several actions, two resource kinds and a string fact fit a `handfest.domain-profile/v1` definition with no new grammar. `*` matches across `/`. | [definition decoder](../../crates/handfest-core/src/profile/decode.rs), [vocabulary checks](../../crates/handfest-core/src/profile/validation.rs), [patterns](../../crates/handfest-core/src/ast/mod.rs) |
| Normal and refusal paths | The reasons and codes of the failure cases are assigned ones. Scope is judged before the policy, and both before the store is looked up. | [code table](../../crates/handfest-core/src/receipt/mod.rs), [HF-203 order](../076-hf-203/spec.md#the-order-of-checks) |
| Concurrency | A gate serves one call at a time, so concurrent calls use their own gates and handles over one shared store; a hold that does not wait refuses the second claim. | [gate](../../crates/handfest-pep/src/resource.rs), [HF-203 example](../../crates/handfest-pep/examples/resource_server/server.rs) |
| Compatibility and prerequisites | HF-203, HF-201 and HF-104 are on the base. The example writes the ledger as it is. | [HF-203 interfaces](../076-hf-203/contracts/README.md) |
| Unmerged stories | The refs of HF-206, HF-207 and HF-212 exist. HF-207 gives profiled decisions no identity and adds an opt-in upgrade, as the recheck rows say. | `refs/operator/hf-207:specs/080-hf-207/spec.md` |
| Measurable success | Each case of the brief has a criterion: scoped read, worker and administrative operations in SC-001, narrowing and quota in SC-005, revocation in SC-004 and SC-006, evidence apart from support in SC-010. | the brief |

Not read or not run in this phase: issues 61 and 1463, for lack of network access, so the commission's account of them is what the requirements rest on; and no Cargo build or test.
