# HF-203 · Enforce a grant on a resource your own server holds

## Scope

A server that owns a resource can link Handfest and enforce a profiled grant on it in process: the server opens a resource only for a caller whose grant and pinned owner cover the operation, and it uses it only after a permit that is recorded and charged, on the same state of the resource that was decided on. [HF-203 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-203.md) · [Issue 20](https://github.com/feedback-loop-ai/handfest/issues/20)

In scope: the embedding contract and one supported entry point in `handfest-pep` that makes its order the easy one; the ledger write path for profiled decisions, which [HF-202](../075-hf-202/spec.md) left to this story; how pinned owners ([HF-108](../../docs/reference/trust-policy.md)), domain profiles ([HF-201](../074-hf-201/spec.md)) and the server's own checks combine; the binding of the authenticated caller; typed refusals; a runnable embedding example with equivalent REST and MCP fixtures; and the guide that states what the server must do.

The facts, the policy, the evaluator and the receipt are the existing ones. No second fact, policy or receipt model is added.

Non-goals:

* Set-returning operations and per-row filtering (HF-204). One call decides one resource.
* Several chains for one actor (HF-205). One call takes one chain that the server chose.
* Time windows for quotas (HF-206).
* Idempotent retries and operation receipts (HF-207). Every call that reaches a permit charges again.
* Rechecks during long waits, streams or a late handoff (HF-208).
* Storage of decision inputs and a replay tool (HF-212). This story returns what was judged and reproduces it in memory.
* Profiled grants in any shipped command or proxy. `handfest check`, `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request` and `handfest-approver` **still refuse them**.
* A new mandate clause, receipt code, receipt version, ledger schema, dependency or network access. If design finds that one is needed, it stops and reports it.
* Proof that a server implements the contract. Handfest cannot lock a foreign resource or see what the server does with it.

## Terms

* **Resource gate**, here **the gate**: the new enforcing call, configured with one trust policy bound to a tenant, one profile definition, one ledger and one clock.
* **Caller**: the actor key and tenant that the server established by its own authentication.
* **Operation**: the action, resource kind and resource ID that the server is asked to perform.
* **View**: the server's hold on one resource, a lock or an immutable snapshot, from which it observes and uses that resource.
* **Use**: the server's own code that reads or changes the resource through the view.

## Assumptions

* The server is synchronous Rust, links `handfest-core`, `handfest-ledger` and `handfest-pep`, and is trusted: it authenticates its callers and sources, chooses its policy and definition, and owns every path to its resources.
* Every writer that shares a grant's quota uses the same ledger file.
* Signed envelopes are verified with `verify_profiled_mandate_chain` or its variant for another verifier, as in the [embedding guide](../../docs/guides/embedding-facts.md).
* A server with many threads can give each its own ledger handle on the same file.
* Tests use synthetic data, disposable keys, fixed or controlled clocks and local fixtures.

## User scenarios

### US1 Use a resource only after a recorded, charged permit (P1)

Given a grant with `LIMIT 1 calls` over the codes of a mailbox, a pinned owner and a view of one message, when the caller asks to read its code, then the permit, its charge and its receipt are committed before the use runs, and the use returns the code. When the caller asks again, then the call is refused as calls exhausted and the use does not run.

Given the same request, when the commit fails, then the call returns an error, the use does not run and no result says that nothing was recorded.

Given a committed permit, when the use fails, then the server gets its own error with the receipt, and the charge stands.

### US2 Refuse the wrong owner, tenant, actor or scope before the resource is touched (P1)

Given a chain that a key other than the pinned owner of the mailbox signed, when its holder asks to read a message, then the refusal names the trust policy and the cause, and the server's view was never opened and its source never asked.

Given a caller whose authenticated key is not the grantee of the last grant, or whose tenant is not the gate's, when they present a genuine chain, then the call is refused with that reason and nothing is charged.

Given an owner's grant over a mailbox and a child grant narrowed to reading codes of one folder, when the child's holder reads a code there, then only the code is returned. When they ask for the body, or for a message elsewhere, then the call is refused before the message is opened.

### US3 Decide and use one state of the resource (P1)

Given a view that locks its resource, when another writer tries to change the resource at any point between the observation and the end of the use, then it cannot. Given a view that is an immutable snapshot, when the resource changes, then the decision and the use both see the snapshot, and the next call sees the new state.

Given a grant with one call left, when a second call on it, for another resource, completes while the first is still observing, then exactly one of the two permits. Given a revocation recorded while the source answers, when the first call commits, then it is refused as revoked and the use does not run.

### US4 Say why without parsing text or showing secrets (P2)

Given a revoked middle grant, when the call is refused, then the server reads the failing hop, the revoked mandate or key and the revocation ID as typed values.

Given an observed value and a blinding value that are confidential, when the outcome, its refusal, errors and debug forms and the stored ledger are inspected, then neither appears, except the documented charge of a summed field.

Given what a call returns and the server's own inputs, when an auditor evaluates them without a clock, source or network, then the receipt is reproduced byte for byte.

### US5 Answer the same over REST and MCP (P2)

Given one server core behind a REST fixture and an MCP fixture, when the same operation by the same caller arrives through either on equal ledgers and clocks, then the verdict, the receipt bytes, the charges and the returned data are equal. No mailbox or network is involved.

## Failure cases

### The order of checks

The first failing row gives the refusal. Rows 1 to 8 need nothing from the resource: a request that fails one of them opens no view and asks no source.

| Row | Condition | Reason | Version 2 code |
| --- | --- | --- | --- |
| 1 | The caller's tenant is not the gate's tenant | `tenant_mismatch` | 1 `PreGate` |
| 2 | The grants cannot be used: an envelope does not verify, the structure fails, no profile is pinned, the pins differ, or another definition than the gate's is pinned | `chain_unverified` for the first, else the stable code of HF-201's refusal, such as `attenuation_failed`, `profile_binding_required`, `profile_mismatch` or `profile_unknown_revision` | 1 |
| 3 | A proof is outside its window or unsound, or the caller's key is not the last grantee's | the evaluator's own | 3 to 8 |
| 4 | A mandate or key of the chain is revoked | the evaluator's own | 9, 10 |
| 5 | The operation is not well formed | the evaluator's own | 11 to 13 |
| 6 | The operation is outside the definition's vocabulary | HF-201's profile code | 31 to 34 |
| 7 | A grant of the chain does not allow the action or cover the resource, root first | `profile_action_not_allowed`, `profile_resource_not_matched` | 14, 15 |
| 8 | The trust policy does not admit the chain for this tenant, resource and action | the policy's denial text | 29 `TrustPolicy` |
| 9 | The server cannot open the view | `resource_unavailable` | 1 |
| 10 | An observation is absent or defective | [HF-202's table](../075-hf-202/spec.md#failure-cases) | 35 to 47 |
| 11 | A signed condition or limit is not met | HF-201's profile code | 19 to 22, 25 to 28 |

Every refusal is recorded, charges nothing and never runs the use. Its receipt names the mandates of the refused chain as FR-005 states.

### Errors, which are not refusals

An error gives no permit and never runs the use: a ledger in the version 1 format; a ledger that is busy beyond its wait, unreadable or fails an integrity check; a stored revocation that does not authenticate; corrupt or overflowing counters; a checkpoint that cannot be checked or published on a witnessed ledger. An error at or after the commit does not say that nothing was recorded. A clock reading that no pre-gate receipt can carry is an error in rows 1, 2 and 9. A panic in the server's view or source before the commit records and charges nothing and runs no use.

## Functional requirements

- **FR-001** (US1) `handfest-pep` must offer one gate call that performs this order for one operation on one verified chain: rows 1 to 8 of [the order](#the-order-of-checks); open the view; ask it once for the facts, through HF-202's source interface; commit the decision; and only after a committed permit run the use once. A gate must not be constructible without a trust policy bound to a tenant, a definition, a ledger and a clock, and it offers no unpinned mode. The caller of the gate supplies no decision time, prior usage or previous receipt hash.
- **FR-002** (US1) The decision must commit in one exclusive ledger transaction that reads and authenticates every stored revocation, reads prior usage of every mandate and the previous entry, reads the clock, judges rows 1 to 8 and 10 to 11 from the start with the observations, appends the version 2 receipt with its reason and applies exactly the receipt's charges. All of it is persisted or none. Revocations that the server adds itself apply beside the stored ones. No observation, view or use may happen inside the transaction, and no server code may run there except its clock, its revocation authenticator and, on a witnessed ledger, its witness.
- **FR-003** (US1) The use must run only if the commit is known to have succeeded. A failed or unconfirmed commit returns an error without running it. If the use fails or panics, the receipt and charge stay, the view is released and the server's own error reaches it with the receipt. Handfest never refunds. A second call is a new decision with a new charge.
- **FR-004** (US1) The write path must work on the ledger that the shipped commands write, plain or witnessed, with no schema change, and witnessed permits must be covered by the same checkpoint rules as other permits. A version 1 ledger must be refused with the existing transition error before any view is opened, and left unchanged. On a shared ledger, stored revocations must apply to the gate, and `handfest audit` must verify its receipts and reconcile its charges.
- **FR-005** (US2) Each row of [the order](#the-order-of-checks) must refuse with its own reason and code, in that precedence. A row from 1 to 8 that fails before the view is opened ends the call: it must be recorded without asking the source, and the call can no longer permit. A refusal among them is judged in the transaction that appends it, after the stored revocations have been authenticated, so its reason, code, decision time and revocations come from one judgment. The same rows are judged again at the commit, so a condition that appears in between still refuses, and they are judged again before row 9 is recorded. An envelope that does not verify fails before the call, so the gate must also record that refusal, with no mandate ID, after row 1 and without reading a stored revocation. The receipt of every other refusal, rows 1, 2 and 9 included, must name the mandate ID of every grant of the chain the gate was given, in the order given, which is root first in a sound chain. This holds when the structure fails; an empty chain has no ID to name. These IDs are the content hashes that the ledger's early denial already records, which have no failure case.
- **FR-006** (US2) The gate must take the caller apart from the operation. The operation has no actor, tenant or fact. The caller's key is the request's actor in the evaluation and in the receipt. The caller's tenant must equal the tenant of the gate's policy byte for byte, or both must be absent for a single-tenant policy.
- **FR-007** (US2) The gate must rule every chain under its trust policy, with the policy format, rules and causes of HF-108 unchanged. A rule's resource kind, pattern and action are compared with those of the operation, which mean what the gate's definition says. The policy can only refuse. It is judged after the signed `ALLOW` and `ON` terms and before the view is opened. The existing evaluators and tool discovery behave as before.
- **FR-008** (US2) The gate enforces exactly one profile definition, the one whose meanings the server implements, and must refuse a chain that pins any other or none. An operation that any grant's `ALLOW` or `ON` does not match must be refused before the view is opened, so that a narrowed grant cannot make the server read, or test a condition on, a resource outside it.
- **FR-009** (US3) The server's view interface must be the only source of facts in the gate, and the use must receive the same view together with the action and resource that were decided. The gate holds the view from its opening to the end of the use and releases it on every way out, without holding the ledger lock while the view is opened, observed or used.
- **FR-010** (US3) Types must make the safe order the only one the interface offers. The use is given a proof of the committed permit that only the gate can make and that cannot be kept after the use ends, so a server can require it in its own functions that have an effect. A receipt or an earlier outcome is a record and grants nothing.
- **FR-011** (US3) The guide must state the server's duties. A view must make change during observation and use either impossible, by holding a lock, or irrelevant, by reading and using one immutable version; a change to the resource needs a lock or a write that is conditional on the observed version and counts as a failed use if the condition fails. The server must give the gate only a chain that an anchor verifier has verified with its post-verification checks; attach the authenticator of stored revocations to its ledger; write a witnessed ledger through its witness; look resources up within the caller's tenant under one stable ID form; observe only from the view; bound every wait in opening, observing and using; perform exactly the decided action on exactly the decided resource and return only what that action covers; take the actor key and tenant from its own authentication through a mapping it controls; draw a fresh blinding value for each call; keep one ledger for all writers of a grant; keep other paths to the resource under its own control; and register only a definition whose meanings its code implements.
- **FR-012** (US4) A refusal must be a typed value from a closed set that carries its wire code and, where they apply, the failing hop, the fact field, the revoked mandate ID or key ID, the revocation ID and the trust cause with its hop and requirement. It comes from the same judgment that produced the receipt, never from parsing a reason, and holds no observed value, blinding value or quota total.
- **FR-013** (US4) The outcome of a call must give the receipt and what the commit judged: the observations, the revocations, the prior usage, the previous receipt hash and the decision time. A pure function in `handfest-core` must reproduce the receipt byte for byte from these and the server's inputs, for every permit and every evaluated denial. A pre-gate denial reproduces with the existing builder. A permit has exactly the bytes that `authorize_profiled_v2` gives for the same inputs.
- **FR-014** (US4) No observed value and no blinding value may appear in a receipt, stored reason, refusal, error or in the display or debug output of any value this story adds, except the existing published charge of a summed field. Error text of the server's view or source is never recorded or displayed by Handfest. What the use returns, its value or its error, is handed to the server and is never recorded or displayed by Handfest either.
- **FR-015** (US5) A runnable offline example must embed the gate in a server that owns synthetic messages, with a definition for reading the code, the headers or the body as separate actions, an owner policy, a narrowed child grant and a view. REST-shaped and MCP-shaped fixtures must call one server core. The existing example definitions keep their digests.
- **FR-016** (US5) The embedding guide must state the order, the duties of FR-011, what is left unproved, the outcome of each failure, the use of a shared, witnessed or version 1 ledger and that the shipped commands refuse profiled grants. The trust policy reference must say what a policy means for a profiled grant and that the gate judges it before facts and signed conditions. The receipt reference, profile guide, security model and status page must be true at the delivered revision. So must [`ARCHITECTURE.md`](../../ARCHITECTURE.md), which now says that each ledger decision runs `authorize_v2_with_reason` and describes `GateEngine` as the shared enforcement runtime: it must also state the gate's write path and the gate. A statement that an existing document check requires and this story makes false, such as the limit of the supported use in `scripts/check-hf202-documents.py`, is restated to check at least as much.
- **FR-017** (US5) Existing receipts, evaluators, `GateEngine`, `decide_profiled`, ledger entry points and shipped commands must keep their behavior, bytes and tests. The story adds no dependency and no network access, and states in its record what stays unproved.

## Success criteria

Every criterion is shown by a deterministic test or a reproducible check that fails when its guard is removed on a disposable copy. Concurrent cases are ordered by observed state or barriers.

- **SC-001** (US1) A permitted control records the order open, observe, commit, use, release. During the use, a second read-only handle finds the receipt and the charges. The counters equal the receipt's charges at both hops of a delegated chain, and the receipt equals `authorize_profiled_v2` for the returned inputs.
- **SC-002** (US1) A failure injected after each step of the write and at the commit leaves neither receipt nor charge, or returns an error that claims neither, and never runs the use. A commit that reports an error after persisting does not run the use. A use that returns an error or panics leaves one receipt and charge and a released view, and the next call is judged with that charge. A view or source that panics leaves neither receipt nor charge.
- **SC-003** (US1) A version 1 ledger is refused with no view opened and no byte changed. On one ledger, a shipped `handfest check` of the profiled chain records code 30 without a charge, a revocation recorded by `handfest revoke` refuses the next gate call, and `handfest audit` passes over profiled permits and denials. On a witnessed ledger, a gate permit is checkpointed and a later witnessed write by another caller is accepted; removing the coverage fails the case.
- **SC-004** (US2) For each row from 1 to 8, a case that differs from the permitted control in one respect gives the exact reason, code, hop or cause, records a denial without a charge, and opens no view and asks no source. Each of these receipts names the expected mandate IDs exactly, for a delegated chain all of them in order, also at rows 1 and 2, with a structure defect among the row 2 cases, and none for an envelope that does not verify. An envelope that does not verify, owner mismatch, another tenant's genuine chain, a tenant that differs from the gate's, another actor's key and an unmet evidence requirement are among them. A case with two defects shows the order of each adjacent pair of rows that can fail together. With an advancing clock, the recorded reason and time of an early refusal belong to one reading. A forged stored revocation turns a case of row 1 and one of row 2 with verified envelopes into an error with no receipt. A clock outside the receipt range makes a case of row 1 an error.
- **SC-005** (US2) With the example's grants, a child reading a code gets the code and nothing else; its reads of headers, body and a message outside its scope are refused before the message is opened; a child widened from code to body is refused at row 2 and recorded.
- **SC-006** (US2) Rows 9 to 11 are each shown through the gate: a view that cannot be opened, also with a revocation recorded during the attempt, which is then the recorded refusal, and in the first case the receipt names every mandate ID of the chain; missing evidence and every other observation refusal that a view can produce, a fact that becomes stale between observation and commit, and an exhausted limit and a failed condition. None charges or runs the use.
- **SC-007** (US3) A probe that tries to change the resource from the source, from the clock during the commit and from the use is blocked by the locking view, and succeeds after the call ends, permit or refusal. With the snapshot view, a change during observation changes neither the decision nor the returned data.
- **SC-008** (US3) With one call left, a source that completes a second call, for another resource on another handle, while it answers sees that call permit and the first refused as exhausted, with one charge. A revocation recorded while the source answers refuses the first call. Both fail if the source runs inside the transaction or if usage or revocations are those read before it answered. A write on another handle from the clock during the commit is refused as busy.
- **SC-009** (US3) Compile-checked examples show that an operation has no place for an actor, tenant or fact and that the proof of a permit cannot be built outside the gate or kept after the use. Each rejected program differs from an accepted one only in that part.
- **SC-010** (US4) For each refusal category the typed fields are asserted exactly, among them a revoked mandate and a revoked key at a middle hop with target and revocation ID. A permit and a denial of each kind are reproduced byte for byte from the returned inputs, and changing one returned input changes the result.
- **SC-011** (US4) Synthetic canaries in every observed value, in the blinding value, in the view's and source's error text and in what the use returns, value or error, appear, raw or hex encoded, in no receipt, stored reason, refusal, error, display or debug output, except a declared sum charge. New library code prints and logs nothing.
- **SC-012** (US5) Every case of SC-004 to SC-006 that a request can express runs through both fixtures with equal verdict, receipt bytes, charges and returned data, and the fixtures open no socket.
- **SC-013** (US5) A reproducible document check fails when any statement that FR-016 requires is removed from its document on a disposable copy. `scripts/check-hf202-documents.py` passes, also with `--self-test`, and no tracked file added or changed here describes how an open prompt defect works.
- **SC-014** (US5) Format, lint and tests pass for default and all features. Line and branch coverage counts only code this story adds or changes, with a written reason for anything unreached. Disposable copies use their own `CARGO_TARGET_DIR` outside this checkout's target directory and are deleted. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. A failure of a test outside the story is recorded with its output and owner. Every medium or higher finding is resolved.

## Integration rechecks

The planning base is `30965c255a88e464cb2a617bd68793737eaaa050`. HF-907 and HF-904 were read at `refs/operator/hf-907` and `refs/operator/hf-904` and are not merged. HF-205 and HF-212 are being built from the same base and cannot be read. No code of another story is copied. Each row is checked on the tree that holds both changes, whichever merges first.

The record path is ledger `write.rs` and `anchored.rs` with the gate's proposed `resource.rs`, `write_resource.rs` and `anchored_resource.rs` beside them. The shared places this story may touch are: core `gate.rs`, `gate/evaluation.rs`, `gate/profiled.rs`, `trust.rs`, `lib.rs`; ledger `lib.rs` and the record path; pep `lib.rs`, `chain.rs` and `facts.rs`; `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md`, the receipt and trust policy references, the two guides and their index; and `scripts/check-hf202-documents.py`. New behavior goes into new modules and entry points beside the existing ones. Design confirms the list.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-907 | `crates/handfest-approver`, `Cargo.lock`, `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md`, `docs/reference/cli.md`, the quickstart and folder guides | Keep its statements and this story's in the security model and status page. A profiled request is still refused before any prompt. Run the dependency and license checks on the merged lock file. |
| HF-904 | `crates/handfest-cli`, `plugins`, `ARCHITECTURE.md`, `docs/reference/cli.md`, the quickstart | No installed guidance claims that a shipped command enforces a profiled grant. A revocation made by its documented steps on a shared ledger refuses the gate. The CLI reference keeps its refusal wording for profiled grants. |
| HF-205 | core `gate.rs`, `gate/evaluation.rs`, `gate/profiled.rs`, `trust.rs`, `lib.rs` and the gate's judgment; ledger `lib.rs` and the record path; pep `engine.rs`, `lib.rs` and the gate; `ARCHITECTURE.md`, the security model, status page, receipt and CLI references | Selection among chains must not bypass the gate's order or its tenant, policy, scope and definition checks, and must charge only the chosen chain on the profiled path too. Recheck exports, which mandate IDs a refusal names, and whether its no-match outcome needs a row in [the order](#the-order-of-checks). Each story's statements stay in the shared documents. |
| HF-212 | core `gate.rs`, `gate/evaluation.rs`, `gate/profiled.rs`, `lib.rs` and the gate's judgment; ledger `lib.rs` and the record path; pep `engine.rs`, `lib.rs` and the gate; `ARCHITECTURE.md`, `docs/reference/decision-receipts.md`, `docs/reference/cli.md`, the embedding guide, security model and status page | It can record every value of FR-013. Its replay reaches the gate's judgment and not only `authorize_profiled_v2`. A trust policy and tenant are among its inputs, and its redaction keeps FR-014. Where it stores the inputs of a decision, those of a gate receipt commit in the same transaction as the receipt and its charges, on a plain and a witnessed ledger, for every permit and refusal whichever call appends it, the unverified-envelope refusal included. No gate receipt is left without them. |
| HF-911 | The statements that name it in `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md` and `docs/reference/cli.md` | Not started. This story changes no prompt code and leaves every such statement in place. |
| HF-103 | `crates/handfest-http/tests/hf903_http_tests.rs`, and this story's ledger and gate tests | It owns that target, which is sensitive to load on main. This story does not change it. A failure there during delivery is recorded as HF-103's. Recheck this story's concurrent tests under its changes. |

## Stale documents

These are refreshed once before the release rehearsal and are not edited by this story.

* [Product brief](../../docs/product-brief.md): the prerequisite sentence on line 130; the HF-203 row (136); the open question on issue 20 (252); the `handfest-core`, `handfest-ledger`, `handfest-pep` and `handfest-http` rows (272, 274, 275, 278); and the "Embedded resource authorization" gap row (288); with any line link into a source file that this story moves.
* [P-256 review packet](../../docs/reference/p256-review-packet.md): the digest rows and expected results of every listed file that this story edits, among core `lib.rs`, `gate.rs`, `gate/evaluation.rs` and `gate_errors.rs`. `scripts/check-review-packet.py` already fails at the planning base.

## Clarifications

Answers of the specify and clarify phases to the commission's design questions and to points found on review. Where more than one answer is defensible, the safer one is taken and the other recorded. These are planning choices and not operator approvals.

**Which order is safe, and who holds what?** (design question 1) Pure checks; then the view; then the observation from it; then one ledger transaction that judges, charges and commits; then the use of the same view; then release (FR-001, FR-002, FR-009). The server holds the view. The ledger holds its lock only while it commits, and no view or source code runs under it, so the only lock order is view before ledger. Charging before use can charge for a use that failed, which is the safer error: a use before the commit can act without a record or beyond a limit. If the resource changes, the view must already have excluded it or pinned a version (FR-011). Handfest cannot detect a view that breaks this. If the commit fails there is no use. If the use fails the charge stays, because Handfest cannot know how much of the effect happened. Alternatives: reserve, use and then confirm, which needs a second record and an expiry and belongs with HF-207; refund on failure, which lets a half-done effect repeat for free; or check the resource's version again before the commit, which leaves a gap before the use and, run inside the transaction, puts server code under the ledger lock.

**How is the safe order made the easy one?** The use is part of the gate call and runs inside it, so no permit leaves the call to be kept, replayed or forgotten (FR-010). A permit is not rechecked between commit and use, which follow each other directly; HF-208 owns rechecks for waits and streams. The alternative, returning a permit object that the server spends later, is more flexible and can be spent late, twice or on another state. A server can still reach its own data without the gate. No type of Handfest can stop that.

**What is atomic, and what is evaluated again?** (design question 2) The receipt, its charges and the reads they rest on are one transaction (FR-002). Observation is outside it, so a slow or blocked source delays only its own call and cannot deadlock the ledger. Inside, everything is judged again with the clock read there: proofs, revocations, policy, freshness, usage. Facts are not observed again; if they aged out while the commit waited, the call refuses them as stale. The alternative, observing inside the transaction, gives fresher facts and lets a server's source stop every writer. The ledger's existing bounded lock wait applies, and reaching it is an error.

**How do owners and profiles combine?** (design question 3) In the [order of checks](#the-order-of-checks), with one reason for each row. A policy rule names a resource kind, pattern and action; on a profiled grant those are the names of the one definition the gate holds (FR-007, FR-008). That settles what HF-201 and HF-202 left open. The policy is judged before the view is opened, so that anyone who signs their own grant over a resource cannot make the server read it. A request that the facts would also refuse therefore records the policy refusal. The policy still only refuses. Alternatives: judge the policy after a permit, as the unprofiled gate does, which lets strangers drive lookups; name profiles in the policy, which changes its format; or let one gate accept several definitions, which lets one policy name carry two meanings. A new revision of a definition therefore needs a second gate.

**Why are `ALLOW` and `ON` judged before the view?** HF-201's evaluator judges each grant's terms after the observations, grant by grant. A root's condition can then be tested on a resource that only a child's `ON` excludes, and the reason tells the holder of the narrowed grant the result. In an enforcing path that also locks and reads, the safer answer is to refuse on the signed scope first (FR-008). `authorize_profiled` and `authorize_profiled_v2` keep their order and bytes, so the gate's judgment has its own pure function for replay (FR-013). A permit is the same either way. The alternative keeps one order everywhere and documents the leak.

**How is the caller bound to the actor?** (design question 4) The server maps its authenticated principal to one actor key and one tenant and gives the gate both apart from the operation (FR-006). A key that is not the last grantee's is refused as actor mismatch, a tenant that is not the gate's as tenant mismatch, both before anything is opened. Handfest cannot check the server's authentication or mapping. A server that derives the gate and the caller's tenant from the same unchecked request field makes the tenant check empty, and the guide says so. The alternative, a signature by the actor key on every request, needs a new signed form and is not asked for.

**Single-tenant policies and unpinned use?** The gate accepts either tenancy of HF-108 and requires the caller's tenant to match it exactly. It has no unpinned mode: the commission requires pinned owners. Alternatives: require a multi-tenant policy, which makes a one-tenant server invent a name; or allow an explicit unpinned choice as the shipped commands do, which establishes no owner at all. A receipt names no tenant, and quotas follow the grant, as HF-108 records.

**What can an embedder tell about a refusal?** (design question 5) The typed fields of FR-012, from the judgment itself. This answers observation C6 of the [earlier revocation review](../../.brokkr/state/tasks/handfest-roadmap/REVOCATION-REVIEW.md) for this interface. The existing string `Verdict` stays. The server decides what of a refusal its own caller may see; the trust cause and revocation IDs can tell a probing caller how the server is configured.

**What does equivalence compare?** (design question 6) Verdict, receipt bytes, charges and returned data on equal ledger history, clock and blinding value (SC-012). Framing errors of each transport happen before the server core and are the adapter's own. The fixtures are not the shipped proxies; HF-209 compares deployed adapters.

**What of the version 1 ledger and a shared ledger?** (design question 7) A version 1 ledger takes no write until `handfest transition-ledger` has run, and the gate is no exception. A shared version 2 ledger works with no schema change: the profiled frame fits `receipts_v2.frame`. Shipped commands never permit a profiled chain, so they add only uncharged denials for it. A profiled grant that replaces an unprofiled one is another mandate with its own counters, starting at zero; the issuer revokes the old one. A program from before codes 30 to 47 cannot verify such a ledger. A witnessed ledger must be written through its witness: an unwitnessed permit on it stops later witnessed writes under strict witnessing, so the gate must work on the witnessed ledger too (FR-004). The alternative, supporting only the plain ledger and warning, is smaller and lets one server disable the witnessed writes of everyone who shares the file.

**Why not extend `GateEngine` or unprofiled grants?** `GateEngine` takes `VerifiedFacts`, for which no type separates server facts from arguments, and it refuses profiled chains. The new gate stands beside it and takes only profiled chains. The brief's "GateEngine embedding example" predates profiles; this reading keeps its intent. Unprofiled grants remain served by `GateEngine` without a view, and the guide says so.

**What stands behind the chain the gate is given?** Only the server's use of a verifier. [`VerifiedMandate::legacy`](../../crates/handfest-core/src/evidence.rs) is public and checks no signature, and [`GateEngine`](../../crates/handfest-pep/src/engine.rs) takes such values too, so the type does not show that anything was verified. The gate takes the same type and the duty is stated (FR-011). The alternative, a gate that takes signed envelopes and verifies them on every call, repeats the signature work, fixes the verifier in the call and needs no less trust in a server that owns the resource.

**Which judgment does an early refusal record?** The one made in the transaction that appends it (FR-005). [`decide_profiled`](../../crates/handfest-pep/src/facts.rs) returns the refusal of its first clock reading, but it records nothing. A recorded reason has to agree with the previous entry, the stored revocations and the time beside it, as design question 2 asks and as the ledger already does for its [early denials](../../crates/handfest-ledger/src/write.rs). Every refusal of a verified chain therefore authenticates the stored revocations first, also for rows 1 and 2, which judge none of them; a forged row is an error. An envelope that does not verify leaves no chain, so it is recorded as [`record_chain_unavailable_denial`](../../crates/handfest-pep/src/engine.rs) records it. The alternative, carrying the first reading's reason into a later write, can record a cause that no longer holds beside revocations it never saw.

**Which mandates does a refusal name?** (FR-005) Every one of the chain the gate was given, on every row, as the ledger's [early denial](../../crates/handfest-ledger/src/write.rs) does, so an audit shows whose grant was refused, also for a wrong tenant or an unavailable view. Row 2 includes a grant for which `try_mandate_id` fails. The receipt still names every ID, from `mandate_id`, which hashes the same canonical text without that check. Every mandate that can be built today has been validated, so no test can produce this case and no separate branch is wanted for it. An ID on a refused receipt says which text was presented and not that it was sound. An unverified envelope leaves no chain and names none. The alternatives, naming none before the grants are resolved or only those before the failing hop, leave the refused grant out of the record.

**May Handfest print what the use returns?** No (FR-014). In the example the use returns the code itself, and its error text may quote it. Handfest hands both to the server and prints neither. The alternative, showing them in the debug form of the outcome as most result types do, puts the confidential value in the first log line.

**What can the software not prove?** That the chain it was given passed signature verification; that the view holds anything still; that a source told the truth or a clock was right; that the server authenticated its caller, mapped them correctly or did only what was decided; that the resource has no other path; or that two ledger files do not both allow one grant's calls.

**What was checked, and from which sources?** The revision is `30965c255a88e464cb2a617bd68793737eaaa050`. HF-108, HF-201, HF-202, HF-110 and HF-903 are on it. These reads needed no further question.

| Subject | Finding | Source |
| --- | --- | --- |
| Actor and authority | The evaluator compares the request's actor key with the last grantee's. A policy names owner keys by tenant and can only refuse. No shipped entry point applies a policy to a profiled chain. | [evaluation](../../crates/handfest-core/src/gate/evaluation.rs), [trust policy](../../crates/handfest-core/src/trust.rs), [HF-201 delivery record](../../docs/reference/domain-profile-delivery.md) |
| Trust inputs | Observations cannot be built from arguments or `VerifiedFacts`. The blinding value comes from the host. | [observations](../../crates/handfest-core/src/profile/observation.rs), [embedding guide](../../docs/guides/embedding-facts.md) |
| Normal and refusal paths | The rows of the order of checks map to assigned version 2 codes. No new code is needed. | [code table](../../crates/handfest-core/src/receipt/mod.rs) |
| Atomic write and compatibility | A version 2 receipt goes into `receipts_v2.frame` as it is, and the charges are the receipt's own. A writable open refuses a version 1 ledger. No schema change is needed. | [write path](../../crates/handfest-ledger/src/write.rs), [ledger open](../../crates/handfest-ledger/src/sqlite.rs) |
| Witnessed ledger | Strict witnessing refuses a tail with an unwitnessed permit. The existing hooks anchor `VerifiedFacts` evaluations only, so design adds a profiled entry beside them. | [witnessed writes](../../crates/handfest-ledger/src/anchored.rs), [tail rule](../../crates/handfest-ledger/src/witness_audit.rs) |
| Concurrency | A writable handle waits at most 5 s for a lock. The write lock outlasts a witnessed commit until the checkpoint is published and is released before the gate's use. | [ledger handle](../../crates/handfest-ledger/src/sqlite.rs) |
| Boundaries | Synchronous Rust, as every existing entry point is. Waits, streams, several chains, windows, retries and stored inputs stay with their stories. | the commission, [HF-203 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-203.md) |
| Measurable success | Each case of the brief has a criterion: owner, actor and tenant mismatch in SC-004; child narrowing and the code-only read in SC-005; missing evidence in SC-004 and SC-006; changed resource state in SC-007 and SC-008; equivalence in SC-012. | the brief |

Not read or not run in this phase: the public issue 20 and the swarmail issues that the brief links, for lack of network access, so the commission's account of issue 20 is what the requirements rest on; and no build or test, so the fixture compatibility notes in the brief are for design and delivery to confirm on the prepared tree.
