# HF-202 · Decide from trusted resource facts and keep their provenance

## Scope

A resource server can decide a request on a profiled grant from facts that the server sourced itself, bind where each fact came from into the decision receipt, and let an auditor reproduce that decision offline. [HF-202 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-202.md) · [Issue 20](https://github.com/feedback-loop-ai/handfest/issues/20), gap 1

In scope: the embedding interface for server-sourced facts; the binding and freshness of each observation; one refusal for each defect in the evidence; a profile-aware version 2 evaluator; a version 2 code for missing profile context and for each profile refusal without an exact existing code; the extension of the evidence digest; redaction; and the guide that answers issue 20. It builds on the profile, observation and offline decision types of [HF-201](../074-hf-201/spec.md) and the receipt contract of [HF-109](../071-hf-109/spec.md). No second fact or profile model is added.

Non-goals:

* The full embedding example with pinned roots and a stable view of the resource through use (HF-203).
* Set-returning operations (HF-204), several chains for one actor (HF-205) and time windows for quotas (HF-206).
* Storage and replay of recorded inputs (HF-212). This story defines what must be recorded and proves that it reproduces the decision.
* Enforcement of profiled grants by any shipped command or proxy. `handfest check`, `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request` and the approver keep refusing them, and the documents say so.
* A ledger write path for profiled decisions, any ledger schema change, any new dependency and any network access. If design finds that one is needed, it stops and reports it.
* A freshness clause in the mandate language.

**Is this a supported use?** After this story, *deciding* is: a server may link `handfest-core` and `handfest-pep` and be the source of the deciding facts through the new interface, under the duties in [the clarifications](#clarifications). *Enforcing* a profiled grant is not yet: nothing here commits the charges, pins the owners of the resource or holds the resource still between the observation and its use. HF-203 owns that contract.

## Assumptions

* The host selects the trusted profile definitions, authenticates each source before it names it, and passes only chains whose root signers it trusts.
* A decision concerns one resource, the resource of the request. A fact about something else, such as a build status or the actor's standing, is supplied as a statement about that resource.
* HF-201 is not released: the repository has no release tag. Its Rust observation type may change shape. Its signed text, existing definitions, digests and receipts may not.
* Times are whole UTC seconds. Tests use synthetic values, disposable keys and fixed clocks.

## User scenarios

### US1 Decide from facts the server sourced (P1)

Given a mail grant that limits `message.size` and a server whose source reports the size of the message in `mailbox/dispatch`, observed just before the decision, when the server asks for a decision on a `mail.send` request for that mailbox, then it receives a permit, a sealed version 2 receipt, the observations used and the decision time. The interface has asked the source about that mailbox and no other.

Given the same grant and a caller who puts `message.size` in a tool argument, when the server's source reports nothing, then the decision is refused as missing evidence. The argument has no typed way into the decision.

Given a definition that allows 300 seconds of age for a fact and a host that allows 60, when the observation is 90 seconds old, then it is stale. A host limit of 600 seconds does not widen the definition's 300.

### US2 Refuse defective evidence with a stated reason (P1)

Given a grant that needs `object.size`, when the only observation concerns another object, then the request is refused as evidence for another resource and nothing is charged.

Given two allowed sources, when one reports 32 bytes and the other 33, then the request is refused as conflicting, whichever was supplied first and even if both values satisfy the grant. When both report 32 bytes and each observation is current, the values agree and the grant is applied to 32.

Given one current and one stale observation of the same value from two sources, when the server asks for a decision, then the stale one refuses the request. A host cannot pass by adding a good observation beside a bad one.

### US3 Reproduce a decision offline (P1)

Given the recorded signed chain, definition, request, observations, revocations, prior usage, decision time, previous receipt hash and blinding value of an earlier permit or denial, when an auditor evaluates them on a machine with no network, without reading a clock or asking a source, then the receipt bytes and the evidence digest are identical to the recorded ones.

Given a profiled chain sent to a version 2 evaluator that has no profile definition, when it decides, then the receipt carries the code for missing profile context and no longer `InvalidMandate`. Given a receipt written before this story, when the new reader verifies it, then its bytes, hash and evidence digest are unchanged.

### US4 Keep values out of records and state what stays unproved (P2)

Given an observation with a synthetic confidential value, when the decision, its errors and the debug form of every value that holds it are inspected, then the value appears in none of them.

Given an auditor who holds only the receipt and can list the few values a fact may take, when they try each one, then they cannot match the evidence digest without the blinding value.

Given an embedder who reads the guide, when they look for what Handfest guarantees about their facts, then they find that it cannot show that a source told the truth or that a clock was right.

## Failure cases

The first failing check gives the reason. Runtime proof, actor and revocation checks come first, then request syntax, the request's vocabulary, the required observations and the signed grants, as in HF-201. Required fields are visited in ascending path order, each at the earliest hop that needs it. Within one field the checks run in the order of the table, and each check runs over all of the field's observations before the next one starts. The order in which observations were supplied never changes the result.

| Condition | Reason | Version 2 code |
| --- | --- | --- |
| Profile-blind evaluator meets a chain fully pinned to one definition | `profile_context_required` | 30 |
| Undeclared action | `profile_undeclared_action` | 31 |
| Undeclared resource kind | `profile_undeclared_resource_kind` | 32 |
| Action does not apply to the kind | `profile_incompatible_action_resource` | 33 |
| Resource ID outside the kind's scope | `profile_resource_out_of_scope` | 34 |
| Absent: nothing was supplied for a required field | `profile_fact_missing` | 35 |
| Duplicate: two observations from one source, two unverified claims, two unknown answers, or an unverified claim beside anything else | `profile_duplicate_observation` | 36 |
| Unverified: a claim without an authenticated source | `profile_fact_unverified` | 37 |
| Unknown value: a source was asked and could not establish it, or failed | `profile_fact_unknown` | 38 |
| Unknown source: not a producer the definition allows | `profile_fact_producer` | 39 |
| Made under another definition | `profile_fact_profile` | 40 |
| About another resource kind or ID | `profile_fact_resource` | 41 |
| Invalid value | `profile_fact_value` | 42 |
| Wrong scalar type | `profile_fact_type` | 43 |
| Wrong unit | `profile_fact_unit` | 44 |
| Future-dated: observed after the decision time | `profile_fact_future` | 45 |
| Stale: as old as the limit that applies, or older | `profile_fact_stale` | 46 |
| Conflicting: sources that each pass report different values | `profile_fact_conflict` | 47 |

Signed-term refusals keep the existing codes: action 14, resource 15, predicate 19, call overflow 20, calls exhausted 21, negative limit 22, negative delta 25, negative prior sum 26, sum overflow 27 and sum exceeded 28. Code 29 stays unassigned here: the unmerged HF-110 takes it for `TrustPolicy`.

## Functional requirements

- **FR-001** (US1) `handfest-core` must hold the observation data and every rule that judges it, with no I/O and no clock, by extending HF-201's observation and fact types. `handfest-pep` must own the embedding interface: a source that the server implements, and a decision call. At a first reading of the host's clock the call applies every check that comes before the observations: runtime proof, actor, revocation, request syntax and request vocabulary. If one fails, it asks no source and returns that refusal, decided at that reading. Otherwise it asks the source once for the facts of the request's resource and then reads the clock again for the decision time. These checks are the evaluator's own, not a second copy. The call returns the sealed version 2 receipt, any typed refusal, the observations used and the decision time. It records nothing and charges nothing, and its documentation must say so.
- **FR-002** (US1) Types and entry points alone must keep an action argument, a static fact, a tool argument, a request field and an existing `VerifiedFacts` value out of the profiled decision. No conversion from any of them to an observation may exist, the request type carries no fact, and no profiled entry point accepts an unbound value.
- **FR-003** (US1) Every value observation must bind value, unit (or its declared absence), source, resource kind and ID, observation time, host freshness limit and profile digest. None may be omitted or defaulted when it is constructed. Every profiled decision, version 1 included, must check all of them. The resource must equal the request's kind and ID byte for byte, and the digest must equal the one the chain pins.
- **FR-004** (US1) The host must state a freshness limit on every observation. A definition may add a positive limit in whole seconds to a fact, though not to `context.time`. The smaller of the two applies; neither can widen the other, and a grant cannot set one. An observation is current only while `observed_at <= now < observed_at + limit`, with no clock-skew allowance. A definition without the new member keeps its bytes, digest and meaning. An earlier verifier refuses a definition that has it. Every surface that shows a fact's constraints for review must show the limit.
- **FR-005** (US1) The host must supply revocations, prior usage, the previous receipt hash and the blinding value explicitly, with no default. The guide must show the way from signed envelopes to a resolved profiled chain with the same signature and post-verification checks the enforcement points apply. Their refusal of profiled chains is unchanged.
- **FR-006** (US2) Each condition in [Failure cases](#failure-cases) must refuse with its own reason and version 2 code, in the stated precedence, charge nothing and return the same result under every supply order. Every observation supplied for a required field must pass every check.
- **FR-007** (US2) Two observations that pass conflict when their typed values differ, with decimals compared as exact numbers. A duplicate must refuse even when the two are identical and even when the host ignored the error it received on supplying the second.
- **FR-008** (US2) A source that fails as a whole gives the unknown result for every required field, and its own error text must not reach any Handfest output. Observations for fields that no grant needs, and any observation for `context.time`, are not read: the trusted gate time stays the only clock fact.
- **FR-009** (US3) A profile-aware version 2 evaluator must decide a resolved profiled chain with the same checks, first refusal and charges as the version 1 profiled decision. Its code identifies the same failure as the version 1 reason. It takes no trust policy and establishes no owner binding or evidence requirement.
- **FR-010** (US3) Version 2 evaluators without a profile definition must record code 30 where they recorded `InvalidMandate` for missing profile context. Only the code changes: the evidence digest of that denial stays the same. `InvalidMandate` keeps its other meaning, and mixed or differing pins still give `Attenuation`.
- **FR-011** (US3) Every existing version 1 and version 2 receipt must keep its bytes and hash and verify as before, and every evaluation of an unprofiled chain must give the same bytes and evidence digest as before. An earlier reader rejects a receipt with a new code as an invalid refusal code and cannot verify anything after it; the reference must say so.
- **FR-012** (US3) For a profiled decision that passes the runtime, revocation and request syntax checks, the one evidence digest must add the profile digest, the blinding value and, for each required field up to and including the first refused one, every observation supplied for it or a distinct mark for absent, unverified and unknown. For an observation it binds all the parts of FR-003 and the definition's limit. It is independent of supply order. Existing entries and their encoding are unchanged.
- **FR-013** (US3) The documented inputs and framing must suffice to reproduce the decision, receipt bytes and digest offline, with the recorded decision time and no clock, source or network. The inputs include the order in which revocations were added and the anchor verification policy.
- **FR-014** (US4) No observation value and no blinding value may appear in a receipt, error, refusal detail, log or display or debug output of any value this story adds or changes. The documented exception is the existing one: the amount of a sum quota is published as the charge. The verdict and code also tell a receipt holder whether the signed condition was met.
- **FR-015** (US4) Every profile-aware version 2 decision must require a 32-byte blinding value from the host, so that a low-entropy value cannot be confirmed against the digest without it. The documents must state the host's duties: a fresh unpredictable value for each decision, kept with the recorded inputs and protected like them. Handfest cannot check that it was random.
- **FR-016** (US4) The guide must answer issue 20 and state: the supported use and its limit; the host's duties for facts; that Handfest cannot show that a source told the truth, that its clock or the host's was right, that the source was asked, that a source name belongs to whoever supplied the value, or that the resource stayed unchanged; that the shipped commands refuse profiled grants; that the receipt publishes the amount of every summed field, so a confidential value must not be summed; and that for unprofiled grants no type separates server facts from arguments, and a version 1 predicate failure quotes the rejected value. The duties include those on the actor, on source lookups and on values that depend on the actor or action, as in [the clarifications](#clarifications).
- **FR-017** (US4) The receipt reference, profile guide, security model and status page must be true at the delivered revision. [Stale documents](#stale-documents) are listed and left unchanged. The [recheck list](#integration-rechecks) is carried into the delivery record.

## Success criteria

- **SC-001** (US1) With both shipped examples, a fixture source and a test clock, the embedding call permits the allowed request and returns a receipt that verifies. The source records exactly the request's resource. A source that stamps observations from an advancing clock while it answers is accepted, which fails if the decision is taken at the first reading. For a revoked chain, an expired chain, another actor's key, a malformed request field and a resource outside the vocabulary, the source is not asked and the refusal is the core evaluator's.
- **SC-002** (US1) Compile-checked examples show that `VerifiedFacts`, a bare scalar, a request field and a policy-map fact cannot be passed where an observation is required, and that an observation cannot be built with any part missing. Each rejected program differs from an accepted one only in that part, and adding a conversion makes the check fail.
- **SC-003** (US1) Test age one second below the limit, at it and above it, a zero host limit, the host stricter, the definition stricter, equal limits, and an observation one second in the future, each with the exact result. The shipped example definitions keep their digests.
- **SC-004** (US2) For every row of the failure table, a case that differs from a permitted control in one respect gives the exact reason, hop, field, version 2 code and no charge, through the embedding call where a source can produce it and through the core evaluators otherwise. Removing that row's guard on a disposable copy fails the case.
- **SC-005** (US2) Every ordering of several observations gives identical receipt bytes. A case with two defects shows the precedence of each adjacent pair of rows in the [failure table](#failure-cases) that one request and its observations can violate together. Three adjacent pairs exclude each other by definition, so no case is required for them: missing profile context arises only in a profile-blind evaluator, which checks no vocabulary; an absent field has no item to duplicate; and an unverified claim beside an unknown answer is a duplicate. Two pairs need several observations: future before stale takes a future-dated one and a stale one, and stale before conflict takes two current sources that differ and a third that is stale. Agreeing sources permit, differing ones conflict, and an ignored duplicate error still refuses.
- **SC-006** (US3) The code table is tested for every byte from 0 to 255, with names. Every profiled version 1 reason is matched to its version 2 code, and every profile-blind version 2 evaluator gives 30 for a chain fully pinned to one definition.
- **SC-007** (US3) The frozen receipt and evidence vectors that exist at the prepared revision `896b7b23d393e97cd0a7a4a8ed08d57b5d7f1d50` reproduce unchanged. A reader built from that revision in a disposable copy rejects a frame with each new code and keeps its cursor state.
- **SC-008** (US3) A committed fixture of recorded inputs reproduces frozen receipt bytes for a permit and a denial. A test-only encoder, independent of production, computes the same digests from the documented framing. Changing any one bound part, on a permit or between two refusals of the same code, changes the digest; changing an unread field does not.
- **SC-009** (US4) Synthetic canary values placed in every value position and in the blinding value appear, raw or hex encoded, in no receipt, error, refusal, display or debug output, except a declared sum charge. New production code prints and logs nothing. Two decisions that pass the runtime, revocation and request syntax checks and differ only in blinding value have different digests.
- **SC-010** (US4) The existing refusal tests of every shipped command and proxy still pass with profiled chains. A reproducible document check fails when any statement in FR-016 or FR-017 is removed from its named document on a disposable copy, and no tracked file added or changed here describes how an open prompt defect works.
- **SC-011** (US4) Format, lint and tests pass for default and all features. Line and branch coverage counts only code this story adds or changes, with a written reason for anything unreached. Each acceptance case fails when its guard is removed on a disposable copy that uses its own `CARGO_TARGET_DIR` outside this checkout's target directory and is deleted afterwards. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. A failure of a test outside the story is recorded with its output and owner. Every medium or higher finding is resolved.

The only existing expectations this story makes false are these, and each is restated to check at least as much: the `InvalidMandate` assertions for missing profile context in core `domain_profile_gate_tests.rs` become code 30; the wire-table fixtures gain the new codes; and tests that build an observation supply its new parts.

## Integration rechecks

The planning base is `896b7b23d393e97cd0a7a4a8ed08d57b5d7f1d50`. HF-110, HF-907 and HF-904 were read at their `refs/operator` heads (`96cd317`, `c94994c`, `183ab21`) and are not merged. None of their code is copied. Each row is checked on the tree that holds both changes, whichever merges first.

| Story | Recheck |
| --- | --- |
| HF-110: code table | Keep its 29 `TrustPolicy` and this story's 30 to 47: the closed enum, its decoder, names and evaluated subset in core `receipt`, the table and range in the receipt reference, and the wire-table fixtures in `receipt_v2_oracle.rs` and the codec and gate tests, where HF-110 adds its own skip arm. Without HF-110, 29 is rejected as unassigned. |
| HF-110: gate | In `gate.rs` and `gate/evaluation.rs` it makes the version 2 sink carry the reason and adds `authorize_v2_with_reason` and `authorize_v2_admitting`. The profile-aware evaluator must return the version 1 reason the same way and must not pass through a trust policy. `gate_errors.rs` maps missing context to 30 in both trees. |
| HF-110: ledger | An evaluated decision write goes through `authorize_v2_with_reason`, or through `TrustBinding::authorize` under a policy, and both reach `authorize_v2_admitting`. So a profiled chain given to `handfest check` or a ledger call is recorded with code 30 and the stored reason `profile_context_required`. Recheck each profile-refusal test of the ledger, engine and commands. An earlier program cannot verify or audit a ledger that holds such a record; state this in the compatibility notes. The ledger takes `VerifiedFacts` only and gains no profiled write path here. HF-203 adds one, and the receipt of this story must fit the existing frame column without a schema change. |
| HF-110: trust policy | `TrustBinding::authorize` then returns version 2. A profiled chain must still be denied by the gate with code 30 before any policy rule, and `forecloses` must still refuse it. |
| HF-110: files and documents | Both add to core `receipt/mod.rs`, which is near the size limit, and to the receipt reference, security model and status page. The merged files stay within the limits and the statements stay true. |
| HF-907 | It changes the approver and several guides. A profiled request is still refused before any prompt, and its statements in the security model, status page and CLI reference remain. |
| HF-904 | It changes the CLI, installer, plugins and guides. No installed guidance claims that profiled grants are enforced, and the CLI reference keeps the refusal wording. |
| HF-911 | Not started. This story changes no prompt code and leaves its statements in place. |

## Stale documents

These are refreshed once before the release rehearsal and are not edited by this story.

* [Product brief](../../docs/product-brief.md): the HF-109 and HF-202 roadmap rows; the open question on the embedded resource server (issue 20); the `handfest-core` and `handfest-pep` member rows; the "Repeating a decision offline" and "Embedded resource authorization" gap rows; and every line link into a source file that this story moves.
* [P-256 review packet](../../docs/reference/p256-review-packet.md): the digest rows and expected results for whichever of core `lib.rs`, `gate.rs`, `gate/evaluation.rs` and `gate_errors.rs` this story edits. Its check fails for them until it is reissued. Its scope statements stay true.

## Clarifications

Answers of the specify and clarify phases to the commission's design questions and to points found on review. A choice takes the safer option and records the other.

**Where does the interface live, and what do types rule out?** Data and rules live in `handfest-core`, beside HF-201's types, because the digest and the replay must be pure. The source a server implements and the call that uses it live in `handfest-pep`, which already owns the clock seam, so the core stays without I/O ([house rules](../../docs/house-rules.md), sections 1 and 7; [HF-201 observation type](../../crates/handfest-core/src/profile/mod.rs)). FR-002 rules out every existing fact channel by type. Types cannot stop a server author from copying an argument into an observation and naming a trusted source; that stays a host duty. Alternatives: a new crate, which adds a public surface without a second consumer; or the interface in the core alone, which leaves the order of source and clock to each host.

**What does one observation bind, and who sets freshness?** Value, unit, source, resource kind and ID, observation time, host limit and profile digest (FR-003). The host always sets a limit, because it knows its sources. The definition may set one, and the grant pins the definition, so the issuer signs that bound. The smaller applies, so a disagreement can only tighten. Alternatives: host only, which gives the issuer no say; a required limit in a new definition schema, which forces every definition and grant to be reissued; a clause in the grant, which changes the mandate language. All profiled decisions require the binding, the version 1 call included, because an unbound second path would let evidence for one resource decide another. This breaks source compatibility for library callers of HF-201's observation type. The alternative keeps the old shape for version 1 and leaves that hole.

**How do defective observations fail?** As in [Failure cases](#failure-cases). Sources conflict when observations that each pass report different typed values; one allowed source is still enough. HF-201 refused any second observation of a field. A second source is now accepted, so that disagreement can be seen. Any defective observation of a required field refuses it, and so does any unknown answer. The alternative, ignoring bad observations when a good one exists, is more available and lets a host or a broken source hide a disagreement. No skew allowance is given; a host that needs one stamps observations with its own clock. Each refusal has its own code because [HF-109](../071-hf-109/spec.md) requires version 2 to identify the same failure as version 1. The alternative, one generic evidence code, keeps the table small and leaves a receipt that cannot say why.

**How does the digest grow?** By new entries that only a profiled decision records (FR-012), inside the same single digest, so existing digests stay valid ([receipt reference, section 3](../../docs/reference/decision-receipts.md)). The recorded inputs of US3 reproduce it with no clock or network. The alternative, a second digest, changes the receipt layout.

**What about confidential values?** The digest is unkeyed, so a value from a small set could be guessed ([receipt reference, section 4](../../docs/reference/decision-receipts.md)). The host must supply a blinding value inside the digest (FR-015). Offline reproduction is kept, and equal evidence is no longer linkable across decisions with different blinding values. The alternatives are to document the risk only, or an optional value, which hosts would omit; or generation by the library, which needs randomness the core must not have and `std` does not offer. Raw values in unprofiled version 1 reasons are part of existing receipt bytes and are not changed; confidential facts belong on profiled grants.

**Who is the actor, and who authenticates it?** The gate only compares the request's actor key with the actor of the last mandate ([shared evaluation](../../crates/handfest-core/src/gate/evaluation.rs)). The shipped programs take that key from the operator who launches them ([security model](../../docs/security-model.md#1-threat-model--trust-boundaries)). The same duty falls on an embedding server: it sets the actor key from its own authentication of the caller, never from data the caller states, and it then performs only the action it asked about, on that resource. Handfest cannot check either.

**What does an observation not bind?** It binds no actor and no action. The commission lists what one observation binds, and both are in the request, the receipt and the evidence digest. A value that depends on who asks or what is asked, such as the actor's standing, is tied to them only by the host, which must not reuse it for another actor or action. The alternative, binding both into every observation, is stricter and goes beyond the commission's list.

**When is the source asked?** Only after every check that comes before the observations has passed (FR-001). A revoked or expired chain, another actor's key, a malformed request or one outside the profile's vocabulary then causes no lookup. The decision time is read after the lookup, because an honest observation made during it would otherwise be future-dated. This does not promise that the source is asked only about requests the grant allows: the signed `ALLOW` and `ON` terms are judged after the observations ([HF-201's order](../../crates/handfest-core/src/gate/evaluation.rs)). A lookup must therefore still change nothing and reveal nothing to the caller. Alternatives: ask on every call and read the clock once, which is simpler and lets a revoked agent make the server read a resource of the agent's choosing; or judge the signed terms first too, which changes the first reason HF-201 gives. The ledger already applies the runtime and revocation checks outside the gate, to choose the reason of a pre-gate denial ([pre-gate reason](../../crates/handfest-ledger/src/lib.rs)). The commission's rule to take the safer answer decides it.

**Does an unknown answer name a source?** No. Like an unverified claim it names only its field: FR-003 binds its parts on value observations, and the digest records a mark (FR-012). A source that consults several back ends therefore reports one unknown answer for a field, not one for each, or the field is refused as duplicate. A source that fails as a whole has no other name to give. The alternative, one unknown answer for each source name, records which back end failed and keeps the reason unknown. Both refuse.

**What of concurrent decisions?** The embedding call records and charges nothing (FR-001), and no ledger write path takes observations, so two decisions made on the same prior usage can both permit. Serializing the decision, its charges and the use of the resource is HF-203's contract ([HF-203 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-203.md)). The host must not treat the permit as enforced. Revocations and prior usage are taken as the host supplied them before the lookup, so a revocation that arrives during it is not seen.

**Is a linked `handfest-core` and `handfest-pep` enough to verify a profiled chain?** Not with the present loaders. [`verify_mandate_chain_with`](../../crates/handfest-pep/src/chain.rs) refuses a profiled chain, so a host verifies each envelope through `handfest-anchors`, with its post-verification check, and then resolves the chain. Design chooses between documenting those calls and offering one loader in `handfest-pep`. Either way the existing loader keeps refusing, and no signature or post-verification check may be missing (FR-005).

**Why a new code in version 2 and not a new receipt version?** The commission and [HF-201's delivery record](../../docs/reference/domain-profile-delivery.md) ask for a version 2 refusal code. Existing frames stay byte for byte as they are (FR-011). The alternative, a new version header, would make an earlier reader report an unsupported version rather than an invalid code, and would change every new receipt, unprofiled ones included.

**What changes for a replayed profile-blind denial?** Verification of a stored receipt with `InvalidMandate` is unchanged. Evaluating the same inputs again with the new release gives code 30, so another receipt hash, with the same evidence digest (FR-010). The reference must say so. No shipped writer on the planning base records version 2 ([receipt reference](../../docs/reference/decision-receipts.md)).

**Which observed value does a receipt publish?** The amount of each summed field, as the exact charge of a permit ([receipt reference, charge rules](../../docs/reference/decision-receipts.md#charge-rules)). HF-109 requires that commitment and the quota counters rest on it, so redaction does not reach it. The host must treat a summed field as disclosed to every holder of the receipt and must not sum a confidential value (FR-016). The alternative, hiding or blinding the charge, changes the receipt contract and leaves the quota unverifiable.

**What must be recorded for replay beyond the values?** The order in which revocations were added to the snapshot: of two proofs of one revocation with the same cutoff the [first one stays](../../crates/handfest-core/src/revocation.rs), and the digest binds the start of its proof window. Also the anchor verification policy used to verify the envelopes (FR-013). The alternative, sorting inside the snapshot, would change the digest of existing evidence.

**What does a refusal before the request's vocabulary put in the digest?** A runtime, revocation or request syntax refusal reads no observation and adds no new entry (FR-012). Its digest is formed as before and is not blinded. It holds no observation value.

**Why is code 29 left out?** The unmerged HF-110 (`refs/operator/hf-110`, `96cd317`) assigns it to `TrustPolicy`. Starting at 30 keeps one meaning for each byte, whichever change merges first. Until HF-110 merges, 29 is rejected.

**What was checked and needed no new answer?** Delivery prerequisites: HF-201 and HF-109 are on the planning base, the repository has no release tag, and no requirement needs HF-110, a ledger schema change, a new dependency or a network. An observation time outside the range of timestamps needs no rule of its own: FR-004's two comparisons judge any value exactly, and a host able to state such a time can as well state any limit. Freshness boundaries, the precedence of the failure table, supply order, the meaning of conflict and the enforcement by shipped commands are settled in the requirements and in the other answers of this section.

**What can the software not prove, and what must the host guarantee?** It cannot prove the items listed in FR-016. The host must: authenticate each source before naming it; take values from its own authoritative state and never from the caller; bind each value to the resource it was read for, using one stable ID form; state an honest observation time and a limit that fits how fast the value changes; ask every source it relies on, not a preferred one; treat request identifiers as untrusted when it looks them up; pass current authenticated revocations and true prior usage; accept only root signers it trusts; and not count the decision call as an enforced permit. For unprofiled grants, `GateEngine` still takes `VerifiedFacts`, and only the host keeps arguments out of them.

**How does a trust policy meet a profiled grant?** It does not in this story: the new evaluator takes none, and every policy path still refuses a profiled chain. [HF-201's delivery record](../../docs/reference/domain-profile-delivery.md) asked HF-202 to settle the meaning of policy patterns before letting a profiled grant through a policy. The answer is that pinned owners and profiles are combined by HF-203, which settles it there. The alternative, applying a policy to profiled decisions now, takes HF-203's scope and overlaps HF-110's changes to the policy ruling.
