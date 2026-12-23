# HF-205 · Choose one eligible grant deterministically

## Scope

An actor who holds several independent chains can present them together, and Handfest charges exactly one of them, chosen by a rule that the user can predict and an auditor can repeat. [HF-205 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-205.md) · [Issue 20](https://github.com/feedback-loop-ai/handfest/issues/20)

Today every enforcement point takes one chain. A second chain cannot be offered: two roots passed to `--chain` are judged as one broken chain, which `check` denies and the library and proxies refuse to load.

In scope: the order among candidate chains; the choice inside the ledger's one exclusive write transaction; the treatment of each way a candidate can fail; the record and explanation of a permit and of no match; limits on candidates; a pure selection rule in `handfest-core`; a ledger operation, with and without a trust policy and a checkpoint witness; a library entry point in `handfest-pep` for embedders; and repeated `--candidate` options of `handfest check`.

Non-goals:

* Combining chains in any way. A request is permitted by one whole chain or not at all.
* Candidates in `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request`, `handfest verify` or the approver, and in installed harness guidance and hooks. Each keeps one `--chain` and its behavior.
* A signed priority between grants, a choice by remaining quota, or a way for a request to name the grant it wants spent.
* Candidates that pin a domain profile, and the embedded server contract (HF-203).
* Time windows for quotas (HF-206), idempotent retries (HF-207) and replay (HF-212). This story leaves the seams in [Integration rechecks](#integration-rechecks) and implements none of them.
* A ledger schema change, a new receipt field, a new refusal code, any change to the version 1 or version 2 frame or evidence framing, and any new dependency. If design finds that one is needed, it stops and reports it.

Terms used below. A **candidate** is one whole chain, root first, as `--chain` takes it today. A **candidate set** is the chains offered for one request. A candidate is **eligible** when the existing gate permits the request on that chain alone, from the usage, revocations and time of the deciding transaction, and the installed trust policy, if any, admits it. **No match** is a set of two or more of which none is eligible.

## Assumptions

* The operator or embedding host chooses the candidate set from a source the requesting actor cannot write. Offering a chain offers its whole authority. In particular, offering a parent chain beside a narrower child chain lets the actor use what the child did not allow.
* The request, the gate-verified facts, the extra revocations, the trust policy and the decision time are one set of values for the whole request, obtained as they are today. A fact describes the request, not a chain.
* The size of one signed document and the number of stored revocations are bounded as they are on the single-chain path. This story adds no bound on either.
* The planning base is `30965c255a88e464cb2a617bd68793737eaaa050`, which holds the version 2 ledger of HF-110, the trust policy of HF-108, stored-revocation authentication of HF-903 and the profile work of HF-201 and HF-202. No release tag exists, so new library types may still change shape.
* Tests use synthetic values, disposable keys and ledgers, and fixed clocks.

## User scenarios

### US1 One eligible grant is chosen and only it is charged (P1)

Given two chains for one actor that both allow a request, each with its own root and a call limit of 5, when `handfest check` receives both as candidates, then it permits under the chain that sorts first, names that chain's mandate IDs in the output and the receipt, and raises only that chain's counters. The counters of the other chain do not change.

Given the same two files in the other order, when the same request is checked against a copy of the same ledger with the same decision time, then the chosen chain, the receipt bytes and every ledger row are identical.

Given the first chain has one call left and the second has one call left, when two programs send the request at the same moment, then both are permitted, one under each chain. Given only the first chain is offered beside an expired one, when the two programs race for its last call, then exactly one is permitted.

### US2 A candidate that cannot serve is passed over (P1)

Given a first chain that is expired, a second that is revoked, a third whose call quota is used up and a fourth that allows the request, when all four are offered, then the fourth is charged and the first three are not.

Given the first chain has 10.0 USD left of a summed limit, when the request is for 20.0 USD and a later chain has room, then the later chain is charged. The order is the same for every request; the request decides which chains can serve it.

Given a candidate file whose signature does not verify beside a chain that allows the request, when the request is checked, then nothing is decided, recorded or charged.

### US3 A refusal of all candidates is explained and recorded once (P1)

Given three chains that each refuse a request for a different reason, when they are offered together, then one denial is recorded and nothing is charged, and the output and the stored reason list each chain's mandate IDs with its refusal code, in the selection order.

Given a chain whose condition rejects a synthetic confidential value, when it is offered with another chain and neither is eligible, then that value appears nowhere in the output, the stored reason or the receipt.

Given an auditor who reads the ledger, when the record is such a denial, then the reason shows that several chains were offered and why each failed. When the record is a permit, the ledger does not show whether other chains were offered.

### US4 Nothing changes for one chain (P2)

Given the same inputs as before this story, when `handfest check --chain`, the three proxies or an existing library call decides, then verdict, reason, output, receipt bytes, entry hash and counters are what they were at the planning base.

Given a candidate set of one chain, when it is decided, then the receipt and the stored reason equal those of the single-chain path for that chain.

## Selection rule

1. **Admit the set.** Check the limits, then verify every candidate completely: each signature, the chain structure and narrowing that `GateEngine::new` requires today, and no profile pin. Refuse two candidates with the same sequence of mandate IDs. One failure refuses the whole request.
2. **Order it.** Compare two candidates mandate ID by mandate ID from the root, as raw digest bytes (the same order as their lowercase `sha256:` text). The first difference decides. A chain that is a prefix of another comes first. The order uses nothing else: not input order, file names, usage, time, revocations or envelope fields.
3. **Read once.** Inside one exclusive write transaction, authenticate the stored revocations and read the usage of every mandate of every candidate.
4. **Choose.** Take the candidates in order and judge each one alone with the unchanged gate, then the trust policy. The first eligible one is chosen and no later one is judged.
5. **Record once.** Append one receipt and apply its charges, in that same transaction. If that fails, the request is refused; the next candidate is not tried.

## Failure cases

**The whole request is refused**, with nothing decided, recorded or charged, when any of these holds. A ledger file that did not exist is not created by a refusal that needs no ledger to find.

| Condition | Note |
| --- | --- |
| No candidate, more than 16 candidates, or more than 64 mandates over all candidates | Checked before any candidate file is read, signature verified or ledger opened |
| Two candidates with the same sequence of mandate IDs, the same file twice included | Envelopes of the same texts share every counter, and a receipt could not say which was used |
| A candidate that cannot be read or parsed, or one with a bad signature or unknown anchor | Skipping it would move spending to another chain |
| A candidate with an unsound structure: empty, a root with a parent, or a child that widens or does not link | As `GateEngine::new` refuses it. `check --chain` records a denial for such a chain |
| A candidate that pins a profile | These entry points cannot judge it |
| An extra revocation that does not verify, an unusable trust policy or tenant, or an unusable witness mode | As today |
| The ledger is missing where required, unreadable, busy past its wait, of an older or unknown layout or failing its integrity check | As today |
| A stored revocation that does not authenticate, or no verifier for one | As today. It never becomes a skip |
| A negative or corrupt stored counter of any mandate of any candidate | Ledger corruption, also when another candidate would be chosen first |
| A needed checkpoint repair or lost record on a witnessed write | As today |
| The chosen candidate cannot be recorded or charged | No fall-through |
| A decision time outside the supported range, for a set of two or more | A no match could not be recorded. A set of one does what the single-chain path does, except that a request of another actor is refused with this typed error, where the single-chain engine reports an invalid denial receipt. Both record nothing |
| An actor key for the set that is not well formed | As `GateEngine::new` refuses it |

**One candidate is skipped**, and listed on a no match, when the gate or the policy refuses it alone:

| Condition | Version 2 code of that candidate |
| --- | --- |
| Not yet valid or expired at the decision time, or another anchor proof fault that the gate finds | `InvalidProof` |
| Its last grantee is not the requesting actor | `ActorMismatch` |
| A mandate or key on it is revoked by a revocation that applies to it | `RevokedMandate`, `RevokedKey` |
| Action or resource outside the grant | `ActionOutsideMandate`, `ResourceOutsideMandate` |
| A condition that fails, or lacks or mistypes its fact | `PredicateFailed` and the other predicate codes |
| Call or sum quota used up, or a sum fact that is missing, mistyped or negative | `CallQuotaExhausted`, `SumQuotaExceeded` and the other quota codes |
| The trust policy refuses the gate's permit: rule, owner or evidence | `TrustPolicy` |

A request whose action or resource is malformed fails on every candidate and is a no match.

## Functional requirements

- **FR-001** (US1) Candidates must be ordered only as [step 2](#selection-rule) states. The result of a request, its receipt bytes included, must not depend on the order or the file names in which candidates were supplied. Revocations keep the single-chain path's rules (see [Clarifications](#clarifications)). No request field, fact or option may express a preference among candidates.
- **FR-002** (US1) The chosen chain must be the first eligible candidate in that order. A permit must be exactly what the single-chain path would record for that chain in the same ledger state: the same receipt bytes, chain IDs, charges, evidence digest, entry hash and empty reason. It must charge every mandate of that chain and no other mandate.
- **FR-003** (US1) Reading the stored revocations and the usage of all candidates, choosing, recording and charging must happen in one exclusive write transaction of the ledger. Concurrent requests, selections and single-chain decisions alike, must never exceed a limit, and none may be denied while a candidate of its set is eligible in the state it reads. The ledger backend contract must state these duties.
- **FR-004** (US1) Each candidate must be judged alone by the existing gate and trust policy. No permission, owner, evidence, revocation authority, quota or counter of one candidate may affect the judgment or charge of another, except that a mandate that occurs in both has one counter in the ledger. Candidates that share an ancestor, and a candidate that is a prefix of another, are both allowed.
- **FR-005** (US2) Each condition in the first table of [Failure cases](#failure-cases) must refuse the whole request with a typed, structured error that identifies the condition and, where one candidate is at fault, that candidate. Every entry point, the ledger operation included, must apply the admission rules of [step 1](#selection-rule) that are not already established by the types it receives. Whether a request is refused must not depend on input order; which of several faults is named may follow it.
- **FR-006** (US2) Each condition in the second table must skip only that candidate and leave it uncharged. No condition that stops every decision today may become a skip.
- **FR-007** (US3) When no candidate of a set of two or more is eligible, the ledger must record exactly one denial that charges nothing and writes no counter: a version 2 receipt with the existing code `PreGate`, an empty chain ID list, the request's actor, action, resource and time, and no evidence digest. It names no candidate as selected.
- **FR-008** (US3) The reason stored with that denial, bound in its entry hash, must start with the fixed token `no_eligible_grant` and list every candidate in selection order with its ordered mandate IDs and the name of its refusal code, adding for `TrustPolicy` the policy's existing denial text. The library result and the output of `check` must give the same list in structured form. The list must be built from typed codes, never from the gate's reason text, which can quote observed values.
- **FR-009** (US3) For a set of exactly one admitted candidate, the verdict, reason, receipt, chain IDs, evidence digest and charges must equal those of the single-chain path, denials included. There is no choice to explain.
- **FR-010** (US3) A permit reached through candidates must return the chosen mandate IDs to the caller. It must add no receipt field, stored reason or row. The documents must say that the ledger does not show whether other candidates were offered, that the candidate set is not recorded, and that the receipt of a no match commits no candidate's evidence.
- **FR-011** (US1) A request whose actor key differs from the actor the candidate set was built for must be denied before any candidate is judged, after the same authentication of stored revocations. A set of one records what the single-chain engine records; a larger set records `PreGate`, no chain IDs and the engine's mismatch reason. Neither reads a quota counter, as the engine's early denial reads none.
- **FR-012** (US2) A set must hold at most 16 candidates and at most 64 mandates in all, counted with repeats. Within a request the ledger must load and authenticate the stored revocations once, read each distinct mandate's counters once, judge each candidate at most once and append at most one record. The bounds must be documented.
- **FR-013** (US1) The pure rule in `handfest-core` must decide from explicit candidates, request, facts, usage, revocations, time, previous receipt hash and optional trust binding, with no I/O or clock, so that the choice can be repeated offline. `handfest-pep` must give embedders one entry point that uses the ledger operation, and must say that the host chooses the set.
- **FR-014** (US1) `handfest check` must accept `--candidate <FILE>...`, repeatable, one chain per occurrence, in direct and policy-map mode, with every other option working as with `--chain`, `--witness` included. `--candidate` and `--chain` exclude each other and one of them is required. Each occurrence of `--candidate` is one chain, while repeated `--chain` occurrences keep extending one chain. A permit prints `chain_ids` beside `verdict` and `receipt_hash`; a no match prints `verdict`, `reason`, `receipt_hash` and `candidates`, and exits 1; a denial of a set of one prints what `--chain` prints. A permit chosen from a set must be witnessed as any other permit is.
- **FR-015** (US4) The single-chain path must keep its behavior: existing commands, library calls and backends accept and refuse as before, and produce the same output, reasons, receipts, hashes and counters. A reader and auditor built from the planning base must verify a ledger that holds selection records.
- **FR-016** (US3) The CLI reference, decision receipt reference, security model and status page must state at the delivered revision: the order and why a user can compute it; that the request's content decides which candidates are eligible, so whoever controls an amount or resource can make an earlier chain ineligible but cannot pass over an eligible one; the duties on who chooses the set; the skip and refuse rules; the limits; the no-match record; what a result reveals about the other candidates; that a revocation stops only the chains it applies to; that each `--candidate` is one chain; the facts of FR-010; and that every other enforcement point takes one chain.

## Success criteria

Every case below is a deterministic test that fails when its guard is removed on a disposable copy.

- **SC-001** (US1) Every permutation of a set of at least three eligible chains, on copies of one ledger, gives identical receipt bytes, output, entry hash and counters, and the chosen chain is the one an independent test-side sort puts first. Fixtures cover a difference at the root, a difference below a shared root and a prefix pair.
- **SC-002** (US1) The frame, entry hash and counters of a selection permit equal those of `--chain` with the chosen chain on an identical ledger, with and without a trust policy and with summed limits. Every counter of every other candidate is unchanged, and a shared ancestor rises by exactly one call.
- **SC-003** (US1) Concurrent cases use separate connections or processes, ordered by barriers or observed lock state and never by sleeps: last call on each of two chains gives two permits, one per chain; last call on the only eligible chain gives one permit and one denial; two siblings under a root with one call left give one permit. A guard that reads usage outside the deciding transaction fails at least one case.
- **SC-004** (US2) For every row of the skip table, a set whose first candidate fails in that one respect chooses the second and charges only it; when the second also fails, the no match lists the exact code of each.
- **SC-005** (US2) For every row of the refusal table, a set with one faulty candidate or condition beside an eligible one is refused with the exact typed error in both input orders, and the ledger is unchanged or absent. The bounds are accepted at 16 candidates and 64 mandates and refused at 17 and 65.
- **SC-006** (US3) A no match of two or more records one receipt with the exact code, empty chain list and stored reason, which a frozen vector pins; audit and track record accept it. Canary values in every fact and condition position, chosen so that the single-chain reason quotes them, appear nowhere in the selection output, stored reason, receipt, errors or debug forms. A permit of a selection stores no reason.
- **SC-007** (US3) A set of one gives, for a permit, a gate denial and a policy denial, the frame, stored reason and counters of the single-chain path.
- **SC-008** (US1) The pure rule, given recorded inputs, reproduces the ledger's choice and receipt bytes. An actor mismatch records the stated denial and judges no candidate. A counting fixture shows one revocation authentication pass and at most one judgment for each candidate.
- **SC-009** (US4) Values captured by running the planning base `30965c255a88e464cb2a617bd68793737eaaa050` are committed: `check --chain` output and exit status, frame, stored reason, entry hash and counter rows for a permit, a predicate denial and a trust denial, the denial of two independent roots given to `--chain`, and the engine's early denial. They reproduce unchanged, as do the existing receipt and evidence vectors. An auditor built from the planning base accepts a ledger with a selection permit and a no match.
- **SC-010** (US4) The proxies, approver, `request`, `verify` and hooks are unchanged, their tests pass, and two independent roots given to `--chain` are still denied by `check` and refused at construction by the library. With the `witness-ots` feature, a selection permit is checkpointed and a no match is not.
- **SC-011** (US4) A reproducible document check fails when any statement of FR-016 is removed from its document on a disposable copy. No tracked file added or changed by this story describes how an open prompt defect works.
- **SC-012** (US4) Format, lint and tests pass for default and all features. Line and branch coverage of the code this story adds or changes is 100%, as house rule 10 requires, with a written reason for anything unreached; no other code is counted. Guard-removal copies use their own `CARGO_TARGET_DIR` outside this checkout's target directory and are deleted afterwards. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. A failure of a test outside the story is recorded with its output and owner. Every medium or higher finding is resolved.

## Integration rechecks

HF-907 and HF-904 were read at `refs/operator/hf-907` (`09dfeb0`) and `refs/operator/hf-904` (`cc90a34`), both on top of the planning base, and are not merged. None of their code is copied. HF-203 and HF-212 are being built from the same base and cannot be read. Each row is checked on the tree that holds both changes, whichever merges first.

| Story | Recheck |
| --- | --- |
| HF-203: gate and engine | Its embedding contract must say that the host, not the caller, chooses the candidate set, and whether an embedder uses one chain or a set. Changes to core `gate.rs`, `gate/evaluation.rs` or pep `engine.rs` must keep the selection's per-candidate judgment equal to the single-chain one. |
| HF-203: ledger write path | A profiled write path is a separate operation. Until it defines profiled candidates, a set with a profile pin stays refused. A change to the decision transaction, ledger `lib.rs` or its hooks must apply to the selection transaction too, or the two drift. |
| HF-203: documents | Merge the edits to the security model, status page, CLI and receipt references so that statements about who enforces what stay true. |
| HF-212: replay | A permit replays as its single-chain decision. The candidate set and the usage of passed-over candidates are not recorded, so replay must report the choice as incomplete and not as verified. A no match carries `PreGate` with no evidence digest, which replay must report as not evaluated. A ledger schema or receipt change of HF-212 must keep the existing entry hash of both. |
| HF-206 (later) | Eligibility takes usage as an input. Window usage must be read for every candidate in the same transaction, and the order must stay independent of usage. Whether the decision time must then be read inside the transaction is HF-206's to decide. |
| HF-207 (later) | The lookup of an operation identity goes before selection in the same transaction. A retry returns the recorded chain and never chooses again. |
| HF-907 | It changes the approver, its tests, guides and the popup statements in the security model, status page and CLI reference. This story changes none of those statements and no approver code. Recheck the merged documents. |
| HF-904 | It changes CLI `main.rs`, the CLI reference, installer, plugins and guides. Installed guidance and hooks call `check --chain`, and its tests pin those argument lists, which stay valid. Recheck the merged `main.rs` and CLI reference, and run its installer and guidance checks on the merged tree. |
| HF-911 | Not started. No prompt code or statement changes here. |
| HF-103 | It owns the load-sensitive HTTP startup and approval deadline tests, `hf903_http_tests` among them. This story changes neither. Record a failure with its output and name HF-103. |

## Stale documents

Refreshed once before the release rehearsal and left unchanged by this story.

* [Product brief](../../docs/product-brief.md): the HF-205 roadmap row; the open question on the embedded resource server (issue 20); the `handfest-core`, `handfest-ledger`, `handfest-pep` and `handfest-cli` member rows; the "Embedded resource authorization" gap row; and every line link into a source file that this story moves, the `write.rs` and `engine.rs` links among them.
* [P-256 review packet](../../docs/reference/p256-review-packet.md): the digest rows and expected results for whichever of core `lib.rs`, `gate.rs`, `gate/evaluation.rs`, `gate_errors.rs` and `revocation.rs` this story edits. Its check fails for those files until it is reissued. Its scope statements stay true.

## Clarifications

Answers to the commission's design questions. Where another answer is defensible and visible to users or embedders, the safer one is taken and the other recorded.

**What order, and why?** By mandate IDs from the root, prefix first ([selection rule](#selection-rule)). A user reads the IDs from `handfest verify` and sorts them; an auditor repeats it from the chains alone, without the ledger, a clock or the envelopes' metadata. It is total on admitted sets, fixed by signed text, and unchanged by usage, time, renewal or input order. Only a change of text moves a chain, and that is a new ID with a new counter. Whoever writes the mandate at a hop can grind its text to move chains through that hop among those that share the hops above it, and cannot reorder anything above. The order says nothing about which budget the issuer would prefer to spend first; an operator who wants one grant spent offers only that grant. Alternatives: earliest expiry first, which matches "use what lapses first", but lets the signer of any hop move a chain ahead of unrelated grants by shortening a window and changes with each renewal; most or least remaining quota, which changes with every call, has no common measure across call and sum limits and needs the ledger to repeat; narrowest first, which is only a partial order and would still need this tie-break; input order, which the commission rules out. [MandateId](../../crates/handfest-core/src/ast/mod.rs) · [Quota evaluation](../../crates/handfest-core/src/gate/evaluation/quota.rs)

**Can a caller steer it?** Not by order, name or hint. The content of the request decides eligibility, so a caller who controls an amount can ask for more than an earlier chain has left, or omit a fact that only an earlier chain needs, and a later chain that permits that request on its own terms is charged. That chain would permit the same request if offered alone. Alternative: refuse the request when an earlier candidate refuses it for a fact or an amount. That would let one grant's condition block another grant the actor holds, and was not taken. [Gate](../../crates/handfest-core/src/gate/evaluation.rs)

**One transaction.** The choice must be made from the usage that the charge updates, so it belongs inside the ledger's existing `BEGIN EXCLUSIVE` decision, not in a caller that probes chains one by one. [Decision transaction](../../crates/handfest-ledger/src/write.rs)

**Duplicates, shared ancestors and prefixes.** Duplicates are refused; the alternative, keeping one envelope by a further rule, would pick something no receipt shows. Shared ancestors and prefixes are ordinary: counters are per mandate ID. A prefix sorts first and charges fewer mandates.

**Skip or refuse?** A candidate that was authenticated, is sound and was judged and refused is skipped. A candidate, or a shared input, that cannot be judged refuses everything. A chain for another actor, for example one left over from a key rotation, is judged and so skipped; the alternative refuses the set and lets one stale file stop every grant. A profiled chain cannot be judged here and so refuses the set, although the single-chain `check` records code 30 for it; the alternative skips it, and the same set would then spend differently once an enforcement point can judge profiles. [Engine construction](../../crates/handfest-pep/src/engine.rs) · [Chain checks](../../crates/handfest-pep/src/chain.rs)

**What does a no match record?** `PreGate` with no chain, because no chain was selected and the frame has one chain list and one evidence digest. The ledger already records such frames for a chain that cannot be loaded. Alternatives: a new refusal code 48, which earlier readers reject together with everything after it; the first candidate's own denial, which would name a chain as if it had been selected. The consequence is that the frame alone does not tell a no match from another early denial; the stored reason does, and the entry hash binds it. [Receipt reference](../../docs/reference/decision-receipts.md) · [Entry hash](../../crates/handfest-ledger/src/history.rs)

**Can an auditor see that a choice was made?** For a no match, yes. For a permit, no: that would need a stored reason on permits or a new receipt field, and the commission reserves both. The record stays the single-chain record, which earlier readers verify. An auditor who keeps the candidate set and the earlier ledger history can repeat the choice; nothing proves that the set kept is the set offered.

**Which limits?** 16 candidates and 64 mandates in all, so one request judges at most 16 chains and 64 hops while it holds the write lock. An actor's independent grants are expected to number a handful. The limits can be raised later without changing a record.

**Which enforcement points?** `handfest check` and the library. The proxies each have one chain in discovery filtering, hot reload and credential handling, and need their own story. Alternative: all of them now. [CLI reference](../../docs/reference/cli.md)

**Why is the reason value-free?** A version 1 predicate failure quotes the rejected value. A list over several chains would gather such text from grants the caller did not mean to probe, and store it. Code names come from the closed table and lose the failing hop. Alternative: the gate's full reason for each candidate, which is more helpful and can disclose values. [Offline evidence](../../.brokkr/state/tasks/handfest-roadmap/PILOT-EVIDENCE.md)

**What does a result reveal, and what can a caller learn?** A permit's `chain_ids` tell a caller who knows the order that every candidate before it refused this request, and a no match gives each candidate's code. By changing an amount and watching which chain is named, a caller can learn roughly what an earlier chain has left. The single-chain denial already states more: its reason quotes the used and allowed calls or the exceeded sum. No candidate's grant text, owner or observed value is added. [Quota evaluation](../../crates/handfest-core/src/gate/evaluation/quota.rs)

**Do revocations have an input order?** Stored revocations do not: the ledger holds one record for each revocation ID and it wins an equal tie. Among `--revocation` files, two differently signed envelopes of one revocation text with the same eligibility cutoff are resolved by keeping the first. The verdict is the same either way, but the evidence digest binds the kept envelope's start time when a chain's subject matches, so the receipt bytes can differ with the file order. This is how the single-chain path behaves at the planning base. FR-002 and FR-015 keep it, and FR-001 therefore claims independence from candidate order only. Alternative: give the selection its own tie rule, which would make a selection receipt differ from the single-chain receipt of the same chain. A change to the rule for both paths would be a separate story. [Revocation snapshot](../../crates/handfest-core/src/revocation.rs)

**How does `--candidate` differ from `--chain` on a broken or repeated option?** `check --chain` verifies signatures and lets the gate judge structure, so it records a denial for a broken chain. A candidate with a broken structure refuses the whole request without a record, as `GateEngine::new` and the proxies do. Alternative: skip it, which would move spending to another chain because of a damaged file. Repeated `--chain` options add mandates to the one chain; each `--candidate` option starts a new chain. [Check command](../../crates/handfest-cli/src/check.rs) · [Engine construction](../../crates/handfest-pep/src/engine.rs)

**Does any existing output change?** Decisions, reasons, receipts and exit statuses do not. The help of `check`, and the usage message for a command line that names no chain, must now also name `--candidate`. Argument lists that are valid today stay valid and mean the same.

**What follows from refusing duplicates and keeping chains independent?** Renewing a chain's envelopes does not change its mandate IDs, so the renewed file must replace the old one in the set; both together are refused. A revocation stops only the chains it applies to. An actor whose key one root revokes can still be permitted through a chain under another root. [Revocation authority](../../crates/handfest-core/src/revocation.rs)

**Which choices should the operator see?** These are visible to users or embedders and were taken under the commission's instruction to choose the safer answer and record the other: the order by mandate IDs; refusing, not skipping, a candidate that cannot be judged, profiled ones included; `PreGate` with a value-free reason for a no match; no record of the choice on a permit; limits of 16 and 64; and `check` with the library as the only enforcement points. No question is left open.

**What was checked in this pass?** Actor and authority (who chooses the set, FR-011), trust inputs (envelopes, revocations, facts, policy, clock), permit, skip, no-match and refusal paths, limits, concurrency, compatibility with the single-chain path and earlier readers, and measurable success for every requirement. The claims about the decision transaction, early denials, the `check` load path, receipt field validation and revocation selection were read in the source at the planning base. Delivery prerequisites: the base holds the HF-108, HF-110 and HF-903 work, and the receipt fixtures that the [joint trial](../../.brokkr/state/tasks/handfest-roadmap/JOINT-CHECKS.md) reported now use the public constructors. No test or build was run.
