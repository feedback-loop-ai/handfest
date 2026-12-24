# HF-206 · Limit calls and spending within a period of time

## Scope

A grantor can sign "at most this many calls, or this much spend, in any period of this length", and no delegate, program or restart can use more, within what the [clock rules](#clock-rules) state about wrong clocks. [HF-206 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-206.md) · [Issue 20](https://github.com/feedback-loop-ai/handfest/issues/20)

Today every `LIMIT` counts over the whole life of a mandate. A person cannot say "at most 5 calls an hour".

In scope: one canonical text for a limit over a period; its counting rule; the rules for the decision time; usage derived from the version 2 receipts inside the deciding transaction; narrowing in delegation; several limits on one grant; history that cannot be counted; the evidence digest, replay and audit; selection among several chains; and what every command and library shows or accepts for such a limit.

Non-goals:

* Calendar periods: clock hours, calendar days, weeks or months, local time and time zones.
* Refunds, reservations, or a charge that depends on whether the permitted action succeeded.
* Idempotent retries (HF-207), rechecks during waits and streams (HF-208) and the pilots (HF-210). A repeated request is charged again, as today.
* A trusted time source, or a check of the decision time against any other clock.
* Telling a caller when a limit will free up, or showing current usage in any command.
* Counting across several ledger files.
* A ledger schema change, a new receipt field, frame, evidence scope or refusal code, any change to the bytes of existing text, receipts or digests, and any new dependency.

Terms. A **lifetime limit** is a `LIMIT` as it exists today. A **window limit** is a bound with a **length**. A **windowed mandate** has at least one. The **measure** of a limit is calls, or the sum of one field in one unit. The **bound** of a limit is its number of calls or its amount. The **decision time** is the whole UTC second that the enforcement point gives to a decision and that the receipt records.

## Assumptions

* The planning base is `7853add27e31511707a8bcc7044b64c310ae45e0`. Both prerequisites are on it: HF-104 and the choice among several chains (HF-205). It also holds signed domain profiles (HF-201), facts from a server (HF-202) and the version 2 ledger (HF-110), whose receipts hold every permit's charges and decision time.
* The decision time is supplied by the enforcement point or the embedding host, as today. Whoever controls it already controls whether a grant has expired.
* All writers that share a count use one ledger file.
* No release tag exists, so library types may still change shape.
* Tests use synthetic data, disposable keys and ledgers, and fixed or controlled clocks. No live mailbox, service, signing or publication is used.

## User scenarios

### US1 A person signs a limit over a period and it holds (P1)

Given a draft with `LIMIT 5 calls in any 60 minutes`, when it is formatted, signed and verified, then the signed text says `in any 1 hour`, with the same ID as a draft written that way.

Given such a grant and 5 permits at 10:00:00, when a sixth request has the decision time 11:00:00, then it is denied; at 11:00:01 it is permitted.

Given a mandate that was valid before this story, when any command reads it, then its text, bytes, ID and meaning are unchanged.

Given a windowed mandate and a program built from the planning base, when the program reads it, then it refuses the text. It permits nothing, charges nothing and never treats the limit as a lifetime limit.

### US2 The limit holds whatever the processes and clocks do (P1)

Given one slot left in a window, when two processes request it at the same moment, then exactly one is permitted.

Given a ledger with a used-up window, when every process is restarted, then the next request is denied until the oldest charge has left the window.

Given 4 permits at 10:00:00 under `5 calls in any 1 hour`, when the clock then reads 09:00:00, then one more request is permitted and the next is denied.

Given 1 permit at 10:00:00 and then 1 permit at a reading of 08:00:00 under `2 calls in any 1 hour`, when a request has the decision time 10:30:00, then it is denied, because both permits still count.

### US3 Delegation never widens a limit over a period (P1)

Given a parent with `60 calls in any 1 hour`, when a child with `1 call in any 1 minute` is verified, then it is accepted. With `2 calls in any 1 minute` it is refused.

Given a parent with `5 calls in any 1 hour`, when a child states only `100 calls`, then it is refused; with `3 calls` it is accepted.

Given two children of a root that allows 2 calls in any hour, when each child makes one call, then a third call through either child is denied.

### US4 Several limits all hold, and a refusal says which one failed (P2)

Given `LIMIT 100 calls`, `AND 5 calls in any 1 hour` and `AND 50.0 USD sum(payment.amount) in any 1 day`, when a request would break any one of them, then it is denied, nothing is charged, and the reason names the hop and the limit, with the length for a window limit.

Given a window limit of `0.3 USD`, when `0.1` and then `0.2` are requested, then both are permitted, and a further `0.1` is denied.

### US5 A windowed decision can be replayed, and selection respects it (P2)

Given a ledger with windowed permits and denials and the signed texts, when an auditor recomputes each decision's window usage from the earlier receipts, then the evidence digests and receipt bytes are reproduced, and `handfest audit` accepts the ledger.

Given two candidate chains where the first has a used-up window, when both are offered, then the second is charged. The order of the candidates is the same before and after.

## Signed text

A window limit is a lifetime limit followed by ` in any `, a count and a unit:

```text
LIMIT 100 calls
  AND 5 calls in any 1 hour
  AND 50.0 USD sum(payment.amount) in any 1 day
```

The units are `second`, `minute` (60 s), `hour` (3600 s) and `day` (86400 s). The canonical text uses the largest unit that divides the length exactly, and the singular for the count 1. So `in any 90 minutes` and `in any 36 hours` are canonical, while `in any 60 minutes` and `in any 24 hours` are not: they are `in any 1 hour` and `in any 1 day`. A day is 86400 seconds wherever and whenever it starts.

A draft may use any unit and either form of the word. `handfest fmt` and the parser give the canonical text. A signed text that is not canonical is refused, as today.

Refused in drafts and signed texts alike:

* A length below 1 second or above 366 days, a length count that is not a whole number, or another unit.
* A window limit with the bound zero. `0 calls` and `0.0 USD sum(x)` already say this.
* Two window limits of one mandate with the same measure and length and different bounds. Exact repeats are removed, as today.

Lifetime limits keep today's order among themselves. Window limits follow all of them: calls before sums, then shorter lengths first, then sums by unit and field.

## Window rule

For a window limit with the bound N and the length W, a request at the decision time t is within the limit when the charges that **still count**, together with this request, do not exceed N.

* A charge is one permit of this mandate, its own or through any descendant. For calls it is 1. For a sum it is the exact amount that the permit's receipt records for that unit and field.
* The **counted time** of an earlier permit is the latest decision time among that permit and all permits of the same mandate recorded before it in the ledger.
* An earlier permit still counts when its counted time is t − W or later, also when it is later than t.
* A charge therefore stops counting only when **more than** W seconds have passed.
* Denials charge nothing and count nowhere.

This is a sliding window with no anchor. No period starts at the top of an hour, at midnight or at the signing time, so no boundary gives a second allowance.

## Clock rules

The enforcement point gives the decision time, in UTC seconds, cut down to the whole second. It need not be read inside the ledger's transaction.

**Guarantee on decision times.** In every stretch of decision times from s to s + W, both ends included, the permits that charge a mandate stay within its window bound. This holds in whatever order they were recorded and whatever clocks produced them.

**Guarantee in true time.** Take each clock reading's error against the true time at which its decision is committed, so that the delay between reading and commit is part of the error. If all errors lie within a spread of s seconds, every true stretch of W − s seconds holds at most N, and a true stretch of L seconds at most N × (floor(ceil(L + s) / (W + 1)) + 1), where `ceil` rounds up to a whole second. This is the stated excess. One writer with a right clock has a spread no larger than its longest delay between reading the clock and committing. For `check --now`, that delay is whatever the host lets pass.

| Case | Outcome |
| --- | --- |
| The clock goes back | Nothing is refused for that reason. All newer charges still count, so none of them returns allowance. A permit at the old reading takes the newer counted time when a newer charge of the mandate exists. When none exists, it stops counting early: that is part of the excess. |
| The clock jumps ahead by more than W | Earlier charges stop counting early. The full bound is available again at once, for each such jump. |
| A permit was recorded far ahead and the clock is then right | That permit and every later one of the mandate count until true time passes it by more than W. The limit can stay used up that long. The remedy is a mandate with a different text; a new signature over the same text keeps the count. Editing the ledger is not a remedy. |
| Equal times | All of them count. |
| Writers with different clocks on one ledger | The guarantee on decision times holds. The true-time guarantee uses the spread between them. |
| A decision time chosen by someone who should not choose it | The window limit gives no protection in true time. Lifetime limits are unaffected. |

Two bounds do not depend on a clock being right. Lifetime limits never do. And since a permit needs a decision time inside the signed envelope's validity, the permits under one envelope that is valid for V seconds number at most N × (floor(V / (W + 1)) + 1) for a window of N calls.

## Delegation rule

As today, each limit of a parent must be implied by one limit of the child with the same measure. Let N be the parent's bound, n the child's, and P and C their lengths in seconds.

| Parent | Child limit that implies it |
| --- | --- |
| lifetime N | lifetime n with n ≤ N. No window limit does. |
| window N in any P | lifetime n with n ≤ N |
| window N in any P | window n in any C with n × k ≤ N, where k = floor(P / (C + 1)) + 1 |

k is the largest number of separate child windows that can start inside one parent window; it is 1 when C ≥ P. So among single window limits the rule accepts exactly those whose worst burst fits. Sums use the same rows with exact decimals, the same unit and the same field. A product that cannot be represented exactly refuses the chain. A parent limit that only two child limits together would imply is refused. A child may add limits of its own.

Independently of this rule, every permit charges every mandate of its chain, and every window limit of every mandate is checked against that mandate's own charges.

## Failure cases

**The request is denied** and recorded, with nothing charged:

| Condition | Version 2 code | The version 1 reason names |
| --- | --- | --- |
| A window of calls would be exceeded | `CallQuotaExhausted` | hop, mandate, used calls and bound, length |
| A window of a sum would be exceeded | `SumQuotaExceeded` | hop, mandate, field, would-be total and bound, unit, length |
| A window limit whose usage is unknown because the carried call counters name the mandate, so it had a version 1 permit | the code of its measure | hop, mandate, length, and that usage is unknown |
| A missing, mistyped or negative amount for a windowed sum, or arithmetic overflow, of the stored total of the grant included | the codes that a lifetime sum gives | as for a lifetime sum |

Limits are judged in today's order: hops from the root, and within a mandate the canonical order of its lines. The first failure is reported. When a lifetime and a window limit of one mandate both fail, the lifetime limit is reported.

**The request fails with a typed error**, with nothing decided, recorded or charged, when the ledger history of a windowed mandate that no carried call counter names contradicts itself: the permits that charge a windowed mandate do not number its stored call count, their amounts for a windowed sum do not add up to its stored total, one of them lacks the charge for a windowed sum of that mandate, or a receipt that must be read cannot be decoded. Every existing error of a decision stays an error. The same error is given when the amounts inside the period have no exact decimal sum; the overflow in the table above is that of the judged amount and of the stored total.

**Text and chains** are refused for the spellings under [Signed text](#signed-text), and a child that [widens](#delegation-rule) its parent is refused wherever a widening child is refused today.

**The pure gate** refuses a window limit, with the code of its measure, when the caller supplies no window usage for it. Missing is never read as zero. Zero usage is supplied as zero.

## Functional requirements

- **FR-001** (US1) Canonical text and [the grammar](../grammar.ebnf) must give a window limit exactly the one spelling and the line order of [Signed text](#signed-text), and drafts must be refused or normalized as stated there.
- **FR-002** (US1) Every mandate that is valid at the planning base must keep its canonical text, bytes, ID, parse result, narrowing verdicts, receipts and evidence digests. Every program built from the planning base must refuse a windowed text.
- **FR-003** (US1) A window limit must be judged by the [window rule](#window-rule), with the closed edge, the counted time and no anchor. The rule must be a pure function of `handfest-core` that is the only implementation in the workspace, usable by the ledger, by an embedder and by an auditor.
- **FR-004** (US2) The decision time must remain the one that the enforcement point supplies and the receipt records. Both guarantees and every row of the [clock rules](#clock-rules) must hold. No decision may be refused only because its time is earlier than a recorded one.
- **FR-005** (US2) Every decision of the SQLite ledger that judges a window limit must derive its usage from the recorded charges and decision times of the version 2 receipts, inside the same exclusive transaction that records and charges it: single chain, under a trust policy, selection and witnessed writes alike. No counter, table, column or receipt field may be added, and nothing needed for the decision may be kept only in a process.
- **FR-006** (US2) Window usage must be unknown, and the limit refused, where the carried call counters name the mandate. A version 1 denial charged nothing and does not make it unknown. Contradicting history must give the typed error of [Failure cases](#failure-cases). The pure gate and every ledger backend must refuse a window limit whose usage was not supplied, and the backend contract must say that a backend derives it inside its deciding transaction or does not supply it.
- **FR-007** (US3) Narrowing must accept a child exactly as the [delegation rule](#delegation-rule) states, with exact arithmetic, and must refuse every other pair.
- **FR-008** (US3) A permit must charge every mandate of its chain, and every window limit of every mandate of the chain must hold, so that the use of a child counts in each ancestor's own window.
- **FR-009** (US4) Every lifetime and window limit must hold together. Refusals must give the codes and the order of [Failure cases](#failure-cases). A reason may state no usage, amount or time beyond what a lifetime refusal states today, apart from the signed length. Lifetime reasons must keep their bytes. A denial over several candidates must stay value-free.
- **FR-010** (US5) The evidence digest must bind, for each window limit that was judged, the usage it was judged on, in the existing call-prior or sum-prior entry of that hop and limit: the count or the exact decimal, zero included, and absent only when unknown. Where the stored total of the grant refuses a sum, the entry holds that total, which is then what was judged. The same ledger prefix, texts and inputs must reproduce the receipt byte for byte.
- **FR-011** (US5) Selection must keep HF-205's order, which no usage or time changes. The window usage of every candidate must be read in the same transaction at one decision time. A candidate whose window limit fails or is unknown is skipped; contradicting history of any candidate refuses the whole request. A request of another actor reads no usage, as today.
- **FR-012** (US5) A decision over chains with no window limit must read no receipt history and behave as at the planning base. A windowed decision must find its usage in at most one pass over the stored receipts, decode in that pass only receipts that name a windowed mandate of the request, and add no verification of the whole history to what the same write does today. The delivery must measure decision time on ledgers of 1,000, 10,000 and 100,000 receipts, with and without a window limit, and the documents must state how the work grows.
- **FR-013** (US1) Commands and libraries must treat window limits as follows. `fmt` normalizes and refuses drafts. `sign`, `request` and the approver normalize a draft as `fmt` does, and show and sign that canonical text, with no summary or usage. `verify` checks narrowing and reads no usage. `check` and the three proxies enforce, with unchanged output shapes. `profile-preflight` and the profile checks treat the unit and field of a windowed sum as those of a lifetime sum, and shipped commands keep refusing profiled grants. MCP discovery does not consider usage, as today. `audit` reconciles the counters with the receipts as today and judges no limit, lifetime or window.
- **FR-014** (US2) The documents must state, at the delivered revision: the spelling; the sliding window, its closed edge and the counted time, with the boundary example; both clock guarantees, the excess, each row of the clock table and who controls `--now`; that a window limit alone bounds no total over an unlimited time; the delegation rule; the order of refusals; the carried-history and contradiction rules; that a summed amount is published in the receipt; and how decision work grows. The plan must hold one table of every document sentence and source comment that this story makes false, found by a search of all guides, references, architecture pages, installed harness guidance and source comments, and the delivery must correct each. Records of past deliveries and the published papers are not rewritten.
- **FR-015** (US1) The work must stay additive where [other stories](#integration-rechecks) change the same code: new modules and entry points beside the shared ones, not a rewrite of them.

## Success criteria

Every case below is a deterministic test that fails when its guard is removed on a disposable copy.

- **SC-001** (US1) Canonical text round-trips for every unit, at each unit boundary, at both length limits and for both measures, with the stated line order. Every non-canonical spelling is refused as signed text and normalized or refused as a draft. Frozen mandate, receipt and evidence values of the planning base are unchanged.
- **SC-002** (US1) Programs built from the planning base refuse a windowed mandate at `fmt`, `sign`, `verify` and `check`, with no permit and no charge, and the base `audit` accepts a ledger that holds windowed permits.
- **SC-003** (US1) With fixed clocks, requests at t + W and t + W + 1 are refused and permitted for calls and sums, at lengths of 1 second and 366 days too. A generated set of request sequences with increasing, equal and decreasing times agrees with an independent test-side count of the guarantee on decision times.
- **SC-004** (US2) Each row of the clock table has a case, among them the two backwards examples of US2, a permit recorded far ahead that still counts and then leaves, and two writers with offset clocks. Each excess occurs exactly as stated.
- **SC-005** (US2) Concurrent cases use separate processes or connections, ordered by barriers or observed lock state and never by sleeps: the last window slot gives one permit; two siblings under a root with one window slot give one permit. A guard that reads history outside the deciding transaction fails at least one case. A reopened ledger refuses as before. Single-chain, trust-policy, selection and witnessed decisions give the same verdict on the same history, and the ledger's layout and receipt frame are those of the planning base.
- **SC-006** (US2) A transitioned ledger whose carried counters name a windowed mandate refuses as unknown; a supplied snapshot without window usage is refused by the pure gate; each form of contradicting history gives the typed error and leaves the ledger unchanged.
- **SC-007** (US3) Every row of the delegation table is accepted at its largest child bound and refused one above it, for calls and sums, equal, shorter and longer child lengths, and an unrepresentable product. For small lengths, the verdicts equal an exhaustive test-side search for the worst burst. A used-up window of an ancestor refuses a child that has room of its own.
- **SC-008** (US4) Lifetime and window limits of calls and sums are combined, with exact decimals. Each refusal gives the stated code and reason, the lifetime limit first when both fail, nothing is charged, and lifetime-only reasons and receipts equal the planning base's.
- **SC-009** (US5) From a reopened ledger and the signed texts, a test-side replay reproduces the receipt bytes and evidence digest of windowed permits and denials. Changing the usage of one judged window changes the digest.
- **SC-010** (US5) Selection skips a used-up and an unknown window, charges one chain, gives identical results for every input order, keeps the order of candidates whatever the usage, and refuses the whole request for contradicting history of any candidate. Candidates that share an ancestor with a window use the same slots of it.
- **SC-011** (US5) Counted tests show that a decision without a window limit reads no history, and that a windowed decision makes at most one pass and decodes only the receipts that name its windowed mandates. The measured times are recorded with their method. No test asserts a time limit.
- **SC-012** (US2) A reproducible document check fails when a statement of FR-014 is removed from its document on a disposable copy, and every row of the plan's table of false sentences is corrected.
- **SC-013** (US1) Format, lint and tests pass for default and all features. Line and branch coverage of the code this story adds or changes is 100%, with a written reason for anything unreached; no other code is counted. Disposable copies use their own `CARGO_TARGET_DIR` outside this checkout's target directory and are deleted. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. A failure of a test outside the story is recorded with its output and owner. Every medium or higher finding is resolved.
- **SC-014** (US1) Each surface of FR-013 has a case: `fmt`, `sign` and approver signing of a draft with a non-canonical length; `verify` refusing a widening child; `check` and each proxy enforcing a window; profile checks refusing a windowed sum with a wrong unit; and MCP discovery and `audit` output as before.

## Integration rechecks

HF-203 and HF-212 were read at `refs/operator/hf-203` (`5fca98d`) and `refs/operator/hf-212` (`caa5b11`). Neither is merged and none of their code is copied. Each row is checked on the tree that holds both changes, whichever merges first.

| Story | Recheck |
| --- | --- |
| HF-203: gate and ledger | Its write path reads counters and judges profiled grants, which may carry window limits. It must derive window usage inside its own transaction and charge as here. Until it does, the pure gate refuses every window limit there. Its split of the record step in ledger `write.rs`, and both changes to core `gate.rs`, `gate/evaluation.rs` and `receipt`, must be merged so that no write path charges without the window check. Its clock read inside the transaction stays valid. |
| HF-203: replay of its outcome | The prior usage that its call returns, and its pure reproduction of a receipt, must include the window usage. Its documents and examples must not describe quotas as lifetime only. |
| HF-212: record and replay | A record holds counters as they were read; a windowed decision also needs the window usage it was judged on, presence included, or a recomputation from the ledger with `handfest-core`'s rule. Until its record format carries that, capture and replay must report a windowed decision as incomplete or refuse it, never as reproduced. Its ledger reader rebuilds running totals from the receipts and must rebuild window usage the same way. Any change here to the shape of the usage snapshot type or of the signed limit type `Quota` must still build there; its replay reader matches `Quota` exhaustively. Recheck pep `engine.rs`, ledger `lib.rs`, `write.rs` and the record path. |
| HF-207 (planned in parallel) | The lookup of an operation identity goes before the usage reading in the same transaction. A retry that returns a recorded permit appends no receipt and so uses no window slot. It must not evaluate the window again for that permit. Both change the decision path of the ledger. |
| HF-911 | No change of prompt code or statements is made here. Check the merged approver with a windowed mandate. |
| HF-208 (later) | A recheck during a wait must not charge. What it asks of a window at a later time is HF-208's to decide. |
| HF-210 (later) | The pilots may use window limits. A profiled grant still needs an enforcement point that accepts it. |
| HF-103 | It owns the load-sensitive HTTP startup and approval deadline tests, `hf903_http_tests` among them. This story changes neither. Record a failure with its output and name HF-103. |

## Stale documents

Refreshed once before the release rehearsal and left unchanged by this story. The delivery rechecks this list against the files it changed.

* [Product brief](../../docs/product-brief.md): the HF-206 roadmap row; the open question on the embedded resource server (issue 20); the `handfest-core`, `handfest-ledger`, `handfest-pep` and `handfest-cli` member rows; the "Embedded resource authorization" gap row; and every line link into a source or test file that this story moves.
* [P-256 review packet](../../docs/reference/p256-review-packet.md): the digest rows, and the expected results, for whichever of core `lib.rs`, `gate.rs`, `gate/evaluation.rs` and `gate_errors.rs` this story edits. Its check fails for those files until it is reissued. Its scope statements stay true.

## Clarifications

Answers to the commission's design questions. Where another answer is defensible and visible to users or embedders, the safer one is taken and the other recorded. No question is left open.

**1. Which text?** `<bound> in any <count> <unit>`. "In any" states the meaning inside the signed text: every stretch of that length, not a clock hour or a calendar day. Alternative: `per 1 hour`, which is shorter and matches common speech, but is also how fixed periods are usually written. One text for each length follows from the largest exact unit. Alternatives: seconds only, which a person cannot read at a glance; hours as the largest unit, which avoids the word "day" but makes a month `720 hours`. A zero bound is refused because it would give "none" a second spelling. Two bounds for one measure and length are refused because the text would carry a line with no effect. Other redundancy between limits stays allowed, as among lifetime limits today. Alternative: refuse every limit that another implies, which gives one text for each set of limits of equal effect but puts the implication rule into the parser and differs from lifetime limits. Lengths of one second to 366 days cover a throttle and a year's budget; a larger minimum such as one minute was the alternative. A program from before this story rejects any text after `calls` or `sum(...)`, so it cannot drop the window. [Parser](../../crates/handfest-core/src/cnl.rs) · [Grammar](../grammar.ebnf)

**2. Which window?** Sliding, with no anchor. A person who reads "5 calls per 1 hour" expects no burst above 5 within an hour. A fixed window that restarts on the hour allows 10 calls within two seconds around the boundary; a window anchored at the first call or at signing has the same burst at each of its boundaries. A sliding window also satisfies anyone who expected clock hours, since it never permits more in a clock hour than they allow. Its cost is that nothing resets at a time that is easy to name. **The edge:** a charge counts until more than W seconds have passed, so the sixth call exactly one hour after five is refused. Times are whole seconds cut downwards, and freeing the slot at exactly W would let six calls fall inside 3599.001 true seconds. Alternative: the open edge, which is what some will expect at the exact second. Sources: the commission's design question 2; [clock](../../crates/handfest-pep/src/clock.rs), which cuts to whole seconds downwards. A day is 86400 of the UTC seconds that the ledger records; calendar periods have no single meaning across zones and are left out.

**3. Which clock?** The enforcement point's, as for expiry. The ledger has no trusted time of its own, and comparing with the host clock would not bind a host that supplies both. Every newer charge counts, whenever it claims to have happened, so the guarantee on decision times holds in any order. The counted time, which never runs backwards within a mandate, further stops a backdated permit from expiring early beside newer charges. Alternatives: count only charges up to t, which returns allowance when a clock goes back and lets two concurrent processes each miss the other's charge; refuse a time earlier than the newest charge, which refuses honest callers that read their clocks before waiting for the lock and still does not stop a forward jump; count by the decision times without the counted time, which lets one extra bound through after a clock goes back but keeps a mistyped far-future permit from using up a whole limit. The counted time is the stricter of these, so it is taken; its cost is that lockout. **Inside the transaction?** Not required: the guarantee on decision times holds for any reading order. A reading taken before the lock wait adds to the spread of the true-time guarantee by at most the delay, which for the shipped proxies is the ledger's bounded lock wait plus their own work. A window of a few seconds therefore has a weak true-time guarantee on a busy ledger. Reading inside would narrow that, would not apply to `check --now` or `authorize_at`, and would change call signatures that HF-203 and HF-212 also change. [Clock](../../crates/handfest-pep/src/clock.rs) · [Engine](../../crates/handfest-pep/src/engine.rs) · [Write transaction](../../crates/handfest-ledger/src/write.rs)

**4. How is usage counted, and what does a decision cost?** From the receipts. Each version 2 receipt binds the decision time and, for every mandate of a permitted chain, one call and each summed amount, and audit already reconciles the counters with them. No schema change, field or counter is needed, so no stop under the commission's rule. The receipt store has no index by mandate or time, and decision times need not rise with ledger position, so a decision cannot stop at the first old time: it needs every permit of a windowed mandate, and the stored call count then checks that it found exactly those. The work therefore grows with the ledger for the pass and with the receipts that name the windowed mandates, denials included, for decoding. Every write already runs SQLite's integrity check over the whole file, so a decision is not constant today either. Alternatives, with their costs: refusing earlier times, so that the pass can stop at the first old charge (refusals of honest callers, no check against the stored counts, and still a long pass for a mandate that was last used long ago); stopping once the stored number of permits is found (shorter for a young grant, but an added receipt beyond that number goes unseen); a table of charges by mandate and time (a new ledger layout, a transition, earlier programs locked out, and rechecks in every concurrent story); a cache in the process (no help for `check`, which runs once, and a second source of truth). A decision trusts the stored file as it trusts its counters today; the count and total checks of [Failure cases](#failure-cases) catch a charge added or removed without its counter, and `audit` checks the whole history. [Quota counters](../../crates/handfest-ledger/src/quotas.rs) · [Reconciliation](../../crates/handfest-ledger/src/reconcile.rs) · [Integrity check](../../crates/handfest-ledger/src/schema.rs)

**5. Delegation.** A lifetime bound implies any window bound at least as large. No window bound implies a lifetime bound, since use over unlimited time is unbounded. Between windows, a child can place n charges, wait C + 1 seconds and repeat, which gives the k of the table. A child must still restate what its parent limits, although each ancestor's window is enforced anyway: this keeps each grant's own text no wider than its parent's. Alternative: let a child omit window limits and rely on the ancestors' counters, which would break that rule. Implications that need two child limits together are refused rather than proved. [Narrowing](../../crates/handfest-core/src/lattice/mod.rs)

**6. Several limits.** All hold, as today. Lifetime lines come first, so a caller who has used up both learns that waiting will not help. A reason names the failed limit with the numbers that a lifetime reason already shows. It states no earlier time and no time when a slot frees, which would disclose when others used a shared grant. Alternative: a "retry after" time. [Quota evaluation](../../crates/handfest-core/src/gate/evaluation/quota.rs)

**7. Carried version 1 history.** Every program that wrote version 1 receipts refuses a windowed text, and a mandate's ID follows its text. So carried history cannot name a windowed mandate in a ledger that shipped programs wrote, and a transitioned ledger takes window limits without any waiting period. If the carried call counters do name one, the usage cannot be known, since amounts are missing, and the limit is refused for good. Alternative: use the version 1 times for calls, and allow sums once the last version 1 permit is older than the window; this adds rules for a state that only a crafted ledger has. [Transition](../../crates/handfest-ledger/src/transition.rs)

**8. Evidence, audit, replay, and HF-212.** The evidence digest already has one entry for the prior usage of each limit at each hop. For a window limit that entry holds the window usage; the mandate ID in the same digest fixes which kind of limit it was. So no existing digest changes and no new scope is needed. `audit` has no signed texts and so judges no limit, today or after this story; it proves the charges and times from which anyone with the texts recomputes every window. HF-212 must keep, or recompute and compare, the usage of each judged window limit. Alternative: give `audit` the mandate files and let it check the guarantee; no acceptance criterion needs it. A refusal reuses the two quota codes, so earlier readers verify a ledger that holds windowed decisions. Alternative: new codes, which say more in the receipt and stop every earlier reader at them. [Receipt reference](../../docs/reference/decision-receipts.md)

**9. Selection.** The order follows mandate IDs only and stays so. Window usage is one more part of eligibility, read for all candidates in the one transaction. An exhausted or unknown window is a judged refusal and skips its chain; contradicting history is corruption and refuses the request, as a corrupt counter does. [HF-205 rule](../078-hf-205/spec.md#selection-rule)

**What do the approver, `fmt`, `verify`, preflight and the profiles show and accept?** FR-013. The approver shows the signed text and nothing derived from it, so that what is read is what is signed. An older approver refuses to sign a windowed text. Profile definitions need no change.

**What happens to embedders that call the pure functions?** Without window usage a window limit is refused. An embedder that keeps its own history computes the usage with the core rule and supplies it.

**Which choices should the operator see?** These are visible to users or embedders. Where one answer grants less, it was taken, with two exceptions. Reading the time outside the transaction keeps `check --now`, `authorize_at` and the call signatures as they are, at the cost of a weaker true-time guarantee. Not refusing earlier times spares honest callers that waited for the lock. The other choices were made for clarity or compatibility. The choices: the spelling `in any`; units up to `day` and lengths up to 366 days; refusing a zero window bound and two bounds for one length; the sliding window with the closed edge; the counted time, with its lockout after a permit far ahead; the decision time read outside the transaction; no refusal of earlier times; reusing the two quota refusal codes; refusing a window limit over carried history; no usage display, retry time or audit of limits; and narrowing by one child limit only.

**What was checked when drafting?** The parser, canonical renderer, narrowing, quota evaluation, receipt and evidence framing, ledger write, selection, transition, reconciliation and integrity check, the clock seam and `check` were read at the planning base, and the two unmerged branches through their refs. No test, build or measurement was run. Issue 20 was not fetched.

**What did the clarify pass check and change?** The commission's design questions 1 to 9 and its questions on surfaces, rechecks and stale text each have an answer above or in the named section. None needs an operator ruling: the commission tells planning to take the safer answer where several are defensible, to record the alternative and to report the choice. Read again at the planning base: the quota line parser, which allows only spaces after `calls` or `sum(...)`; lifetime narrowing; quota evaluation and the evidence entries; the charge accumulator; the write and selection transactions; the counter reconciliation; the receipt table; `check`, whose `--now` is required; and both unmerged refs. The delegation factor k was compared with an exhaustive search for P and C from 1 to 7 seconds and n of 1 and 2, with no difference. Four points were corrected:

* The draft's bound for a true stretch of L seconds was too small when L + s is not a whole number. With W = 1, N = 1, a right clock and L = 1.5, permits at true times 0.9 and 2.0 get the decision times 0 and 2, so two fall in the stretch where the draft's formula allowed one. The bound now rounds L + s up.
* "Carried history names a mandate" now means that the carried call counters name it, as [reconciliation](../../crates/handfest-ledger/src/reconcile.rs) ties them to the version 1 permits.
* The recheck for HF-212 now names the `Quota` type, which its replay reader matches exhaustively.
* The list of choices below no longer calls every choice the safer one. Reading the time inside the transaction would give a tighter true-time guarantee.
