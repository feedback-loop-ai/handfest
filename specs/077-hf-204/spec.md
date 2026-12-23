# HF-204 · List and search only the rows and fields a grant allows

## Scope

A server that answers a list or search request from its own data can link Handfest and give each caller exactly the rows and fields their grant allows, so that the rows they may not see change nothing they receive, within the [stated limits](#what-a-caller-can-still-learn). [HF-204 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-204.md) · [Issue 54](https://github.com/feedback-loop-ai/handfest/issues/54) · [Issue 20](https://github.com/feedback-loop-ai/handfest/issues/20) · origin: swarmail [#457](https://github.com/feedback-loop-ai/swarmail/issues/457)

Today one call of the [resource gate](../076-hf-203/spec.md) decides one resource. A server that lists has to filter by hand, and a count, a short page or a cursor can then tell the caller about rows they may not see.

In scope: the check of the list call and the check of each row; the order filter, match, sort, page; hidden, unknown and failed rows; projection to fields; cursors; the quota unit; what one receipt binds; bounds; an embedding entry point beside the existing gate, its ledger write path, and a reference adapter over a synthetic in-memory collection; and the documents that state all of it.

Non-goals:

* Events, pushes, waits and streams. A list call answers once. HF-208 owns rechecks during waits and streams.
* Coverage of every disclosure path of a server, or of a deployed adapter (HF-209), and the pilots (HF-210).
* Totals, hit counts, facets, grouping, aggregates, ranking across rows and offset paging.
* A search language or index. The reference match is exact and deterministic.
* Several chains for one call (HF-205), time windows (HF-206), idempotent retries (HF-207), stored inputs and a replay tool (HF-212).
* List filtering in `handfest check`, the proxies, the hooks or tool discovery.
* A new grammar, profile schema, receipt field, frame, evidence scope or refusal code, a ledger schema change, a change to the bytes of any existing text, receipt or digest, a new dependency and network access.

Terms. A **collection** is one resource that holds rows, such as a mail folder. A **row** is one resource in it. A **field** is one named value of a row. A **list call** is one request for rows of one collection, listed or searched. The **candidates** are the rows the server hands to the gate. The fields a call **reads** are those it asks for and the one it orders by. A search term is matched against the asked fields that the collection declares searchable, and no others. A candidate is **visible** if the caller may read every field the call reads on it and it could be judged. A **hidden row** is a candidate that is not visible. Two calls have **equal clock readings** when the clock gives both the same time at the screen, at the judgment of each visible row and at the commit. The **page** is what the caller receives. The **call record** is what the server receives for its operator, never the caller.

## Assumptions

* The planning base is `0c6879fb957f544b66edcb10811ffd7184ab5341`. It holds HF-203, HF-205, HF-202, HF-201, HF-110 and HF-108.
* The server is trusted: it authenticates the caller, holds the data and could disclose it without Handfest. The aim is that its correct use of the contract discloses nothing hidden, not that a hostile server is stopped.
* The grant language and the domain definition format of today suffice.
* The design needs no new receipt field, evidence byte change or ledger schema change. If design finds that false, it stops and reports the alternatives to the operator.
* Tests use synthetic data, disposable keys and ledgers, fixed clocks and no network.

## User scenarios

### US1 See only the rows and fields the grant allows (P1)

Given a grant that allows searching a folder and reading the codes of its messages whose label is `signin`, and a folder that also holds other messages, when its holder lists codes, then the page holds the codes of the `signin` messages only and no other field.

Given the same grant, when its holder asks for codes and bodies, then the call is refused before any message is read, and no code is returned either.

Given the same grant, when its holder searches the codes for a term that occurs in the body of one message and in the code of another, then only the second can be a hit.

### US2 Learn nothing from hidden rows (P1)

Given two folders that hold the same visible messages and differ only in hidden ones, one with none and one with hundreds that match the term and sort first, when the same caller pages through both with the same calls at equal clock readings, then every page, cursor, refusal and charge is the same.

Given a folder that holds only hidden messages and an empty folder, when the caller lists them, then both answers are an empty page with no cursor and one charged call.

### US3 Charge the declared unit before anything is shown (P1)

Given `LIMIT 5 calls`, when a caller makes a permitted list call that returns 40 rows and another that returns none, then each counts one call.

Given a limit of 10 on the sum of the row count and a folder with 8 visible and 500 hidden messages, when the caller takes a page of 8, then 8 is charged. When they then ask again, then the whole call is refused, nothing is charged and no row is returned. When they ask for a page of 2, then 2 rows are returned.

Given one call left, when two list calls race, then exactly one returns a page.

### US4 Page without authority or hidden positions (P2)

Given a cursor from a first page, when the same caller repeats the same query with it, then the next visible rows after the last returned one are returned as a new decision with its own receipt and charge.

Given that cursor, when another caller, grant, collection, term or field list presents it, or one byte of it is changed, then the call is refused with one and the same reason, and no row is read.

Given that cursor, when hidden messages have since been added or removed anywhere in the folder, then the next page is the same as without that change at equal clock readings.

### US5 Leave out what cannot be judged, and tell the operator (P2)

Given a visible message and a second one whose label is unknown, stale or reported in two ways, when the folder is listed, then the second is absent, the caller's answer equals the one without that message, and the call record names it with the typed cause.

### US6 Check afterwards what a call covered and returned (P2)

Given the call record and the server's inputs of a permitted call, when an auditor evaluates them offline, then the receipt is reproduced byte for byte. When one row, value, position or the query is altered, then it is not.

Given the receipt alone, when anyone reads it, then it names the caller, the grants, the list action, the collection, the time and the charged amounts, and no row, field value or search term.

### US7 Embed it in the safe order and change nothing else (P2)

Given the reference adapter, when an embedder wires their collection to the entry point, then their code is never asked to cut, count or page, and it is given only the permitted fields of one row at a time to match and order.

Given any call that passed before this story through the single resource gate, the evaluators or a shipped command, when it is repeated, then its verdict, reason, receipt bytes and charges are the same.

## Failure cases

### The order of checks

The first failing row refuses the call. Rows 1 to 10 read no usage and nothing from the collection. Every refusal is recorded, charges nothing and returns no row. All that rows 1 to 9 judge is judged again in the transaction that records the result.

| Row | Refused when | Reason | Version 2 code |
| --- | --- | --- | --- |
| 1 | The caller's tenant is not the gate's | `tenant_mismatch` | 1 |
| 2 | The grants cannot be used under the gate's one definition, or an envelope does not verify | as in HF-203 | 1 |
| 3 | The clock, a proof or the caller's key fails | the evaluator's own | 3 to 8 |
| 4 | A mandate or key is revoked | the evaluator's own | 9, 10 |
| 5 | The collection operation is not well formed; or no field or more than 16 are asked for, a field is unknown or repeated, the page limit is not 1 to 100, or the term is over 256 bytes or comes with no searchable field | the evaluator's own, else `invalid_list_request` | 11 to 13, else 1 |
| 6 | The list operation is outside the definition's vocabulary | HF-201's profile code | 31 to 34 |
| 7 | A grant does not allow the list action or cover the collection, or does not allow the action of a field the call reads | `profile_action_not_allowed`, `profile_resource_not_matched` | 14, 15 |
| 8 | The trust policy does not admit the list action on the collection | the policy's denial text | 29 |
| 9 | A condition on `context.time` does not hold | `profile_predicate_failed` | 19 |
| 10 | A cursor was not issued by this gate for this caller, grant chain, collection, term, field list and order | `cursor_mismatch` | 1 |
| 11 | The server cannot open the collection or produce its candidates | `resource_unavailable` | 1 |
| 12 | There are more than 1,000 candidates | `too_many_candidates` | 1 |
| 13 | A signed limit does not admit the call with the totals of its page | HF-201's profile code | 20 to 22, 25 to 28 |

Ledger errors are those of HF-203: no page, no cursor, and no statement that nothing was recorded. A panic in the server's code records, charges and returns nothing.

### Rows that are left out

None of these refuses the call, and none is visible to the caller: the grants, the definition's vocabulary or the trust policy do not admit a field's action on the row; a condition does not hold; a required fact is missing, unknown, unverified, duplicated, conflicting, stale, from the future, or has the wrong producer, definition, resource, type or unit; a summed value is negative; a field the call reads cannot be read; the values the call reads on the row are together over 65,536 bytes; the order value is over 256 bytes; the row ID is not well formed or over 256 bytes; two otherwise visible candidates have the same ID, in which case both are left out. A candidate that would be visible but repeats the ID of a visible row is therefore not a hidden row: it is a defect of the server among rows the caller may see, it removes both, and FR-006 does not cover it.

### What a caller can still learn

For each channel, what the gate prevents and what stays a limit.

| Channel | Prevented | Stays a limit |
| --- | --- | --- |
| Rows and hits | No hidden row, field or snippet is returned. A term is matched only against fields the caller may read on that row | — |
| Counts and totals | No total or hit count exists. The page length counts visible rows | — |
| Short and empty pages | A page is short only when no further visible row exists. All hidden and empty give the same answer | Visibility is judged when the clock is read, and hidden rows delay that. A fact can pass its age limit, or a time condition end or begin, during a long call, so a visible row is left out or let in, and a page is short or empty, because of hidden rows |
| Order | The order uses only a permitted value of the row itself and its ID | IDs or order values that a server draws from a sequence shared with hidden rows show gaps |
| Cursor | It exists only when a further visible row exists, and its position is a returned row | It holds that row's order value and ID, so it needs the same protection as the page |
| Errors and refusals | No hidden row's content causes, changes or names one | Row 12 says that there are more than 1,000 candidates. A proof window or `context.time` condition that ends while many candidates are judged refuses a call that fewer candidates would have passed |
| Quota | Only returned rows are summed. An empty page costs one call like any other | A limit refusal compares the remaining budget with the total of the visible rows of the page, and the budget is shared with every user of the grants |
| Receipt | It has the same length and public members whatever is hidden | It publishes the page's total of every summed field, also of a field that the caller may not read |
| Timing and contention | Nothing | The time of a call, and how long it holds the ledger, grow with the number of candidates and what is judged on them. Where the clock decides, as in the two rows above, that time also changes the page, the cursor, the charged sums or the refusal |
| Server code | The gate gives match and order one permitted row at a time | No type stops server code from using other data, failing or panicking because of a hidden row, or serving the data on another path |

## Functional requirements

- **FR-001** (US1) `handfest-pep` must offer one list entry point beside the existing gate, which needs a trust policy, one definition, a ledger, a clock and the server's description of its collection: the list action, the collection and row resource kinds, the action of each field, the searchable fields, the order, and the field that counts rows if there is one. A description that the definition's vocabulary does not support must be refused at construction. Caller and operation are apart as in HF-203. The caller of the gate supplies no time, usage, previous hash, row judgment or charge.
- **FR-002** (US1) The call must be judged as one operation on the collection, by rows 1 to 9 and 13 of [the order](#the-order-of-checks), with the clock and the gate's own totals as its only facts. A signed condition on any field but `context.time` is a condition on rows and is not judged for the collection.
- **FR-003** (US1) A candidate is visible only if, for every field the call reads, every grant's `ALLOW` and `ON`, the definition's vocabulary and the trust policy admit that field's action on that row, and every signed condition holds on facts observed for that row at the decision time. These are the rules of a single decision of the resource gate without its limits. The remaining budget never decides which rows are visible. A value that a signed sum limit reads is a required fact of the row, so a row without a usable one is left out.
- **FR-004** (US1) A returned row holds its ID and exactly the fields asked for, never fewer and never more. A field whose action a grant does not allow, or that the collection does not declare, refuses the whole call before the collection is opened. A field that only a rule for particular rows excludes leaves those rows out.
- **FR-005** (US2) The gate must apply these steps in this order and no other: judge visibility; match the term; order by the declared value and then the row ID, byte for byte; drop what the cursor's position already covers; take the page. Match and order must be given the permitted fields of one row and nothing else of the collection. The server is never asked to cut, count or page.
- **FR-006** (US2) While the candidates number at most 1,000, and between calls with equal clock readings, adding, removing or changing hidden rows must change nothing the caller receives: pages, cursors, refusals and errors, nor any charge or counter. Receipts of two such calls must agree in every member but the evidence digest, the receipt hash and the previous hash that follows from them.
- **FR-007** (US2) Nothing the caller receives may state or depend on a total, a hit count or the number of candidates, except row 12 and, through the clock, the time that judging the candidates takes ([limits](#what-a-caller-can-still-learn)). The page must hold the smaller of the limit and the number of matching visible rows after the position, and carry a cursor exactly when more of them remain.
- **FR-008** (US3) `LIMIT n calls` must count each permitted list call once, whatever it returns. `LIMIT a unit sum(field)` must charge the exact total of the field over the returned rows, and nothing for any other row. The unit per returned row is the sum of the collection's row-count field, for which the gate itself counts one per returned row. No signed limit may be ignored; one the judgment cannot apply must refuse the call.
- **FR-009** (US3) One exclusive ledger transaction must authenticate the stored revocations, read usage and the clock, judge the call and every candidate again from the start, take the page, check every limit against its totals, append one version 2 receipt and apply its charges, all or nothing. A row is returned only if it is visible at that clock reading with those revocations. One that becomes visible only after match and order have run is hidden for this call. A page that would exceed a limit refuses the whole call; it is never cut to fit. No page and no cursor may leave the gate unless the commit is known to have succeeded. No server code may run in the transaction except what HF-203 allows there, so match and order run before it.
- **FR-010** (US3) The list write path must use the current ledger layout, plain or witnessed, under the same checkpoint rules for permits, refuse a version 1 ledger before the collection is opened, and be verified and reconciled by `handfest audit` without change to stored forms.
- **FR-011** (US4) A cursor must be one that only the issuing gate can make, under a key the server supplies, and must bind the caller's key and tenant, the chain's mandate IDs, the list action and collection, the term, the field list, the order and the position as the order value and ID of the last returned row. It binds no version or size of the collection and not the page limit. It is at most 2,048 bytes.
- **FR-012** (US4) A cursor grants nothing: every page is a full new call under the grants, policy, revocations, facts and collection of its moment, with its own receipt and charge. The next page holds matching visible rows after the position. A row inserted before it, or whose order value changed, can be missed or returned twice, and the documents must say so.
- **FR-013** (US5) A candidate that cannot be judged or read must be left out and never refuse the call. The call record must list every left-out candidate with a typed cause that tells a defect from a denial, and must be a separate value from the page. No receipt, stored reason, error, or display or debug output of a value this story adds may carry a row ID, field value, fact, term, blinding value or count of hidden rows, apart from the charged totals that a receipt publishes; the call record gives the server these only through typed members.
- **FR-014** (US6) Each call records one receipt. That of a permit, and of a refusal at row 13, must bind, through its existing evidence digest, the evaluated scope (collection, list action, term, fields, order, page limit, starting position, and every candidate with its facts and outcome), and the returned projection (the returned rows in order with their fields, and the next position). That of a refusal at rows 6 to 9 must bind in the same way the query (collection, list action, term, fields, order, page limit and the cursor as the caller gave it). Refusals at rows 3 and 4, and the codes 11 to 13 of row 5, keep the evidence digest of HF-203, which holds no blinding value and no part of the query. A refusal with code 1 has no evidence digest. Without a fresh secret value of the call, nobody may be able to confirm a guess at anything bound here from the receipt.
- **FR-015** (US6) The call record with the server's inputs must reproduce the receipt byte for byte through pure functions in `handfest-core`, offline, for every permit and every refusal with an evidence digest. It must also reproduce receipt and reason of the code 1 refusals of rows 5, 10, 11 and 12, for which the record states how the collection failed. Rows 1 and 2 reproduce as HF-203's do. Handfest stores the call record nowhere.
- **FR-016** (US7) A runnable offline reference adapter must serve a synthetic in-memory collection of messages through the entry point, with separate actions for codes, headers and bodies, a list action, an owner policy and a narrowed child grant. Existing example definitions keep their digests.
- **FR-017** (US7) Single-action behavior must not change: the existing gate, evaluators, ledger entry points and commands keep their verdicts, reasons, receipt bytes, charges and tests, shown with values frozen at the planning base.
- **FR-018** (US7) The documents must state the order, the unit, the [limits](#what-a-caller-can-still-learn), the bounds and the server's duties: hand over only rows of the named collection, chosen without regard to the caller's term or cursor, as the whole collection or a fixed partition of it; split a collection above 1,000 rows into partitions that are collections of their own, small enough that a call is short against the age limits of its facts; keep each row's facts small, since Handfest sets no bound on their size; read all candidates, their fields and facts from one consistent state, which is an immutable version or is held still until the entry point returns; make a row's facts, fields and order value depend on no other row; report a row it cannot read as unknown rather than failing the call; give rows IDs that show no sequence; keep or log the call record for the operator; send the caller the page and the cursor and nothing of the call record; and keep the cursor key and each call's blinding value secret. They must also state that a permitted list call does not show that any row met a signed condition, and that the evidence digest of a list receipt covers rows and results only through the value derived from the secret, so that it is checked by rebuilding that value from the call record with the list function and not from the evidence entries alone. The plan must hold one table of every sentence in guides, references, architecture pages and source comments that this story makes false, found by search, and a list of places to recheck for HF-103, HF-206, HF-207, HF-208, HF-211 and HF-212 that names the files for each story and states what an unmerged ref does today. Every stale row of the product brief and the P-256 review packet, a link to a source line that this story moves included, is listed and left unchanged.

## Success criteria

Every criterion is shown by a deterministic test or a reproducible check that fails when its guard is removed on a disposable copy. Concurrent cases are ordered by barriers or observed state. Calls that are compared read a controlled clock that gives them equal clock readings.

- **SC-001** (US1) On a mixed folder the pages hold exactly the expected rows and fields for a condition, an `ON` selector, a row rule of the policy and a narrowed child grant; a field outside `ALLOW`, an undeclared field and a description the definition does not support are refused as stated, the first two without opening the collection; a term found only in a field the caller may not read gives no hit.
- **SC-002** (US1) For each row from 1 to 13 a case that differs from a permitted control in one respect gives the exact reason and code, records one denial, charges nothing and returns no row; rows 1 to 10 never open the collection. A case with two defects shows the order of each adjacent pair that can fail together.
- **SC-003** (US2) Paired collections that differ only in hidden rows, with hidden rows of every kind of [left-out row](#rows-that-are-left-out), matching the term, sorting first, last and between, sharing a visible ID, from none to the bound, give equal pages, cursors, charges and counters over a whole traversal, for listing and searching, for each page size tried, and receipts equal in all but evidence digest and the two hashes. Removing the filtering at any step, or moving it after sorting, matching or paging, fails a case.
- **SC-004** (US2) Page lengths and cursor presence are asserted at, one below and one above each page boundary; an all-hidden and an empty collection give identical answers; match and order are observed to receive permitted fields of one row only.
- **SC-005** (US3) Calls and sums are charged exactly as declared for full, partial and empty pages and at both hops of a delegated chain; the row count cannot be stated by the server; a page that exceeds a limit by the smallest amount refuses without a charge and a smaller page then passes; hidden rows with large values change neither charge nor refusal.
- **SC-006** (US3) With one call or one unit left, a second call that completes while the first observes leaves exactly one page; a revocation, a passed time condition and an aged fact that arise between observation and commit change the result accordingly; a failure after each write step and at the commit yields no page and no cursor; a version 1 ledger is unchanged; audit and the witnessed ledger accept list receipts.
- **SC-007** (US4) Following cursors visits every visible row exactly once on an unchanged collection, ties in the order value included; each changed binding, a changed byte, another key and an overlong cursor give row 10; hidden inserts and removals between pages change nothing; a visible insert after the position appears; a revoked grant with a good cursor gives row 4.
- **SC-008** (US5) Each left-out cause is shown with its typed entry in the call record and an unchanged caller answer, a failing fact source and duplicate IDs among them; synthetic canaries in IDs, values, facts, terms and server errors appear in no receipt, stored reason, error, display or debug output.
- **SC-009** (US6) Permits, each kind of evaluated denial and the refusals of rows 5, 10, 11 and 12 are reproduced byte for byte, with their reason, from the call record. In a permit and a refusal at row 13, altering any one of term, field list, order, page limit, position, a candidate, a fact, an outcome, a returned value or the row order changes the digest; in a refusal at rows 6 to 9, altering a part of the query does. Two equal calls with different secret values differ in the digest at rows 6 to 9 and 13 and for permits, and not at rows 3 and 4.
- **SC-010** (US7) The reference adapter and its tests run offline with no socket; the documented commands pass.
- **SC-011** (US7) Frozen receipt bytes, reasons and charges of the single gate and evaluators at the planning base still match, and every existing test passes unchanged.
- **SC-012** (US7) A document check fails when a required statement is removed or a named false sentence restored. Format, lint and all tests pass for default and all features; line and branch coverage counts only code this story adds or changes, with a reason for anything unreached. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried.

## Clarifications

Answers of the specify phase to the commission's ten design questions. Where more than one answer is defensible and embedders would see the difference, the safer one is taken and the other recorded. These are planning choices and not operator approvals.

**1. What does each check cover, and how does the signed text say it?** The grant language and definition format suffice. A definition declares a list action on the collection kind and one action for each field, or group of fields, on the row kind. A grant names both sorts of action in `ALLOW` and both sorts of resource in `ON`:

```text
ALLOW mail.code.read, mail.message.search
ON folder "mailbox/alice/inbox", message "mailbox/alice/inbox/*"
WHERE message.label == "signin"
LIMIT 20 calls
  AND 100.0 rows sum(message.count)
```

The call check covers who asks, the list action on the collection, the fields' actions in `ALLOW`, the policy, `context.time` and the limits (FR-002); it observes nothing from the collection. The row check covers each field's action on that row and every condition, on facts of that row (FR-003). A grant without a list action cannot list, so no grant signed for single reads gains a search. A definition that gains a list action has a new digest and needs new grants. `WHERE` and `LIMIT` belong to the whole grant and name no action, so a condition on a row fact cannot also be tested on the folder: it applies to rows. An empty page is therefore permitted and charged even where no row could meet the condition. Alternatives: judge every condition on the collection too, which refuses every grant with a row condition; a new clause for row conditions, which changes the signed language; or two grants in one call, which needs two counters and a receipt that names two chains.

**2. How is the order kept, and made the easy one?** The gate does the filtering, matching, ordering and paging itself (FR-005). The server hands over candidates and two small functions that see one permitted row, so it has no place to cut before the filter. It still owes the duties of FR-018; above all, candidates that do not depend on the term, one consistent state, and row values that depend on no other row. A relevance score built on the whole collection is such a dependency, and so is a count of replies that includes hidden ones. Previews are made by the server from a returned row and nothing else. Alternative: the server filters in its own query and Handfest judges its result. It scales further, and a single mistake in the query or its limit leaks without any check seeing it.

**3. What can a caller learn from hidden rows?** The [table](#what-a-caller-can-still-learn) states each channel; SC-003 proves the prevented part with paired collections. There is no total of any kind, not even of visible rows: nothing needs one, and it would report rows that were never returned or charged. Timing is not hidden. Judging a fixed number of placeholder rows would not hide the server's own cost and is not attempted. Time also reaches results: the commit judges the age of facts, time conditions and proof windows at its own clock reading (FR-009), which comes later the more hidden rows there are. So the equality of FR-006 is stated for equal clock readings, and the difference is a limit. Alternative: judge everything at one reading taken when the call starts. It removes the effect, and it releases rows on facts, grants and proofs that have lapsed by the time of release.

**4. Unknown, stale or contradictory rows?** Left out (FR-013). Refusing the call would let one row that the caller may not see deny every list and announce itself. The cost is that an outage of the server's fact source can give an empty, charged page where a single read would be refused; the call record shows the causes, so the operator can tell. If the collection itself cannot be produced, the call is refused. Alternative: refuse on any defect, which is louder for the operator and tells the caller.

**5. Projection?** Each field belongs to one action, so `ALLOW` limits fields with today's grammar and the policy limits them per resource (FR-004). A field that was asked for and is not allowed refuses the call when the grant alone shows it, which reveals only the caller's own grant. Where only a policy rule for some rows excludes it, those rows are left out, so no returned row is partial. A search matches only the searchable fields that the caller also asks for, so what a hit rests on is always returned with it. A separate list of fields to search would let a caller search what they do not fetch, at the cost of one more thing to bind; it is left out. Alternative: omit the field and mark it. It returns more, and the marks differ with each row's rules, which a caller can read as information about them; a silent omission also lets a search run on less than was asked.

**6. Cursors?** FR-011 and FR-012. The position is the last returned row, so it is no secret from its holder. The collection's state is deliberately not bound: a cursor that stopped working after any change would report activity on hidden rows. The price is that a page sequence is not a snapshot. A changed grant is another chain and the old cursor is refused; a revoked or expired one is refused by rows 3 and 4; a changed policy judges the next page anew. Alternatives: bind a collection version, which leaks as above; or keep cursor state on the server, which needs storage and expiry.

**7. The unit of quota?** Declared by the signed term: `calls` is per list call, `sum(field)` is over the returned rows, and the sum of the row-count field is per returned row (FR-008). A list call thus charges a summed field exactly what single reads of the returned rows would, and one call. A grantor who wants to bound rows must sign the row sum: `LIMIT 5 calls` allows five pages of up to 100 rows each, and a grant with a wildcard such as `mail.*` gains the list action if its definition declares one. The documents must say both. The charge is made at the commit, before anything is shown. A page over the limit is refused whole; cutting it to fit would let the remaining budget, which others share, decide what a result looks like. A caller can ask for a smaller page. A single row whose value alone exceeds the limit stops every page that contains it, as a single read of it would be refused. Alternatives: `calls` per returned row, which changes the meaning of an existing term and the charge form of receipts; or truncation.

**8. What binds the receipt to the rows?** The existing evidence digest already covers the 32-byte blinding value that the host supplies. For a list call the gate derives that value from a fresh secret of the server and one canonical statement of everything FR-014 names (FR-014, FR-015). No receipt field, frame, evidence byte or table changes, and the digest still says nothing without the secret. The evaluator adds that value only once proofs, revocations and the form of the request have passed, so only rows 6 to 9, row 13 and permits bind anything of a list call; binding it earlier would change existing evidence bytes. An auditor rebuilds the statement from the call record, derives the value and reproduces the receipt. The receipt alone does not show that it is bound this way, `handfest audit` cannot check it, and it shows that these were the rows judged and returned, not that the server's facts, match or order were right. Alternatives, in falling order of preference: a new receipt field for a result digest, which is plainer and is a change of the receipt format that only the operator may decide; the digest in the stored reason of a permit, which audit refuses today and the receipt hash would not cover; one receipt for each row, which publishes every row ID, charges a call per row and multiplies writes under one lock; or no binding, which the brief excludes.

**9. Bounds?** At most 1,000 candidates, 100 rows in a page, 16 fields, a term of 256 bytes, 65,536 bytes of read values on one row, a row ID or order value of 256 bytes and a cursor of 2,048 bytes. The field values that a call holds are thus at most 62.5 MiB, and those of a page 6.25 MiB. The byte bound depends on one row only, so no hidden row can push a visible one out through it. A bound on the bytes of all rows together would refuse a call that no smaller page could pass, and a bound on each value alone would allow about 1 GiB; both are left. Facts have no size bound, here or in a single decision; their size is a server duty and a stated limit of memory and lock time. Each judgment of a call costs at most candidates times field actions times grants. A larger collection is split by the server into fixed partitions, each a collection with its own ID under `ON`; a search over several is several calls. More than 1,000 candidates refuse the call, which tells the caller that the partition is that large, hidden rows included. Alternatives: judge the first 1,000 and drop the rest, which lets hidden rows push visible ones out unseen; or scan in windows and return a continuation cursor, which gives short pages whose length reports how many rows are hidden.

**10. Single actions?** Untouched: a new entry point, a new judgment and a new write path stand beside the existing ones (FR-017).

**What follows for the stories not yet merged?** A list commit is one more transaction that decides and charges. A new kind of limit, such as a window (HF-206), must be applied there or refuse (FR-008); replay (HF-212) does not capture list calls, as it captures no decision of the resource gate, and its ref writes a record after the commit and not in its transaction, so this story demands no other order of it; operation identities (HF-207) do not cover list calls. The plan's recheck list names each place.

**What was checked?** The revision is `0c6879fb957f544b66edcb10811ffd7184ab5341`: the resource gate and its judgment, the profile-aware evaluator, quota and condition evaluation, the evidence recorder and receipt codec, the resource ledger seam and write path, the stored-reason rule of history reading, the grammar, the embedding guide, the receipt reference and HF-203's contracts, and the unmerged refs of HF-206, HF-207 and HF-212 by their file lists and opening scope. The public issues were not read, for lack of network access; the commission's account of swarmail #457 is what FR-006 and FR-007 rest on. No build or test was run in this phase.

**Do listing and searching need two actions?** No. A description has one list action, and a search is a list call with a term. A term is matched only against asked fields that the caller may read on that row (FR-004, FR-005), so a search returns a part of what listing returns and discloses nothing more. Alternative: a second action for searching, so that a grantor can allow listing alone. It would limit only work that the holder can do on the listed rows, at the cost of another action in every definition and grant. Source: the brief's "set-returning operations", which covers both.

**What about events, which swarmail #457 names too?** They are not covered here. A list call answers once. The commission gives rechecks during waits and streams to HF-208 and the coverage of all disclosure paths to HF-209. Previews are covered: a server makes one from a returned row and nothing else.

**What if a row changes between the read and the commit?** The commit judges grants, revocations, clock and the age of each fact again, but it cannot see a change to the collection. The server therefore owes what the resource gate already asks: an immutable version, or a hold on the state until the entry point returns (FR-018). With an immutable version a page can show a row as it was at the read. Source: "Hold the resource still" in [section 9 of the embedding guide](../../docs/guides/embedding-facts.md#9-enforce-on-your-own-resource).

**Where does the operator see left-out rows?** In the call record, which the server must keep or log. The ledger takes no reason for a permit, so a record there would change what history reading accepts (`require_reason_on_denials_only` in `crates/handfest-ledger/src/history.rs`).

**Is an operator decision needed before design?** No. Every choice above was made under the commission's rule to take the safer answer and record the alternative. None changes a ledger schema, a receipt field or existing evidence bytes: the value of clarification 8 goes into the 32-byte blinding input that exists. If design finds otherwise, it stops and reports the alternatives.

**What did the first analysis find, and what do the later phases owe?** It found no security defect and five drifts. The requirements above are corrected for each; the design, tasks and checklist must follow. (1) Time spent on hidden rows can change a page: FR-006, FR-007, SC-003 and the limits table now say so, and plan question 3 must too. (2) Only the refusals of rows 6 to 9 bind the call's query: FR-014, FR-015 and SC-009. (3) Three more sentences become false or incomplete and belong in the plan's table and its document check: "The verdict and the code also tell the holder of a receipt whether the signed condition was met" in [the embedding guide](../../docs/guides/embedding-facts.md#6-confidential-values), and in [the receipt reference](../../docs/reference/decision-receipts.md#3-private-evaluated-evidence-commitment-handfest-receipt-evidence-v10) the digest "over the complete set of inputs actually consulted" and the offline comparison without "gate re-execution". (4) Total memory was not bounded: clarification 9. (5) The recheck and stale lists must be exact: HF-206 declares `sum_key` in `crates/handfest-core/src/ast/mandate.rs` and `profile/validation.rs` only uses it; HF-212 commits first and records afterwards; HF-207 and HF-212 need their files named; and the link of `docs/product-brief.md` to a line of `crates/handfest-core/src/gate.rs` (line 287) goes stale with that file's new lines. For this correction the blinding order in `gate/evaluation.rs`, the evidence presence rule in `receipt/codec.rs`, the fact values, the three document sentences, the HF-212 replay reference and the `sum_key` sites of HF-206 were read. No build or test was run.

**What did the clarify pass check and change?** It read the brief, the two pilot records, the embedding guide, HF-203's contracts and the code of the resource judgment, evaluator, gate, ledger write path and grant validation at the planning base, against actor and authority, trust inputs, normal and refusal paths, bounds, concurrency, compatibility, delivery prerequisites and measurable success. HF-203, the only prerequisite, is in the base. The example grant fits the grammar (`AND` continues `LIMIT`) and grant validation (`validate_pairings` accepts a list action on the collection beside field actions on rows). A summed field must be a `decimal` fact of the definition with the grant's unit. Skipping row conditions for the collection needs a new judgment, since `evaluate_mandate` judges every condition of a grant. The pass changed six statements: budget against required facts (FR-003), duplicate IDs, what may carry values (FR-013), whose total a limit refusal compares, and the server's duties on state and on the call record (FR-018). No build or test was run.
