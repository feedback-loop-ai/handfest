# Plan: list and search authorization with per-row filtering (HF-204)

Planning base: `0c6879fb957f544b66edcb10811ffd7184ab5341`. Change `077-hf-204`. The approved
requirements are `spec.md`. Related: `research.md`, `data-model.md`, `contracts/README.md`,
`quickstart.md`, `repos.yaml`.

## Approach

Add one list judgment in `handfest-core`, one list write path in `handfest-ledger` and one
`ListGate` in `handfest-pep`, each in new modules beside the resource gate of HF-203. The server
hands over rows of one collection, their facts, their fields and a match function. The gate alone
filters, orders, pages, charges and returns.

No ledger schema change, no new receipt field, frame, scope or refusal code, no change of existing
evidence bytes and no new dependency. The design therefore needs no operator decision.

### The important tradeoff

Two choices cost embedders most. Both are taken for safety.

First, facts are asked for every **judged action** of every admitted row, and not once per row.
The judged actions are the distinct actions of the fields a call reads and, when a grant has a
condition on a row, the list action. A list releases fields that different actions guard, and the
embedding guide tells a server to answer for the action it is asked about. One answer per row would
let a fact that is true for a search release a body that a single read of it refuses. The price is
up to 18 questions for a row and 18,000 for a call. They lengthen the call and add to its memory,
statement, record and ledger time. One question naming every action, and one question with a
documented duty, are cheaper and are rejected in `research.md`.

Second, filtering before ordering and paging means that the server must hand over every candidate, and
that the gate judges each of them on every call. One call is bounded to 1,000 candidates, and a
larger collection must be split into fixed partitions. The cheaper design, where the server
queries, cuts and pages and then asks the gate about the rows of one window, leaks: short pages,
gaps and continuation cursors all move with hidden rows. A simpler wrapper, one `ResourceGate`
call per row, publishes one receipt per row and charges per row. Both are compared in
`research.md`.

### The ten design questions

1. **The two checks.** The call check asks once, for the list action on the collection ID: tenant,
   grants, clock, proofs, actor key, revocations, request, vocabulary, the list action and each
   read field's action in every grant's `ALLOW`, the collection in every `ON`, the policy, and the
   `context.time` conditions. Its facts are the clock and the gate's totals. The row check has two
   parts. Without facts, for each read field's action on the row ID: the vocabulary, every `ALLOW`
   and `ON`, and the policy. Then for each judged action, on the facts asked for that row and that
   action alone: the required-fact rules and every condition of every grant, and, where a condition
   reads the row-count field, an answer of exactly one for it. The row is visible only if all of
   them hold. Today's grammar and profiles suffice: `ALLOW` names field actions and the
   list action, `ON` names the collection and the rows, `WHERE` holds row conditions, `LIMIT` the
   unit.
2. **The order.** Visibility, match, sort by order value then row ID, drop up to the cursor
   position, take the page. The safe order is the easy one because the server is given no point at
   which to cut: its view returns all candidates, `matches` sees permitted searchable fields of one
   row and no ID, and `order_value` sees one permitted value. The server still owes: rows chosen
   without regard to term or cursor, one consistent state, independent rows, IDs without sequence.
3. **Hidden rows.** While the candidates number at most 1,000, and between calls with equal clock
   readings, hidden rows change no page, cursor, refusal, error or charge; paired collections show
   it. Clock time is a stated limit, not a prevented channel: the commit judges fact age, time
   conditions and proof windows at its own reading, which comes later the more hidden rows were
   judged, so a long call can leave a visible row out, let one in, shorten or empty a page, move
   the cursor, change a charge or refuse. Judging everything at the first reading would remove the
   effect and release rows on lapsed facts, grants and proofs; it is recorded and not taken. Other
   limits: timing and contention, row 12, the public totals of summed fields, the difference
   between the remaining budget and a page total, the order value and ID inside a cursor,
   shared-sequence IDs, what the source of facts learns from its questions (below), and whatever
   server code does outside the gate. The full table is in `spec.md`.
4. **Unknown and failed rows.** The row is left out. Refusing the call would let one hidden row
   change every answer. A question that fails leaves the needed facts of its own set unknown, and
   no other action's set fills it. The call record lists the row with a typed cause that separates a
   defect (set absent, fact unknown, stale or contradictory, a row count that is not one, summed
   values that differ, field unreadable, duplicate ID) from a denial and, where facts decided, names the judged action. A
   fact cause also keeps the typed fault of the required-fact check, with its field, so that a
   failed source (`FactUnknown`) reads differently from stale or conflicting facts. A
   summed value that differs names its field and the two judged actions whose sets differ, never a
   value. The caller sees nothing of it.
5. **Projection.** A row is its ID and exactly the asked fields. A field outside `ALLOW`, or not
   declared by the collection, refuses the whole call before the collection is opened. A field
   excluded only for particular rows leaves those rows out. Nothing is masked or dropped.
6. **Cursors.** A tag under the server's cursor key over caller key, tenant, chain mandate IDs,
   list action, collection, term, fields, order field and position. It grants nothing: each page is
   a new full call. It binds no policy, collection version or page limit, so a changed grant or
   collection applies to the next page. Only the order value and ID of the last returned row are
   inside it, both already shown or orderable by the caller's own permitted data. Over 2,048 bytes
   it is refused at row 5; any other bad cursor at row 10.
7. **Quota.** `calls` counts one per permitted list call. `sum(field)` charges the exact total over
   returned rows. A per-row unit is a sum of the description's row-count field. Each returned row
   counts one: the gate states it where only a sum limit reads the field, and where a signed
   condition reads it the source states it and a row with any other answer is left out
   ([the rule](#the-row-count-fr-008-fr-020)). Charged in the permit transaction before any row is released. A
   page over a limit refuses the whole call and is never cut. Hidden rows are never summed.
8. **The receipt.** One receipt per call. The gate derives the evidence blinding of a list receipt
   as HMAC-SHA-256(call secret, canonical statement). For a permit and a refusal at row 13 the
   statement holds scope, candidates, each set of facts with the action it was asked for,
   outcomes, returned values and positions; for a refusal at
   rows 6 to 9 it holds the query alone. The evidence recorder adds the blinding value only after
   proofs, revocations and request syntax have passed, so rows 3 and 4 and codes 11 to 13 bind no
   more than a receipt of HF-203 does, and code 1 has no digest. Without the secret nobody can
   confirm a guess. An auditor rebuilds the statement from the call record with the pure list
   functions and compares receipt bytes.
9. **Bounds.** At most 1,000 candidates, page limit 1 to 100, 1 to 16 fields, term 256 bytes,
   65,536 bytes of read values on one row together, order value and row ID 256 bytes, cursor 2,048
   bytes. One call therefore holds at most 62.5 MiB of field values and returns at most 6.25 MiB.
   A row has at most 18 judged actions (those of 16 asked fields, of the order field and the list
   action), so a call puts at most 18,000 questions and holds as many sets. Facts have no size
   bound, as in a single decision; that is a server duty and a stated limit. Work is bounded by
   candidates times judged actions times grants. A larger collection is split into partitions that
   are collections of their own.
10. **Single actions.** The list modules call the existing judgment through a few crate-private
    seams. Receipt bytes, reasons and charges of the single gate and evaluators are frozen from the
    planning base before those seams are cut.

Choices with a second defensible answer, the safer one taken: rows with defects are left out, not
refused; over-limit pages are refused, not cut; a disallowed field refuses the call, not omitted;
signed conditions are row conditions, not collection conditions; a cursor binds no collection
version. Each alternative is recorded in `research.md`. That facts are asked and judged for each
action is not such a choice: the operator ruled it, and the rejected shapes are recorded there.

### Judgment in handfest-core (proposed, FR-002, FR-003, FR-005 to FR-008, FR-011 to FR-015, FR-019, FR-020)

New `crates/handfest-core/src/gate/list.rs` with the submodules below, declared by `mod list;` and
a `pub use` in the existing `crates/handfest-core/src/gate.rs`.

| Proposed file | Holds |
|---|---|
| `gate/list/description.rs` | Collection description and its validation against the definition (FR-001, FR-004) |
| `gate/list/row.rs` | `admit_row`, `judge_row`, the fact sets by action and the row-count rule (FR-003, FR-013, FR-019, FR-020) |
| `gate/list/page.rs` | Duplicate IDs, order, position, page, limit totals (FR-005, FR-007, FR-008) |
| `gate/list/statement.rs` | Canonical statement and blinding derivation, with their unit tests (FR-014, FR-015) |
| `gate/list/cursor.rs` | Cursor codec and tag (FR-011, FR-012) |
| `gate/list/mac.rs` | `hmac_sha256(&[u8; 32], &[u8]) -> [u8; 32]` over the existing `sha2`, checked with RFC 4231 vectors |

Shared edits. Each is additive or a visibility change, and none changes an encoded byte:

- `gate/evaluation.rs`: `pub(crate)` re-exports of `evaluate_quota` and `evaluate_predicate`.
- `gate/profiled.rs`: a `pub(super) fn seal_ruling` that takes the check as a closure;
  `evaluate_and_seal` delegates to it.
- `receipt/evidence.rs`: `encode_supplied` becomes `pub(crate)`; `EvidenceBlinding` gains a
  crate-private reader. No public accessor.
- `profile/observation.rs`: a crate-private copy of `ProfileFacts` in which one field holds one
  given observation, so that, where no signed condition reads the row-count field, the gate's count
  replaces whatever a server supplied for it.
- `receipt/codec.rs`: `write_u64`, `write_str` and `write_key` become `pub(crate)`, so that the
  statement and the cursor reuse the one length-prefixed writer.

**Two blinding values.** The raw call secret never enters evidence in a list call. Before the
screen, `screen_list` derives the query value, HMAC of the query statement, and puts it in the
`ResourceQuestion` that the resource screen reads. The permit and a refusal at row 13 are sealed with the
full value, HMAC of the full statement. Both statements start with a domain and a stage tag.

**Call check (FR-002, FR-004, FR-012).** `screen_list` runs `screen_resource` with the list action
on the collection and matches every `RefusalCause` without a wildcard:

1. `TenantMismatch`, `Grants`, `Proof`, `Revoked` and `Operation` are returned as they are (rows 1
   to 4 and codes 11 to 13 of row 5). `ChainUnverified` and `ResourceUnavailable` cannot come from
   the screen and are returned too.
2. The list request is checked (rest of row 5: field count, names, repeats, limit, term size and
   searchability, cursor size). A failure is `invalid_list_request`, code 1, naming every grant.
3. A `Profile` refusal of the screen is returned (rows 6 and 7).
4. Each field action that the call reads is checked in every grant's `ALLOW` with
   `check_profiled_scope` on a request for that action on the collection, field by field in asked
   order, each over the grants root first. The `ON` test of that request already passed for the list
   action. The refusal is sealed like the screen's, with the query value (row 7). This runs before
   a `Trust` refusal of the screen is returned, so row 7 precedes row 8.
5. A `Trust` refusal of the screen is returned (row 8).
6. Each `context.time` condition is judged by `evaluate_predicate` with its own hop and ordinal
   (row 9).
7. The cursor is decoded and its tag checked (row 10, `cursor_mismatch`, code 1).

A clear screen returns a `ListClear` with the resolved chain, the starting position and the judged
actions of a row, each once: the actions of the asked fields in asked order, the action of the
order field, then the list action when a grant has a condition on a field other than `context.time`.
It also holds what the chain reads of the row count, as the closed crate-private `RowCount` of
[the rule](#the-row-count-fr-008-fr-020), and says whether any fact of a row is asked for at all,
which is so when the chain's required fields hold one that the gate does not state. The row
functions take it, so the chain is resolved once per screen and not once per row. Rows 11 and 12 are `refuse_list_source`, which repeats rows 1
to 10 first and takes which fault occurred, `ListSourceFault::Unavailable` (row 11) or
`ListSourceFault::TooManyCandidates` (row 12). `authorize_list` screens again, itself refuses more
than 1,000 candidates, so a caller of core cannot skip the bound, and then runs `admit_row` and
`judge_row` for every candidate at the decision time.

**Row check (FR-003, FR-019, FR-020).** `admit_row` judges what needs no fact: the row ID form and then,
for each field action that the call reads, the vocabulary, `ALLOW`, `ON` and the policy on the row.
The list action is not judged so on a row: the definition declares it for the collection, where the
grants and the policy judged it.

`judge_row` takes the row's facts as a map from action to `ProfileFacts`, so that no set exists
without its action and no action has two. For each judged action in order it:

1. requires the set of that action, else the row is left out as `MissingSet`, also where no fact is
   needed;
2. builds the request from the caller's key, that action, the row kind and the row ID;
3. only where the gate states the row count, drops every item supplied for that field and supplies
   the value one (first declared producer, declared unit, observed at the decision time, the
   greatest age limit, which the definition tightens, the row as resource, the pinned digest);
4. runs `check_required_facts` on that set alone, which judges each observation's age at the
   decision time;
5. only where a signed condition reads the row count, requires the value that step 4 accepted to be
   decimal one, else the row is left out as `CountNotOne`;
6. requires every condition of every grant to be known true on that set's values;
7. refuses a negative summed value.

Then every summed field must have the same value in every set, else the row is left out as
`SumDisagrees`. The fields are compared in ascending order, and the cause names the first that
differs, the first judged action and the first in judged order whose value differs from it. The agreed
value is what the row adds to a total, once. A set for an action that is not judged is read by no
check. `authorize_list` then checks each visible row's prepared values: exactly one value per field
read, and at most 65,536 bytes together, else the row is left out. A test compares row visibility,
with facts that differ by action, with `authorize_resource` for each field action under a grant
without limits. The rules on summed values and on the row count can only leave out more rows than
those decisions would.

**Page (FR-005, FR-007).** Visible at the decision time and prepared, then match, then sort by
order value and row ID, then drop up to the position, then take the limit. Two such candidates
with one ID are both left out. A row that is visible now but was not when match and order ran has
no prepared values; it is hidden for this call and counts for nothing, the duplicate rule
included.

**Charge (FR-008).** For every grant and limit, an exhaustive match on `Quota`: calls go to
`evaluate_quota` unchanged; for sums the gate adds the agreed value of each returned row with
checked decimals,
puts the totals in one synthetic fact set and calls `evaluate_quota`, which stages the charges. An
overflow while adding is the profile refusal `SumOverflow`, without any total. A new `Quota`
variant does not compile until the list judgment handles it.

**Receipt (FR-014, FR-015).** `authorize_list` is pure and reproduces permits, row 13 and every
refusal that a repeated screen gives. `screen_list` reproduces rows 5, 9 and 10 and the other
screen rows, and `refuse_list_source` rows 11 and 12 from the recorded fault. Rows 1 and 2 keep the
existing digest-free receipts.

### The row count (FR-008, FR-020)

A description can name one row-count field. What the chain reads of it is decided once, on the
clear screen, from every grant, root and children alike:

| `RowCount` | When | In each judged set | Asked of the source | Charged for a returned row |
|---|---|---|---|---|
| `Judged` | A signed condition of any grant reads the field | The source's answer, judged by the required-fact rules and the conditions, and required to be one | Yes, for every judged action, also when no other fact is needed | One, and only where every answer is one |
| `Stated` | No condition reads it and a sum limit does | The gate's one. Items that the source supplied for the field are dropped | Only beside another needed fact, and its answer for this field is not read | One, the gate's |
| `Unread` | No signed term reads it, or the description names none | Nothing for the field | No | Nothing |

A `Judged` field is a fact like any other, with one rule more. A missing, unknown, unverified,
conflicting or stale answer leaves the row out as `Fact`, and an accepted answer other than one as
`CountNotOne`, both with the judged action. It is judged before the conditions, so that the call
record names a count that is not one as a defect whatever the conditions say. A list therefore
returns no field that a single read through `ResourceGate` refuses on the same answers, and charges
one for no row whose source states another count. A condition that another count meets, such as
`message.count >= 1.0`, lets single reads permit a row that the list leaves out.

`Stated` is the limit that is kept: a chain whose only use of the field is a sum limit takes the
gate's count. A list can then return, and charge one for, a row that a single read under the same
grant refuses for want of a count, or charges another amount for, and nothing catches a description
that names the wrong field. The guide, the security model and the contract state it.

The gate in `handfest-pep` hands core the view's answers as they came. Core alone decides whether
one is replaced, so a replay from the call record decides the same.

### Values that the gate and core supply (FR-018, FR-019, FR-020)

A signed condition names one fact field or `context.time`. `evaluate_predicate` reads the time it
is given for `context.time` and, for every other name, only a value that `check_required_facts`
accepted from an observation. This table lists every value that the gate or core supplies itself in
a list judgment, and what a condition reads of it.

| Value | Supplied in a list by | A signed condition reads, in a list | In a single read through `ResourceGate` |
|---|---|---|---|
| Row count of one | Core, on its copy of a set, only where `Stated` | Nothing: no condition reads the field then. Where one does, the gate supplies none and the condition reads the source's answer of each judged action | The source's answer |
| The rest of that observation: producer, unit, resource, time observed, age limit, definition digest | As above | Nothing: a condition reads a value only. The required-fact rules read these for the sum | The source's observation, judged by the same rules. A refusal there is the `Stated` limit above |
| The time, `context.time` | The clock the gate was built with, at the screen, at each row and at the commit | The gate's reading, for the collection and on every set of every row. The commit reading decides | The gate's clock too, read in the transaction. At equal readings the two agree. Never an answer of the source |
| Actor key and tenant | The server's authentication. The gate puts the key in each question and request | Nothing | Nothing |
| Action of a question and of a row's request, the list action included | Gate, from the description | Nothing | Nothing of the request's action |
| Row kind and row ID, collection kind and ID | Description, candidates and caller | Nothing. A fact that carries an identifier is a fact of the definition and is asked of the source | The same |
| Definition digest and needed field names of a question | Gate | Nothing | The same |
| Unknown mark for each needed field of a failed question | Gate, through `observe_required` | Nothing: the required-fact rules leave the row out first | The same mark, refused first |
| Empty set for a judged action | Gate, where no question is put | Nothing: put only where no condition reads a fact | No counterpart |
| Query value and full value of the receipt | Core, from the call secret | Nothing: evidence only | Nothing: the server's blinding value |
| Total of each summed field, as one synthetic set | Core, from the returned rows | Nothing: only the limit evaluation reads it. A condition on a summed field reads the row's own value in each set, and the collection judges `context.time` alone | Condition and limit read the one value of the resource |
| The call of one for `calls` | The existing limit evaluation | Nothing | The same |
| Prior usage, revocations, previous receipt hash | Ledger | Nothing | Nothing |
| Starting position | Core, from the cursor | Nothing | No counterpart |

The row count was the one value that a condition could read differently in a list and in a single
read, and `Judged` removes the difference.

### Write path in handfest-ledger (proposed, FR-009, FR-010)

New `src/list.rs` (seam: `ListCall`, `ListLedger`, `ListScreening`, `TransactionalListLedger`), new
`src/write_list.rs` declared inside the existing `src/write_resource.rs` so that it reuses the
private read of revocations, tip, usage and clock and the one append and charge of `write.rs`, and
new `src/anchored_list.rs` declared inside `src/anchored_resource.rs`. `src/lib.rs` gains the
modules and exports. One `BEGIN EXCLUSIVE` transaction per call; no server match, order, fact or
field code runs inside it. Screening writes nothing when clear. A version 1 ledger is refused at
screening. Permits are anchored like resource permits. The transaction judges up to 1,000
candidates with up to 18 sets each, so other writers wait for it and can reach the existing 5 s
busy limit.

**Return types.** `ListLedger` answers a screen with `ListScreening`, `Clear(ListClear)` or
`Refused(Recorded<RefusedList>)`, a source fault with `Recorded<RefusedList>` and a decision with
`Recorded<ListRuling>` ([contract](contracts/README.md#handfest-ledger)). `Recorded<T>` is the
existing type of `src/resource.rs`, which the reused `Read::record` builds. Its `usage` holds that
of every grant for a list decision and nothing for the other two methods, so the comment on that
member changes, as does the module text that calls this file *the* ledger seam of a server.

**One code change in the resource write path.** The private `Read::take` of `write_resource.rs`
takes a `&ResourceCall`, and a `ListCall` holds a `ListQuestion`. Its body moves into a second
associated function, `Read::take_with(tx, authenticator, extra_revocations, clock, usage)`, which
reads in the same order (the stored revocations, then the extra ones, the tip and the clock last),
and `take` delegates to it. Its three callers and `Read::record` are not edited, and no resource
behavior changes: the existing tests of the resource write path pass unchanged.

### Entry point in handfest-pep (proposed, FR-001, FR-005, FR-006, FR-009, FR-012, FR-013, FR-019)

New `src/list.rs` and `src/list/record.rs`: `ListGate::new(policy, reference, definition,
description, ledger, clock, cursor_key)`, `list`, `refuse_unverified`. The ledger is both a
`ListLedger` and a `ResourceLedger`, so that unverified envelopes use the existing
`record_resource_unverified`. The call takes an `open` function that returns a view with
`candidates`, `facts`, `field`, `order_value` and `matches`. Order of one call: screen; open; read
candidates; refuse rows 11 or 12; for each candidate `admit_row` (no question is put for a row
outside grant or policy); for an admitted row one question for every judged action, all of them,
also after one set will not hold; one clock reading after the last answer; `judge_row`; then read
the fields the call reads, the order value and the match; commit; build the page from the committed
permit. The view is held until the call returns. `src/lib.rs` gains exports and its module text;
two comments in `src/chain.rs` name the list gate, and so do two in `src/resource.rs`, whose code
does not change.

**Questions (FR-019).** `ListView::facts` takes a `FactQuery` of the form a single read asks: the
caller as actor, one judged action, the row kind, the row ID, the pinned definition and the chain's
required fields. The gate reuses `observe_required` through an adapter over the view, once for each
judged action, so a question that fails leaves every needed fact of that set unknown and of no other.
The fields it asks are always all the chain's needed fields, the row count included, so that a
question has the form of a single read's. Where no field is needed, or only a row count that the
gate states, no question is put and the gate hands core one empty set for each judged action, so
such grants still show the row. A row count that a condition reads is not stated by the gate, so it
alone is enough to ask. For the list action the
query pairs it with the row kind, which the definition need not declare. The gate keeps no answer
between calls.

### One action's facts never serve another (FR-019)

Each place where an action's facts, observation, freshness or judgment could reach another action:

| Place | How the design keeps the actions apart |
|---|---|
| Question | One for each judged action, naming it. The answer is filed under that action in the type |
| Observation | Judged inside its own set. Sources must agree within one set, and sets are never merged |
| Failure and absence | A failed answer leaves only its set's facts unknown. An absent set leaves the row out. No other set fills either |
| Freshness | Each observation's age is judged at one clock reading inside its set, at the gate and again at the commit. A fresh set renews no other |
| Conditions | Every condition of every grant, on each set separately |
| Summed value | The one value that crosses actions, and only when every judged action states it alike. No action's value is chosen over another's |
| Clock | The gate's. It belongs to no action |
| Row count | Where `Stated`, the gate's one, which belongs to no action. Where `Judged`, an answer inside one action's set, and every set must answer one |
| Vocabulary, `ALLOW`, `ON`, policy on a row | Each field action separately. The list action is not judged so on a row |
| Call level | The list action on the collection, with no row observation and no row condition. Row 7 checks field actions against `ALLOW` on the collection and releases nothing by it. A `context.time` condition is judged from the clock there and again on every set |
| Trust policy on the collection | The list action only. Its admission admits no field action on any row |
| Match and order | They read field values, not facts. The action of every field they see is judged, the order field's included |
| Cursor | Its position held for every judged action of its call. The next page asks and judges every action again |
| Charge | One call and one sum for each returned row, whatever the number of actions |
| Statement and call record | Each set is bound and recorded with its action |

Tenant, proofs, revocations, the actor's key and usage belong to the call and the grants, not to an
action. One thing cannot be kept apart by the gate: an observation names no action, so nothing
checks that a server answered for the action it was asked about. That stays a server duty, and the
guide and the contract state it.

### What the questions cost, and what a source learns

A call puts up to 18 questions for each admitted row and 18,000 in all, outside the ledger lock.
Each adds its time to the call, a set of facts to memory, to the statement and to the call record,
and a judgment to the transaction. So a grant with conditions, or a wide field list, makes a call
slower and lets hidden rows delay it more: a partition must then be smaller against the same age
limits. The source learns the caller's key, the ID of every admitted row and so their number, the
action of every field read, the order field's included, and, from a question for the list action,
that a list runs under a condition. It gets no term, cursor, page limit or result. It is asked about
admitted rows that turn out hidden as about visible ones. A question for a field action looks like
the one a single read asks, so a server must change nothing and record no access for a question.
Its answer must not depend on how many questions came before: a source that stops answering after a
number would let hidden rows use up the answers that visible rows need.

### Reference adapter (proposed, FR-016, FR-017)

New `crates/handfest-pep/examples/list_server/` with `main.rs`, `server.rs` and
`mailbox-list-v1.json` (definition `mailbox.list.v1`): an in-memory synthetic mailbox, list action
`mail.message.search` on `folder`, field actions `mail.code.read`, `mail.headers.read`,
`mail.body.read` and `mail.date.read` on `message`, facts `message.label` and `message.count`
(decimal, unit `rows`), newest first through `order_value`. Its grants sum `message.count` and
set no condition on it, so the gate states the count, and the view still answers one for the single
reads of a server. The owner signs the root and a
narrowed code-only child for label `signin`. The order field's action must be in `ALLOW` even when
it is not asked for. The example's view answers each question for the row and the action named, the
list action on a message included; none of its facts differs by action, which the gate test of
SC-013 covers with a definition of its own. A description is refused if its list action is also a field action, so no
grant signed for single reads gains a search. Existing definitions and their digests are
untouched, and the existing `examples/resource_server` stays byte for byte.

### Trust boundaries (FR-011, FR-013, FR-018, FR-019)

- Caller to server: collection ID, term, field names, limit and cursor are untrusted and bounded
  before use. The caller receives the page and cursor, or a fixed reason and code, and never the
  call record.
- Server to gate: the server is trusted for the verified chain, caller identity, tenant, the
  candidate set, facts answered for the action and caller that each question names, fields, a
  consistent state, the cursor key, each call's secret and a row-count field that counts one for each row.
  Nothing checks these, except that the count is checked where a signed condition reads the field.
- Gate to server code: `matches` and `order_value` receive permitted values of one row. No type
  stops server code from reading its own store; that is a duty, not a guarantee.
- Gate to ledger: the receipt carries no row ID, value, fact or term. Page totals of summed fields
  are public in it.
- Operator: the call record holds row IDs, facts and outcomes. Its debug form is redacted.

The guide states the server duties of FR-018: rows of the named collection only, chosen without
regard to term or cursor, as the whole collection or a fixed partition; partitions of at most 1,000
rows that are collections of their own, small enough that a call is short against the age limits of
its facts; small facts per row; one consistent state, immutable or held until the call returns; no
row's facts, fields or order value depending on another row, nor on how many questions were asked
before; each question answered for the action and caller it names, also where it names the list
action on a row; a value that a signed sum reads the same for every judged action, or the row is
left out; a question taken for no access and no use of the row; unknown, not failure, for an
unreadable row; IDs without sequence; the call record kept or logged for the operator and never
sent to the caller; the cursor key and each call secret kept secret; as the row-count field only a
fact that is one for every row. It states that a chain whose only use of that field is a sum limit
takes the gate's count, and what a list may then return and charge that a single read would not. It
adds the duties of HF-203
that the list gate shares: the clock, authenticator and witness run inside the transaction while
the view is held, so they finish in bounded time and wait for neither; the view is opened within
the caller's tenant; the server authenticates the caller, verifies the envelopes, controls every
other path to the data and supplies the definition it implements; a trust policy needs a rule for
the list action on the collection and for each field action on the rows. It states what the
questions cost, what a source learns from them and that nothing checks which action an answer was
made for. It says that a permitted list call does not show
that any row met a signed condition, and that the evidence digest of a
list receipt covers rows and results only through the derived value, so it is checked by
rebuilding that value from the call record with the list function and not from evidence entries.

### Errors (FR-002, FR-004, FR-012)

Rows 1 to 9 and 13 keep the existing codes and reasons; a field action outside `ALLOW` gives the
existing `profile_action_not_allowed` with code 14. `RowCause` has `CountNotOne` for a row count
that a condition reads and that is not one; like every left-out cause it reaches no caller. Code 1 carries `invalid_list_request`,
`cursor_mismatch`, `resource_unavailable` and `too_many_candidates`. Ledger failures are
`LedgerError` as in HF-203 and release no row. New typed causes are `ListCause`, `RowCause`,
`ListRequestError` and `ListDescriptionError`; they hold declared field and action names, hop
numbers and fault codes, never caller or row values. `RowCause::Fact` holds the judged action and
the `ProfileRefusal` that `check_required_facts` returned: the code, the hop and the field of the
first fact that failed ([members](data-model.md#row-causes)). `RefusalCause` is not changed. A panic in server code records, charges
and returns nothing.

### Compatibility and migration

Additive public API only. No schema, frame, code or digest change, so earlier readers read list
receipts, subject to the profile codes they already need. No migration and no new data at rest in
Handfest. Embedders that decided lists with `ResourceGate` under a list action keep working, and
that gate still filters no row. Removing the list API later leaves recorded receipts valid.

### Affected paths

Existing files: additive edits, visibility changes and comments.

- `crates/handfest-core/src/gate.rs`, `crates/handfest-core/src/gate/evaluation.rs`,
  `crates/handfest-core/src/gate/profiled.rs`, `crates/handfest-core/src/receipt/evidence.rs`,
  `crates/handfest-core/src/receipt/codec.rs`
- `crates/handfest-core/src/gate/resource.rs`, `crates/handfest-core/src/receipt/mod.rs`,
  `crates/handfest-core/src/profile/validation.rs` (comments)
- `crates/handfest-core/src/profile/observation.rs` (a comment and the crate-private copy without
  one field)
- `crates/handfest-core/src/profile/mod.rs` (comments)
- `crates/handfest-ledger/src/lib.rs`, `crates/handfest-ledger/src/anchored_resource.rs` (module
  lines and exports)
- `crates/handfest-ledger/src/write_resource.rs` (module lines, and the body of its private read
  moved into `take_with`)
- `crates/handfest-pep/src/lib.rs`, `crates/handfest-pep/src/chain.rs` (exports and comments)
- `crates/handfest-pep/src/facts.rs` (comments only, the one inside its example included)
- `crates/handfest-pep/src/resource.rs`, `crates/handfest-ledger/src/resource.rs` (comments only)
- `scripts/check-hf203-documents.py` (one restated statement, see the exceptions)
- the documents in the table below, `specs/architecture.md` among them

Proposed source: `crates/handfest-core/src/gate/list.rs`,
`crates/handfest-core/src/gate/list/description.rs`,
`crates/handfest-core/src/gate/list/row.rs`, `crates/handfest-core/src/gate/list/page.rs`,
`crates/handfest-core/src/gate/list/statement.rs`,
`crates/handfest-core/src/gate/list/cursor.rs`, `crates/handfest-core/src/gate/list/mac.rs`,
`crates/handfest-ledger/src/list.rs`, `crates/handfest-ledger/src/write_list.rs`,
`crates/handfest-ledger/src/anchored_list.rs`, `crates/handfest-pep/src/list.rs`,
`crates/handfest-pep/src/list/record.rs`,
`crates/handfest-pep/examples/list_server/main.rs`,
`crates/handfest-pep/examples/list_server/server.rs`,
`crates/handfest-pep/examples/list_server/mailbox-list-v1.json`.

Proposed tests, checks and records: `crates/handfest-core/tests/single_action_frozen_tests.rs`,
`crates/handfest-core/tests/list_judgment_tests.rs`,
`crates/handfest-core/tests/list_statement_tests.rs`,
`crates/handfest-core/tests/common/list_cases.rs`,
`crates/handfest-ledger/src/write_list_tests.rs`,
`crates/handfest-ledger/tests/list_ledger_tests.rs`,
`crates/handfest-ledger/tests/common/list.rs`, `crates/handfest-pep/tests/common/list_gate.rs`,
`crates/handfest-pep/tests/list_gate_tests.rs`, `crates/handfest-pep/tests/list_paired_tests.rs`,
`crates/handfest-pep/tests/list_order_tests.rs`,
`crates/handfest-pep/tests/list_action_facts_tests.rs`,
`crates/handfest-pep/tests/list_example_tests.rs`,
`crates/handfest-cli/tests/list_audit_cli_tests.rs`, `scripts/check-hf204-documents.py`,
`docs/reference/list-gate-delivery.md`.

### Documents and comments this story makes false or incomplete

Found by searching all tracked Markdown, Rust sources, examples and scripts for the resource
gate's names, "only", "every version 2 permit", blinding, evidence, replay, per-row and list wording
and `HF-204`. Searched again for the wording about the fact source: a refused request, asking once,
"of the request", a decision that needs a field, and the lists of added stories. Searched a third
time for what a digest covers, who adds the blinding value, receipts for each ruling and every
header that names added stories. Searched a fourth time, after the third analysis, for comments on
what a decision reads and what replays it, for a value said to come from a host or an authenticated
source or to be that of the request, and over the pages under `specs/` that describe the present
system, which are `specs/architecture.md` and `specs/grammar.ebnf`. Searched a fifth time, after the
fourth analysis, by reading every prose comment of the core gate, profile, receipt and trust modules
and of `handfest-pep` and the write and read paths of `handfest-ledger`, instead of by words. A
comment belongs in the table where a list makes it false, or where it stands on an item that a list
itself returns, takes, records or seals through and says who uses the item, who supplies a value or
what a value means, so that it now leaves a list out. Searched a sixth time, after the fifth
analysis, under the same rule, for the comments on the ledger seam that a list records through and
on the types that a row cause keeps. Line numbers are those of the planning base. The implementing tasks repeat the search on the finished tree. The
document check holds as false the text named for each false place under
[Text held as false](#text-held-as-false), and requires the added text where a sentence is
incomplete and stays.

| Place | Statement today | Change |
|---|---|---|
| `docs/reference/decision-receipts.md:3` | Receipts are emitted "for every authorization ruling" | Incomplete. Add that a list call has one receipt and that no row judgment has one of its own |
| `docs/reference/decision-receipts.md:7` | Only the resource gate's ledger methods record a profile-aware decision; the producer list names no list function | False. Restate with both gates and add the list functions |
| `docs/reference/decision-receipts.md:15` | The resource functions bullet is the only embedding write path | Add the list functions |
| `docs/reference/decision-receipts.md:16` | The trust policy bullet names the producers of a policy refusal | Add the list functions |
| `docs/reference/decision-receipts.md:111` | The history of writers ends before lists | Add HF-204 |
| `docs/reference/decision-receipts.md:141` | A sum records the delta "assessed for this decision" | Add that a list delta is the total over returned rows |
| `docs/reference/decision-receipts.md:199` | Code 29 comes after a permit or, in the resource gate, before any observation, as do 14 and 15 there | False for the list gate. Restate it as given [below](#text-held-as-false) |
| `docs/reference/decision-receipts.md:203` | Codes 31 to 47 come from the resource gate's ledger methods | Add the list methods: 31 to 34, never 35 to 47 |
| `docs/reference/decision-receipts.md:209` | The evidence digest is "over the complete set of inputs actually consulted" | False for lists: rows and results enter it only through the derived blinding value. State it |
| `docs/reference/decision-receipts.md:237` | The digest scope of codes 29, 14 and 15 names the resource gate only | Add the list gate |
| `docs/reference/decision-receipts.md:244` | Scopes 21 to 23 by producer | Add the list gate: 21 and 22, never 23 |
| `docs/reference/decision-receipts.md:264-270` | The replay inputs and functions include no list decision | Add the call record, secret, cursor key and the three list functions |
| `docs/reference/decision-receipts.md:291` | Excluded data: an amount is public only as the summed field of the decided resource | False. A list receipt publishes the page total, also of a field the caller may not read |
| `docs/reference/decision-receipts.md:292` | Offline comparison needs no "network access or gate re-execution" | False for lists: the derived value is rebuilt with the list function |
| `docs/reference/decision-receipts.md:293-294` | Linkability, and the host's blinding value for profiled decisions | Add that a list receipt's value is derived from the call secret |
| `docs/reference/decision-receipts.md:295` | For a profiled decision the digest "covers the source and the time that the host stated" | Incomplete. For a list, those of a row's facts are covered only through the derived blinding value. State it |
| `docs/reference/trust-policy.md:5` | A policy "can only turn a permit into a denial" | Incomplete. In a list a row rule removes rows |
| `docs/reference/trust-policy.md:146` | No rule applies: the request is denied | Incomplete. A list row is left out |
| `docs/reference/trust-policy.md:156,175` | Order of checks and enforcement through the resource gate | Add the list gate |
| `docs/reference/trust-policy.md:178` | The policy is asked before the resource is opened | False for row rules of a list. Narrow the lead to the resource gate and add a list bullet, as given [below](#text-held-as-false) |
| `docs/reference/trust-policy.md:258` | Names `ResourceGate` and its functions as the profiled calls under a policy | Incomplete. Add the list gate |
| `docs/guides/embedding-facts.md:3` | The introduction speaks of a decision on one resource | Add lists and searches |
| `docs/guides/embedding-facts.md:11` | "Enforcement goes through the resource gate." | Keep the sentence, required by two checks; the next sentence sends lists and searches to the list gate. Add the list section |
| `docs/guides/embedding-facts.md:56` | A failed source: "every field the grants need is then unknown, and the request is refused" | False in a list. Say a decision of one request is refused and a list leaves the row out and can permit |
| `docs/guides/embedding-facts.md:68` | A value "must be the resource of the request, byte for byte" | Incomplete. In a list it is the row of the question |
| `docs/guides/embedding-facts.md:75` | "Two answers from one source refuse the request" | False in a list. The row is left out |
| `docs/guides/embedding-facts.md:81` | Names the duties that hold "With the resource gate" | Incomplete. Name the list gate with it |
| `docs/guides/embedding-facts.md:89` | A source "can be asked about a request that the grant does not allow. The resource gate judges them first." | Incomplete. Keep the required sentence. Add that the list gate judges them first for each field action, and that its question for the list action names a row on which they were not judged for that action |
| `docs/guides/embedding-facts.md:93` | "read it for the actor and the action of this request" | Incomplete, and the source of the finding that FR-019 closes. Keep the sentence, required by the HF-202 check. Add that in a list "this request" is the question put: it names one judged action, which can be the list action on a row, the answer holds for that action and no other, and a summed value is the same for every judged action |
| `docs/guides/embedding-facts.md:58,123` | Replay is described for one decision and the resource gate | Add the list functions |
| `docs/guides/embedding-facts.md:111` | A receipt publishes each permitted request's cost | Incomplete. Add the page total |
| `docs/guides/embedding-facts.md:113` | "The verdict and the code also tell the holder of a receipt whether the signed condition was met" | False for a list permit. State it |
| `docs/guides/embedding-facts.md:115` | The evidence digest covers every observed value that the decision reached | False for lists. State the derived value |
| `docs/guides/domain-profiles.md:263` | A second item from one source "refuses the request with `profile_duplicate_observation`" | False in a list. The row is left out |
| `docs/guides/domain-profiles.md:20,25,246` | The resource gate is the one enforcing entry for embedders | Add the list gate beside each; keep the required sentence of line 246 |
| `docs/guides/README.md:20` | The task table has no list task | Add it |
| `docs/security-model.md:3` | The header lists, of the stories added since `ef40b08`, HF-202 only | Incomplete. Add HF-204 |
| `docs/security-model.md:149,150` | Embedding enforcement ends at the resource gate | Add an HF-204 bullet with the limits |
| `docs/status.md:3,14,70` | The header lists the stories added since `ef40b08`; the crate row and feature rows name one gate | Incomplete. Add HF-204 to line 3 and the list gate to the rows |
| `ARCHITECTURE.md:3` | The header names, of the stories added since `ef40b08`, HF-201 only | Incomplete. Add HF-204 |
| `ARCHITECTURE.md:48,50,51,131,158,169` | Component and write path lists; "beside it a gate" | False at 169. Add the list judgment, write path and `ListGate`; keep the sentences HF-203's check requires |
| `specs/architecture.md:5` | "Repeating a recorded decision also needs the signed chain, policy, trust evidence, facts, evaluation time, revocation state and prior usage" | Incomplete. Add at the end of the item that a list call also needs its query, its call record, its call secret and the gate's cursor key |
| `specs/architecture.md:14` | "Every `Permit` or `Deny` ruling produces a hash-chained version 2 receipt (`ReceiptV2`)" | Incomplete. Add that a list call has one receipt and that no row judgment has one of its own |
| `crates/handfest-core/src/gate/profiled.rs:76-79` | `ProfiledInputs` is everything a version 2 profile-aware decision reads; the host states every member, and an auditor who has them reproduces the receipt | False. A list call is sealed through these inputs with a request, facts and a blinding value that the list judgment states. Say which caller states every member, and that a list is replayed from its call record |
| `crates/handfest-core/src/gate/profiled.rs:82` | `ProfiledInputs::facts` is everything the host supplied for this request, defective items included | False for a list. These are the facts that the list judgment states. The sets that a server supplied for the rows, defective ones included, are not there and enter only through the derived blinding value. Say which caller supplies what |
| `crates/handfest-core/src/gate/profiled.rs:89` | The blinding value is "Fresh for each decision, unpredictable, and kept with the recorded inputs" | False for a list. A host draws its own; the list judgment derives this one from the call secret and the statement |
| `crates/handfest-core/src/gate/resource.rs:37,58` | `RefusalCause` is why "a resource gate" refused; `ResourceUnavailable` is that the server "could not open its resource" | Incomplete. Add that a list carries the same causes, and that there `ResourceUnavailable` also means that the rows of the collection could not be produced |
| `crates/handfest-core/src/gate/resource.rs:107` | The same of `ResourceQuestion::blinding` | False for a list, as above |
| `crates/handfest-core/src/gate/profiled.rs:142-143` | Every version 2 permit of a profiled request comes from `evaluate_and_seal` | False. Name `seal_ruling` and both callers |
| `crates/handfest-core/src/gate/profiled.rs:184-185` | Only two functions permit | False. Add `authorize_list` |
| `crates/handfest-core/src/gate/resource.rs:1` | "The one judgment" of an embedding server | False. Say it judges one action |
| `crates/handfest-core/src/receipt/mod.rs:210-211` | As `decision-receipts.md:199` | Name the list gate |
| `crates/handfest-core/src/receipt/evidence.rs:19,48,59` | The digest commits to the complete evaluated evidence set, to "every observation reached" or to "all evaluated observations" | False for lists: the facts of rows enter it only through the derived blinding value. State it at each |
| `crates/handfest-core/src/receipt/evidence.rs:63` | A "Secret 32-byte value the host adds to the evidence" of one decision | False for a list: the host's secret never enters the evidence. Say that the list judgment derives two values from it and adds those |
| `crates/handfest-core/src/receipt/evidence.rs:68` | "There is no default and no accessor" | False. Say no public accessor and that the list judgment derives from it |
| `crates/handfest-ledger/src/resource.rs:1` | "The ledger seam of a server that enforces a profiled grant on its own resource" | False. A list has a seam of its own. Say that this one is the seam of the resource gate and name `ListLedger` |
| `crates/handfest-ledger/src/resource.rs:36-38` | `Recorded::usage` is that of every grant in `record_resource_decision` and none in the other methods | False. `record_list_decision` returns the same type with the usage of every grant. Name it beside the resource method |
| `crates/handfest-core/src/profile/mod.rs:322` | `ProfileRefusalCode` is the "Closed set of reasons a profile-aware decision refuses a request" | False for a list, where such a code also says why a row is left out and the call can be permitted. Say both |
| `crates/handfest-core/src/profile/mod.rs:355` | `as_str` returns the code "which is also the complete receipt reason" | False for a code that only leaves a listed row out: no receipt holds it. Say that it is the reason where a receipt records the refusal |
| `crates/handfest-core/src/profile/mod.rs:390` | `ProfileRefusal` is "returned beside a profiled denial receipt" | False for a list. A `RowCause` keeps one in the call record, also beside the receipt of a permitted call. Say both |
| `crates/handfest-ledger/src/resource.rs:55` | `ResourceLedger` "Judges and records the calls of a resource gate" | Incomplete. Add that the list gate records its unverified envelopes through `record_resource_unverified` |
| `crates/handfest-pep/src/resource.rs:1` | "The gate of a server" that enforces profiled grants on its own resource | False. There are two gates. Say that this one gates one operation on one resource, and name `ListGate` for rows |
| `crates/handfest-pep/src/resource.rs:101` | On `ViewUnavailable`: "The resource could not be opened" | Incomplete. Add that a list gate takes it also from `candidates`, where the rows of the collection cannot be produced |
| `crates/handfest-pep/src/lib.rs:3-4` | "beside it the gate" of an embedding server | False. Two gates |
| `crates/handfest-pep/src/facts.rs:21` | `FactQuery::request` is "The request to decide. Its identifiers come from the caller, so treat them as untrusted" | False for a row question: the caller made no such request and gave no row ID. Say both cases |
| `crates/handfest-pep/src/facts.rs:33` | On `FactsUnavailable`: every needed field is unknown, "and the request is refused" | False in a list. The row is left out and the call can be permitted |
| `crates/handfest-pep/src/facts.rs:50-51` | Says which of `decide_profiled` and `ResourceGate` judges the signed terms before the source is asked | Incomplete. Add the list gate: `ALLOW`, `ON` and policy before, conditions after |
| `crates/handfest-pep/src/facts.rs:77` | Example comment: a second item "is an error here and refuses the request" | False in a list. A decision that needs the field refuses; a list leaves the row out |
| `crates/handfest-core/src/profile/observation.rs:13,180,182,186,188,190` | A value's source is one that "the embedding host has authenticated"; `producer` is the "Authenticated source"; the other members say what the value "was read for", "When the source observed the value", "The host's freshness limit" and the definition it "was read" under | Incomplete. Add, once on the type, that the list judgment builds one such value itself, the row count, only where no condition reads the field, and that no source read it and no host supplied it: it holds the declared unit, the first declared producer, the row, the decision time, the greatest age limit and the pinned digest |
| `crates/handfest-core/src/profile/observation.rs:226,229,237` | `Supplied` is "One item a host supplied for a field", `Observed` is "A value from an authenticated source", `ProfileFacts` is "Per-request observations supplied by trusted embedding code" | Incomplete. Add that core puts its row count, an observed item that no host supplied and no source answered, into its own copy of a list's set, never into the set that the server supplied |
| `crates/handfest-core/src/profile/observation.rs:184` | `resource_id` names the resource "byte for byte as the request names it" | Incomplete. Add that in a list it is the row of the question |
| `crates/handfest-core/src/receipt/evidence.rs:73` | `EvidenceBlinding::new` "Wraps a value the host drew for this one decision" | Incomplete. Add that the list judgment wraps the two values that it derives |
| `crates/handfest-core/src/profile/observation.rs:203-204` | On `DuplicateObservation`: "a decision that needs the field refuses" | False in a list. Name the row that is left out |
| `crates/handfest-core/src/profile/validation.rs:199-200` | On `required_fields`: "A decision needs an observation of each" | Incomplete. Add that a list needs it for each row and judged action, and that the list judgment states a row count itself only where no signed condition reads it |
| `crates/handfest-pep/src/chain.rs:56,116` | Envelope-only verification feeds `ResourceGate` | Incomplete. Add `ListGate` |

#### Text held as false

For each place that the table calls false, `scripts/check-hf204-documents.py` fails while the text
below stands, read as the HF-203 check reads it: on one line, a source file without its comment
marks. Each correction therefore changes these words. A sentence added after them is not enough.

| Place | Held as false |
|---|---|
| `decision-receipts.md:7` | Only the ledger methods of the [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource) record one of a profile-aware decision. |
| `decision-receipts.md:199` | comes only from an operator's [trust policy](trust-policy.md): after a permit of the grants, or, |
| `decision-receipts.md:209` | over the complete set of inputs actually consulted through the decision's completion or first failing check. |
| `decision-receipts.md:291` | The amount of a summed field is the exception: a permit [publishes it](#charge-rules). |
| `decision-receipts.md:292` | offline without network access or gate re-execution. |
| `trust-policy.md:178` | **When the policy is asked.** After the signed `ALLOW` and `ON` terms |
| `embedding-facts.md:56` | every field the grants need is then unknown, and the request is refused. |
| `embedding-facts.md:75` | Two answers from one source refuse the request, |
| `embedding-facts.md:113` | The verdict and the code also tell the holder of a receipt whether the signed condition was met. |
| `embedding-facts.md:115` | The evidence digest covers every observed value that the decision reached. |
| `domain-profiles.md:263` | Now a second item from the same source refuses the request with `profile_duplicate_observation`. |
| `ARCHITECTURE.md:169` | and beside it a gate for servers |
| `gate/profiled.rs:142-143` | Every version 2 permit of a profiled request comes from here. |
| `gate/profiled.rs:184-185` | only [`authorize_profiled_v2`] or the resource gate's judgment, [`authorize_resource`](super::authorize_resource), does. |
| `gate/resource.rs:1` | The one judgment of a server |
| `gate/resource.rs:107` | Fresh for each call, unpredictable, and kept with the recorded inputs. |
| `gate/profiled.rs:76-79` | The host states every member: none has a default. |
| `gate/profiled.rs:82` | Everything the host supplied for this request, defective items included. |
| `gate/profiled.rs:89` | Fresh for each decision, unpredictable, and kept with the recorded inputs. |
| `receipt/mod.rs:210-211` | to a permit of the unprofiled gate, or before any observation in the resource gate. |
| `receipt/evidence.rs:19` | over the complete canonical evaluated evidence set. |
| `receipt/evidence.rs:48` | over every observation reached during evaluation. |
| `receipt/evidence.rs:59` | digest over all evaluated observations. |
| `receipt/evidence.rs:63` | Secret 32-byte value the host adds to the evidence of one profile-aware decision. |
| `receipt/evidence.rs:68` | There is no default and no accessor, |
| `handfest-ledger/src/resource.rs:1` | The ledger seam of a server that enforces a profiled grant on its own resource |
| `handfest-ledger/src/resource.rs:36-38` | that of every grant in [`ResourceLedger::record_resource_decision`], whatever it decides, and none in the other methods. |
| `profile/mod.rs:322` | Closed set of reasons a profile-aware decision refuses a request. |
| `profile/mod.rs:355` | Returns the stable wire code, which is also the complete receipt reason. |
| `profile/mod.rs:390` | Typed refusal detail returned beside a profiled denial receipt. |
| `handfest-pep/src/lib.rs:3-4` | beside it the gate of a server |
| `handfest-pep/src/resource.rs:1` | The gate of a server that enforces profiled grants on its own resource |
| `facts.rs:21` | The request to decide. Its identifiers come from the caller, |
| `facts.rs:33` | Every field the grants need is then unknown, and the request is refused. |
| `facts.rs:77` | A second item for one source is an error here and refuses the request. |
| `profile/observation.rs:203-204` | a decision that needs the field refuses. |

The HF-203 check requires text that three of these sentences hold. Two keep that text word for word
and change the words before it:

- `decision-receipts.md:199` becomes: "`TrustPolicy` (29) comes only from an operator's
  [trust policy](trust-policy.md). The list gate gives it for the collection, after the signed
  `ALLOW` and `ON` terms and before the collection is opened. Otherwise it comes after a permit of
  the grants, or, in the resource gate, after the signed `ALLOW` and `ON` terms and before any
  observation." The required sentence on codes 14 and 15 follows, and after it that the list gate
  gives them before the collection is opened.
- `trust-policy.md:178` gets the lead "**When the resource gate asks the policy.**" before its
  unchanged text. The list bullet follows: "**When the list gate asks the policy.** For the list
  action on the collection, after the signed `ALLOW` and `ON` terms and before the collection is
  opened. For each field action on a row, after the candidates are read and before a fact of that
  row is asked for. A row that a rule does not admit is left out."

The third, `decision-receipts.md:7`, cannot keep its text and is exception 1 below.

Searched and left unchanged: `README.md`, `docs/reference/cli.md`, the quickstart and folder
guides and the plugins (their `calls` wording stays true), `crates/handfest-ledger/src/write.rs:80`
and `crates/handfest-ledger/src/write_select.rs:3-4` (they speak of transactions that no list uses),
`crates/handfest-pep/src/resource.rs:279` (true as written), `ARCHITECTURE.md:125` (a list replays
from its call record), `crates/handfest-core/src/receipt/evidence.rs:141,397` (they speak of what
the recorder holds), the table of the resource gate's
order at `docs/guides/embedding-facts.md:175` (the resource gate asks once), and the delivery records of earlier stories, which are history.
Also left unchanged, as true of a list too: `crates/handfest-core/src/gate/resource.rs:3-4` (a list
replay calls these functions again through the list functions),
`crates/handfest-core/src/profile/observation.rs:1,448`, `crates/handfest-core/src/receipt/evidence.rs:66-67`
(the server draws a fresh secret for each call and keeps it), `crates/handfest-pep/src/resource.rs:97`
and `crates/handfest-pep/src/facts.rs:100` (they speak of the resource gate and `decide_profiled`),
`specs/grammar.ebnf`, and `specs/README.md`, `specs/coverage.md`, `specs/assurance.md` and the
numbered directories under `specs/`, which describe a snapshot or one delivery.

Read in the sixth search and left unchanged: the other comments of
`crates/handfest-ledger/src/resource.rs` and `crates/handfest-core/src/profile/mod.rs`, which are
true of what a list records, or speak of the resource gate's own types and trait, or of definitions
and registries; and the module texts of `crates/handfest-ledger/src/write_resource.rs` and
`crates/handfest-ledger/src/anchored_resource.rs`, whose own code stays that of the resource gate,
the list writes being in files of their own.

Read in the fifth search and left unchanged: `crates/handfest-core/src/gate.rs:171` (the version 1
receipt, which no list produces), `crates/handfest-core/src/trust.rs:3-4` (it speaks of
`TrustBinding::authorize`, which no list calls), `crates/handfest-core/src/gate/evaluation/scope.rs:56-57`
(a row outside a grant has no fact asked and no field read),
`crates/handfest-core/src/profile/observation.rs:200-201,447-448` and `validation.rs:384` (true of
the sets that a list judges), and `crates/handfest-pep/src/facts.rs:18,24-26,161` (a question of a
list is one call for one resource, so each stays true of it).

Left stale on purpose, refreshed once before the release rehearsal. Neither file is edited:

- `docs/product-brief.md` rows at lines 137 (HF-204 proposed), 252 (contract question), 272, 274 and
  275 (core, ledger and gate members name no list support), 278 (list filtering proposed), 287 and
  288 (embedded authorization).
- The same file's links to source lines that move: line 272 to
  `crates/handfest-core/src/gate.rs#L344-L364` and `receipt/mod.rs#L300-L312`, and line 287 to
  `crates/handfest-core/src/gate.rs#L247`. The implementing tasks check every `#L` link into a
  touched file and report each that moved.
- `docs/reference/p256-review-packet.md` checksum rows for `crates/handfest-core/src/gate.rs` (lines
  172 and 218) and `crates/handfest-core/src/gate/evaluation.rs` (lines 173 and 219). It has no
  checksum row for any other file this story changes. Its lines 59 and 63 name
  `profile/mod.rs`, and stay true.

### Recheck list

The refs are unmerged and were read again after the third analysis, at the revision that each row
names. No code is copied from them.

| Story | Files both touch or must agree on | What the ref does today, and the recheck |
|---|---|---|
| HF-103 | theirs: `crates/handfest-http/tests/hf903_http_tests.rs`; ours: `write_list_tests.rs`, `list_ledger_tests.rs`, `list_gate_tests.rs`, `list_action_facts_tests.rs`, `list_order_tests.rs`, `list_paired_tests.rs`, `list_example_tests.rs`, `list_audit_cli_tests.rs` | No ref. It owns the load-sensitive HTTP tests. Repeat the concurrent and busy-ledger list tests under its deadline changes |
| HF-206 | theirs: core `ast/mandate.rs` (declares `Quota::sum_key`), `ast/window_length.rs`, `window.rs`, `profile/validation.rs` (uses `sum_key`), `gate.rs` (`QuotaSnapshot.windows`), `gate/evaluation/quota.rs`; ledger `lib.rs`, `window.rs`, `write.rs`, `write_resource.rs`, `write_select.rs`; pep `lib.rs`, `select.rs` and the files of HF-212, which it holds; docs `embedding-facts.md`, `decision-receipts.md`, `security-model.md`, `status.md`, `ARCHITECTURE.md`, `specs/architecture.md`; `scripts/check-hf206-documents.py`. Ours: `write_resource.rs`, `write_list.rs`, `list.rs`, `list/record.rs`, `profile/validation.rs`, `gate/list/` and the same documents | At `3546176c`, all its tasks marked. It holds this story's base, so HF-203, and HF-212 at `163e0abd`. It adds `Quota::WindowCalls` and `WindowSum`, and reads window usage with `load_window_usage` in `crates/handfest-ledger/src/window.rs`, after the lifetime snapshot, in `write.rs`, `write_resource.rs` and `write_select.rs`; in `write_resource.rs` with the decision time read inside the transaction, before `authorize_resource` judges. There it edits a caller of `Read::take`; this story moves the body of `take` into `take_with` and leaves that caller alone. Recheck: the window read still follows the read and the resource record step still compiles; the list totals match both new variants; `write_list.rs` runs the same derivation at the same place, or window limits refuse every list; no append charges without the window check; the call record and replay carry window usage; the sum keys name the fields totalled and the fields that must agree across sets, and `RowCount` takes "a sum limit reads the field" from them, so that a sum over a period counts; no document calls quotas lifetime only; its check requires a sentence of line 5 of `specs/architecture.md` and its line 12 is rewritten there, so the list sentence is added after what line 5 says and keeps that sentence. No signed limit may be ignored |
| HF-207 | theirs: core `operation.rs`, `lib.rs`, `trust.rs`, `receipt/codec.rs`, `receipt/evidence.rs`; ledger `lib.rs`, `write.rs`, `write_select.rs`, `write_operation.rs`, `anchored.rs`, `anchored_operation.rs`, `operations.rs`, `operation_read.rs`, `schema.rs`, `history.rs`, `audit.rs`, `reconcile.rs`, `transition.rs`, `upgrade.rs`; pep `lib.rs`, `operation.rs`; cli `upgrade.rs`, `main.rs`, `witness.rs`; docs `ARCHITECTURE.md`, `decision-receipts.md`, `trust-policy.md`, `security-model.md`, `status.md`, `specs/architecture.md`; `scripts/check-hf207-documents.py`. Ours: `write_list.rs`, `list.rs`, `receipt/codec.rs`, `receipt/evidence.rs` and the same six documents | At `cd4c2cde`. **Present in the ref:** the core module with a private `hmac_sha256`; the operations table layout and `SqliteLedger::upgrade`; the `upgrade-ledger` command; identified calls and fresh checks in the library, whose write path is `crates/handfest-ledger/src/write_operation.rs`; a record step in `write.rs` split into `record_ruling_under` and `insert_entry`; a shared `choose` in `write_select.rs`; wider codec writers and a crate-visible `encode_scalar`. In the shared documents it edits the header lines `ARCHITECTURE.md:3`, `security-model.md:3` and `status.md:3`, the first sentence and the history list of `decision-receipts.md` and the "Library use" part of `trust-policy.md`. In `specs/architecture.md` it edits line 14, the first sentence of which gains the check for fresh authority, and line 15, the kinds of write transaction. Its delivery record is `docs/reference/operation-delivery.md`. **Open there:** no task; it is not merged. Its base `7853add` precedes HF-203, and neither the resource gate nor a list call takes an identity. Recheck: compare `write_list.rs` with `write_operation.rs`; keep one `hmac_sha256`; compile the list append against the split record step; `write_list.rs` accepts the upgraded layout; audit and reconcile pass list receipts and charges; the header lines, the first sentence of `decision-receipts.md` with its history list, line 14 of `specs/architecture.md` and "Library use" keep the text of both stories, and line 15 there stays true of a list commit |
| HF-208 | pep `list.rs`; core `gate/list.rs`, `gate/list/`, `gate/resource.rs` | No ref. A wait or stream must not treat a cursor, returned page, fact set or verdict as authority. A recheck of a page must ask and judge every judged action of each row again, and must not charge. This story adds no event |
| HF-211 | pep `list.rs`, `resource.rs` | No ref. A broker must decide lists through `ListGate` or refuse them, never through `ResourceGate`, which filters no row |
| HF-212 | theirs: ledger `lib.rs`, `reads.rs`, `replay_read.rs`, `anchored_reads.rs`, `write.rs`, `anchored.rs`, `revocations.rs`, `sqlite.rs`, `sqlite_trust.rs`; pep `lib.rs`, `capture.rs`, `engine.rs`, `error.rs`, `trust.rs`, `record/`, `replay/`; cli `check.rs`, `check_candidates.rs`, `main.rs`, `replay.rs`, `revoke.rs`, `witness.rs`; docs `decision-replay.md`, `decision-replay-delivery.md`, `cli.md`, `decision-receipts.md`, `security-model.md`, `status.md`, `ARCHITECTURE.md`, `specs/architecture.md`; `scripts/check-hf212-documents.py`. Ours: `write_list.rs`, `list.rs`, `list/record.rs` | At `163e0abd`, on a base with HF-203, with document corrections since the last reading. It commits the decision first and then writes a record file; a permit is withheld if the record fails. It captures no resource gate decision, and its `decision-replay.md` says so under "Who captures". Recheck: add list decisions to that bullet (replay would report `no_record`, `no_profiled_record` or `pre_gate_denial`), or capture them with call record, secret and cursor key, redacted, keeping each fact set under its action; its `ARCHITECTURE.md` sentence that `--capture` keeps each evaluated decision's inputs must not be read to cover the gates; `write_list.rs` compiles with its changed revocation load; its sentence of the embedding guide on records says that there is none for "the gate", which must name neither gate as captured; its check requires its own sentence of line 5 of `specs/architecture.md`, so the list sentence is added after it; status line 3 and the crate rows of `ARCHITECTURE.md` are edited by both |

HF-209 builds on this story's cases. HF-210 pilots are out of scope.

## House rules

- SOLID and DRY: the list path is new modules; it reuses the screen, the scope, vocabulary, fact,
  predicate, quota, seal, codec and append functions instead of copying them. `ListLedger` is its
  own narrow trait. Description, clock, policy and server code are injected.
- One home for each security rule: statement, cursor and MAC each have one module.
- Config over code: the definition and policy stay closed schemas; the description is typed; no
  `serde_json::Value` enters core or the gate.
- YAGNI: one list action, one order, one match function, no server cursor state, no direction flag.
- Exhaustive matches without wildcards over `RefusalCause`, `Quota` and every new enum.
- Core stays `no_std`, with no clock, randomness or I/O; secrets and keys come from the server.
- Zero unsafe, typed errors, `#[expect]` with reasons only, limits of 100 lines per function, 800
  per production file and 2,000 per test file. `receipt/codec.rs` and the ledger's `lib.rs` are
  close to 800 and gain only what is named above. No new dependency; MIT OR Apache-2.0.
- Fail closed: unknown rows are left out, unsupported descriptions are refused at construction,
  uncertain commits release no page.

Exceptions, stated:

1. `scripts/check-hf203-documents.py` requires the sentence of `decision-receipts.md:7` that this
   story makes false. Its required text is replaced by the longer sentence naming both gates, and
   `scripts/check-hf204-documents.py` lists the old sentence as false. No other statement, test or
   assertion changes: every other required sentence of the HF-202, HF-203 and HF-205 checks is
   kept word for word, and list text is added beside it. No
   [text held as false](#text-held-as-false) is left inside what these checks still require.
2. HMAC-SHA-256 is written in core over `sha2` to keep the dependency set unchanged, and checked
   against published vectors.

## Verification

`scripts/check-hf204-documents.py` also refuses print and log macros in the new library files.

Commands, run from a clean tree: `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`,
`cargo test --workspace --locked`, the same clippy and test with `--all-features`, the
`handfest-core` `--no-default-features` and `thumbv7em-none-eabihf` steps of CI, and
`python3 -I scripts/check-hf204-documents.py` with `--self-test`, then the HF-202, HF-203 and HF-205
document checks. Line and branch coverage of added and changed production lines must be 100 percent
with default and all features, measured as in the HF-203 delivery record. Coding starts by freezing
single-action values at the planning base, before any shared file is edited. Each guard is removed
once on a disposable copy, its test must fail, and the delivery record names both. Disposable copies
use their own `CARGO_TARGET_DIR` and are deleted. Concurrency uses barriers and observed state.

| Requirement | Design | Evidence |
|---|---|---|
| FR-001 | `ListGate`, description validated at construction, no caller-supplied time, usage or judgment | `list_gate_tests` |
| FR-002 | Call check over the screen, list action on the collection, `context.time` only | `list_judgment_tests`, `list_gate_tests` |
| FR-003 | `admit_row` and `judge_row` for every judged action, limits never consulted, summed fields required | differential test against `authorize_resource` with facts that differ by action, in `list_judgment_tests` and `list_action_facts_tests` |
| FR-004 | Description and request validation before open; rows are ID plus asked fields | `list_gate_tests` |
| FR-005 | Fixed order in `page.rs`; server sees one permitted row or value | `list_order_tests` |
| FR-006 | Hidden rows enter only the blinded digest | `list_paired_tests` |
| FR-007 | Page and cursor computed from visible matching rows only | `list_paired_tests` |
| FR-008 | Exhaustive quota totals and one for each returned row's count | `list_order_tests`, `list_judgment_tests` |
| FR-009 | One exclusive transaction, no server match or field code inside, refuse not cut | `write_list_tests`, `list_order_tests` |
| FR-010 | Current layout, plain and witnessed, version 1 refused at screening | `list_ledger_tests`, `list_audit_cli_tests` |
| FR-011 | Keyed tag over caller, grants, query and position; 2,048 bytes at row 5; constant-time compare | `list_statement_tests` |
| FR-012 | Each page is a full call | `list_order_tests`, `list_gate_tests` |
| FR-013 | Typed `RowCause`, with the judged action where facts decided and the required-fact fault where one failed, in the call record; redacted debug forms | `list_judgment_tests` for a missing, unknown, stale and conflicting fact with code, field and hop, `list_gate_tests` canaries |
| FR-014 | Query value for rows 6 to 9, full value for permits and row 13 | unit tests in `statement.rs`, `list_statement_tests` |
| FR-015 | `screen_list`, `refuse_list_source` and `authorize_list` as replay functions | `list_statement_tests`, `list_ledger_tests` |
| FR-016 | `examples/list_server` | `list_example_tests` |
| FR-017 | Frozen values, unchanged existing tests | `single_action_frozen_tests` |
| FR-018 | Guide section, references, source comments, false-statement, recheck and stale lists | `check-hf204-documents.py` |
| FR-019 | Judged actions on `ListClear`; one question and one set for each; a set keyed by its action; summed values equal across sets; at most 18 for a row | `list_action_facts_tests`, `list_judgment_tests`, `list_statement_tests` |
| FR-020 | `RowCount` on the clear screen, the gate's one only where `Stated`, the source's answer required to be one where `Judged`, the table of supplied values | `list_judgment_tests`, `list_action_facts_tests`, `list_order_tests` |

| Criterion | Deterministic check; it fails when the named guard is removed |
|---|---|
| SC-001 | Mixed folder under condition, `ON` selector, policy row rule and narrowed child; refused field, undeclared field, unsupported description; term only in an unreadable field. Guard: each row check |
| SC-002 | One differing case per row 1 to 13 with reason, code, one denial, no charge, no rows, open count for rows 1 to 10, and adjacent pairs for order. Guard: each call check |
| SC-003 | Paired collections differing in hidden rows of every left-out kind, matching, first, last, between, sharing a visible ID, rows that one judged action alone hides included, from none to the bound, under equal clock readings; whole traversals for listing and search at several page sizes; receipts equal except digest, receipt hash, previous hash. Guard: filtering removed or moved after match, sort or page |
| SC-004 | Page lengths and cursor at, below and above boundaries; all hidden equals empty; recorded arguments of `matches` and `order_value`. Guard: the take and the argument filter |
| SC-005 | Exact charges for full, partial and empty pages on both hops; where no condition reads the row count, no answer of the server for it changes the count; smallest overflow refuses without charge, smaller limit passes; hidden large values have no effect. Guard: totals over returned rows |
| SC-006 | One call or unit left while a second call completes inside the first one's observation; revocation, time and aged fact between observe and commit; failure after each write step and at commit yields no page or cursor; version 1 unchanged; audit and witness accept. Guard: rejudging in the transaction |
| SC-007 | Traversal visits each visible row once, ties included; each binding changed, a byte changed and another key give row 10; an overlong cursor gives row 5; a revoked grant with a good cursor gives row 4; hidden inserts and removals change nothing; a visible insert after the position appears. Guard: each tag input and the size bound |
| SC-008 | Every left-out cause in the record with an unchanged answer, a failing fact source and duplicate IDs among them, the fact cause with its fault code for a missing, unknown, stale and conflicting fact; canaries absent from receipts, reasons, errors, display and debug. Guard: each cause and redaction |
| SC-009 | Permits, each kind of evaluated denial and rows 5, 10, 11 and 12 reproduced byte for byte with their reason from the record. Unit tests of `statement.rs` alter each member, a fact of one set, the action a set was asked for, outcome, row order and next position included; integration tests alter each input. A refusal at rows 6 to 9 changes with the query. Two secrets differ at rows 6 to 9, 13 and permits, and not at rows 3 and 4. Guard: each statement member |
| SC-010 | The reference adapter and its tests run offline and open no socket |
| SC-011 | Frozen receipt bytes, reasons and charges from the planning base; existing tests unchanged |
| SC-012 | Document check with self-test; format, lint, tests for default and all features; coverage of new and changed code |
| SC-013 | The gate test below; in core, a candidate that lacks one set. Guard: see the table after this one |
| SC-014 | The row-count gate test below; in core, a condition that only a child grant adds. Guard: see the last table |

**The gate test of SC-013** (`crates/handfest-pep/tests/list_action_facts_tests.rs`, on shared
support in `tests/common/list_gate.rs`). Its definition is its own, since no shipped example has a
fact that differs by action: the list action, field actions on `message` and a fact
`message.released` that the view answers by row and by the action of the question. The grant has
`WHERE message.released == true` and no limit. Rows: released for everything; released for the
search and the code and not the body; released for both reads and not the search; released for every
asked field and not for the order field's action. Each list and search, with the order field asked
and not asked, is compared with `ResourceGate` reads of each field action on each row, on the same
facts and clock reading. No returned field is one such a read refuses, and the pages hold exactly
the matching rows whose reads are all permitted and whose list action facts hold. The list action
set has no single read to compare with, so the fixture states it. The view records every question:
each judged action of each admitted row once, also after a failed set, and nothing else. Further
cases: a summed value that differs between two judged actions, under a limit large enough not to
matter; a failed question for one action; grants with a sum and no condition, and with a
`context.time` condition only, which put no question for the list action; grants that need no fact,
which put none at all; and 16 field actions with an order field of its own, for 18 questions.

| Guard removed on a disposable copy | Case that fails |
|---|---|
| Ask every question for the list action | The row released for search and code and not body is returned |
| Judge one set for all actions | The same row is returned |
| Judge the first set alone | The same row is returned when the code is asked before the body |
| Drop the list action's set | The row released for both reads and not the search is returned |
| Take the summed value of one set | The row with differing values is returned and charged |
| Stop asking after a failed set | The recorded questions are too few |
| In core, skip a judged action that has no set | The candidate that lacks one set, with no fact needed, becomes visible |

**The gate test of SC-014** stands beside that of SC-013, in the same file and on the same support.
Its definition adds the row-count fact `message.count` (decimal, unit `rows`), and the view answers
it by row and by the action of the question: a number, unknown, no item, or a failed question. Each
list and search is compared with `ResourceGate` reads of each field action on each row, on the same
answers and clock reading.

| Grant | Rows | Expected |
|---|---|---|
| `WHERE message.count == 1.0` and a sum limit on it too large to matter | One for every action; five, unknown, no item or a failed question for one field action; five for the list action alone | The first is returned and charged one. Each other is absent and charges nothing; the single read of that action is refused. The list action has no single read, so the fixture states it |
| `WHERE message.count >= 1.0` and the same limit | Five for one field action | Single reads permit it. The list leaves it out as `CountNotOne` and charges nothing |
| `WHERE message.count == 1.0` without a sum limit | One, and five | A question is put although no other fact is needed. Only the first is returned |
| The sum limit alone, with `WHERE message.released == true` | Released rows whose source states five, nothing or unknown for the count | Each is returned and charged one, the stated limit, shown beside what the single read does: it refuses for want of a count and charges five for five |

The same rows are listed with one asked field and with several, so that each action's answer
decides once on its own.

In core (`list_judgment_tests`), a delegated chain whose child alone has the condition leaves out a
row that answers five, unknown or nothing, and an accepted answer of five under a condition that it
meets gives `CountNotOne` with its action, under a condition that it fails too.

| Guard removed on a disposable copy | Case that fails |
|---|---|
| State one for the field although a condition reads it | Under `== 1.0` the row that answers five for a body read is returned and charged |
| Do not require each answer to be one | Under `>= 1.0` the row that answers five is returned |
| Count the field as stated when asking whether a question is needed | Where it is the only fact, the row that answers one is missing and no question is recorded |
| Read the conditions of the root grant alone | In core, the child-only condition no longer leaves the row out |
