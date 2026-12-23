# Contract: list and search authorization (HF-204)

All names below are proposed. Everything is additive; HF-203's interfaces stay as they are.

## Interface

### handfest-core `gate`

```rust
pub fn screen_list<'a>(question: &ListQuestion<'a>, state: &ResourceState<'_>)
    -> Result<ListScreen<'a>, ReceiptError>;            // Clear(ListClear) | Refused(RefusedList)
pub fn refuse_list_source(question: &ListQuestion<'_>, fault: ListSourceFault,
    state: &ResourceState<'_>) -> Result<RefusedList, ReceiptError>;
pub fn authorize_list(question: &ListQuestion<'_>, candidates: &[Candidate],
    state: &ResourceState<'_>) -> Result<ListRuling, ReceiptError>;
pub fn admit_row(clear: &ListClear<'_>, question: &ListQuestion<'_>, row_id: &str)
    -> Result<(), RowCause>;
pub fn judge_row(clear: &ListClear<'_>, question: &ListQuestion<'_>, row_id: &str,
    facts: &BTreeMap<String, ProfileFacts>, now: i64) -> Result<(), RowCause>;
impl<'a> ListClear<'a> {
    pub fn resolved(&self) -> &ResolvedProfiledChain<'a>;
    pub fn judged_actions(&self) -> &[String];   // each once, in the order they are judged
    pub fn asks_facts(&self) -> bool;            // a fact is needed that the gate does not state
}
```

`judge_row` requires one set under each judged action and judges each for that action alone. A
`Candidate` carries the same map. A set under an action that is not judged is read by no check. Both
take the sets as the source answered them: whether core states the row count in place of an answer
follows from the chain ([below](#the-row-count)).

`ListSourceFault` is `Unavailable` (row 11) or `TooManyCandidates` (row 12). The call record keeps
which one occurred.

`ListRuling` is `Permit { receipt, page, left_out }` or `Refused { refused, left_out }`. A left-out
row holds its ID and a typed `RowCause`. A `Fact` cause holds the judged action and the existing
`ProfileRefusal` of the required-fact check, so the operator can tell a failed source
(`profile_fact_unknown`) from stale or conflicting facts
([members](../data-model.md#row-causes)). No cause reaches the caller.

The three judgment functions are pure and are the replay functions: `screen_list` for rows 1 to
10, `refuse_list_source` for rows 11 and 12, `authorize_list` for permits, row 13 and refusals that
arise at the commit. `ListQuestion` takes the call secret as an
`EvidenceBlinding`; core derives the two evidence values from it, and a caller of core cannot
supply one. Exact signatures may group arguments in
small named structs; the inputs and outcomes are the contract.

### handfest-ledger

```rust
pub struct ListCall<'a> { question, extra_revocations, clock }   // as ResourceCall
pub enum ListScreening<'a> { Clear(ListClear<'a>), Refused(Recorded<RefusedList>) }
pub trait ListLedger {
    fn screen_list<'a>(&mut self, call: ListCall<'a>) -> Result<ListScreening<'a>, LedgerError>;
    fn record_list_fault(&mut self, call: ListCall<'_>, fault: ListSourceFault)
        -> Result<Recorded<RefusedList>, LedgerError>;
    fn record_list_decision(&mut self, call: ListCall<'_>, candidates: &[Candidate])
        -> Result<Recorded<ListRuling>, LedgerError>;
}
```

`Recorded<T>` is the existing type of the resource seam. Its `usage` holds that of every grant for
`record_list_decision`, whatever it decides, and nothing for the other two methods.
`TransactionalListLedger` has the same three calls with the commit hooks of
`TransactionalResourceLedger`; its `before_commit` of a decision sees the `ListRuling`. Both traits
are implemented for `SqliteLedger` and `AnchoredLedger`. Unverified envelopes use the existing
`ResourceLedger::record_resource_unverified`.

### handfest-pep

```rust
let mut gate = ListGate::new(policy, reference, definition_bytes, description,
    ledger, clock, cursor_key)?.with_revocations(revocations);
let outcome = gate.list(
    ListGateCall { chain, caller, request: ListRequest { collection_id, term, fields, limit, cursor },
                   blinding },
    open_view,
)?;
```

The ledger type is both a `ListLedger` and a `ResourceLedger`. `ListView` has an associated `Row`
and: `candidates() -> Result<Vec<(String, Row)>, ViewUnavailable>`, `facts(&Row, &FactQuery) ->
Result<ProfileFacts, FactsUnavailable>`, `field(&Row, name) -> Option<String>`,
`order_value(value) -> String` and `matches(term, &[(name, value)]) -> bool`. `matches` is given
the asked searchable fields only. `ListGate::refuse_unverified(caller, collection_id)` records envelopes
that did not verify. `ListOutcome` is `Permitted { page, record }` or
`Refused { refusal, record }`. There is no parameter for time, usage, previous hash, a row
judgment or a charge.

### Questions to the view

`facts` is called once for each judged action of each row that the grants, the vocabulary and the
policy admit for every field read, and at no other time.

| Member of `FactQuery` | Value for a row |
|---|---|
| `request.actor_key` | The caller |
| `request.action` | One judged action: the action of a field read, or the list action |
| `request.resource_kind`, `request.resource_id` | The row kind and the row ID |
| `profile`, `fields` | As in a single read: the pinned definition and every field the grants need |

The judged actions are the actions of the asked fields, of the order field and, when a grant has a
condition on a field other than `context.time`, the list action. A row is at most 18 questions and a
call at most 18,000. All of a row's questions are put, also after one answer will not hold. No
question is put when the grants need no fact, or only a row count that the gate states. Each
question names every needed field, the row count included. `FactsUnavailable` leaves every
needed field unknown for that question alone, and the row is left out. A value that a signed sum
reads must be the same in every answer. Where it differs the row is left out, and the call record
names the field and two judged actions whose answers differ, never a value.

Each answer is for the action and caller named, also where the list action is named on a row, for
which the definition need not declare it. An observation names no action, so the gate cannot check
this. A question is no access and no use of the row, and its answer does not depend on how many
questions came before it.

### The row count

The description may name one field as the row count: a fact that is one for every row.

| The chain | What a list does |
|---|---|
| A signed condition of any grant reads the field | The source is asked for it for every judged action, also when no other fact is needed. Each answer is judged by the conditions and the required-fact rules and must be exactly one. A row with a missing, unknown or other answer for any judged action is left out and charged nothing. So no returned row holds a field that a single read through `ResourceGate` refuses on the same answers, also where the condition would accept another count |
| No condition reads it and a sum limit does | **The gate's count is taken.** No answer for the field is read, and each returned row counts one. A list can return, and charge one for, a row that a single read under the same grant refuses for want of a count, or charges another amount for. Nothing catches a description that names the wrong field |
| Neither | The field plays no part |

The gate states no value of any other fact. A signed condition reads nothing else that the gate or
core supplies, except `context.time`, which is the gate's clock in a single read too. The
[plan's table](../plan.md#values-that-the-gate-and-core-supply-fr-018-fr-019-fr-020) lists each
supplied value.

### Inputs

| Input | From | Trust |
|---|---|---|
| Verified chain, actor key, tenant | Server authentication | Trusted |
| Collection ID, term, fields, limit, cursor | Caller | Untrusted, bounded and checked |
| Candidates, facts by question, fields, order values, matches | Server view | Trusted |
| Policy, definition, description, clock, ledger, cursor key | Server configuration | Trusted |
| Call secret, fresh per call | Server | Trusted |

### Outputs

The caller gets the page (IDs, asked fields, cursor) or a reason and code. The operator gets the
call record. The ledger gets one receipt and its charges.

### Refusal behavior

| Row | Reason | Code | Evidence digest | Collection opened |
|---|---|---|---|---|
| 1 | `tenant_mismatch` | 1 | none | no |
| 2 | grants unusable or envelope unverified | 1 | none | no |
| 3 | clock, proof or actor key | 3 to 8 | as HF-203 | no |
| 4 | revoked | 9, 10 | as HF-203 | no |
| 5 | operation malformed, or `invalid_list_request` (an overlong cursor included) | 11 to 13, or 1 | as HF-203, or none | no |
| 6 | vocabulary | 31 to 34 | binds the query | no |
| 7 | list or field action or collection outside the grant | 14, 15 | binds the query | no |
| 8 | trust policy | 29 | binds the query | no |
| 9 | `context.time` condition | 19 | binds the query | no |
| 10 | `cursor_mismatch` | 1 | none | no |
| 11 | `resource_unavailable` | 1 | none | yes |
| 12 | `too_many_candidates` | 1 | none | yes |
| 13 | signed limit | 20 to 22, 25 to 28 | binds scope and projection | yes |

Every refusal charges nothing. The first failing row wins. A field action outside `ALLOW` gives the
existing reason `profile_action_not_allowed` with code 14. A row that one judged action's facts, row
count or conditions do not admit is no refusal: it is left out, and the call record names the action. A ledger error returns `LedgerError`
and no row. A version 1 ledger is refused with `TransitionRequired` before the view is opened. A
panic in server code records, charges and returns nothing.

### Server duties

Hand over only rows of the named collection, chosen without regard to term or cursor, as the whole
collection or a fixed partition that is its own collection, at most 1,000 and few enough that a
call is short against the age limits of its facts. Keep each row's facts small. Open the
collection within the caller's tenant and read all candidates, fields and facts from one
consistent state, immutable or held still until the call returns. Make no row's facts, fields or
order value depend on another row, nor on how many questions were asked before. Answer each question
for the action and the caller it names, also where it asks about a row for the list action. Give a
value that a signed sum reads the same for every judged action, or expect the row to be left out.
Take a question for no access and no use of the row. Report an unreadable row as unknown. Use row IDs that reveal no
sequence. Name as the row count only a fact that is one for every row. Decide lists only through
`ListGate` and control every other path to the data.
Authenticate the caller and verify the envelopes. Give the gate a clock, revocation authenticator
and witness that finish in bounded time and wait for neither the view nor the ledger. Supply the
definition you implement, and policy rules for the list action and each field action. Keep and
protect the call record, call secret and cursor key. Send the caller the page and cursor only.

## Compatibility

- No existing signature, verdict, reason, receipt byte, charge, command, schema or file format
  changes. `RefusalCause` gains no variant.
- A list receipt proves neither that a row met a signed condition nor, from its evidence entries
  alone, what was returned; that is checked with the call record and the list functions.
- `ResourceGate` and `decide_profiled` ask their source as before. A source that serves lists too
  must answer for the action of each question, and the list action on a row.
- List receipts are ordinary version 2 frames with existing codes. A reader that handles HF-203
  receipts reads them; audit and reconcile need no change and are proven on them.
- A grant that sums a row count needs the value one per message on a single read through
  `ResourceGate`, supplied by the server's facts. A list takes the gate's count where only the sum
  reads the field, and the server's answer, which must be one, where a condition reads it
  ([the row count](#the-row-count)).
- A wildcard action such as `mail.*` in `ALLOW` covers a list action once a definition declares
  one. Definitions that declare none change nothing.
- The existing example definitions keep their digests.
- Rolling back removes the list API; recorded receipts stay valid and auditable.
