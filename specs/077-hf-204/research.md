# Research: list and search authorization (HF-204)

Read at planning base `0c6879fb957f544b66edcb10811ffd7184ab5341`.

## Present state

- `crates/handfest-pep/src/resource.rs`: `ResourceGate::enforce` decides one `Operation` on one
  resource, opens one view and records one receipt. Nothing takes a set of rows.
- `crates/handfest-core/src/gate/resource.rs`: `screen_resource` and `authorize_resource` judge one
  request. `gate/evaluation.rs` judges limits in the same pass, so a row is judged without a charge
  only through the parts it calls: `check_profiled_scope`, `check_required_facts`,
  `check_request_vocabulary`, `evaluate_predicate_if_known` and `TrustBinding::admit`, all
  reachable inside the crate.
- `gate/evaluation/quota.rs`: `evaluate_quota` charges one delta per field per mandate from one
  fact set, so a list total can be handed to it as a fact.
- `gate/profiled.rs`: `evaluate_and_seal` builds permits from a fixed pass; a second pass needs a
  seam that takes the check.
- `crates/handfest-core/src/receipt/evidence.rs`: `EvidenceRecorder::observe_blinding` puts the
  host's 32 bytes in the evidence digest. The receipt codec has no free member for a result.
- `crates/handfest-ledger/src/write_resource.rs`: one exclusive transaction reads revocations,
  tip, usage and clock and appends through `write.rs`.
- The definition schema (`profile/decode.rs`) has actions, resource kinds and facts. It has no
  notion of a field, a collection or an order, so the server's description supplies them.
- `docs/guides/embedding-facts.md` and `specs/076-hf-203/contracts/README.md` offer no list call.
  A server can today call the gate per row or once for a folder; neither filters.
- A single decision asks the source for one action, and line 93 of the guide tells a server whose
  value depends on the actor or the action to read it for those of the request. An observation
  (`profile/observation.rs`) names a resource and no action, and the required-fact rules compare
  kind and ID only. So nothing can tell an answer made for one action from one made for another.
- `observe_required` in `crates/handfest-pep/src/facts.rs` takes a request and asks its provider
  once, and marks every needed field unknown when the provider fails. It can be called once for each
  action. The shipped example definitions have no fact that differs by action.
- A signed condition reads `context.time` from the time given to `evaluate_predicate`
  (`gate/evaluation/predicate.rs`) and every other name from the values that `check_required_facts`
  projected from accepted observations (`profile/validation.rs`). The required fields are those of
  the conditions and of the sum limits alike, so a row count is one fact for both, and
  `ResourceGate` judges the source's answer for it in each.
- The workspace has `sha2` and no keyed-tag dependency.
- `cargo` is not installed where this design was written, so nothing was built or run. All
  statements about behavior come from reading the sources.

## Decision

A separate list judgment in core that reuses the screen for the call, judges each candidate with
the checks a single read makes except limits, and hands the returned totals to the existing limit
evaluation. Facts are asked and judged for each action that a row is judged for: the action of
every field read and, where a grant has a condition on a row, the list action. Then one list write
transaction; one `ListGate` that owns filtering, order and paging. The
receipt binds scope and projection by deriving the evidence blinding as
HMAC-SHA-256(call secret, canonical statement). The cursor is stateless and tagged.

Why the derived blinding is sound: the statement is length-prefixed and tagged, so two different
scopes or results give different inputs; the output is a secret-keyed value of 32 bytes, which is
what the blinding slot already holds; earlier readers see an ordinary digest; and an auditor who
has the secret and record recomputes it. Its cost: the digest of a list receipt cannot be checked
with the evidence entries alone, only by rebuilding the value with the list functions.

**How far it reaches.** `check_before_observations` in `gate/evaluation.rs` records the mandate
IDs, proofs, revocations and the request's action, kind and ID first, and the profile digest and
blinding value only after they passed. `receipt/codec.rs` gives a code 1 receipt no evidence
digest. So a refusal at rows 3 or 4 or with code 11 to 13 holds no blinding value, rows 1, 2, 5
(`invalid_list_request`), 10, 11 and 12 have no digest, and only rows 6 to 9, row 13 and permits
bind more of a list call than a receipt of HF-203 does.

The statement therefore has two stages. The query value, over the query alone, is given to the
screen and reaches rows 6 to 9. The full value, over scope, candidates, outcomes and projection,
seals permits and row 13. The raw call secret enters no evidence.

**One set for each action.** The finding that shaped this: a row's facts, asked with the list
action, decided the release of fields that other actions guard. A server that follows the guide
answers for the search, and a condition that holds for a search and not for a body read then
releases a body that a single read refuses. The operator ruled for one question for each distinct
field action the call reads, judged for that action, all of which must hold, each set bound in the
receipt, and the same for the list action where it has a condition on a row. The sets live in a map
keyed by action, so a set cannot exist without its action.

A summed value is the one value used across actions, because one row is charged once. It counts
only when every set states it alike. The gate asks the same fields in every question, in the form of
a single read's, so a server cannot tell a row question for a field action from a single read and
needs no second code path for it.

**The row count.** A list must count returned rows, and the gate can do that itself. An earlier
design therefore replaced every supplied row count with one before it judged a set, the signed
conditions included. `WHERE message.count == 1.0` then held for a row whose source answered five or
nothing, and the list released a field that a single read through `ResourceGate` refuses. The
operator ruled that the gate states the count only where no signed condition of the chain reads the
field. Where one does, the source's answer is judged and must be one for every judged action. The
one value the gate still states is read by the sum limits alone. A chain whose only use of the field
is a sum limit keeps the gate's count, so a server that cannot state a count can still list under a
row limit; the price is that a wrong description goes unnoticed there.

**Clock.** The commit reads the clock after the server has observed every candidate. More hidden
rows make that later, which can change what is fresh, what time conditions hold and whether a
proof still holds. The design keeps one commit-time judgment and states the effect as a limit.

## Alternatives

### The simpler design: filter in the server, ask the gate per row or per window

The server queries and pages, then calls `ResourceGate` once per row, or once per call. It needs
no new code in Handfest. It fails the story: a page that is cut before filtering shortens with
hidden rows, continuation cursors move with them, counts come from the server's query, and each
row check charges a call and publishes a receipt naming the row. Nothing about hidden rows could
be proven.

### Other choices

| Choice taken | Alternative | Why not |
|---|---|---|
| Signed conditions are row conditions | Judge them on the collection as well | A collection has no label or sender, so useful grants would refuse |
| `ALLOW` and `ON` as they are | A new clause for list scope | A grammar and digest change for nothing the grammar cannot say |
| One grant with a list action | Two grants, one for search and one for reads | The gate judges one chain; combining chains is not this story |
| Gate filters all candidates | Server filters in its own query | The gate could not verify or prove what was filtered; a later, separate design |
| Leave out rows with defects | Refuse the call | One hidden defective row would change every answer |
| Refuse a disallowed field | Omit or mask it | Absence could be mistaken for emptiness, and masked values still match |
| Cursor binds no collection version | Bind it | A hidden insert would invalidate cursors and so be visible |
| Stateless tagged cursor | Cursor state in the server or ledger | New state, expiry and a schema change |
| Calls counts the call | Calls counts returned rows | It changes the meaning of signed `LIMIT n calls` |
| Refuse an over-limit page | Cut the page to the remaining budget | The cut would reveal the budget and depend on order |
| Derived blinding | New receipt field for a result digest | A frame change, which the operator would have to decide |
| Derived blinding | Digest in the permit reason | Audit refuses a reason on a permit |
| State one for the row count only where no condition reads it, and require the source's one where a condition does | State one always, and judge conditions on it | Unsafe. A condition on the count passes on the gate's value, and a list releases what a single read refuses. Ruled out by the operator |
| The same | Judge conditions on the source's answers and accept any count that they accept | A row whose source states another count would be returned and charged one, or charged that other count, which changes the unit per row |
| The same | Refuse at the screen every grant with a condition on the field | Simpler, and it refuses a grant that a delegator narrowed this way, which single reads accept |
| The same | Ask for the count and require one also where only a sum reads it | It would catch a description that names the wrong field. It costs up to 18 questions a row for grants that need no other fact, and the ruling does not ask for it |
| Blinding value recorded where HF-203 records it | Record it before the runtime checks, so rows 3 and 4 bind the query | It changes the evidence bytes of existing decisions, which only the operator may decide |
| Judge each row at the commit reading | Judge all at the first reading of the call | It removes the time effect of hidden rows and releases rows on lapsed facts, grants and proofs |
| One question for each judged action, all of which must hold | One question for each row, for the list action | Unsafe. A fact true for the search releases a field that a single read of its action refuses. Ruled out by the operator |
| One question for each judged action | One question that names every field action, unknown unless the value holds for all | It needs a new shape of question and a server statement that nothing can check, and a server that answers for the first action leaks as before. Ruled out by the operator |
| One question for each judged action | One question, with a documented duty to answer for the row | A server that misses the duty leaks and no check sees it. It was the earlier design. Ruled out by the operator |
| Ask every question for an admitted row | Stop at the first set that does not hold | Fewer questions, but their number would follow the values, and the commit could not judge the unasked sets again |
| Ask the list action only where a grant has a row condition | Ask it for every row | Without a condition there is nothing to judge it for, and it adds a question a row |
| Ask the list action only where a grant has a row condition | Ask it also where a sum limit reads a row fact, and require its value to agree | One more question for a row, and a row left out where only the value for a list differs, on which no released field rests |
| Charge a summed value once, and only when every set agrees | Charge it for each action, or charge the largest | The first changes the declared unit from the row to the action; the second takes one action's value for all |
| A row without a set for a judged action is left out, also where no fact is needed | Take the absent set for an empty one | An absent set would pass wherever no fact is needed, and a caller of core could skip a question unseen |
| Refuse a list action that is also a field action | Allow it | A grant signed to read one field would gain a search of the collection |
| Bound the bytes of one row together | Bound all rows together, or each value alone | A total would let hidden rows refuse a call; per value alone allows about 1 GiB |
| Refuse an overlong cursor at row 5 | Refuse it at row 10 | Rows 6 to 9 would bind a caller's string of any length |
| One receipt per call | One receipt per row | Publishes row count and IDs and grows the ledger with data |
| Bounded candidates and partitions | Take the first 1,000 | Hidden rows would push visible ones out |
| Bounded candidates and partitions | Scan windows with a continuation cursor | Empty windows and cursors reveal hidden rows |
| Server gives `order_value` for one permitted value | A direction flag and the gate's comparison | A flag adds a second order to prove; a value mapping covers newest first and typed keys |
| View supplies facts per row | A `FactProvider` over the whole store | Facts must come from the same consistent state as the rows |
| A fact cause keeps the `ProfileRefusal` of the required-fact check | It names the judged action alone | The operator could not tell a failed source from stale or conflicting facts, which leaving rows out relies on. The price is three comments of `profile/mod.rs` to correct |
| The same | A new enum of row fault kinds | A second list of the same faults, with a mapping to keep in step |
| `take` of the private resource read delegates to a second function that takes the revocations and the clock | Change the signature of `take` and edit its three callers | It edits resource code paths, one of which HF-206 changes |
| The same | The list write path reads for itself | A second home for the order of revocations, tip and clock |
| New `ListCause` wrapping `RefusalCause` | Add variants to `RefusalCause` | It changes a public enum that others match exhaustively |
| HMAC over `sha2` | A MAC crate | A new dependency for under one screen of code |

## Risks and limits carried into implementation

- Timing and lock contention grow with hidden rows. Stated, not prevented. Through the clock the
  same time can also change a page, a charge or a refusal.
- The questions multiply that time: up to 18 for a row and 18,000 for a call. A grant with
  conditions or many fields needs smaller partitions for the same age limits.
- A source learns the caller, the admitted row IDs, the actions read and that a list runs under a
  condition. A source that stops answering after a number of questions would let hidden rows use up
  the answers of visible ones.
- An observation names no action, so the gate cannot check that an answer was made for the action
  asked. It stays a server duty.
- Page totals of summed fields are public in the receipt, a row count included.
- Where only a sum limit reads the row count, a list takes the gate's count: it can return and
  charge one for a row that a single read refuses or charges otherwise.
- Server code can read its own store whatever it is handed. The duty is documented.
- Facts have no size bound, so their size is a server duty.
- The transaction judges up to 1,000 candidates with up to 18 sets each while holding the ledger
  lock; a test shows that it completes, without a time assertion.
