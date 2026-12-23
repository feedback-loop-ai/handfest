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
- The workspace has `sha2` and no keyed-tag dependency.
- `cargo` is not installed where this design was written, so nothing was built or run. All
  statements about behavior come from reading the sources.

## Decision

A separate list judgment in core that reuses the screen for the call, judges each candidate with
the checks a single read makes except limits, and hands the returned totals to the existing limit
evaluation; one list write transaction; one `ListGate` that owns filtering, order and paging. The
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
| Blinding value recorded where HF-203 records it | Record it before the runtime checks, so rows 3 and 4 bind the query | It changes the evidence bytes of existing decisions, which only the operator may decide |
| Judge each row at the commit reading | Judge all at the first reading of the call | It removes the time effect of hidden rows and releases rows on lapsed facts, grants and proofs |
| Facts asked once per row, for the list action | Facts asked for each field action | One row would have several fact sets, and the statement and conditions would need one per field |
| Refuse a list action that is also a field action | Allow it | A grant signed to read one field would gain a search of the collection |
| Bound the bytes of one row together | Bound all rows together, or each value alone | A total would let hidden rows refuse a call; per value alone allows about 1 GiB |
| Refuse an overlong cursor at row 5 | Refuse it at row 10 | Rows 6 to 9 would bind a caller's string of any length |
| One receipt per call | One receipt per row | Publishes row count and IDs and grows the ledger with data |
| Bounded candidates and partitions | Take the first 1,000 | Hidden rows would push visible ones out |
| Bounded candidates and partitions | Scan windows with a continuation cursor | Empty windows and cursors reveal hidden rows |
| Server gives `order_value` for one permitted value | A direction flag and the gate's comparison | A flag adds a second order to prove; a value mapping covers newest first and typed keys |
| View supplies facts per row | A `FactProvider` over the whole store | Facts must come from the same consistent state as the rows |
| New `ListCause` wrapping `RefusalCause` | Add variants to `RefusalCause` | It changes a public enum that others match exhaustively |
| HMAC over `sha2` | A MAC crate | A new dependency for under one screen of code |

## Risks and limits carried into implementation

- Timing and lock contention grow with hidden rows. Stated, not prevented. Through the clock the
  same time can also change a page, a charge or a refusal.
- Page totals of summed fields are public in the receipt, a row count included.
- Server code can read its own store whatever it is handed. The duty is documented.
- Facts have no size bound, so their size is a server duty.
- The transaction judges up to 1,000 candidates while holding the ledger lock; a test shows that
  it completes, without a time assertion.
