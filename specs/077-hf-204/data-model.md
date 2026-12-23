# Data model: list and search authorization (HF-204)

Handfest stores nothing new. There is no table, column, frame, code or scope change. All types
below are in memory or returned to the server.

## Types

| Type | Crate | Holds | Debug |
|---|---|---|---|
| `ListDescription` | core | List action, collection kind, row kind, fields (name, action, searchable), order field, optional row-count field | Configuration names |
| `ListScope` | core | Term, asked fields, page limit, cursor | Redacted |
| `ListQuestion` | core | Grants, registry, policy, caller, collection ID, description, scope, call secret, cursor key | Redacted |
| `ListClear` | core | The resolved chain, the starting position, the judged actions and the `RowCount` of one clear screen. **Not** a permit | Redacted |
| `RowCount` | core, crate-private | What the chain reads of the row-count field: `Judged`, `Stated` or `Unread` | Configuration names |
| `Candidate` | core | Row ID, supplied facts as a map from action to set, prepared values (one per field read, order value, match) or a preparation fault | Redacted |
| `ListPage` | core | Returned rows (ID, asked fields in asked order), next cursor | Redacted |
| `LeftOut` | core | Row ID and `RowCause` | Cause only |
| `RowCause` | core | `InvalidId`, `OutsideGrant`, `Policy`, `MissingSet`, `Fact`, `CountNotOne`, `Condition`, `NegativeSum`, `SumDisagrees`, `Unreadable`, `ValueTooLong`, `OrderTooLong`, `VisibleOnlyLater`, `DuplicateId`. `MissingSet`, `Fact`, `CountNotOne`, `Condition` and `NegativeSum` name the judged action; `SumDisagrees` names the field and two judged actions | Field and action names and hops only |
| `ListSourceFault` | core | Which fault of the source occurred: `Unavailable` (the collection could not be opened or its candidates produced, row 11) or `TooManyCandidates` (more than 1,000 candidates, row 12) | The variant only |
| `ListCause` | core | `Gate(RefusalCause)`, `InvalidRequest`, `CursorMismatch`, `TooManyCandidates` | No caller values |
| `CursorKey` | core | 32 secret bytes | Never printed |
| `ListRecord` | pep | Receipt, candidates with their sets by action, which source fault occurred if one did, left-out rows, revocations, usage | Receipt only |

`OutsideGrant` and `Policy` are denials. `MissingSet`, `Fact`, `SumDisagrees`, `Unreadable`,
`ValueTooLong`, `OrderTooLong`, `NegativeSum`, `CountNotOne`, `InvalidId` and `DuplicateId` are
defects. `CountNotOne` is an accepted answer other than one for a row count that a condition reads;
a missing or unknown answer is `Fact`.
`SumDisagrees` names no value: the first summed field, in ascending order, that differs between
sets, the first judged action and the first in judged order whose value differs from it.
`Condition` is a signed term that is false. `VisibleOnlyLater` marks a row that became visible after match and order had run.
`ValueTooLong` is the bound on the read values of one row together.

The call record with the server's own inputs (grants, definition, description, policy, caller,
query, call secret, cursor key) is what replay needs. The cursor key is needed to check the
position; it grants nothing by itself. For rows 11 and 12 the record keeps which of the two source
faults occurred, and `refuse_list_source` gives that row's reason from it.

## The row count

One closed value on the clear screen, decided from the description and every grant of the chain:

| Value | When | Effect on a row |
|---|---|---|
| `Judged` | A signed condition reads the field | The source's answer in each judged set, which must be one; else the row is left out |
| `Stated` | No condition reads it and a sum limit does | Core supplies one on its copy of each set and drops what the source supplied for the field |
| `Unread` | No signed term reads it, or the description names none | Nothing |

`Candidate` and the call record keep the source's answers in all three cases, and the statement
binds them as supplied. Core's one is never stored: replay derives it from the chain again.

## Fact sets and actions

The judged actions of a call are the distinct actions of the fields it reads, the order field's
included, and the list action when a grant of the chain has a condition on a field other than
`context.time`. A row has one set for each, asked with that action, or is left out.

No set, verdict or freshness is stored or passed for a row without its action. The facts of a
candidate are a `BTreeMap` from action to `ProfileFacts`; a set under an action that is not judged
is read by no check. The only value used across sets is a summed one, which must be equal in all of
them. When no fact is needed, or only a row count that is `Stated`, the gate asks nothing and
supplies one empty set for each judged action. A `Judged` row count is asked for also when it is the
only fact. The gate keeps no set from one call to the next.

## Canonical statement

Every member is tagged and length-prefixed with the writers of `receipt/codec.rs`, in this order.
Lists carry their length.

1. Domain `HANDFEST-LIST-STATEMENT-v1` and stage (query or full).
2. Collection kind and ID, list action, term (absent or bytes), asked fields in asked order, order
   field, page limit, cursor as given.
3. Full stage only: row kind, the action of each field read and the row-count field; decoded
   starting position; every candidate in the order given, with ID, the number of its sets, each
   set in ascending action order as the action and its supplied facts, outcome tag and, for visible
   rows, the order value and match; returned rows in order with their fields; next position.

Supplied facts are written per field in ascending field order with the existing observation
encoding (`encode_supplied`, with the definition's age limit), items sorted by their encoded bytes.

Query value = HMAC-SHA-256(call secret, statement of stages 1 and 2 with the query tag). Full
value = the same over 1 to 3 with the full tag. The call secret is never written, and only these
two values enter a receipt's evidence.

## Cursor

Lower-case hex of: version byte 1, order value (2-byte length, bytes), row ID (2-byte length,
bytes), 32-byte tag. At most 1,098 characters. An input over 2,048 bytes is refused at row 5,
before decoding, and decoding accepts one form only.

Tag = HMAC-SHA-256(cursor key, domain, actor key, tenant, chain mandate IDs, list action,
collection kind and ID, term, asked fields, order field, position), each length-prefixed, compared
in constant time.

## State and constraints

- Collection, rows and fields are the server's. A call reads one consistent state of them.
- Bounds: at most 1,000 candidates; page limit 1 to 100; 1 to 16 distinct fields; term at most 256
  bytes; values read on one row at most 65,536 bytes together; order value and row ID at most 256;
  cursor at most 2,048. So one call holds at most 62.5 MiB of values and a page 6.25 MiB. A row
  has at most 18 sets and a call at most 18,000. Facts have no size bound.
- A description is refused at construction unless the definition declares the list action for the
  collection kind and every field action for the row kind, the list action is no field action,
  the order field is a described field, names are unique and well formed, and the count field, if
  named, is a decimal fact with a unit.
- Order is byte order of the order value, then of the row ID. Row IDs in one page are unique.
- Duplicate IDs count only among candidates that are visible at the decision time and prepared.
- Page size is the smaller of the limit and the visible matching rows after the position. A next
  cursor exists exactly when more remain.
- Call outcomes: refused unverified (code 1, names no grant), refused at screening (rows 1 to 10,
  nothing opened), refused for the source (rows 11, 12), refused for a limit (row 13), permitted,
  or ledger error. Every refusal charges nothing and returns no row. A ledger error or unknown
  commit returns no page and no cursor.
- One receipt per call. A permit charges each chain mandate one call and the page total of each
  summed field.
