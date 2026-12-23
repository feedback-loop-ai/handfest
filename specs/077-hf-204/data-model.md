# Data model: list and search authorization (HF-204)

Handfest stores nothing new. There is no table, column, frame, code or scope change. All types
below are in memory or returned to the server.

## Types

| Type | Crate | Holds | Debug |
|---|---|---|---|
| `ListDescription` | core | List action, collection kind, row kind, fields (name, action, searchable), order field, optional row-count field | Configuration names |
| `ListScope` | core | Term, asked fields, page limit, cursor | Redacted |
| `ListQuestion` | core | A `ResourceQuestion` for the list action on the collection, description, scope, cursor key | Redacted |
| `Candidate` | core | Row ID, supplied facts, prepared values with order value and match, or a preparation fault | Redacted |
| `ListPage` | core | Returned rows (ID, asked fields in asked order), next cursor | Redacted |
| `LeftOut` | core | Row ID and `RowCause` | Cause only |
| `RowCause` | core | `InvalidId`, `OutsideGrant`, `Policy`, `Fact`, `Condition`, `NegativeSum`, `Unreadable`, `ValueTooLong`, `OrderTooLong`, `VisibleOnlyLater`, `DuplicateId` | Field names and hops only |
| `ListCause` | core | `Gate(RefusalCause)`, `InvalidRequest`, `CursorMismatch`, `TooManyCandidates` | No caller values |
| `CursorKey` | core | 32 secret bytes | Never printed |
| `ListRecord` | pep | Receipt, candidates, left-out rows, revocations, usage | Receipt only |

`OutsideGrant` and `Policy` are denials. `Fact`, `Unreadable`, `ValueTooLong`, `OrderTooLong`,
`NegativeSum`, `InvalidId` and `DuplicateId` are defects. `Condition` is a signed term that is
false. `VisibleOnlyLater` marks a row that became visible after match and order had run.

## Canonical statement

Every member is tagged and length-prefixed, in this order. Lists carry their length.

1. Domain `HANDFEST-LIST-STATEMENT-v1` and stage (call or full).
2. Collection kind and ID, list action, term (absent or bytes), asked fields, order field, page
   limit, cursor as given.
3. Full stage only: decoded starting position; every candidate in the order given, with ID,
   supplied facts in the existing observation encoding, outcome tag, and for visible rows the order
   value and match; returned rows in order with their fields; next position.

Evidence blinding = HMAC-SHA-256(call secret, statement). The call secret is never written.

## Cursor

Lower-case hex of: version byte 1, order value (2-byte length, bytes), row ID (2-byte length,
bytes), 32-byte tag. At most 1,098 characters, within the bound of 2,048. A longer input is refused
before decoding, and decoding accepts one form only.

Tag = HMAC-SHA-256(cursor key, domain, actor key, tenant, chain mandate IDs, list action,
collection kind and ID, term, asked fields, order field, position), each length-prefixed, compared
in constant time.

## State and constraints

- Collection, rows and fields are the server's. A call reads one consistent state of them.
- Bounds: at most 1,000 candidates; page limit 1 to 100; 1 to 16 distinct fields; term at most 256
  bytes; field value at most 65,536; order value and row ID at most 256; cursor at most 2,048.
- A description is refused at construction unless the definition declares the list action for the
  collection kind and every field action for the row kind, the order field is a described field,
  names are unique and well formed, and the count field, if named, is a decimal fact with a unit.
- Order is byte order of the order value, then of the row ID. Row IDs in one page are unique.
- Page size is the smaller of the limit and the visible matching rows after the position. A next
  cursor exists exactly when more remain.
- Call outcomes: refused unverified (code 1, names no grant), refused at screening (rows 1 to 10,
  nothing opened), refused for the source (rows 11, 12), refused for a limit (row 13), permitted,
  or ledger error. Every refusal charges nothing and returns no row. A ledger error or unknown
  commit returns no page and no cursor.
- One receipt per call. A permit charges each chain mandate one call and the page total of each
  summed field.
