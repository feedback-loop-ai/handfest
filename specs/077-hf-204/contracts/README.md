# Contract: list and search authorization (HF-204)

All names below are proposed. Everything is additive; HF-203's interfaces stay as they are.

## Interface

### handfest-core `gate`

```rust
pub fn screen_list<'a>(question: &ListQuestion<'a>, state: &ResourceState<'_>)
    -> Result<ListScreen<'a>, ReceiptError>;
pub fn refuse_list_source(question: &ListQuestion<'_>, fault: ListSourceFault,
    state: &ResourceState<'_>) -> Result<RefusedList, ReceiptError>;
pub fn authorize_list(question: &ListQuestion<'_>, candidates: &[Candidate],
    state: &ResourceState<'_>) -> Result<ListRuling, ReceiptError>;
pub fn admit_row(question: &ListQuestion<'_>, row_id: &str) -> Result<(), RowCause>;
pub fn judge_row(question: &ListQuestion<'_>, row_id: &str, facts: &ProfileFacts, now: i64)
    -> Result<(), RowCause>;
```

`ListRuling` is `Permit { receipt, page, left_out }` or `Refused { refused, left_out }`.
`authorize_list` is pure and is the replay function. `screen_list` runs rows 1 to 8 through
`screen_resource` and adds the list checks. Exact signatures may group arguments in small named
structs; the inputs and outcomes are the contract.

### handfest-ledger

`ListCall { question, extra_revocations, clock }`, `trait ListLedger` with `screen_list`,
`record_list_fault` and `record_list_decision`, and `TransactionalListLedger` with the same calls
and commit hooks, implemented for `SqliteLedger` and `AnchoredLedger`. Unverified envelopes use the
existing `ResourceLedger::record_resource_unverified`.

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

`ListView` has an associated `Row` and: `candidates() -> Result<Vec<(String, Row)>,
ViewUnavailable>`, `facts(&Row, &FactQuery) -> Result<ProfileFacts, FactsUnavailable>`,
`field(&Row, name) -> Option<String>`, `order_value(value) -> String` and
`matches(term, &[(name, value)]) -> bool`. `ListGate::refuse_unverified(caller, collection_id)`
records envelopes that did not verify. `ListOutcome` is `Permitted { page, record }` or
`Refused { refusal, record }`. There is no parameter for time, usage, previous hash, a row
judgment or a charge.

### Inputs

| Input | From | Trust |
|---|---|---|
| Verified chain, actor key, tenant | Server authentication | Trusted |
| Collection ID, term, fields, limit, cursor | Caller | Untrusted, bounded and checked |
| Candidates, facts, fields, order values, matches | Server view | Trusted |
| Policy, definition, description, clock, ledger, cursor key | Server configuration | Trusted |
| Call secret, fresh per call | Server | Trusted |

### Outputs

The caller gets the page (IDs, asked fields, cursor) or a reason and code. The operator gets the
call record. The ledger gets one receipt and its charges.

### Refusal behavior

| Row | Reason | Code | Charge | Collection opened |
|---|---|---|---|---|
| 1 | `tenant_mismatch` | 1 | none | no |
| 2 | grants unusable or envelope unverified | 1 | none | no |
| 3 | clock, proof or actor key | 3 to 8 | none | no |
| 4 | revoked | 9, 10 | none | no |
| 5 | operation malformed, or `invalid_list_request` | 11 to 13, or 1 | none | no |
| 6 | vocabulary | 31 to 34 | none | no |
| 7 | list or field action or collection outside the grant | 14, 15 | none | no |
| 8 | trust policy | 29 | none | no |
| 9 | `context.time` condition | 19 | none | no |
| 10 | `cursor_mismatch` | 1 | none | no |
| 11 | `resource_unavailable` | 1 | none | yes |
| 12 | `too_many_candidates` | 1 | none | yes |
| 13 | signed limit | 20 to 22, 25 to 28 | none | yes |

The first failing row wins. A field action outside `ALLOW` gives the existing reason
`profile_action_not_allowed` with code 14. A ledger error returns `LedgerError`
and no row. A version 1 ledger is refused with `TransitionRequired` before the view is opened. A
panic in server code records, charges and returns nothing.

### Server duties

Hand over only rows of the named collection, chosen without regard to term or cursor, as the whole
collection or a fixed partition that is its own collection, at most 1,000. Read all candidates,
fields and facts from one consistent state, immutable or held still until the call returns. Make no
row's facts, fields or order value depend on another row. Report an unreadable row as unknown. Use
row IDs that reveal no sequence. Decide lists only through `ListGate`. Keep and protect the call
record, call secret and cursor key. Send the caller the page and cursor only.

## Compatibility

- No existing signature, verdict, reason, receipt byte, charge, command, schema or file format
  changes. `RefusalCause` gains no variant.
- List receipts are ordinary version 2 frames with existing codes. A reader that handles HF-203
  receipts reads them; audit and reconcile need no change and are proven on them.
- A grant that sums a row count needs the value one per message on a single read through
  `ResourceGate`, supplied by the server's facts.
- A wildcard action such as `mail.*` in `ALLOW` covers a list action once a definition declares
  one. Definitions that declare none change nothing.
- The existing example definitions keep their digests.
- Rolling back removes the list API; recorded receipts stay valid and auditable.
