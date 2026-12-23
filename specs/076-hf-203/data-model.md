# HF-203 data · What is held, judged and recorded

## State and constraints

### Persisted

No table, column or schema version changes. A gate decision writes what every version 2 decision writes, in one transaction:

| Table | Written by a permit | Written by a refusal |
| --- | --- | --- |
| `receipts_v2` | `frame`, `detail` empty, `entry_hash` | `frame`, `detail` = the refusal's reason, `entry_hash` |
| `quota_calls` | one call for every mandate of the chain | nothing |
| `quota_sums` | exactly the receipt's sum charges | nothing |

What `chain_ids` of a receipt names:

| Receipt | `chain_ids` |
| --- | --- |
| Envelope that did not verify | none |
| Every other refusal and every permit | `mandate_id` of every grant given to the gate, in the order given; none only for an empty chain |

A denial may name an ID twice when the chain's structure is the defect. Only a permit's charges are checked against the IDs, so audit and decoding are unaffected.

A witnessed ledger also gets the checkpoint its policy requires for a permit. A receipt names no tenant and no policy, as before. Observations, blinding values, usage and revocations are not stored (HF-212).

### Held for one gate

| Value | Constraint |
| --- | --- |
| `TrustBinding` | Required; the tenant of every call must equal its tenant. |
| Registry | Exactly one definition, built from the given reference and bytes. |
| Ledger handle | One per gate; all writers of a grant use the same file. |
| `Clock` | Read once inside each transaction. |
| Extra revocations | Apply beside stored ones; empty by default. |

### Held for one call

| Type | Members | Constraint |
| --- | --- | --- |
| `Operation` | action, resource kind, resource ID | Caller-influenced strings; no actor, tenant or fact. |
| `Caller` | actor key, optional `TenantId` | From the server's own authentication. |
| `GateCall` | chain, caller, operation, blinding | Blinding is fresh per call and the same for both judgments of the call. |
| View | the server's `V: FactProvider` | Owned by the call from opening to the end of the use; dropped on every way out. |
| `ResourceQuestion` | chain, registry, policy, caller tenant, request, blinding | Fixed for the call. The request's actor is the caller's key. |
| `ResourceState` | usage, revocations, previous receipt hash, now | Read inside one transaction and never carried into another. No `Debug` that prints usage. |
| `UnverifiedCall` | policy, caller tenant, request, clock | No chain, no blinding and no revocations. |
| `Permit<'call>` | the committed receipt and the operation | Private members; exists only while the use runs. |
| `DecisionRecord` | receipt, observations, revocations, usage | What the last judgment read; the receipt holds its previous hash and decision time. Redacted `Debug`. |

A record from a refusal before the view holds no observation and no usage, because none was read. A record of an unverified chain holds only the receipt. The existing `LedgerError` texts for corrupt counters quote stored totals, which are sums of charges that receipts already publish; this story leaves them.

### One call

| State | Work, and whether the ledger lock is held | Next |
| --- | --- | --- |
| Unverified | only from `refuse_unverified`: row 1, else `chain_unverified`; append; locked | **Refused** |
| Screening | rows 1 to 8; locked | a refusal is appended → **Refused**; otherwise → Opening |
| Opening | the server opens the view; unlocked | success → Observing; `ViewUnavailable` → Recording unavailability |
| Recording unavailability | rows 1 to 8 again, else row 9; locked | **Refused** |
| Observing | `observe` once with the pinned reference and required fields; `FactsUnavailable` marks every required field unknown; unlocked | Deciding |
| Deciding | rows 1 to 8, 10 and 11 from the start; append and charge; locked | refusal → **Refused**; committed permit → Using |
| Using | the use, with the view and the permit; unlocked | **Permitted**, holding the use's value or error |

Any ledger error ends the call with that error and no use. A panic before the commit leaves nothing recorded by the deciding transaction; a screen that was clear has written nothing. A panic in the use leaves receipt and charge. There is no resume and no retry: a second call starts at Screening and charges again.

### Invariants

* The use runs at most once, and only after `COMMIT` is known to have succeeded.
* Counters equal the carried totals plus the charges of all version 2 permits, as the audit already checks.
* A refusal charges nothing.
* Every gate receipt is appended by a `ResourceLedger` method, inside the transaction that judged it.
* No server code but the clock, the revocation authenticator and the witness runs inside a transaction.
* A clock reading outside the receipt range gives an error on rows 1 and 2 and for an unverified envelope, and the evaluator's recorded `InvalidTime` denial on row 3. Row 3 judges the same reading before row 9, so no row 9 refusal carries such a time.
