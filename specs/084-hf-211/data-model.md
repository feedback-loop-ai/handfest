# HF-211 data · What is held, judged and recorded

## State and constraints

### Persisted

No table, column, schema version or evidence byte changes. The only persisted state is the version 2 ledger.

| Writer | Row | Mandate IDs | Charges |
| --- | --- | --- | --- |
| Gate permit | receipt with an empty reason | every grant of the chain | one call at each, as the receipt says |
| Gate refusal | receipt and reason | every grant given; none for an unverified envelope | none |
| Unmapped operation | code 1, reason `unmapped_operation`, action `broker.unmapped`, resource `unmapped` / `unmapped` | none | none |

A receipt names the caller's key, the action, the resource ID, which begins with the realm, and the grants. It names no operation name, tenant, mapping version, claimed entry, appended content or precondition. The store is in memory and is lost with the process.

### Held by the definition and the mapping

| Value | Constraint |
| --- | --- |
| `broker.runs.v1` | One literal SHA-256. Exactly the four actions, the kinds `queue` and `run` with scope `realm/*`, and `work.platform` (`str`, producer `broker.store`). |
| Row | Unique operation name and action; `Claim` is the only effect on a `queue`; the meaning is composed from the row. |
| Realm, queue, run name | Accepted by `TenantId::parse`: an ASCII letter or digit, then at most 127 of letters, digits, `.`, `_`, `-`. |
| Resource ID | `realm/<realm>/run/<run>` or `realm/<realm>/queue/<queue>`, compared byte for byte. |

### Held by the broker

| Value | Constraint |
| --- | --- |
| Gates | One for each realm, used only with the table of the same definition. Each with the policy bound to that realm, the one definition, its own handle and the authenticator of stored revocations. |
| Denial handle | One further handle on the same file, used only for unmapped operations. |
| Caller | Actor key and realm from the broker's authentication. Never from the request. |
| Broker log | Typed causes of views that did not open: an unmet precondition, a held lock or a store fault, a failed read of the label among them. Not evidence. |

### Held by the store

| Value | Constraint |
| --- | --- |
| Queue | A lock over waiting entries in order: run name, optional platform, empty run slot. A name is used once. |
| Run | A filled slot; a lock over optional assigned key, optional platform, cancelled flag and lines. The head is the number of lines. |

### Transitions

| Operation | Precondition | Change after a committed permit |
| --- | --- | --- |
| `run.view` | run exists | none; disclosure of the run |
| `queue.claim` | queue exists, has an entry | front entry leaves the queue and becomes a run assigned to the caller, not cancelled, with no line |
| `run.append` | run exists, not cancelled, assigned to the caller, stated head equals stored head | one line added; head grows by one |
| `run.cancel` | run exists, not cancelled | cancelled. It stays viewable and is never appended to or cancelled again |

### Held for one call

| Value | Constraint |
| --- | --- |
| Request | operation name, realm, name, optional stated head, content, other claims. All untrusted. |
| Grants | One chain, judged as presented. |
| View | One hold, taken without waiting, kept from before observation until after the change; dropped on every way out. |
| Observation | `work.platform` of the held run or front entry, read under the hold while the view opens, bound to the request's resource, stamped with the time of that read and at most 30 seconds old; unknown where the store holds none. A failed read gives no view, so no decision follows it. |
| Blinding | 32 fresh bytes, from the caller of `handle`. |

The demo and tests keep no `GateRecord`, so their decisions are not reproducible after the run. Keeping inputs belongs to HF-212.
