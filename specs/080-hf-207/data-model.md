# HF-207 data model

[Plan](plan.md) · [Interface](contracts/README.md)

## State and constraints

### Layouts

`LedgerLayout` gains `V2Operations`: the version 2 layout with one more table. New ledgers stay `V2`.

```sql
CREATE TABLE operations (
    entry_seq       INTEGER PRIMARY KEY,
    actor_key       TEXT NOT NULL,
    identity_digest BLOB NOT NULL,
    commitment      BLOB NOT NULL,
    UNIQUE (actor_key, identity_digest)
)
```

The schema check takes this table with its automatic index, and no other object, as `V2Operations`. There is no `AUTOINCREMENT` and no trigger.

| Layout | Plain writes | Identified call | Audit | A 0.1 program |
| --- | --- | --- | --- | --- |
| `V1` | `TransitionRequired` | `TransitionRequired` | Yes | As today |
| `V2` | Yes | `NotUpgraded` | Yes | Yes |
| `V2Operations` | Yes, as on `V2` | Yes | Yes | Refuses: unexpected table |

### Rows

| Column | Holds | Constraint |
| --- | --- | --- |
| `entry_seq` | `seq` of the decision in `receipts_v2` | One identity for each decision; the row must name an entry |
| `actor_key` | The actor, as it is written elsewhere | Equals the actor of that entry's receipt |
| `identity_digest` | 32 bytes | With `actor_key`, unique |
| `commitment` | 32 bytes | |

A row is inserted with its entry and is never updated or deleted.

### Encodings

`text(s)` is the length of `s` as 8 bytes, most significant first, then its bytes.

```text
identity_digest = SHA-256("HANDFEST-OPERATION-ID-v1\0" || text(identity))

commitment = HMAC-SHA-256(key,
    "HANDFEST-OPERATION-COMMITMENT-v1\0"
    || text(actor.scheme) || text(actor.value)
    || 00, or 01 || text(tenant)
    || text(action) || text(resource_kind) || text(resource_id)
    || u64(number of facts) || for each, in the byte order of names:
           text(name) || type || value
    || 00, or 01 || 32 bytes of payload digest
    || u64(number of candidates) || for each, in selection order:
           u64(number of mandates) || 32 bytes for each, root first)
```

| Fact | Type byte | Value |
| --- | --- | --- |
| `Str` | `01` | `text` |
| `Timestamp` | `02` | 8 bytes, two's complement |
| `Decimal` | `03` | `text` of its canonical form |
| `Int` | `04` | 8 bytes, two's complement |
| `Bool` | `05` | `00` or `01` |

Every variable part is prefixed with its length or count, so two different inputs never share an encoding. A change of any rule takes a new version string.

```text
entry_hash, identified = SHA-256("HANDFEST-LEDGER-OPERATION-ENTRY-v1\0"
    || previous entry hash || receipt hash
    || 00, or 01 || text(reason)
    || identity_digest || commitment)
```

An entry without an identity keeps `HANDFEST-LEDGER-ENTRY-v1\0` and its bytes. The actor is committed by the receipt hash. A checkpoint's `ledger_tip_hash` is an entry hash, so it covers identities without a new checkpoint form.

### Values in memory

| Type | Holds | Constraint |
| --- | --- | --- |
| `OperationId` | The text | 1 to 128 bytes of `A-Z a-z 0-9 . _ : -`. Built only by `parse`. `Debug` shows the length |
| `CommitmentKey` | 32 bytes | `Debug` redacted; no `Display`, `Serialize` or comparison. Not wiped from memory |
| `Payload` | `Absent` or a 32-byte digest | No default |
| `OperationRecord` | Position, receipt, reason | Built only from a verified ledger. Gives no authority. `Debug` shows no reason text |
| `DispatchAuthority` | The record and the payload | Private fields, no `Clone`, built by a committing permit or a fresh check |

### States

| From | Event | To |
| --- | --- | --- |
| No record | Identified call permits | Permitted and charged |
| No record | Identified call denies or finds no match | Denied |
| No record | Refusal, error, mismatched actor or rolled-back fault | No record |
| Denied or permitted | The same identity and commitment | Unchanged; replay |
| Denied or permitted | Another commitment | Unchanged; conflict |
| Permitted | Fresh check, whatever it answers | Unchanged |

No transition leaves `Denied` or `Permitted`. Whether anything was sent is the host's state, listed in the [spec](spec.md#operation-states-and-the-outbox).

### Outbox fixture

A directory with one durable file for each host step of one operation: prepared inputs, the noted result, the claim, the provider's answer. The claim is made with `create_new`, so one claimant wins. The fake provider appends each call to a file of its own, with the payload digest. A claim without an answer is reported as unknown and is never sent again. The key is read from a separate fixture file and only its reference is stored. All values are synthetic.

### Invariants checked by audit

In one read snapshot: every `operations` row names exactly one entry; its actor is that entry's actor; no actor has one identity twice and no entry two identities; each identified entry hash recomputes with its row, and each other entry hash without one; the chain of hashes and the counter reconciliation hold as today.
