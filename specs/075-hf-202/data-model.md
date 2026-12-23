# HF-202 data · What is held, judged and recorded

## State and constraints

All of it is transient. Nothing is persisted by this story, and no ledger table, column or schema version changes. What an auditor needs later is listed under [recorded inputs](contracts/README.md#recorded-inputs); storing it is HF-212.

### Observation

`ProfileObservation`, extended from HF-201. Every member is required at construction. `Debug` prints `ProfileObservation { .. }`.

| Member | Type | Constraint at decision time |
| --- | --- | --- |
| `value` | `Scalar` | Passes `Scalar::validate` and has the declared kind |
| `unit` | `Option<String>` | Equals the declared unit, or both are absent |
| `producer` | `String` | One of the definition's `producers` |
| `resource_kind` | `String` | Byte-equal to the request's |
| `resource_id` | `String` | Byte-equal to the request's |
| `observed_at` | `i64`, UTC seconds | Not after the decision time |
| `max_age_seconds` | `u64`, the host's limit | Current only while `now < observed_at + applied limit`; 0 is always stale |
| `profile` | `ProfileDigest` | Equals the digest the chain pins |

The applied limit is the smaller of the host's and the definition's. It is never stored.

### Supplied items

`Supplied` is `Observed(ProfileObservation)`, `Unverified` or `Unknown`. `ProfileFacts` maps a field path to the items supplied for it, in insertion order. Insertion never discards. A field is duplicated when two `Observed` items share a producer, when it has two `Unverified` or two `Unknown` items, or when it has an `Unverified` item and any other. Fields that no grant needs, and `context.time`, are never read.

### Definition

`FactDefinition.max_age_seconds: Option<u64>`: absent, or a whole number of seconds from 1 to 9223372036854775807 (`i64::MAX`). Not allowed on `context.time`. The member is part of the definition bytes, so it is part of the digest that a grant signs.

### Decision inputs and results

| Type | Members | Owner |
| --- | --- | --- |
| `EvidenceBlinding` | 32 bytes; no `Default`, no accessor, redacted `Debug` | core `receipt::evidence` |
| `ProfiledInputs` | request, facts, usage, revocations, previous receipt hash, blinding, now; `refuse_before_observations` reads neither facts nor usage | core `gate` |
| `ProfiledDecisionV2` | verdict (version 1 reason), sealed `ReceiptV2`, optional `ProfileRefusal` | core `gate` |
| `FactQuery` | request, pinned `ProfileRef`, required fields in ascending order | `handfest-pep` |
| `HostState` | usage, revocations, previous receipt hash, blinding | `handfest-pep` |
| `ProfiledEvaluation` | `ProfiledDecisionV2`, `ProfileFacts` as supplied, empty when the source was not asked | `handfest-pep` |

The decision time is `receipt.timestamp()`; it is not stored twice.

### Order of one decision

Inside the core evaluator:

1. Mandate IDs, runtime proofs, attenuation, actor key, revocations.
2. Request syntax. A refusal up to here adds no new evidence entry.
3. Evidence: profile digest and blinding value.
4. Request vocabulary. Steps 1 to 4 are the first stage, the whole of `refuse_before_observations`.
5. For each required field in ascending path order: record its items or the absent mark, then run the checks. Stop at the first refusal.
6. Each signed grant, root first, as before; charges are sealed only on a permit.

Around it, in `decide_profiled`:

| State | Entered by | Leaves to |
| --- | --- | --- |
| First reading | the call | Refused, if a step from 1 to 4 fails: decided at this reading, source not asked, facts empty. Otherwise asking. |
| Asking | the first reading passed | The second reading, after the one `observe` call, whether it answered or failed. |
| Second reading | the source returned | Decided, by steps 1 to 6 from the start at this reading. |

A clock that moves backwards between the readings needs no rule: the whole evaluation is repeated at the second reading, so nothing is permitted that this time would not permit, and an observation stamped after it is future-dated. Usage and revocations are borrowed for the whole call and do not change within it.

### Evidence entries

Added to `EvidenceRecorder`; scopes 0 to 20 are unchanged. The exact bytes are in the [contracts](contracts/README.md#evidence-framing).

| Scope | Key | Value |
| ---: | --- | --- |
| 21 | scope | pinned profile digest |
| 22 | scope | blinding value |
| 23 | scope, field, index | one supplied item, or the absent mark at index 0 |

Items of one field are encoded first and then sorted by their bytes, so the index does not depend on supply order. Two identical items keep two entries.

### Codes

`ProfileRefusalCode` gains `DuplicateObservation`, `FactUnknown`, `FactProfile`, `FactResource`, `FactFuture`, `FactStale` and `FactConflict`. `RefusalCode` and `EvaluatedRefusalCode` gain 30 to 47. 29 is unassigned until HF-110 takes it.
