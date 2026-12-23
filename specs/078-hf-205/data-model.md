# HF-205 data model

## State and constraints

Nothing persisted changes shape. The ledger layout, `receipts_v2`, the quota tables, the version 1 and 2 frames, the evidence digest, the entry hash and checkpoints are those of the planning base. There is no migration.

### Transient state

| Type (new, `handfest_core::select`) | Content and constraints |
| --- | --- |
| `CandidateSet` | The actor `KeyId` and 1 to 16 candidates, at most 64 mandates in all, each a sound unprofiled chain, no two with the same ID sequence, held in selection order. Fields are private; `new` is the only constructor, so a value of this type is admitted |
| `Candidate` | One chain and its `MandateId` list, root first. The two cannot disagree: both are set by `CandidateSet::new` |
| `SelectionInputs` | Borrowed request, facts, usage snapshot of all candidates, merged revocations, time, previous receipt hash and optional `TrustBinding` |
| `Selection` | `Ruled(TrustRuling)`: the single-chain ruling of the chosen chain, or of the only chain. `NoMatch { ruling, refused }`: the `PreGate` receipt and two or more refused candidates. `ActorMismatch(TrustRuling)`: nothing was judged |
| `RefusedCandidate` | Mandate IDs, `RefusalCode`, and the `TrustDenial` when the code is `TrustPolicy`. It has no room for a fact, a condition or an observed value |

`Debug` of a candidate and of `SelectionError` is written by hand and shows IDs, positions, codes and hops only. `Debug` of `CandidateSet` is derived over those candidates and also shows the actor key. `VerifiedMandate` has no `Debug`, and a `ReceiptV2` already redacts itself.

### Records

| Outcome | Frame | Stored reason | Counters |
| --- | --- | --- | --- |
| Permit | As the single-chain permit of the chosen chain | None | Each mandate of that chain, once |
| Denial of a set of one | As the single-chain denial | As the single-chain reason | None |
| No match | `PreGate`, empty chain list, request actor, action, resource and time, no evidence digest, no charge | `no_eligible_grant [ … ]` | None |
| Actor mismatch, one candidate | As the engine's early denial: that chain's IDs, actor of the set | As the engine's | None |
| Actor mismatch, more | `PreGate`, empty chain list, actor of the set | The engine's mismatch text | None |
| Refusal of the whole request | None | None | None |

The no-match reason is the token, one space and a JSON array without spaces outside strings, one object for each candidate in selection order, members in this order:

```text
no_eligible_grant [{"chain_ids":["sha256:…","sha256:…"],"code":"CallQuotaExhausted"},{"chain_ids":["sha256:…"],"code":"TrustPolicy","denial":"trust-policy sha256:… cause=no_applicable_rule"}]
```

`denial` is present exactly for `TrustPolicy` and is the text of the policy's denial as the single-chain path stores it. The text is bounded by the limits: 64 IDs, 16 codes, 16 denials and a tenant name of at most 128 bytes in each.

### Order of a decision

Inside one exclusive transaction: the witness checks, where a witness is on; the ledger tip; the usage of every distinct mandate, only if the request's actor is the set's; the stored revocations, authenticated once, with the extra ones; the rule; the append; the charges; the checkpoint of a permit; commit. Usage is read before revocations, as on the single-chain path, so a set of one meets two faults in the same order. A fault at any step rolls everything back.

### Invariants

* A permit charges exactly the mandates of one candidate, and no limit is exceeded under any interleaving.
* The result is a function of the set's content, the request, the facts, the ledger state, the revocations, the policy and the time. Candidate order and file names are not inputs. The order of `--revocation` files can change receipt bytes, as it does at the base.
* A counter of a candidate that is not chosen does not change, except that of a mandate it shares with the chosen chain.
