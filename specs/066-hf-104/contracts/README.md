# Interval implication and gate contracts

## Interface

| Interface | Inputs and outputs |
| --- | --- |
| `FieldDomain::implies_in` | Internal interval check. See [interval membership measurement](#interval-membership-measurement) for the private callback. An empty set or absent inclusive bounds refuse. For integers and decimals, a count above the set size refuses before the closure runs. Every inhabitant must be present for a covered interval to return true. An unavailable or zero decimal count refuses, as does a missing decimal successor before the upper bound. |
| `Decimal::discrete_count_to(&self, hi: &Self) -> Option<u128>` | Crate-private. Check both scales before comparing endpoints. Valid reversed endpoints yield `Some(0)`. Ordered endpoints in the same or adjacent bands yield the exact inclusive count when representable. Invalid scale, arithmetic overflow or ordered nonadjacent bands yield `None`. Equivalent decimal encodings represent one value. |
| `lattice::subsumes` | Validates the parent and child ASTs at entry. It returns `Ok(())` for a valid attenuation, `NarrowError::PredicateNotImplied { predicate }` for a failed finite-set implication, and `NarrowError::ContradictoryPredicates { field_path, detail }` for an empty child domain discovered during normalization. |
| `gate::verify_chain_runtime` and `gate::authorize` | With a verified chain, the runtime check exposes `RuntimeChainError::Structure(ChainStructureError::AttenuationFailed { hop, source })` for a failed predicate implication. The wide fixture binds `hop = 0` and the exact predicate. `authorize` also takes the request, verified facts, quota snapshot, time and previous receipt hash. It returns `(Verdict, DecisionReceipt)`. The wide fixture expects `Verdict::Deny` with the typed runtime error's display value. The covered fixture expects `Verdict::Permit`. |

Trust anchors verify signatures and bind proofs to mandate text and metadata before the gate receives `VerifiedMandate`. Fixture code creates matching disposable proof data separately for each canonical child with its own mandate ID, and supplies `VerifiedFacts` at the trusted fact boundary. With in-window proofs and a fact satisfying both predicates, the gate still refuses a wider delegation at the attenuation check, before evaluating facts. Receipt hash verification checks the receipt's encoded fields and verdict. [Decimal count](../../../crates/handfest-core/src/ast/decimal.rs#L317) · [Lattice](../../../crates/handfest-core/src/lattice/mod.rs#L118) · [Runtime evaluation](../../../crates/handfest-core/src/gate.rs#L376) · [Receipt](../../../crates/handfest-core/src/gate.rs#L149)

### Interval membership measurement

`FieldDomain::implies_in` passes the borrowed parent set to the private body that performs the check. That body derives the bound solely from `parent_set.len()` before any integer or decimal probe and passes the same set and each candidate to the membership callback. Production supplies `BTreeSet::contains`. Each measured test invocation uses a fresh stack-local counter, counting one probe immediately before calling `contains` on the supplied set. The timestamp branch uses its direct set lookup.

## Compatibility

Preserve the existing `HANDFEST v1` syntax, numeric representation, canonical mandate and receipt hashing, error variants, verdict payloads, and authorization results. The membership callback and decimal contract clarification are internal. No data migration or caller rollout is needed. Earlier canonical mandates and receipts continue to use their existing readers and hash verification.

The [plan’s verification table](../plan.md#supplemental-verification-fixtures) defines the supplemental decimal count and implication fixtures.
