# Plan for bounded interval checks in delegation

## Approach

Use the [clarified HF-104 specification](spec.md), the [roadmap brief](../../.brokkr/state/tasks/handfest-roadmap/HF-104.md), and the [review ledger](../../.brokkr/state/ledger/slice-1-core-residuals-close-the-e0a75250.md) as the decision record. The brief lists no prerequisite delivery. The journal records clarification as clear for `066-hf-104` and contains no returned finding.

| Requirement | Design |
| --- | --- |
| FR-001 | Keep the inclusive integer cardinality `u128::from(hi.abs_diff(lo)) + 1` in `FieldDomain::implies_in`. Pass the borrowed parent set into the measured body. Compute the bound from parent_set.len() inside that body before any integer or decimal probe. Accept no caller-supplied length. Pass that very set and each candidate to the private membership function. Production uses BTreeSet::contains. The test increments a local counter and calls contains on the supplied set. Keep the existing timestamp arm and its direct lookup unchanged. At the gate use the same parent and request for both child bounds, with fact `n = 1` and a proof freshly paired with each child. |
| FR-002 | Keep the existing per-value membership checks after the cutoff. The lattice must accept `[0, 2]` against `{0, 1, 2}` and refuse it against `{0, 2, 3}`. The error carries the actual parent `n IN` predicate. |
| FR-003 | Document the existing `Decimal::discrete_count_to` cases at the helper. Validate scales first, return zero for valid reversed endpoints, count ordered same or adjacent bands with checked inclusive arithmetic, and return no count for invalid scale, overflow or a skipped band. A whole skipped band exceeds the capacity of a supported parent set even when its count fits in `u128`. |
| FR-004 | Keep the decimal count ahead of membership and `next_up`. Refuse an unavailable, zero or oversized count. When the count fits, test every value in numeric order and stop at the first missing member. The fixed scale range bounds endpoint work and the parent set size bounds the walk. |

The planned implementation and evidence paths are all existing files.

| Existing path | Current behavior and planned change |
| --- | --- |
| [crates/handfest-core/src/lattice/domain.rs](../../crates/handfest-core/src/lattice/domain.rs#L295) | `FieldDomain::from_ops` and `finalize` normalize bounds and reject contradictions. `implies_in` already guards the integer and decimal walks. Route only integer and decimal membership calls through the private callback and add colocated tests that count its invocations. |
| [crates/handfest-core/src/ast/decimal.rs](../../crates/handfest-core/src/ast/decimal.rs#L278) | `band_coord`, `band_bounds` and `discrete_count_to` already implement the counting rule. Correct the helper documentation and add colocated tests for exact outcomes, including the defensive invalid-scale case. |
| [crates/handfest-core/tests/lattice_tests.rs](../../crates/handfest-core/tests/lattice_tests.rs#L724) | `assert_interval_implies_in` builds linked ASTs and calls `subsumes`. The current wide integer cases can reject on their first lookup after a cutoff mutation. Strengthen the fixtures and exact assertions for the selected integer and decimal cases. |
| [crates/handfest-core/tests/gate_tests.rs](../../crates/handfest-core/tests/gate_tests.rs#L886) | `gate_permits_bounded_discrete_interval_attenuated_from_parent_in_set` covers a small widening. Use its proof and request pattern for the paired wide denial and covered permit, with exact attenuation and receipt assertions. |

`lattice::check_predicates` maps failed implication to `NarrowError::PredicateNotImplied`. `gate::verify_attenuation_with_ids` wraps it for the parent hop, and `gate::authorize` issues the verdict and receipt. These interfaces serve as integration evidence. [Lattice](../../crates/handfest-core/src/lattice/mod.rs#L208) · [Gate](../../crates/handfest-core/src/gate.rs#L529)

## House rules

Keep the membership callback private to the lattice and its production caller tied to the same set used for length. Put probe counters in stack-local test closures. The core stays deterministic and `no_std`, with no new dependencies, configuration, state, lint overrides or error types. Reuse typed predicates, existing proof fixtures and the receipt hash verifier. Use disposable synthetic inputs. Refusal at the parent–child hop stays fail closed before request fact evaluation.

Check the repository's function, file, nesting, argument and complexity limits. Bind the affected cutoff and membership branches with exact assertions and focused mutations as described in the [quickstart](quickstart.md). A scale-29 value is unreachable through the public constructor and is tested inside the decimal module. Contradictory bounds fail domain construction, so the helper's reversed-interval behavior is tested directly and `subsumes` checks a child with `n >= 2` and `n <= 0` for `ContradictoryPredicates` on `n`. The existing `band_coord` fallback is unreachable for validated input because its search includes multiplication by one.

## Verification

| Success criterion | Evidence and measurable check |
| --- | --- |
| SC-001 | The private domain tests count zero membership probes against `{0, 1, 2}` for both `[0, 1_000_000_000]` and `[i64::MIN, i64::MAX]`. Their inclusive counts are `1_000_000_001` and `2^64`. Bypassing only the integer cutoff must fail the zero-probe assertion for each case even though both still reject. |
| SC-002 | At `subsumes`, compare the exact `n` predicate on the wide and equal-cardinality gapped refusals and require `Ok(())` on covered bounds. At the gate, assert a typed hop-0 attenuation failure on the wide chain and runtime validation success on the covered chain. Call `authorize` for both with identical request inputs and assert exact verdicts, the expected chain IDs, receipt verdict equality and valid receipt hashes. |
| SC-003 | Bind every row of the specification's decimal table directly at `discrete_count_to`, testing invalid scale in either argument. Check `(2, 27)` to `(20, 28)` for `Some(1)` and `(i128::MIN + 1, 28)` to `(q + 1, 27)` for adjacent-band checked-sum overflow. The helper documentation and [state model](data-model.md) account for each row and the skipped-band lower bound. |
| SC-004 | At `subsumes`, accept the adjacent pair with both endpoints, reject either omission and reject the nonadjacent pair even when both endpoints are in the set. At the shared private membership path observe two probes for the covered pair, zero for undersized and nonadjacent parents, and first-missing-member termination with a gapped parent of sufficient size. Review the count's fixed scale loops and its branch placement ahead of both the first lookup and successor step. |

Use the [quickstart](quickstart.md) for targeted tests, mutation evidence and workspace gates. Rust results and mutation observations are delivery evidence to collect in the later implementation phase. The affected core crate declares no optional features. The authorization integration cases use the default core interface. [Core manifest](../../crates/handfest-core/Cargo.toml)

## Additional interval proofs

Let L = i128::MIN, M = i128::MAX and use Rust signed division toward zero. From (L / 10 - 2, 27) to (L + 2, 28), require Some(5) for two negative outer-band values followed by three central values. Require None for (L, 28) to (M / 10 + 1, 27) and for (L / 10 - 1, 27) to (M, 28). The complete central band has 2^128 values and overflows the left and right partial lengths respectively. Keep the separate sum overflow case where both partial counts fit.

For scale 28 use child mantissas [0, 2] with parent mantissas {0, 2, 3}. Require refusal on exactly two probes in order, 0 then 1. Both endpoints are members. Require the exact PredicateNotImplied with that parent at subsumes.

In separate disposable runs inflate the internal length bound and replace the decimal walk with endpoint checks. Require the wide probe checks and the interior-gap test to detect their respective regressions. Restore the original code before the final test series.
