# Plan for bounded interval checks in delegation

## Approach

Use the [clarified HF-104 specification](spec.md), the [roadmap brief](../../.brokkr/state/tasks/handfest-roadmap/HF-104.md), and the [review ledger](../../.brokkr/state/ledger/slice-1-core-residuals-close-the-e0a75250.md) as the decision record. The brief lists no prerequisite delivery. The journal records clarification as clear for `066-hf-104`. The analysis return at `7fa5825` calls for mutation evidence at the inclusive integer cutoff, the largest representable decimal count and decimal admission into a larger parent set. The [interface contract](contracts/README.md#interval-membership-measurement) owns the membership measurement rule.

| Requirement | Design |
| --- | --- |
| FR-001 | Keep the inclusive integer cardinality `u128::from(hi.abs_diff(lo)) + 1` in `FieldDomain::implies_in`. Use the [interval membership measurement contract](contracts/README.md#interval-membership-measurement) to observe the cutoff and verify the production dispatch against that contract during review. At the gate use the same parent and request for both child bounds, with fact `n = 1` and a proof freshly paired with each child. |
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

The core stays deterministic and `no_std`, with no new dependencies, configuration, state, lint overrides or error types. Reuse typed predicates, existing proof fixtures and the receipt hash verifier. Use disposable synthetic inputs. Refusal at the parent–child hop stays fail closed before request fact evaluation.

Check the repository's function, file, nesting, argument and complexity limits. Bind the affected cutoff and membership branches with exact assertions and focused mutations as described in the [quickstart](quickstart.md). A scale-29 value is unreachable through the public constructor and is tested inside the decimal module. Contradictory bounds fail domain construction, so the helper's reversed-interval behavior is tested directly and `subsumes` checks a child with `n >= 2` and `n <= 0` for `ContradictoryPredicates` on `n`. The existing `band_coord` fallback is unreachable for validated input because its search includes multiplication by one.

## Verification

| Success criterion | Evidence and measurable check |
| --- | --- |
| SC-001 | The private domain tests count zero membership probes against `{0, 1, 2}` for both `[0, 1_000_000_000]` and `[i64::MIN, i64::MAX]`. Their inclusive counts are `1_000_000_001` and `2^64`. Bypassing only the integer cutoff must fail the zero-probe assertion for each case even though both still reject. Use the [inclusive cutoff boundary fixture](#supplemental-verification-fixtures) to detect loss of the inclusive `+ 1`. |
| SC-002 | At `subsumes`, compare the exact `n` predicate on the wide and equal-cardinality gapped refusals and require `Ok(())` on covered bounds. At the gate, assert a typed hop-0 attenuation failure on the wide chain and runtime validation success on the covered chain. Call `authorize` for both with identical request inputs and assert exact verdicts, the expected chain IDs, receipt verdict equality and valid receipt hashes. Require the exact fixture to appear and pass in the recorded [gate test output](quickstart.md#expected-results). |
| SC-003 | Bind every row of the specification's decimal table directly at `discrete_count_to`, testing invalid scale in either argument. Use the [supplemental verification fixtures](#supplemental-verification-fixtures) for equivalent encodings, both outer transitions, negative-to-central counting, each adjacent overflow path and an exact count of `u128::MAX` immediately below checked-sum overflow. The helper documentation and [state model](data-model.md) account for each row and the skipped-band lower bound. |
| SC-004 | At `subsumes`, accept the adjacent pair with both endpoints, reject either omission and reject the nonadjacent pair even when both endpoints are in the set. At the shared private membership path observe two probes for the covered pair, zero for undersized and nonadjacent parents, and first-missing-member termination with the [interior-gap fixture](#supplemental-verification-fixtures). Use the same table's larger-parent fixture at both the private path and `subsumes` to prove that spare parent capacity admits a covered interval. Require refusal with zero probes for the decimal count wider than the target pointer in the same table. Review the count's fixed scale loops and its branch placement ahead of both the first lookup and successor step. |

Use the [quickstart](quickstart.md) for targeted tests, mutation evidence and workspace gates. Rust results and mutation observations are delivery evidence to collect in the later implementation phase. The affected core crate declares no optional features. The authorization integration cases use the default core interface. [Core manifest](../../crates/handfest-core/Cargo.toml)

### Supplemental verification fixtures

Decimal pairs are `(mantissa, scale)`. Let `L = i128::MIN` and `M = i128::MAX`. Use Rust signed division toward zero.

| Criterion and check | Fixture | Required evidence |
| --- | --- | --- |
| SC-001 inclusive cutoff boundary | Child `[0, 3]` against parent `{0, 1, 2}`. | Require `false` with zero probes because four inhabitants exceed the three-member set. Removing only the integer count's `+ 1` admits the walk, which still returns `false` after four probes. |
| SC-003 equivalent encodings | `(2, 27)` to `(20, 28)` | `Some(1)` for one numeric value. |
| SC-003 positive outer transition | `(M, 27)` to `(M / 10 + 1, 26)` | `Some(2)` across ordinals 29–30. The lower endpoint exercises the positive band's upper bound. |
| SC-003 negative outer transition | `(L / 10 - 1, 26)` to `(L, 27)` | `Some(2)` across ordinals 26–27. The upper endpoint exercises the negative band's lower bound. |
| SC-003 negative-to-central transition | `(L / 10 - 2, 27)` to `(L + 2, 28)` | `Some(5)` for two negative outer values and three central values. |
| SC-003 left partial length overflow | `(L, 28)` to `(M / 10 + 1, 27)` | `None` because the left partial count spans all `2^128` central values. |
| SC-003 right partial length overflow | `(L / 10 - 1, 27)` to `(M, 28)` | `None` because the right partial count spans all `2^128` central values. |
| SC-003 checked sum boundary | Use upper endpoint `(M / 10 + 1, 27)` and lower endpoints `(L + 1, 28)` and `(L + 2, 28)` in separate assertions. | Require `None` for `L + 1` because the partial counts `u128::MAX` and `1` overflow when added. Require `Some(u128::MAX)` for `L + 2` because its central-band count is one smaller. A checked conversion of the exact count through `usize` that returns `None` on conversion failure must fail the latter assertion. |
| SC-004 covered pair in a larger parent set | Use the adjacent endpoints `(M, 28)` and `(M / 10 + 1, 27)` as child bounds and include both endpoints and `(0, 28)` in the parent set. | Require `true` with exactly two probes, one per endpoint in increasing order, and `Ok(())` at `subsumes`. Replacing the decimal oversized comparison `count > max_len` with `count != max_len` must produce `false` with zero probes and `PredicateNotImplied` at `subsumes`. |
| SC-004 interior gap | At scale 28 use child mantissas `[0, 2]` and parent mantissas `{0, 2, 3}`. | Refusal on exactly two probes in order, `0` then `1`. At `subsumes` require the exact `PredicateNotImplied` carrying that parent predicate. Replacing the decimal walk with endpoint checks in a disposable checkout must make the test fail. |
| SC-004 decimal membership cutoff width | Scale 28 throughout. Child mantissas `[0, 2^64]` and parent mantissas `{0, 1}`. | The inclusive count is `Some(2^64 + 1)` in `u128`. Refuse with zero membership probes. In a separate disposable run, cast the correct count to `usize` only for comparison with the parent length. On both 32-bit and 64-bit targets the truncated count is 1. The walk must expose probes for mantissas `0, 1, 2` in order before refusing. Require the zero-probe assertion to fail even though the final verdict is identical. Record the observed target width and distinguish arithmetic predictions from executed results. |
| SC-001 set length mutation | Use both wide integer fixtures from SC-001 above. Inflate the measured bound to `u128::MAX` in a separate disposable run. | The zero-probe assertions fail with four probes on the billion-wide interval and one on the full `i64` interval. Both still refuse. |
