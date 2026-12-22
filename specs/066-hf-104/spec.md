# HF-104 · Bounded interval checks in delegation

## Scope

A mandate reviewer can verify that a child interval grants only values allowed by the parent's finite `IN` set, even when the interval is too wide to enumerate. HF-104 closes the wide-integer proof gap and corrects the decimal counting contract used in that same implication check. [HF-104 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-104.md) · [Review ledger](../../.brokkr/state/ledger/slice-1-core-residuals-close-the-e0a75250.md)

Assumptions: intervals below include both endpoints. A decimal scale band groups values by the finest representable spacing at their magnitude. Different encodings of the same numeric value count once. The existing decimal representation and supported parent set sizes apply.

Non-goals include general-purpose exact counting across every band, changes to mandate syntax or authorization policy, and live signing or external services. All examples use local, disposable data.

## User scenarios

### US1 Verify the cutoff through the authorization gate (P1)

Given a parent with `n IN {0, 1, 2}`, a child with `0 <= n <= 1_000_000_000`, and an otherwise valid request with verified `n = 1`, when the lattice checks the delegation, then it returns `NarrowError::PredicateNotImplied` for `n` before testing any interval member. When the gate authorizes the same chain, then it denies the request for failed attenuation and produces a verifiable denial receipt. Given the same chain with the child interval narrowed to `[0, 2]`, when the request is replayed, then the lattice accepts and the gate permits it.

### US2 Interpret a decimal count during review (P1)

Given an interval from the last value of one decimal band to the first value of the next, when `discrete_count_to` counts it, then it returns `Some(2)`. Given endpoints with a complete intervening band, when the mathematical count fits in `u128`, then the helper still returns `None` and the lattice rejects implication into a finite parent set. The intervening band alone contains more values than any supported parent set can hold.

## Functional requirements

- **FR-001** (US1) A bounded integer interval with more inhabitants than the parent set has members must fail implication before any per-inhabitant membership check. The gate must deny an otherwise valid request on that delegation even when the request's fact belongs to both predicates.
- **FR-002** (US1) When the cardinality fits, implication must require every child value to belong to the parent set. The proof must distinguish a fully covered interval from an equal-sized parent set with a gap.
- **FR-003** (US2) The contract of `discrete_count_to` must specify `Some(0)` for valid reversed endpoints, exact inclusive `Some(count)` for ordered same-band and adjacent-band endpoints when representable, and `None` for invalid endpoint scale, `u128` overflow or ordered nonadjacent bands. It must explain why a skipped band justifies conservative rejection even when the mathematical count fits.
- **FR-004** (US2) Decimal implication must reject an unavailable count or a count larger than the parent set before walking interval values. For a nonempty interval whose count fits the set, acceptance must require coverage of every inhabitant. Counting work must be bounded independently of interval width.

## Success criteria

- **SC-001** (US1) Reproducible evidence shows zero integer interval membership probes for `[0, 1_000_000_000]` and the full `i64` interval against the same three-member parent. Bypassing the cardinality cutoff must make the focused check fail even if the final verdict still denies.
- **SC-002** (US1) The wide and covered delegations in US1 produce the stated lattice results and gate verdicts, with receipts that verify. Changing the parent to `{0, 2, 3}` for child `[0, 2]` yields `PredicateNotImplied` for `n` despite equal cardinalities.
- **SC-003** (US2) Direct checks bind every expected result in the table below. The helper documentation accounts for each row and explains the finite-set bound for the skipped band.
- **SC-004** (US2) A parent containing exactly the two adjacent-band endpoints in the table accepts that interval. Omitting either endpoint rejects implication. A parent containing both endpoints of the nonadjacent example still yields `PredicateNotImplied` without stepping through the interval. Evidence bounds counting work by the fixed decimal representation and bounds membership probes by parent set size.

### Decimal count examples for SC-003

Each pair `(m, s)` denotes the value `m × 10⁻ˢ`. Let `M = 2^127 − 1` and `q = floor(M / 10)`. The positive band at scale 27 contains mantissas `q + 1` through `M`.

| Inclusive endpoints | Expected result | Basis |
| --- | --- | --- |
| `(0, 28)` to `(2, 28)` | `Some(3)` | Three consecutive values in the finest band |
| `(M, 28)` to `(q + 1, 27)` | `Some(2)` | Last value in the finest band and its immediate successor |
| `(M, 28)` to `(q + 1, 26)` | `None` | Two endpoints and the full scale-27 band give `M − q + 2` inhabitants, which fits in `u128` |
| `(1, 28)` to `(0, 28)` | `Some(0)` | Valid endpoints in reverse order |
| `(−2^127, 28)` to `(M, 28)` | `None` | The finest band has `2^128` inhabitants, one more than `u128::MAX` |
| Either endpoint has scale 29 | `None` | Scale exceeds the supported maximum of 28 |

## Clarifications

- **Whose authority does the gate check in US1?** The parent bounds what its delegate may grant. Use a valid parent–child link, a verified proof bound to each mandate, the leaf recipient's key on the request, an in-window time and verified integer fact `n = 1`. Rebind the child proof when its bounds change. Both requests satisfy the fact predicates. The wide delegation must still fail at the parent–child hop, while the covered delegation permits the same request. Check each receipt against its verdict and verify its hash. [Gate](../../crates/handfest-core/src/gate.rs) · [Gate fixtures](../../crates/handfest-core/tests/gate_tests.rs)
- **What proves the integer cutoff ran?** Count a probe when the implication check tests one interval inhabitant for membership in the parent set. SC-001 requires zero probes on each wide input. Removing the cutoff must fail that assertion even if a later missing member produces the same denial. The covered and equal-sized gapped controls in SC-002 exercise membership after the count fits. Measure probes per invocation so concurrent test runs give independent results. [Review ledger](../../.brokkr/state/ledger/slice-1-core-residuals-close-the-e0a75250.md) · [Interval implication](../../crates/handfest-core/src/lattice/domain.rs)
- **Why can the decimal check refuse a count that fits?** Band adjacency follows numeric order after equivalent encodings are mapped to the same coordinate. In the nonadjacent SC-003 example the skipped band alone has `M − q` distinct values, more than a supported parent set can hold. The helper can therefore return `None` and implication can refuse before its first membership probe or successor step. Locating the endpoints takes work bounded by the fixed scale range. For a count that fits the parent, the walk tests at most one inhabitant per value counted. [Decimal coordinates and count](../../crates/handfest-core/src/ast/decimal.rs) · [Interval implication](../../crates/handfest-core/src/lattice/domain.rs)
- **Does a reversed interval grant authority?** The helper returns `Some(0)` for valid reversed endpoints. At the mandate boundary the lattice rejects contradictory child bounds during domain construction. Invalid decimal scales exercise the helper's defensive contract internally because the public decimal constructor validates the scale. [Domain validation](../../crates/handfest-core/src/lattice/domain.rs) · [Decimal construction and count](../../crates/handfest-core/src/ast/decimal.rs)
- **What must be in place for delivery?** The brief lists HF-104 as independent. Both findings concern proof of existing behavior and the crate-private counting contract. The fixtures can use disposable local inputs with the existing mandate syntax, gate interface and receipt format. The delivery requires the committed planning artifacts and independent analysis before implementation, followed by focused evidence and the workspace gates. [HF-104 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-104.md) · [Delivery guide](../../docs/guides/spec-delivery.md)
