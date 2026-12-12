# Verify HF-104 locally

## Setup

Use the Handfest repository root on the delivery branch and the Rust toolchain pinned in [rust-toolchain.toml](../../rust-toolchain.toml). The design validation runs directly against the committed planning files.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py design 066-hf-104
```

After planning approval and implementation, run the focused tests and normal workspace gates with disposable fixture values. The filters below name the planned tests.

```bash
cargo test -p handfest-core --locked --lib interval_probe_counts
cargo test -p handfest-core --locked --lib discrete_count_contract
cargo test -p handfest-core --locked --test lattice_tests lattice_bounded_
cargo test -p handfest-core --locked --test gate_tests gate_wide_integer_interval_attenuation -- --exact
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

In a disposable local checkout of the implementation, bypass only the integer `count > max_len` guard and run the `interval_probe_counts` filter again. Keep the billion-wide and full-width inputs as separately reported cases. Record the failing probe assertions, discard the mutation, and rerun the clean tests. Likewise, in separate mutations let an unavailable decimal count take the walk with an admitted count, and bypass only the decimal oversized-count comparison. The decimal zero-probe assertions must fail in the corresponding cases. Keep mutation and build output outside the delivery commits and record the commands and observations in the delivery notes.

## Expected results

- The integer probe tests report zero lookups for the billion-wide and full-width intervals, three for the covered interval and two for the equal-sized gapped set. The integer guard mutation causes four and one lookups on the wide cases while the checks still return false.
- The lattice accepts the covered integer interval and returns `PredicateNotImplied` with the exact `n IN` predicate for wide and gapped cases. The same request with `n = 1` yields the typed hop-0 attenuation failure and denial for the wide gate fixture and a permit for the covered fixture. Each receipt carries the returned verdict, expected chain IDs and a verifying hash.
- The direct decimal assertions match the [specification table](spec.md#decimal-count-examples-for-sc-003). The adjacent pair has two successful membership probes when covered and refuses when either endpoint is missing. An undersized or nonadjacent parent causes zero membership probes. The count and pre-walk branch bound the work as described in the [state model](data-model.md).
- All workspace gates pass in the implementation verification environment. The focused gate test covers core authorization and receipt construction using local proof fixtures. The core crate has no optional feature matrix. Live trust-anchor signing and external integrations are outside this evidence.

## Additional interval proofs

Let L = i128::MIN, M = i128::MAX and use Rust signed division toward zero. From (L / 10 - 2, 27) to (L + 2, 28), require Some(5) for two negative outer-band values followed by three central values. Require None for (L, 28) to (M / 10 + 1, 27) and for (L / 10 - 1, 27) to (M, 28). The complete central band has 2^128 values and overflows the left and right partial lengths respectively. Keep the separate sum overflow case where both partial counts fit.

For scale 28 use child mantissas [0, 2] with parent mantissas {0, 2, 3}. Require refusal on exactly two probes in order, 0 then 1. Both endpoints are members. Require the exact PredicateNotImplied with that parent at subsumes.

In separate disposable runs inflate the internal length bound and replace the decimal walk with endpoint checks. Require the wide probe checks and the interior-gap test to detect their respective regressions. Restore the original code before the final test series.
