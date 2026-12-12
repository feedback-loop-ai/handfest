# Verify HF-104 locally

## Setup

Use the Handfest repository root on the delivery branch and the Rust toolchain pinned in [rust-toolchain.toml](../../rust-toolchain.toml). The design validation runs directly against the committed planning files.

```bash
python3 .brokkr/recipes/spec/scripts/spec-gate.py design 066-hf-104
```

After planning approval and implementation, run the focused tests and normal workspace gates with disposable fixture values. The filters below name the planned tests.

```bash
(
  set -e
  cargo test -p handfest-core --locked --lib interval_probe_counts
  cargo test -p handfest-core --locked --lib discrete_count_contract
  cargo test -p handfest-core --locked --test lattice_tests lattice_bounded_
  gate_status=0
  gate_output=$(cargo test -p handfest-core --locked --test gate_tests \
    gate_wide_integer_interval_attenuation -- --exact --format pretty --color never) || gate_status=$?
  printf '%s\n' "$gate_output"
  test "$gate_status" -eq 0
  grep -Fxq 'test gate_wide_integer_interval_attenuation ... ok' <<< "$gate_output"
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo test --workspace --locked
)
```

In a disposable local checkout of the implementation, bypass only the integer `count > max_len` guard and run the `interval_probe_counts` filter again. Keep the billion-wide and full-width inputs as separately reported cases. Record the failing probe assertions, discard the mutation, and rerun the clean tests. Likewise, in separate mutations let an unavailable decimal count take the walk with an admitted count, and bypass only the decimal oversized-count comparison. The decimal zero-probe assertions must fail in the corresponding cases.

Run each mutation in the [supplemental verification table](plan.md#supplemental-verification-fixtures) separately. Use the `interval_probe_counts` filter for membership probes, `discrete_count_contract` for exact counts and `lattice_bounded_` for the larger decimal parent at `subsumes`. Require the clean and mutated outcomes specified in the table. Restore the original code and rerun the clean tests. Keep mutation and build output outside the delivery commits and record the commands and observations in the delivery notes.

## Expected results

- The integer probe tests report zero lookups for the billion-wide and full-width intervals, three for the covered interval and two for the equal-sized gapped set. The integer guard mutation causes four and one lookups on the wide cases while the checks still return false.
- The lattice accepts the covered integer interval and returns `PredicateNotImplied` with the exact `n IN` predicate for wide and gapped cases. The same request with `n = 1` yields the typed hop-0 attenuation failure and denial for the wide gate fixture and a permit for the covered fixture. Each receipt carries the returned verdict, expected chain IDs and a verifying hash.
- The recorded gate output must contain the exact line `test gate_wide_integer_interval_attenuation ... ok`, and the Cargo invocation must succeed. Record the command and its passing test line in the delivery notes. A missing, renamed or skipped fixture fails verification.
- The direct decimal assertions match the [specification examples](spec.md#decimal-count-examples-for-sc-003) and [supplemental verification fixtures](plan.md#supplemental-verification-fixtures). The adjacent pair has two successful membership probes when covered and refuses when either endpoint is missing. An undersized or nonadjacent parent causes zero membership probes. The count and pre-walk branch bound the work as described in the [state model](data-model.md).
- All workspace gates pass in the implementation verification environment. The focused gate test covers core authorization and receipt construction using local proof fixtures. The core crate has no optional feature matrix. Live trust-anchor signing and external integrations are outside this evidence.
