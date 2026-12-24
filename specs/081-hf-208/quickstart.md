# HF-208 quickstart · Proof commands

[Plan](plan.md) · [Contracts](contracts/README.md)

The targets and new scripts below are proposed. None was run by the design phase, which has no Cargo toolchain.

## Setup

Rust as pinned by the workspace, Git and Python 3. No network, service or credential. All keys, ledgers and data are disposable and synthetic.

```bash
cargo test --offline --locked -p handfest-pep --test wait_gate_delivery_tests --test wait_gate_revocation_tests \
  --test wait_gate_check_tests --test wait_gate_outage_tests --test wait_gate_handoff_tests \
  --test wait_gate_bounds_tests --test wait_example_tests --test wait_compat_tests
cargo test --offline --locked -p handfest-pep --doc
cargo test --offline --locked -p handfest-ledger --test revocation_read_tests
cargo test --offline --locked -p handfest-cli --test wait_gate_ledger_tests
cargo run --offline --locked -p handfest-pep --example wait_server

python3 scripts/check-hf208-documents.py && python3 scripts/check-hf208-documents.py --self-test
python3 scripts/check-hf202-documents.py && python3 scripts/check-hf203-documents.py && python3 scripts/check-hf205-documents.py

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked

git diff --exit-code 0c6879fb957f544b66edcb10811ffd7184ab5341 -- Cargo.toml Cargo.lock 'crates/*/Cargo.toml' crates/handfest-ledger/src/schema.rs
cargo +nightly-2026-10-22 llvm-cov --branch --workspace --all-targets
```

For each row of the [verification table](plan.md#verification), run a guard trial: copy the tree outside this checkout, give the copy its own `CARGO_TARGET_DIR`, remove one guard so that the copy still compiles, run the named test, require a failure, and delete both. A trial that can block runs under `timeout`. For the `compile_fail` pair of SC-002, give `deliver` a shared receiver and an `unimplemented!()` body on the copy and run the doc tests; the rejected program must then compile. Notes and logs go to `.brokkr/state/hf208`.

```bash
trial=$(mktemp -d) && git clone -q . "$trial/copy"
# Remove one guard in "$trial/copy", then run its named target, for example:
(cd "$trial/copy" && CARGO_TARGET_DIR="$trial/target" timeout 900 cargo test --offline --locked -p handfest-pep --test wait_gate_revocation_tests)
rm -rf "$trial"
```

`wait_compat_tests` is written and filled on a copy of `0c6879fb957f544b66edcb10811ffd7184ab5341` before any source edit. It uses only calls that exist there, with fixed keys, clock and blinding.

## Expected results

* Every command passes. The example prints two deliveries, a withheld event with a revocation code, an ended idle wait and an unsent handoff, and no item content.
* No test sleeps or depends on a short time limit. Concurrent cases use barriers, or calls from inside the server's own callbacks.
* The Cargo and schema diff is empty, and no existing test file is changed.
* Coverage counts only lines and branch arms that this story adds or changes, each unreached one with a written reason.
* A failure outside the story is recorded with its output and owner. `hf903_http_tests` belongs to HF-103.
