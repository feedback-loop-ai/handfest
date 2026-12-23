# HF-207 proof

[Plan](plan.md). The commands apply once the storage ruling is recorded and tasks exist. None ran while planning: this phase has no Rust toolchain.

## Setup

Rust as pinned by the repository, the dependencies already in the local Cargo cache, Python 3 and git. No network, no new dependency. Test data is synthetic, keys and ledgers are disposable and clocks are fixed. Scratch files go to `.brokkr/state/hf207`.

**Before the first product edit**, capture the values of the base and commit them:

```bash
python3 scripts/check-hf207-prior-program.py --capture
```

Gates:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo test --workspace --all-features --locked --offline
cargo check -p handfest-core --no-default-features --locked --offline --target thumbv7em-none-eabihf
```

Focused:

```bash
cargo test -p handfest-core --test operation_tests --locked --offline
cargo test -p handfest-ledger --test operation_tests --test fresh_authority_tests \
  --test operation_audit_tests --test upgrade_tests --locked --offline
cargo test -p handfest-ledger --lib --locked --offline write::operation::
cargo test -p handfest-ledger --lib --locked --offline upgrade::
cargo test -p handfest-ledger --doc --locked --offline
cargo test -p handfest-pep --test operation_tests --test hf207_outbox_tests --locked --offline
cargo test -p handfest-cli --test upgrade_cli_tests --test hf207_compat_tests --locked --offline
python3 scripts/check-hf207-prior-program.py
python3 scripts/check-hf207-documents.py
python3 scripts/check-hf207-documents.py --self-test
```

Guard trials, one for each row of the plan's criteria table, on a copy outside this checkout:

```bash
copy="$(mktemp -d)" && target="$(mktemp -d)"
git archive HEAD | tar -x -C "$copy"
# remove one guard in "$copy", then run its case and require a failure
(cd "$copy" && CARGO_TARGET_DIR="$target" cargo test -p handfest-ledger --test operation_tests --locked --offline)
rm -rf "$copy" "$target"
```

Coverage and measurement:

```bash
cargo +nightly-2026-10-22 llvm-cov --branch --workspace --all-targets --locked --offline
cargo run --release -p handfest-cli --example hf207_scan_cost --locked --offline
```

## Expected results

* Every gate exits 0. A failing test outside this story is recorded with its output and owner; `hf903_http_tests` is HF-103's.
* The focused runs pass. Concurrency cases are ordered by barriers and observed lock state, with no sleep or time limit.
* Each guard trial fails in the named case, and passes again with the guard restored.
* The compile-failure examples fail to compile and their paired examples compile. Error codes of such examples are checked only on nightly, so the pair is what proves the reason.
* The prior-program script reproduces `hf207-base.json` and shows that the base program refuses an upgraded ledger and leaves its bytes unchanged.
* Lines and branches that this story adds or changes are covered; anything unreached has a written reason.
* The measurement prints the times of an identified call, a replay and a fresh check at 1, 1,000 and 10,000 entries. No time is a pass condition.
