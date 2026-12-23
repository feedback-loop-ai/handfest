# HF-903 quickstart

## Setup

A Rust toolchain at or above the workspace `rust-version` (1.89). Run from the repository root on the delivery branch. Negative controls go on disposable copies with their own target directory.

## Run

Gates:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
cargo test --workspace --all-features --locked -- --list
```

Focused runs and measurement (file and example names are proposed by this design and exist after delivery):

```sh
cargo test -p handfest-ledger --locked --test hf903_authentication_tests
cargo test -p handfest-ledger --locked --lib -- sqlite::tests
cargo test -p handfest-cli --locked --test hf903_revocation_cli_tests
cargo test -p handfest-cli --locked --bin handfest -- hf903_classifier
cargo run --release --locked -p handfest-cli --example hf903_revocation_cost
for i in $(seq 1 50); do cargo test -q -p handfest-ledger --locked --lib -- sqlite::tests || break; done
```

For the load check, run that loop in several shells at once.

A negative control:

```sh
work=$(mktemp -d)
git worktree add --detach "$work/tree" HEAD
# apply exactly one breaking edit in "$work/tree"
CARGO_TARGET_DIR="$work/target" cargo test --manifest-path "$work/tree/Cargo.toml" --workspace --locked
git worktree remove --force "$work/tree"
```

Where the sandbox does not allow a new worktree, copy the tree into the temporary directory instead.

## Expected results

- All gates pass; the test list contains every base test name.
- A genuine stored revocation denies through `check`, a mapped call, an unmapped call and discovery, before and after reopening.
- A forged or altered row gives the typed error naming its ID and sequence on every enforcing path, with no receipt, charge or tool call; `handfest audit` on that ledger refuses as today, and the library's structural audit still succeeds.
- The same ledger opened without an authenticator gives the missing-verifier error.
- The measurement prints a time per row count and per scheme and the count at which 5 s is exceeded.
- Each negative control fails for its one intended reason.
