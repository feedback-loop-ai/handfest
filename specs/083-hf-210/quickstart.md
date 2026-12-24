# HF-210 quickstart · Proof commands

[Plan](plan.md) · [Contracts](contracts/README.md)

The target, example and script of this story are proposed. None was run by the design phase, which has no Cargo toolchain.

## Setup

Rust as pinned by the workspace, Git and Python 3 on Linux or macOS. No network, service, mailbox or credential. Keys, ledgers, outboxes and drafts are disposable and synthetic, with addresses under `example.org` and `example.net`.

```bash
cargo test --offline --locked -p handfest-pep --test hf210
cargo run --offline --locked -p handfest-pep --example draft_send
python3 scripts/check-hf210-documents.py && python3 scripts/check-hf210-documents.py --self-test
for n in 202 203 205 206 207 208 212; do python3 scripts/check-hf$n-documents.py || exit 1; done

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked

git diff --exit-code 038eacac7dc6b30572283941eaf3b4012b2c21e6 -- Cargo.toml Cargo.lock 'crates/*/Cargo.toml' 'crates/*/src'
cargo +nightly-2026-10-22 llvm-cov --branch -p handfest-pep --test hf210 --no-default-ignore-filename-regex
```

`cargo-llvm-cov` leaves out files under `examples/` unless its default filter is turned off. The flag is written as HF-201's quickstart writes it. It was not checked here, so confirm it with `cargo llvm-cov --help` and record what was run. Read the lines of `examples/draft_send/` only.

For each row of the [verification table](plan.md#verification), run a guard trial: a copy outside this checkout with its own `CARGO_TARGET_DIR`, one guard removed so that the copy still compiles, the named case, a required failure, then delete both. A trial that can block runs under `timeout`. Notes and logs go to `.brokkr/state/hf210`.

```bash
trial=$(mktemp -d) && git clone -q . "$trial/copy"
# Remove one guard in "$trial/copy", then run its case, for example:
(cd "$trial/copy" && CARGO_TARGET_DIR="$trial/target" timeout 900 cargo test --offline --locked -p handfest-pep --test hf210 change_cases::)
rm -rf "$trial"
```

## Expected results

* Every command passes and the Cargo and source diff is empty.
* The example prints the sender's review between two marker lines, then one accepted send with one provider call, the same intent asked again with no further call, an edited draft refused, and an intent revoked after its claim that is not handed off. No bcc address, subject or body appears outside the review.
* No test sleeps or depends on a short time limit. Concurrent cases use barriers and the step observer. The busy ledger case holds the lock until the check has failed, after the ledger's own wait of 5 seconds.
* Coverage counts only the files that this story adds; each line not reached has a written reason.
* A failure outside the story is recorded with its output and owner. `hf903_http_tests` belongs to HF-103.
