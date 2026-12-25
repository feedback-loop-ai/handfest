# HF-209 quickstart · Proof commands

[Plan](plan.md) · [Contracts](contracts/README.md)

The example, test target and script below are proposed. None was run by the design phase, which has no Cargo toolchain.

## Setup

Rust as pinned by the workspace, Git and Python 3. No network, service or credential. All keys, ledgers, mailboxes and messages are disposable and synthetic. Logs go to `.brokkr/state/hf209`.

```bash
cargo run --offline --locked -p handfest-pep --example mail_conformance
cargo test --offline --locked -p handfest-pep --test mail_conformance

python3 -B scripts/check-hf209-documents.py
python3 -B scripts/check-hf209-documents.py --self-test
for check in scripts/check-hf2*-documents.py; do python3 -B "$check" || exit 1; done

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked

git diff --exit-code 1aa0cb7d273bb5d7e416e6f4efdb95a5c234e435 -- Cargo.toml Cargo.lock deny.toml clippy.toml \
  ':(glob)crates/*/Cargo.toml' ':(glob)crates/*/src/**' ':(glob)crates/*/tests/**' \
  ':(exclude)crates/handfest-pep/tests/mail_conformance' docs/examples \
  crates/handfest-pep/examples/resource_server crates/handfest-pep/examples/list_server \
  crates/handfest-pep/examples/wait_server crates/handfest-pep/examples/run_broker


proof=$(mktemp -d)
for features in default all; do
  flags=(); [ "$features" = all ] && flags=(--all-features)
  export CARGO_TARGET_DIR="$proof/$features"
  cargo +nightly-2026-10-22 llvm-cov --branch --no-report --offline --locked -p handfest-pep --all-targets "${flags[@]}" || exit 1
  cargo +nightly-2026-10-22 llvm-cov run --branch --no-report --offline --locked -p handfest-pep --example mail_conformance "${flags[@]}" || exit 1
  cargo +nightly-2026-10-22 llvm-cov report --no-default-ignore-filename-regex --lcov --output-path ".brokkr/state/hf209/$features.lcov" || exit 1
done
unset CARGO_TARGET_DIR
grep -h "^SF:.*examples/mail_conformance/" .brokkr/state/hf209/*.lcov | sort | uniq -c
rm -rf "$proof"
```

Each feature set has a target directory of its own. The run of the example adds to the counts of its tests, and the report leaves out no directory, because `llvm-cov` leaves out examples and tests by default. The last list must name every code file of the example that holds a function body twice. The delivery record names each other file of the example and says that it holds declarations only, because such a file gets no coverage record.

For each row of the [verification table](plan.md#verification), run a guard trial on a copy outside this checkout with its own `CARGO_TARGET_DIR`, remove one guard so that the copy still compiles, require a failure, and delete both.

```bash
trial=$(mktemp -d) && git clone -q . "$trial/copy"
# Remove one guard in "$trial/copy", then:
(cd "$trial/copy" && CARGO_TARGET_DIR="$trial/target" timeout 900 cargo test --offline --locked -p handfest-pep --test mail_conformance)
rm -rf "$trial"
```

The gate keeps temporary files in memory, so delete each trial before the next.

## Expected results

* Every command passes. The example prints one line for each case and adapter, with no message content.
* The runner reports as many runs as cases times two, and every step of each.
* No test sleeps, starts a timer or opens a socket. No existing test, assertion or timeout changes.
* The diff command prints nothing. Keep the `:(glob)` form: without it a pattern such as `crates/*/src` matches no file and the check cannot fail.
* Coverage counts only the files this story adds, with a run of the example included, each unreached line or arm with a written reason. The report must name every code file of the example that holds a function body; one that leaves such a file out measures nothing. The delivery record names each other file of the example and says that it holds declarations only, because such a file gets no coverage record.
* A failure of a test outside the story is recorded with its output and owner. `hf903_http_tests` belongs to HF-103.
* None of this shows anything about a Swarmail build.
