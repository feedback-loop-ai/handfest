# HF-205 quickstart · Prove the delivery

## Setup

Use a clean checkout of the delivery branch, the repository's toolchain and the locked, offline registry. All data is synthetic: disposable keys, fixed clocks, temporary directories. The new test files and scripts exist only after implementation. Scratch files go in `.brokkr/state/hf205`; never create `.brokkr/state/scratch`.

Capture the frozen values once, before any product edit, and commit them with their test:

```bash
set -eu
python3 -I scripts/check-hf205-prior-program.py --capture
```

Workspace gates, default and all features:

```bash
set -eu
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo test --workspace --all-features --locked --offline
cargo check -p handfest-core --no-default-features --locked --offline
cargo check -p handfest-core --no-default-features --locked --offline --target thumbv7em-none-eabihf
cargo test -p handfest-core --no-default-features --locked --offline
```

Focused proof:

```bash
set -eu
cargo test --locked --offline -p handfest-core --lib select
cargo test --locked --offline -p handfest-core --test selection_tests
cargo test --locked --offline -p handfest-ledger --lib write
cargo test --locked --offline -p handfest-ledger --test selection_tests
cargo test --locked --offline -p handfest-ledger --all-features --test selection_tests
cargo test --locked --offline -p handfest-pep --test selection_tests
cargo test --locked --offline -p handfest-cli --test candidate_cli_tests --test hf205_compat_tests
cargo test --locked --offline -p handfest-cli --all-features --test candidate_cli_tests
```

Frozen values, the earlier program and the documents:

```bash
set -eu
base=30965c255a88e464cb2a617bd68793737eaaa050
git diff --exit-code "$base" HEAD -- Cargo.toml Cargo.lock crates/handfest-ledger/tests/fixtures \
    crates/handfest-core/tests/fixtures crates/handfest-pep/tests/fixtures
python3 -I scripts/check-hf205-prior-program.py
python3 -I scripts/check-hf205-documents.py
python3 -I scripts/check-hf205-documents.py --self-test
python3 -I scripts/check-hf202-documents.py
```

`check-hf205-prior-program.py` archives the base into a new directory outside the checkout with its own `CARGO_TARGET_DIR`. There it runs `hf205_compat_tests` against the base's program, which proves that the committed values are the base's, and runs the base's `handfest audit` on a ledger to which the current program wrote a selection permit and a no match. It deletes the directory and takes `--work-dir` for when the temporary file system is too small. `--capture` writes the values instead of comparing them. `check-hf205-documents.py` holds each statement of FR-016 with its document; `--self-test` removes each from a temporary copy and requires a failure. Then read every added line of the diff: none may say how an open prompt defect works, because the repository is public.

## Expected results

Every command exits 0. Any permutation of a candidate set gives the same receipt, output and counters. A permit under `--candidate` has the bytes of the `--chain` permit of the chosen chain. A no match adds one denial and changes no counter. Each refusal leaves the ledger unchanged or absent. The frozen single-chain values reproduce and the base auditor reports `status: ok`. `scripts/check-review-packet.py` is expected to fail for core `lib.rs`; the packet is not edited.

A failure of a test outside this story is recorded with its command, output and owner; `hf903_http_tests` in `handfest-http` is load-sensitive on main and belongs to HF-103. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried.

## Guard trials

For each row of the [plan's verification table](plan.md#verification): copy the committed tree outside the checkout, set `CARGO_TARGET_DIR` inside that copy, remove the one guard, run the named test, require it to fail at the matching assertion, then delete the copy and its target. Record revision, edit, command and failing assertion in `docs/reference/grant-selection-delivery.md`.

```bash
set -eu
trial=$(mktemp -d)
git archive HEAD | tar -x -C "$trial"
# apply one guard edit under "$trial" first
if (cd "$trial" && CARGO_TARGET_DIR="$trial/target" \
    cargo test --locked --offline -p handfest-core --test selection_tests); then
    echo "guard trial: the test did not fail" >&2
    exit 1
fi
rm -rf "$trial"
```

## Coverage

In a disposable clean copy, measure line and branch coverage with `cargo llvm-cov --branch` on the pinned nightly that [HF-201 used](../074-hf-201/quickstart.md#coverage-acceptance), once with default and once with all features, each with its own target directory outside the checkout. Count only production lines and branch arms this change adds or edits. List each unreached line or arm with its reason in the delivery record, and delete the copy. If the nightly or the tool is missing, say so in the record and do not claim the number.
