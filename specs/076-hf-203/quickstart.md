# HF-203 quickstart · Prove the delivery

## Setup

Use a clean checkout of the delivery branch, the repository's toolchain and the locked, offline registry. All data is synthetic: disposable keys, fixed or controlled clocks, temporary directories. The proposed test files, example and script exist only after implementation. Scratch files go in `.brokkr/state/hf203`.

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
cargo test --locked --offline -p handfest-core --test resource_judgment_tests \
    --test profiled_receipt_v2_tests --test domain_profile_gate_tests --test trust_gate_tests
cargo test --locked --offline -p handfest-ledger --lib write
cargo test --locked --offline -p handfest-ledger --test resource_ledger_tests
cargo test --locked --offline -p handfest-pep --test resource_gate_tests \
    --test resource_gate_order_tests --test resource_example_tests \
    --test profiled_embedding_tests --test profiled_replay_tests
cargo test --locked --offline -p handfest-pep --doc
cargo test --locked --offline -p handfest-cli --test resource_gate_ledger_tests
cargo run --locked --offline -p handfest-pep --example resource_server
```

Documents and unchanged files:

```bash
set -eu
base=30965c255a88e464cb2a617bd68793737eaaa050
git diff --exit-code "$base" HEAD -- docs/examples/domain-profiles \
    crates/handfest-core/tests/fixtures crates/handfest-ledger/tests/fixtures \
    Cargo.toml Cargo.lock 'crates/*/Cargo.toml'
# No existing test file is changed or removed.
test -z "$(git diff --name-only --diff-filter=a "$base" HEAD -- 'crates/*/tests/*' '*_tests.rs')"
python3 -I scripts/check-hf203-documents.py
python3 -I scripts/check-hf203-documents.py --self-test
python3 -I scripts/check-hf202-documents.py
python3 -I scripts/check-hf202-documents.py --self-test
git diff "$base" HEAD -- . ':(exclude)specs' | grep -nE '^\+.*HF-9(07|11)' || true
```

`check-hf203-documents.py` holds each statement that FR-016 requires with its document, `ARCHITECTURE.md` included, and each duty of FR-011, the wait duty of clock, authenticator and witness among them. It also holds the base sentences that the [plan](plan.md#design) lists as false, two source comments of core among them. It fails when a required statement is missing, a false one is present or a library file this story added or changed holds a print or log macro. `--self-test` removes, restores or adds one thing at a time in a temporary copy and requires a failure each time. The last command prints added lines that name an open prompt defect; read each and confirm that it only carries an existing statement.

## Expected results

Every command exits 0. The example permits one code read, refuses the second as `profile_calls_exhausted` without running the use, and refuses the child's body read as `profile_action_not_allowed` without opening the message; it opens no socket and prints no code. The gate tests name each refusal with its code, typed cause and mandate IDs and show that rows 1 to 8 open no view. `scripts/check-review-packet.py` is expected to fail for the edited reviewed files, as it already does at the base; the packet is not edited.

A failure of a test outside this story is recorded with its command, output and owner; `hf903_http_tests` is HF-103's. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. A temporary-file location too long for Unix sockets is a property of the environment; use a short private `TMPDIR` and say so.

## Guard trials

For each row of the [plan's verification table](plan.md#verification): copy the committed tree to a new directory outside the checkout, give it its own target directory, remove the one named guard, run the named test, require it to fail at the matching assertion, and delete the copy. Record revision, edit, command and failing assertion in `docs/reference/resource-gate-delivery.md`. A compile error counts only for the `compile_fail` pairs, where the trial is that the rejected program starts to compile; an edit that stops another trial's copy from compiling proves nothing and is replaced. Tests that open a view pass a closure that could be called twice, so that the trials which relax `open` to `Fn` compile.

```bash
set -eu
trial=$(mktemp -d)
git archive HEAD | tar -x -C "$trial"
export CARGO_TARGET_DIR="$trial/target"
# apply one guard edit under "$trial", then run its test there and require failure
( cd "$trial" && ! cargo test --locked --offline -p handfest-pep --test resource_gate_tests )
rm -rf "$trial"
unset CARGO_TARGET_DIR
```

## Coverage

In a disposable clean copy, measure line and branch coverage with `cargo llvm-cov --branch` on the pinned nightly that [HF-201 used](../074-hf-201/quickstart.md#coverage-acceptance), once with default and once with all features, each with its own target directory outside the checkout. Count only production lines and branch arms that differ from the base; a moved line counts. List each unreached line or arm with its reason in the delivery record, and delete the copy.
