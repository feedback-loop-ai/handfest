# HF-211 quickstart · Prove the delivery

## Setup

Use a clean checkout of `delivery/084-hf-211`, the repository's toolchain and the locked, offline registry. All data is synthetic: disposable keys, fixed or controlled clocks, temporary directories. The example, test files and script exist only after implementation. Scratch files go in `.brokkr/state/hf211`.

Workspace gates, default and all features:

```bash
set -eu
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings
cargo test --workspace --locked --offline
cargo test --workspace --all-features --locked --offline
```

Focused proof:

```bash
set -eu
cargo test --locked --offline -p handfest-pep --test run_broker_mapping_tests --test run_broker_tests
cargo test --locked --offline -p handfest-cli --test run_broker_ledger_tests
cargo run --locked --offline -p handfest-pep --example run_broker
```

Documents and unchanged files:

```bash
set -eu
base=0c6879fb957f544b66edcb10811ffd7184ab5341
git diff --exit-code "$base" HEAD -- 'crates/*/src/*' Cargo.toml Cargo.lock 'crates/*/Cargo.toml' \
    docs/examples/domain-profiles crates/handfest-core/tests/fixtures crates/handfest-ledger/tests/fixtures
# No existing test file is changed or removed.
test -z "$(git diff --name-only --diff-filter=a "$base" HEAD -- 'crates/*/tests/*' '*_tests.rs')"
python3 -I scripts/check-hf211-documents.py
python3 -I scripts/check-hf211-documents.py --self-test
for story in 202 203 205; do python3 -I "scripts/check-hf$story-documents.py"; done
git diff "$base" HEAD -- . ':(exclude)specs' | grep -niE '^\+.*brokkr' || true
```

`check-hf211-documents.py` holds each statement that the specification requires of the guide, the contract page and the delivery record, and the old form of the sentence in the [plan's table](plan.md#sentences-and-comments-made-false). `--self-test` removes or restores one thing at a time in a temporary copy and requires a failure each time. The last command prints added lines that name Brokkr; read each and confirm that none says or implies support.

## Expected results

Every command above exits 0. The example claims twice, is refused the third claim as `profile_calls_exhausted`, appends to a claimed run, is refused a cancel as `profile_action_not_allowed` and an enqueue as `unmapped_operation`, and opens no socket.

Two checks outside these commands already fail at the base and are not repaired here: `scripts/check-retrospec.py` reports undeclared evidence of spec 047 (observed in this phase), and HF-203's [plan](../076-hf-203/plan.md#verification) records that `scripts/check-review-packet.py` fails.

A failure of a test outside this story is recorded with its command, output and owner; `hf903_http_tests` is HF-103's. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. A temporary-file location too long for Unix sockets is a property of the environment; use a short private `TMPDIR` and say so.

## Guard trials

For each row of the [plan's verification table](plan.md#verification): copy the committed tree to a new directory outside the checkout, give it its own target directory, remove the one named guard, run the named check, require it to fail at the matching assertion, and delete the copy. Record revision, edit, command and failing assertion in `docs/reference/run-broker-delivery.md`.

```bash
set -eu
trial=$(mktemp -d)
git archive HEAD | tar -x -C "$trial"
export CARGO_TARGET_DIR="$trial/target"
# apply one guard edit under "$trial", then require its test to fail
( cd "$trial" && ! cargo test --locked --offline -p handfest-pep --test run_broker_tests )
rm -rf "$trial"
unset CARGO_TARGET_DIR
```

## Coverage

In a disposable clean copy, measure line and branch coverage with `cargo llvm-cov --branch` on the pinned nightly that [HF-201 used](../074-hf-201/quickstart.md#coverage-acceptance), once with default and once with all features, with the example run included and each with its own target directory outside the checkout. Count only the lines and branch arms of the files this story adds. List each unreached one with its reason in the delivery record, and delete the copy.
