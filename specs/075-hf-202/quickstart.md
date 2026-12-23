# HF-202 quickstart · Prove the delivery

## Setup

Use a clean checkout of the delivery branch, the repository's toolchain and the locked, offline registry. All data is synthetic: disposable keys, fixed clocks, temporary directories. The proposed test files and scripts exist only after implementation. Scratch files go in `.brokkr/state/hf202`.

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
cargo test --locked --offline -p handfest-core --test profiled_observation_tests \
    --test profiled_receipt_v2_tests --test domain_profile_gate_tests --test domain_profile_tests
cargo test --locked --offline -p handfest-core --doc
cargo test --locked --offline -p handfest-pep --test profiled_embedding_tests \
    --test profiled_replay_tests --test domain_profile_delivery_tests --test domain_profile_legacy_tests
cargo test --locked --offline -p handfest-cli --test domain_profile_cli_tests \
    --test domain_profile_migration --test domain_profile_refusal_cli_tests
for crate in ledger mcp exec http; do
    cargo test --locked --offline -p "handfest-$crate" --test domain_profile_refusal_tests
done
cargo test --locked --offline -p handfest-approver --test daemon_tests
```

Frozen vectors, documents and the earlier reader:

```bash
set -eu
base=896b7b23d393e97cd0a7a4a8ed08d57b5d7f1d50
git diff --exit-code "$base" HEAD -- docs/examples/domain-profiles \
    crates/handfest-ledger/tests/fixtures Cargo.toml Cargo.lock
python3 -I scripts/check-hf202-documents.py
python3 -I scripts/check-hf202-documents.py --self-test
python3 -I scripts/check-hf202-prior-reader.py
git diff "$base" HEAD -- . ':(exclude)specs' | grep -nE '^\+.*HF-9(07|11)' || true
```

`check-hf202-documents.py` holds each statement of FR-016 and FR-017 with its document, and the trust policy reference's statement about the profiled evaluators, fails when one is missing, and fails when a changed production file contains a print or log macro. `--self-test` removes each statement from a temporary copy and requires a failure for each. `check-hf202-prior-reader.py` extracts the base revision into a new temporary directory, gives it its own `CARGO_TARGET_DIR` there, builds a probe that reads `hf202_code_frames.txt` and a definition with `max_age_seconds`, and deletes the directory. It accepts `--work-dir` for when the temporary file system is too small. The last command prints added lines that name an open prompt defect; read each and confirm that it only carries an existing statement.

## Expected results

Every command exits 0. The embedding tests permit both examples and name each refusal, and the source is not asked when a check that precedes the observations fails. A permit, a fact denial and a revocation denial are reproduced byte for byte from `hf202-replay.json`, the last only with the revocations in their recorded order. The earlier reader rejects all eighteen codes with `InvalidRefusalCode`, keeps its cursor state and refuses the definition. The earlier frozen vectors pass unchanged. `scripts/check-review-packet.py` is expected to fail for the edited reviewed files; it is not part of these commands and the packet is not edited.

A failure of a test outside this story is recorded with its command, output and owner. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried.

## Guard trials

For each row of the [plan's verification table](plan.md#verification): copy the committed tree to a new directory outside the checkout, set `CARGO_TARGET_DIR` inside that copy, remove the one named guard, run the named test and require it to fail at the matching assertion, then delete the copy and its target. Record revision, edit, command and failing assertion in `docs/reference/embedded-facts-delivery.md`. A compile error counts only for the `compile_fail` pairs, where the trial is that the rejected program starts to compile.

```bash
set -eu
trial=$(mktemp -d)
git archive HEAD | tar -x -C "$trial"
export CARGO_TARGET_DIR="$trial/target"
# apply one guard edit under "$trial", then run its test there and require failure
( cd "$trial" && ! cargo test --locked --offline -p handfest-core --test profiled_observation_tests )
rm -rf "$trial"
unset CARGO_TARGET_DIR
```

## Coverage

In a disposable clean copy, measure line and branch coverage with `cargo llvm-cov --branch` on the pinned nightly that [HF-201 used](../074-hf-201/quickstart.md#coverage-acceptance), once with default and once with all features, each with its own target directory outside the checkout. Count only production lines and branch arms that differ from the base revision; a moved line counts. Cover the walkthrough change through its example tests. List each unreached line or arm with its reason in the delivery record, and delete the copy.
