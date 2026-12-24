# HF-911 quickstart

## Setup

Linux with `/usr/bin/setsid`, `/bin/sh` with job control, the pinned Rust toolchain and disposable keys only. Before any product change, reproduce the story's table with the built approver on a real pseudoterminal and keep the script and output under `.brokkr/state/hf911`, outside tracked files. A row that does not reproduce stops the work.

Focused runs:

```sh
cargo test -p handfest-approver --lib --locked tty_exchange
cargo test -p handfest-approver --test tty_prompt_binary_tests --locked
cargo test -p handfest-approver --test tmux_managed_binary_tests --locked
cargo test -p handfest-approver --locked
```

Gates:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
python3 scripts/check-hf202-documents.py
```

Guard removals. One disposable copy with its own target directory, both outside this checkout's target directory, serves all of them: remove one guard of the [guard table](plan.md#guard-tests), run its test, put the guard back, and go on.

```sh
copy=$(mktemp -d)
git ls-files -z | xargs -0 cp --parents -t "$copy"
# Remove one guard in "$copy".
(cd "$copy" && CARGO_TARGET_DIR="$copy/target" cargo test -p handfest-approver --lib --locked TEST_NAME)
# Restore that file from the checkout and repeat. A binary-test removal names --test tty_prompt_binary_tests.
rm -rf "$copy"
```

Document check:

```sh
git grep -nE 'open input-handling defect|do not paste or type ahead' -- . ':!specs' ':!docs/product-brief.md' ':!docs/reference/p256-review-packet.md'
git diff --stat 01a31c31e047548413c3145f2795ee7e1412881e -- crates/handfest-approver
```

## Expected results

- The focused runs and gates exit 0, and every popup test and earlier prompt test passes with unchanged assertions.
- Each guard removal makes its named test fail on an assertion, not on a compile error or a hang. Record the failing line. The restored copy passes. The copy and its target directory are deleted.
- The first document command prints nothing.
- The diff shows no change to any existing test file.
- A test outside this story that fails is recorded with its full output and owner. `bound_socket_enforces_permissions_symlink_safety_and_stale_cleanup` has a known race on main; it is not retried or changed here.
