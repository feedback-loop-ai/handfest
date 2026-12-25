# Quickstart: 073-hf-111

## Setup

Run from the root of a clean checkout with the toolchain of `rust-toolchain.toml`, the locked dependencies available offline, Git 2.32 or newer, Python 3.11 or newer with markdown-it-py, `gpg`, `dpkg-deb`, `dpkg-scanpackages`, the `thumbv7em-none-eabihf` target and Cargo Deny. The `repro-packages` item also takes `nfpm` at the pinned version, `envsubst`, `rpm`, `rpm2cpio`, `cpio` and `createrepo_c` when they are present and reports `not run` when they are not; none is downloaded. Every key, tag and artifact is synthetic and lives in a disposable directory. Scratch files stay under `.brokkr/state/hf111`. The full matrix takes long: run it in the background and read its log.

The help comparison needs the five binaries of the planning base and of this tree, each built with `cargo build --release --locked --offline --all-features --bins`: the base in a disposable clone at `b70e4a03` with its own `CARGO_TARGET_DIR`. Copy the five files of each into `help-base` and `help-head` under `.brokkr/state/hf111`, then delete the clone and the build directories.

```bash
set -euo pipefail
export CARGO_NET_OFFLINE=true
python3 scripts/release-matrix.py --list
python3 scripts/release-matrix.py --out .brokkr/state/hf111/matrix --tmpdir /dev/shm --tmpdir /var/tmp
python3 scripts/test-release-matrix.py
python3 scripts/release-matrix.py --only repro-packages --out .brokkr/state/hf111/packages
python3 scripts/compare-cli-help.py --base .brokkr/state/hf111/help-base --head .brokkr/state/hf111/help-head
python3 scripts/test-release-workflow.py
python3 scripts/check-release-documents.py --record
python3 scripts/test-release-documents.py
python3 scripts/test-dependency-policy.py
(umask 077 && ./scripts/test-packaging.sh)
python3 scripts/check-retrospec.py
python3 scripts/test-retrospec.py
python3 scripts/check-review-packet.py
python3 scripts/test-review-packet.py
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --locked --offline
cargo deny --offline --locked --all-features check licenses bans sources
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

If `/var/tmp` is a memory file system on the host, give a directory on disk instead and record what it is.

## Expected results

- The matrix prints one line for each item with revision, command and outcome, and counts of passed, failed and not run. A result that is not `passed` is recorded as seen.
- `repro-packages` reports `passed`, or `not run` with each missing tool named. Its notes say whether the builds as the workflow runs `nfpm` were equal.
- The workflow tests print the accepted and refused tags, show the notice and no repository without a key, a failed step with an unusable key, signed repositories with a synthetic key (the RPM metadata tool named as a stand-in where `createrepo_c` is absent) and two equal archive digests.
- The help comparison exits 0. The document, retrospective and packet checks exit 0, and the packet runner ends with `failed=0`.
- rustdoc ends without a warning. Cargo Deny passes licences, bans and sources.
- `git status --porcelain` is empty afterwards.

The `--prompt tty` trial is not part of these commands. A person performs it from the checklist.
