# HF-106 verification

## Setup

Use a clean checkout of the committed delivery on Linux, with Rust 1.98.0, Python 3 and Git. Fill the Cargo cache once. This step needs the network.

```bash
cargo fetch --locked
test -z "$(git status --porcelain)"
```

Set `TMPDIR` to a location with a few gigabytes free. Note whether it is in memory or on disk.

Packet and runner:

```bash
(umask 0022; python3 scripts/check-review-packet.py)
(umask 0002; python3 scripts/check-review-packet.py)
(umask 0022; python3 scripts/test-review-packet.py)
(umask 0002; python3 scripts/test-review-packet.py)
```

Scope, links, excluded content and record shape:

```bash
base=552f6662922a54398e3e20124a4b0cbf60648f4e
docs='docs/reference/p256-dependency-decision.md docs/reference/p256-review-packet.md'
git diff --exit-code "$base" HEAD -- crates Cargo.toml Cargo.lock deny.toml rust-toolchain.toml clippy.toml .github
git diff --name-only "$base" HEAD
for doc in $docs; do
  grep -oE '\]\([^)#]+' "$doc" | cut -c3- | grep -v '^https://' | while read -r link; do
    git ls-files --error-unmatch "$(realpath -m --relative-to=. "$(dirname "$doc")/$link")" >/dev/null
  done
done
git diff -U0 "$base" HEAD | grep '^+' |
  grep -nE '/[h]ome/|/[U]sers/|[.]brokkr/[s]tate|BEGIN [A-Z ]*PRIVATE [K]EY|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' || true
grep -nE '\|[[:space:]]*\|' $docs || true
grep -c '^Owner decision: \*\*not made\*\*' docs/reference/p256-dependency-decision.md
grep -niE 'audit|review|tested|verified' $docs
```

Workspace gates:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
(umask 0022; cargo test --workspace --locked)
(umask 0002; cargo test --workspace --locked)
cargo test --locked -p handfest-cli --features witness-ots
```

## Expected results

- Each runner call exits 0 and ends with `passed=8 failed=0 not_verified=5`, naming the five network blocks. The two calls report umask `0022` and `0002`.
- The runner tests pass under both umasks, including the inventory check, every damaged clone and the restored one.
- The scope diff is silent. The name list holds only the four delivery paths and files under `specs/068-hf-106/`.
- The link loop is silent.
- The excluded-content scan shows nothing except algorithm names ending in `@openssh.com`. Read each hit. Also read every added line for names, addresses and draft review text, because a pattern cannot find them all.
- The empty-cell search shows nothing, and the owner-decision count is `1`.
- Read every hit of the last search: no internal result is called an audit, and each unverified claim cites its command or source.
- Format, Clippy and all tests pass. Record each result, including a failure, with revision, umask and temporary-file location. A gate that cannot run is reported as not run. A failing inherited ledger test is recorded as observed.
