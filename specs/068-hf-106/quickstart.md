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

Decision, count and headers:

```bash
record=docs/reference/p256-dependency-decision.md
packet=docs/reference/p256-review-packet.md
grep -Fx 'Owner decision for v0.1: **keep the current verifier**, made on 2026-12-23 by the project owner.' "$record"
grep -Fx "> Keep Handfest's own P-256 verifier for v0.1. Do not describe it as independently reviewed. An independent review and an evaluation of p256 in a disposable copy stay open before the choice is treated as final." "$record"
grep -Fx 'The decision is for one release, v0.1. It closes no gap, accepts no library and is no evidence that the verifier is correct.' "$record"
test "$(grep -c '^Owner decision' "$record")" = 1
git grep -niE 'not made|not yet (made|decided)|decision[^.]*(pending|open)' -- "$record" "$packet" specs/068-hf-106 || true
listed() {
  awk '/^```sh packet:reviewed-files /{inside=1; next} /^```$/{inside=0} inside' "$packet" |
    grep -E '^[0-9a-f]{64}  '
}
test "$(listed | wc -l)" = 42
git grep -nE '(29|30|41) (reviewed )?(files|paths)' -- "$record" "$packet" specs/068-hf-106 || true
git grep -niE 'tasks (are|remain) (all )?(open|done)|all (delivery )?tasks' -- specs/068-hf-106/tasks specs/068-hf-106/checklists || true
```

Scope, digests, links, excluded content and record shape:

```bash
base=0be4a6717802d36d081f94afcf433a07ac9ec063
docs='docs/reference/p256-dependency-decision.md docs/reference/p256-review-packet.md'
git diff --exit-code "$base" HEAD -- crates Cargo.toml Cargo.lock deny.toml rust-toolchain.toml clippy.toml .github
git diff --name-only "$base" HEAD
listed() {
  awk '/^```sh packet:reviewed-files /{inside=1; next} /^```$/{inside=0} inside' docs/reference/p256-review-packet.md |
    grep -E '^[0-9a-f]{64}  '
}
listed | while read -r digest path; do
  test "$(git show "$base:$path" | sha256sum | cut -d' ' -f1)" = "$digest" || echo "differs from base: $path"
done
git grep -liE 'p256|p-256' -- crates/handfest-anchors/src crates/handfest-anchors/tests | while read -r path; do
  listed | cut -c67- | grep -qxF "$path" || echo "names P-256 and is not listed: $path"
done
for doc in $docs; do
  grep -oE '\]\([^)#]+' "$doc" | cut -c3- | grep -v '^https://' | while read -r link; do
    git ls-files --error-unmatch "$(realpath -m --relative-to=. "$(dirname "$doc")/$link")" >/dev/null
  done
done
git diff -U0 "$base" HEAD | grep '^+' |
  grep -nE '/[h]ome/|/[U]sers/|[.]brokkr/[s]tate|BEGIN [A-Z ]*PRIVATE [K]EY|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' || true
awk 'FNR == 1 {fence=0} /^```/{fence=!fence; next} !fence && /^\|/ && /\|[[:space:]]*\|/ {print FILENAME ":" FNR ": " $0}' $docs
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

Rechecks of figures this design could not run. Each needs its tool. One that is missing is reported as not run and the figure stays unverified.

```bash
cargo test --release --offline --locked -p handfest-anchors
cargo +1.89.0 check --workspace --locked --offline
cargo deny --offline check
```

The last command fails on this workspace for the duplicated names and, as the project records it, the open `curve25519-dalek` advisory. Record its exit status, its violations, its version and the advisory database revision. The resolver runs, per library line in a disposable clone and for the two small examples with `rust-version = "1.89"`, are under the record's commands that add a library.

## Expected results

- Each runner call exits 0 and ends with `passed=10 failed=0 not_verified=5`, naming the five network blocks. The two calls report umask `0022` and `0002`.
- The runner tests pass under both umasks, including the inventory check, the linked parent directory, each dropped digest line, each damaged decision, every damaged clone and the restored one.
- The three decision lines are found once and the other `test` commands succeed. Read each hit of the three searches: none may state that the decision is open or unmade today, give another file count for the present packet or state a completion state. A hit that describes earlier history, or that is the search text itself, is not a finding.
- The scope diff is silent. The name list holds only the four delivery paths and files under `specs/068-hf-106/`.
- The count and the digest loop read only the `reviewed-files` block. The network blocks hold other checksum lines, for downloads.
- The digest loop, the loop over anchors files that name P-256 and the link loop are silent. The second finds an omitted adapter test or source file there. It does not replace reading the calls into shared and core files.
- The excluded-content scan shows nothing except algorithm names ending in `@openssh.com` and the scan's own text. Read each hit. Also read every added line for names, addresses and draft review text, because a pattern cannot find them all.
- The empty-cell search shows nothing. It reads table rows only, not commands in fences.
- Read every hit of the last search: no internal result is called an audit, the verifier is never called independently reviewed, and each unverified claim cites its command or source.
- Format, Clippy and all tests pass. Record each result, including a failure, with revision, umask and temporary-file location. A gate that cannot run is reported as not run. With temporary files on disk the inherited ledger tests may fail. Record that as observed, without a rerun that replaces it.
