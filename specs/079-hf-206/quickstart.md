# HF-206 quickstart · Prove the delivery

## Setup

Use a clean checkout of the delivery branch, the repository's toolchain and the locked, offline registry. All data is synthetic: disposable keys, fixed clocks, temporary directories. The new test files and scripts exist only after implementation. Scratch files go in `.brokkr/state/hf206`; never create `.brokkr/state/scratch`.

Before any product edit, run the lifetime vectors at the base and commit them:

```bash
set -eu
cargo test --locked --offline -p handfest-core --test hf206_lifetime_vector_tests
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
cargo test --locked --offline -p handfest-core \
    --test window_limit_tests --test window_delegation_tests --test hf206_lifetime_vector_tests
cargo test --locked --offline -p handfest-ledger --lib window
cargo test --locked --offline -p handfest-ledger --test window_limit_tests
cargo test --locked --offline -p handfest-ledger --all-features --test window_limit_tests
cargo test --locked --offline -p handfest-cli --test window_limit_cli_tests --test hf205_compat_tests
cargo test --locked --offline -p handfest-approver --test window_limit_approver_tests
cargo test --locked --offline -p handfest-mcp --test window_limit_mcp_tests
cargo test --locked --offline -p handfest-exec --test window_limit_exec_tests
cargo test --locked --offline -p handfest-http --test window_limit_http_tests
```

Earlier programs, documents and unchanged files:

```bash
set -eu
base=7853add27e31511707a8bcc7044b64c310ae45e0
git diff --exit-code "$base" HEAD -- Cargo.toml Cargo.lock crates/handfest-ledger/tests/fixtures \
    crates/handfest-core/tests/fixtures crates/handfest-pep/tests/fixtures \
    crates/handfest-cli/tests/fixtures
python3 -I scripts/check-hf206-prior-program.py
python3 -I scripts/check-hf206-documents.py
python3 -I scripts/check-hf206-documents.py --self-test
python3 -I scripts/check-hf205-documents.py
python3 -I scripts/check-hf202-documents.py
```

`check-hf206-prior-program.py` archives the base into a new directory outside the checkout with its own `CARGO_TARGET_DIR`, builds the base and the current `handfest`, and deletes the directory. It takes `--work-dir` for when the temporary file system is too small. The current program signs a windowed mandate and records permits under it. The base program must refuse the text at `fmt` and `sign` and the signed file at `verify` and `check`, leave the ledger byte for byte, and report `status: ok` on `audit`.

Measurement, on a disk file system, not in the gate's memory. Record the machine, the file system, the profile, the ledger size and both times for each size, and the file size in bytes:

```bash
set -eu
for n in 1000 10000 100000; do
    HF206_RECEIPTS=$n cargo test --locked --offline --release -p handfest-ledger --lib \
        hf206_decision_cost -- --nocapture
done
```

The test builds a ledger of `n` receipts, a stated share of them under a windowed mandate, and times one decision with a window limit and one without on the same file. It asserts verdicts and read counts and never a time. State in `docs/reference/windowed-limits.md` how the two times grew, and how close the largest comes to the 5 second lock wait.

## Search again

The [plan's table](plan.md#sentences-and-comments-that-become-false) was built at the base. Repeat the search on the delivered tree, judge every block that it prints, and record a new row in the delivery record with its correction. A block is a candidate and not a failure.

The command joins the lines of a Rust comment block, of a Markdown paragraph, list item or table row and of a paragraph of any other file, so that a wrapped sentence matches as one. The Rust pathspecs end in `*.rs`: a wildcard pathspec that names a directory, such as `crates/*/src`, matches no file below it. The command exits non-zero when no source comment matches.

```bash
set -eu
mkdir -p .brokkr/state/hf206
python3 -I - > .brokkr/state/hf206/search-hits.txt <<'PY'
import re, subprocess, sys

PATHS = ["README.md", "ARCHITECTURE.md", "docs", "plugins", "specs/*.md", "specs/grammar.ebnf",
         "crates/*/src/*.rs", "crates/*/examples/*.rs"]
SKIP = [":!specs/[0-9]*", ":!docs/paper*", ":!docs/research", ":!docs/reference/*-delivery.md"]
TERMS = re.compile(r"quota|usage|limit|budget|\bcount|prior|\btotal|spent|used[ -]up|exhaust|"
                   r"lifetime|clock|decision[ -]time|replay", re.I)
COMMENT = re.compile(r"(?<![:\"])//[/!]?\s?(.*)$")
NEW_BLOCK = re.compile(r"\s*(\||#|[-*+] |\d+\. )")


def blocks(path, lines):
    """Yields (first line number, text) with the lines of a wrapped sentence joined."""
    start, parts = 0, []
    for number, line in enumerate(lines, 1):
        fresh, text = False, line.strip()
        if path.endswith(".rs"):
            found = COMMENT.search(line)
            text = found.group(1).strip() if found else ""
            fresh = not line.lstrip().startswith("//")
        elif path.endswith(".md"):
            fresh = bool(NEW_BLOCK.match(line))
        else:
            text = text.lstrip("#").strip()
        if parts and (fresh or not text):
            yield start, " ".join(parts)
            parts = []
        if text:
            start = start if parts else number
            parts.append(text)
    if parts:
        yield start, " ".join(parts)


files = subprocess.run(["git", "ls-files", "-z", "--", *PATHS, *SKIP], check=True,
                       capture_output=True).stdout.decode().split("\0")[:-1]
hits = sources = 0
for path in files:
    with open(path, encoding="utf-8", errors="replace") as handle:
        for number, text in blocks(path, handle.read().splitlines()):
            if TERMS.search(text):
                hits += 1
                sources += path.startswith("crates/")
                print(f"{path}:{number}: {text}")
print(f"{len(files)} files, {hits} blocks to judge, {sources} of them source comments", file=sys.stderr)
if not sources:
    sys.exit("search failed: no hit in any source comment")
PY
```

## Expected results

Every command exits 0. A draft with `in any 60 minutes` signs as `in any 1 hour`. Under `5 calls in any 1 hour`, five permits at 10:00:00 refuse a request at 11:00:00 and permit one at 11:00:01. Base programs refuse every windowed text and accept the ledger. A decision over chains with no window limit reads no receipt history. `scripts/check-review-packet.py` is expected to fail for core `lib.rs` and `gate.rs`; the packet is not edited.

A failure of a test outside this story is recorded with its command, output and owner; `hf903_http_tests` in `handfest-http` is load-sensitive on main and belongs to HF-103. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried.

## Guard trials

For each row of the [plan's verification table](plan.md#verification): copy the committed tree outside the checkout, set `CARGO_TARGET_DIR` inside that copy, remove the one guard, run the named test, require it to fail at the matching assertion, then delete the copy and its target. Record revision, edit, command and failing assertion in `docs/reference/windowed-limits-delivery.md`.

```bash
set -eu
trial=$(mktemp -d)
git archive HEAD | tar -x -C "$trial"
# apply one guard edit under "$trial" first
if (cd "$trial" && CARGO_TARGET_DIR="$trial/target" \
    cargo test --locked --offline -p handfest-core --test window_limit_tests); then
    echo "guard trial: the test did not fail" >&2
    exit 1
fi
rm -rf "$trial"
```

## Coverage

In a disposable clean copy, measure line and branch coverage with `cargo llvm-cov --branch` on the pinned nightly that [HF-201 used](../074-hf-201/quickstart.md#coverage-acceptance), once with default and once with all features, each with its own target directory outside the checkout. Count only production lines and branch arms that this change adds or edits. List each unreached line or arm with its reason in the delivery record, and delete the copy. If the nightly or the tool is missing, say so in the record and do not claim the number.
