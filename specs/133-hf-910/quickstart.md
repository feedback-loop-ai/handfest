# HF-910 quickstart

## Setup

Run from a clean checkout on Linux with Rust 1.89 or newer, the repository on ext4, `/dev/shm` on tmpfs and at least six CPUs. All data is disposable. Record `readlink /proc/self/ns/pid` and `cat /proc/2/comm` with every run: `pid:[4026531836]` and `kthreadd` mean the initial PID namespace. The campaign's base is a separate worktree of `4e64623` that stays unmodified. The base controls and stage A are already recorded ([research](research.md#results-recorded-by-the-earlier-runs)). The blocks use `CPUS` (export it for the campaign script), six CPUs of the shell's affinity list (`taskset -pc $$`), `0-5` by default; record the set used.

```sh
readlink /proc/self/ns/pid
cat /proc/2/comm || true
git status --porcelain
git rev-parse HEAD HEAD:crates/handfest-ledger
wc -lc /proc/locks
rustc --version
grep -A1 'name = "libsqlite3-sys"' Cargo.lock
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked

# Public-API controls.
cargo test -p handfest-ledger --locked --test read_beside_writer_tests -- --nocapture

# Gate, lookup and registry controls. The gate tests use supplied lock tables.
cargo test -p handfest-ledger --locked --lib read_gate:: -- --nocapture
cargo test -p handfest-ledger --locked --lib writer_lock::
cargo test -p handfest-ledger --locked --lib preflight::

# Each lock_registry site may hold the registry mutex for memory only. No slot is waited for inside one.
git grep -n -e 'lock_registry' -e 'try_lock' -e '\.lock()' -- crates/handfest-ledger/src/preflight.rs crates/handfest-ledger/src/handle_registry.rs
```

### Full-binary campaign (SC-002)

Save this block as `target/hf910-campaign.sh`. A line's fifth field is the exit status; anything but 0 is a failure and its log is kept. `REVS` is a list of label=checkout pairs and defaults to base and this checkout. For SC-002 run it once per feature set with no added load.

```sh
# BASE is a worktree of 4e64623 that stays unmodified (no copied control file).
BASE=$PWD/target/hf910-base
[ -d "$BASE" ] || git worktree add --detach "$BASE" 4e64623
REVS=${REVS:-"base=$BASE cand=$PWD"}
ROUNDS=${ROUNDS:-20}
FEATURES=${FEATURES-}
ROOTS=${ROOTS:-"$PWD/target/hf910-disk /dev/shm"}
mkdir -p target/hf910-disk
lists=$(mktemp -d "$PWD/target/hf910-disk/lists.XXXXXX")

# Build every revision's binaries first.
for rev in $REVS; do
  label=${rev%%=*} dir=${rev#*=}
  (cd "$dir" && CARGO_TARGET_DIR="$dir/target" \
    cargo test -p handfest-ledger $FEATURES --locked --no-run --message-format=json) \
    >"$lists/$label.json" || exit 1
  sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' "$lists/$label.json" >"$lists/$label"
  [ -s "$lists/$label" ] || exit 1
  lib=$(grep -A1 'name = "libsqlite3-sys"' "$dir/Cargo.lock" | sed -n 's/^version = //p')
  echo "$label $(git -C "$dir" rev-parse HEAD) libsqlite3-sys=$lib features=$FEATURES rounds=$ROUNDS"
done

# Revisions alternate inside each round.
for round in $(seq 1 "$ROUNDS"); do
  for rev in $REVS; do
    label=${rev%%=*} dir=${rev#*=}
    while read -r bin; do
      for root in $ROOTS; do
        tmp=$(mktemp -d "$root/hf910.XXXXXX")
        status=0
        (cd "$dir/crates/handfest-ledger" &&
          TMPDIR="$tmp" taskset -c "${CPUS:-0-5}" "$bin" --test-threads=24) \
          </dev/null >"$tmp.log" 2>&1 || status=$?
        echo "$round $label $root $(basename "$bin") $status $tmp.log"
        rm -rf "$tmp"
      done
    done <"$lists/$label"
  done
done
```

```sh
ROUNDS=20 FEATURES= sh target/hf910-campaign.sh | tee target/hf910-sc002-default.txt
ROUNDS=20 FEATURES=--all-features sh target/hf910-campaign.sh | tee target/hf910-sc002-all.txt
```

The implementation run uses `ROUNDS=1` for both, to show that the script works.

### Competing load

Used by SC-012, SC-003 and the FR-004 measurement. Save this block as `target/hf910-load.sh`. Each block below that adds load sources it, starts the load and stops it again, so that no load runs into the next block. Job control differs between shells (`jobs -p` in a command substitution is empty under dash), so the script keeps the process IDs itself.

```sh
CPUS=${CPUS:-0-5}
LOAD_FILE=$PWD/target/hf910-disk/load
LOAD_PIDS=

start_load() { # $1: number of busy loops; two synced writers are added
  mkdir -p target/hf910-disk
  for i in $(seq 1 "$1"); do
    taskset -c "$CPUS" sh -c 'while :; do :; done' &
    LOAD_PIDS="$LOAD_PIDS $!"
  done
  for i in 1 2; do
    sh -c 'while :; do dd if=/dev/zero of="$1" bs=4k count=256 oflag=dsync 2>/dev/null; done' \
      load "$LOAD_FILE.$i" &
    LOAD_PIDS="$LOAD_PIDS $!"
  done
  echo "load started:$LOAD_PIDS"
}

stop_load() {
  [ -n "$LOAD_PIDS" ] || { echo "no load to stop"; return 1; }
  for p in $LOAD_PIDS; do kill -0 "$p" 2>/dev/null || echo "LOAD DIED EARLY pid=$p"; done
  kill $LOAD_PIDS
  wait $LOAD_PIDS 2>/dev/null
  # A dd that was in flight outlives its loop for a moment.
  while pgrep -f "of=$LOAD_FILE[.][12]" >/dev/null; do sleep 1; done
  for p in $LOAD_PIDS; do
    if kill -0 "$p" 2>/dev/null; then echo "LOAD STILL RUNNING pid=$p"; return 1; fi
  done
  LOAD_PIDS=
  echo "load stopped"
}
```

An interrupted block leaves its load behind: kill the process IDs that `start_load` printed before running anything else.

### Ceiling rerun under load (SC-012)

Declared in the [plan](plan.md#ceiling-rerun-under-load). The busy loops here are 24, not six. Every log is kept.

```sh
. target/hf910-load.sh
mkdir -p target/hf910-disk/ceiling
start_load 24
for FEATURES in "" --all-features; do
  for i in $(seq 1 50); do
    tmp=$(mktemp -d "$PWD/target/hf910-disk/one.XXXXXX")
    log="target/hf910-disk/ceiling/${FEATURES:-default}.$i.log"
    status=0
    TMPDIR="$tmp" taskset -c "$CPUS" cargo test -p handfest-ledger $FEATURES --locked \
      --test read_beside_writer_tests -- --test-threads=24 --nocapture >"$log" 2>&1 || status=$?
    echo "$i $FEATURES status=$status $log load=$(cut -d' ' -f1-3 /proc/loadavg)"
    rm -rf "$tmp"
  done
done
stop_load
grep -h -E '^(blocking writer with journal|killed writer, zeroed magic|same, beside a second reader)' \
  target/hf910-disk/ceiling/*.log
```

### Preserved concurrency tests (SC-003)

With the competing load of six busy loops. The implementation run uses `RUNS=1`.

```sh
. target/hf910-load.sh
start_load 6
RUNS=${RUNS:-100}
for FEATURES in "" --all-features; do
for name in \
  concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors \
  audit_snapshot_stays_consistent_under_concurrent_writes \
  concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit \
  audit_snapshot_isolates_concurrent_writer_between_verify_and_track_record; do
  fails=0
  for i in $(seq 1 "$RUNS"); do
    tmp=$(mktemp -d "$PWD/target/hf910-disk/one.XXXXXX")
    TMPDIR="$tmp" taskset -c "${CPUS:-0-5}" cargo test -p handfest-ledger $FEATURES --locked "$name" \
      >"$tmp.log" 2>&1 || { fails=$((fails + 1)); echo "FAIL $name $tmp.log"; }
    grep -q "^test .*$name \.\.\. " "$tmp.log" || echo "NOT RUN $name $tmp.log"
    rm -rf "$tmp"
  done
  echo "$name $FEATURES failures=$fails/$RUNS"
done
done
stop_load
```

### Wait measurement (FR-004)

The patches, what they time and which lines count are described in the [plan](plan.md#wait-measurement). Each line is tab-separated: revision, process ID, ledger file name, statement or figure, `ok` or `ERR`, value, and for a candidate writable statement the busy handler's time. The value is a time in microseconds, except for `lookup_count`, which is the number of lookups of one call; `lookup_longest` is that call's longest lookup. The block names the patches of the implementation run. After a merge that moved a timed statement, use the operator's adjusted patches and their base revision instead. Apply each patch to its own disposable worktree and run the campaign on disk only, under the competing load of six busy loops. The measurement starts only if both patches apply:

```sh
git worktree add --detach target/hf910-wait-base 4e64623
git worktree add --detach target/hf910-wait-cand HEAD
git -C target/hf910-wait-base apply "$PWD/.brokkr/state/hf910/fr004-base.patch" &&
  git -C target/hf910-wait-cand apply "$PWD/.brokkr/state/hf910/fr004-candidate.patch" ||
  { echo "a patch does not apply: nothing was measured" >&2; exit 1; }
. target/hf910-load.sh
start_load 6
for FEATURES in "" --all-features; do
  HF910_WAITLOG="$PWD/target/hf910-waits$FEATURES.log" FEATURES=$FEATURES ROOTS="$PWD/target/hf910-disk" \
    REVS="base=$PWD/target/hf910-wait-base cand=$PWD/target/hf910-wait-cand" sh target/hf910-campaign.sh
done
stop_load

# Count only the measured ledgers: longest successful time, handler time and failures per figure.
for log in target/hf910-waits*.log; do
  echo "== $log"
  awk -F'\t' '$3 ~ /^measured-/ { k = $1 " " $3 " " $4; seen[k] = 1
      if ($5 != "ok") fail[k]++; else { if ($6 + 0 > t[k]) t[k] = $6 + 0; if ($7 + 0 > h[k]) h[k] = $7 + 0 } }
    END { for (k in seen) print k, "max_us=" t[k] + 0, "handler_us=" h[k] + 0, "failed=" fail[k] + 0 }' "$log" | sort
done
```

The summary must name the ledger of every measured test for its revision. A missing one means a patch missed a test or a statement, and the measurement does not count.

## Expected results

| Control | Base `4e64623` | Candidate |
| --- | --- | --- |
| Exclusive lock, no journal | `Storage` after at least 5 s | `Storage`, `ledger busy:`, 5 s to 6 s |
| Live writer's nonempty journal, new open | `Integrity` after about 500 ms | committed snapshot |
| Live writer's nonempty journal, open reader | committed snapshot | committed snapshot |
| Killed writer, synced magic, new open | `Integrity` | `Integrity` |
| Killed writer, synced magic, open reader | `Storage` | `Integrity` |
| Killed writer, zeroed magic, new open, absence provable | `Integrity` | `Integrity` |
| Killed writer, zeroed magic, open reader, absence provable | snapshot | `Integrity` |
| Killed writer, zeroed magic, new open, absence not provable | `Integrity` | `Storage`, `writer not established:`, 5 s to 6 s |
| Killed writer, zeroed magic, open reader, environment rules out a proof | snapshot | snapshot, at once |
| Killed writer, zeroed magic, open reader, table never lists the own lock | snapshot | snapshot, no earlier than 500 ms |
| Killed writer, zeroed magic, misses and proofs interleaved | snapshot on a reader | `Integrity` at both callers |
| Killed writer, zeroed magic, one proof then only misses | snapshot on a reader | `Storage`, `writer not established:`, at the bound |
| Live writer, table that sometimes omits it | snapshot on a reader | snapshot, no recovery report |
| Proof of absence first seen with less than 500 ms left, new open | not applicable | `Storage`, `writer not established:`, 5 s to 6 s |
| Young or changed abandoned-looking journal at the bound, read granted | not applicable | `Storage`, `writer not established:` |
| The same, read refused | not applicable | `Storage`, `ledger busy:` |
| New open whose first lookup removes the journal | not applicable | returns under 1 ms after that lookup, in the fastest of 50 rounds |
| Journal open or writable open of one ledger held back | not applicable | another ledger is opened and verified while it is held |
| Release `fstat` or drain close of one inode held back | not applicable | another ledger opens; a first registration of that inode waits, and its SQLite lock is seen by another process afterwards |
| `fstat` of a new raw descriptor of a counted ledger fails | `Integrity`; the descriptor is closed, which can drop the ledger's lock | `Integrity`, same text; the descriptor stays open and the counted ledger's SQLite lock is still seen by another process |
| New open at 63 retained descriptors while an open reader's journal probe is held | not applicable | succeeds while the probe is held |
| No descriptor left at the journal or header open, new open | `Integrity` | `Storage` |
| No descriptor left, live uncommitted writer, new open and open reader | `Integrity`; snapshot | `Storage` at both |
| No descriptor left, reader holds the journal's descriptor, no live writer, zeroed-magic journal or 28 zero bytes | `Storage` | `Storage`, `no file descriptor is free`, at once |
| Journal gone after part of the bound, then another connection's exclusive lock, one new open | not applicable (the test drives the gate) | `Storage`, `ledger busy:`, 5 s to 6 s from entry |
| Ledger directory replaced by a file after the open, open reader | snapshot of the held file | `Integrity`, `cannot inspect rollback journal` |
| Lock table is a directory, zeroed-magic journal, new open and open reader | `Integrity`; snapshot (no lookup) | `Storage`, `cannot read lock evidence`, at once at both |
| Ledger replaced at the path, zeroed-magic journal there, open reader, absence provable | snapshot | `Integrity`, no earlier than 500 ms |
| The same, no lock table | snapshot | the held file's snapshot |
| Ledger replaced at the path, no journal there, open reader | snapshot | the same snapshot |
| Symlinked, non-file, unreadable or database-header journal, open reader, live writer | snapshot | `Integrity` |
| Same journals, open reader, no writer | `Storage`, or snapshot for a dangling symlink | `Integrity` |

Absence is provable when `/proc/2/comm` reads `kthreadd` and `/proc/locks` lists the test's own read lock under the device and inode that `stat` gives for the ledger. A btrfs subvolume or an overlay mount can fail the second condition in the initial namespace. If the second condition holds but `/proc` is mounted with `hidepid` and `/proc/2/comm` cannot be read, the test cannot decide. It accepts either candidate outcome when both callers agree, and prints which one it saw. Record that line.

The gate tests also run the zeroed-magic cases with supplied, withheld and interleaved evidence, so each outcome is asserted in any namespace. The base column of the rows about supplied tables is the base behaviour of an open reader, which runs no journal check.

- On the campaign host, candidate gates and campaigns report zero failures and no `NOT RUN` line. Any failure is recorded with its full log and reported, including one that looks unrelated. Base failures there are reported and do not count against SC-002.
- On the development host, a lock wait over the bound in a preserved test, or in the back-to-back test on disk, is reported with its log and meets no criterion ([plan](plan.md#where-each-check-runs)). A call that returns the right error a second or more after the bound is not one of these: it is a defect.
- Every block that starts a load prints `load stopped` before the next block begins. After `LOAD STILL RUNNING`, or an interrupted block, nothing else is measured until the processes are gone. A block that prints `LOAD DIED EARLY` did not run under its declared load and does not count.
- The `lock_registry` sites each hold the mutex for memory only, and no thread takes a second slot. Reading them is a check beside the held-call tests, not in place of them.
- The lookup-count test prints its count and elapsed time; the count is at most the elapsed milliseconds plus one.
- The recorded base stage A holds the required disk failures.
- Memory results are listed but support no reliability claim.
- Record host, filesystem types, PID namespace, revision, Rust version, each revision's `libsqlite3-sys` version, the `crates/handfest-ledger` tree hash, the size of `/proc/locks`, feature set, load, round count and every result. Logs and scratch data stay out of the commit.
