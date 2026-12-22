# HF-910 quickstart

## Setup

Run from a clean checkout on Linux with the repository on ext4 and `/dev/shm` on tmpfs. All data is disposable. Record `readlink /proc/self/ns/pid` and `cat /proc/2/comm` with every run: `pid:[4026531836]` and `kthreadd` mean the initial PID namespace. Base checks use a separate worktree of `4e64623`. Run the copied controls in a second base worktree, so the campaign's base stays unchanged.

```sh
readlink /proc/self/ns/pid
cat /proc/2/comm || true
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked

# Public-API controls. Also copy the file into the base worktree and run it there.
cargo test -p handfest-ledger --locked --test read_beside_writer_tests -- --nocapture

mkdir -p target/hf910-disk

# Full-binary campaign: stage A, stage B and SC-002.
#   REVS     label=checkout pairs. Stage A and B: "base=$BASE". SC-002: "base=$BASE cand=$PWD".
#   ROUNDS   20 for stage A and SC-002, 40 for stage B (start the competing load below first).
#   FEATURES empty or --all-features.
# BASE is a worktree of 4e64623 that stays unmodified (no copied control file).
BASE=$PWD/target/hf910-base
[ -d "$BASE" ] || git worktree add --detach "$BASE" 4e64623
REVS=${REVS:-"base=$BASE"}
ROUNDS=${ROUNDS:-20}
FEATURES=${FEATURES-}
lists=$(mktemp -d "$PWD/target/hf910-disk/lists.XXXXXX")

# Build every revision's binaries first.
for rev in $REVS; do
  label=${rev%%=*} dir=${rev#*=}
  (cd "$dir" && CARGO_TARGET_DIR="$dir/target" \
    cargo test -p handfest-ledger $FEATURES --locked --no-run --message-format=json) \
    >"$lists/$label.json" || exit 1
  sed -n 's/.*"executable":"\([^"]*\)".*/\1/p' "$lists/$label.json" >"$lists/$label"
  [ -s "$lists/$label" ] || exit 1
  echo "$label $(git -C "$dir" rev-parse HEAD) features=$FEATURES rounds=$ROUNDS"
done

# Revisions alternate inside each round.
for round in $(seq 1 "$ROUNDS"); do
  for rev in $REVS; do
    label=${rev%%=*} dir=${rev#*=}
    while read -r bin; do
      for root in "$PWD/target/hf910-disk" /dev/shm; do
        tmp=$(mktemp -d "$root/hf910.XXXXXX")
        status=0
        (cd "$dir/crates/handfest-ledger" &&
          TMPDIR="$tmp" taskset -c 0-5 "$bin" --test-threads=24) \
          </dev/null >"$tmp.log" 2>&1 || status=$?
        echo "$round $label $root $(basename "$bin") $status $tmp.log"
        rm -rf "$tmp"
      done
    done <"$lists/$label"
  done
done

# Competing load for stage B and SC-003. Stop it afterwards with: kill $(jobs -p)
for i in 1 2 3 4 5 6; do taskset -c 0-5 sh -c 'while :; do :; done' & done
for i in 1 2; do
  sh -c "while :; do dd if=/dev/zero of=target/hf910-disk/load.$i bs=4k count=256 oflag=dsync 2>/dev/null; done" &
done

# SC-003: 100 consecutive disk runs of each preserved test.
for name in \
  concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors \
  audit_snapshot_stays_consistent_under_concurrent_writes \
  concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit \
  audit_snapshot_isolates_concurrent_writer_between_verify_and_track_record; do
  fails=0
  for i in $(seq 1 100); do
    tmp=$(mktemp -d "$PWD/target/hf910-disk/one.XXXXXX")
    TMPDIR="$tmp" taskset -c 0-5 cargo test -p handfest-ledger $FEATURES --locked "$name" \
      >"$tmp.log" 2>&1 || { fails=$((fails + 1)); echo "FAIL $name $tmp.log"; }
    grep -q "^test .*$name \.\.\. " "$tmp.log" || echo "NOT RUN $name $tmp.log"
    rm -rf "$tmp"
  done
  echo "$name $FEATURES failures=$fails/100"
done
```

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
| Killed writer, zeroed magic, open reader, absence not provable | snapshot | snapshot |
| Symlinked, non-file, unreadable or database-header journal, open reader, live writer | snapshot | `Integrity` |
| Same journals, open reader, no writer | `Storage`, or snapshot for a dangling symlink | `Integrity` |

Absence is provable when `/proc/2/comm` reads `kthreadd` and `/proc/locks` lists the test's own read lock under the device and inode that `stat` gives for the ledger. A btrfs subvolume or an overlay mount can fail the second condition in the initial namespace. If the second condition holds but `/proc` is mounted with `hidepid` and `/proc/2/comm` cannot be read, the test cannot decide. It accepts either candidate outcome when both callers agree, and prints which one it saw. Record that line.

The gate tests also run both zeroed-magic cases with supplied and withheld evidence, so both outcomes are asserted in any namespace.

- Candidate gates and campaigns report zero failures and no `NOT RUN` line. Any failure is recorded with its full log and reported, including one that looks unrelated.
- Base stage A or B records at least one disk failure.
- Memory results are listed but support no reliability claim.
- Record host, filesystem types, PID namespace, revision, feature set, load, round count and every result in the run notes. Logs and scratch data stay out of the commit.
