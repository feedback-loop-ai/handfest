# HF-910 quickstart

## Setup

Run from a clean checkout on Linux with the repository on ext4 and `/dev/shm` on tmpfs. All data is disposable. Base checks use a separate worktree of `4e64623`.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked

# Public-API controls. Also copy the file into the base worktree and run it there.
cargo test -p handfest-ledger --locked --test read_beside_writer_tests -- --nocapture

mkdir -p target/hf910-disk

# Stage A campaign. Run for base and candidate, alternating by round.
# FEATURES is empty or --all-features.
bins=$(cargo test -p handfest-ledger $FEATURES --locked --no-run --message-format=json \
  | sed -n 's/.*"executable":"\([^"]*\)".*/\1/p')
for round in $(seq 1 20); do
  for bin in $bins; do
    for root in "$PWD/target/hf910-disk" /dev/shm; do
      tmp=$(mktemp -d "$root/hf910.XXXXXX")
      status=0
      TMPDIR="$tmp" taskset -c 0-5 "$bin" --test-threads=24 >"$tmp.log" 2>&1 || status=$?
      echo "$round $root $(basename "$bin") $status $tmp.log"
      rm -rf "$tmp"
    done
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
| Killed writer, zeroed magic, new open | `Integrity` | `Integrity` |
| Killed writer, zeroed magic, open reader | snapshot | `Integrity` |
| Killed writer, synced magic, open reader | `Storage` | `Integrity` |

- Candidate gates and campaigns report zero failures and no `NOT RUN` line. Any failure is recorded with its full log and reported, including one that looks unrelated.
- Base stage A or B records at least one disk failure.
- Memory results are listed but support no reliability claim.
- Record host, filesystem types, revision, feature set, load, round count and every result in the run notes. Logs and scratch data stay out of the commit.
