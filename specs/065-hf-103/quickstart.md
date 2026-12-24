# Quickstart: HF-103

## Setup

Linux, the pinned Rust toolchain, `strace` for the sync-delay schedules, and a disk-backed checkout. Logs go to `.brokkr/state/hf103/logs`. Disposable copies go outside the checkout, each with its own `CARGO_TARGET_DIR`, and are deleted when finished. Never create `.brokkr/state/scratch`.

```bash
set -euo pipefail
logs="$PWD/.brokkr/state/hf103/logs"
mkdir -p "$logs" .brokkr/state/hf103/disk-tmp

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked --no-run
cargo test --workspace --all-features --locked --no-run

# Declared load L1, on the CPUs of this run only. Use 32 busy loops and no writer for L2.
cpus=$(taskset -cp $$ | awk -F': ' '{print $2}')
load=()
stop_load() {
  if [ ${#load[@]} -gt 0 ]; then kill "${load[@]}" 2>/dev/null || true; fi
  wait 2>/dev/null || true
  rm -f .brokkr/state/hf103/load.bin
}
trap stop_load EXIT
for _ in $(seq 8); do
  timeout 7000 taskset -c "$cpus" sh -c 'while :; do :; done' & load+=($!)
done
timeout 7000 taskset -c "$cpus" sh -c \
  'while :; do timeout 60 dd if=/dev/zero of=.brokkr/state/hf103/load.bin bs=1M count=32 conv=fsync status=none; done' &
load+=($!)

# Repetitions of one repaired test. Every failing log is kept.
repeat() { # name, runs, cargo test arguments...
  local name=$1 runs=$2 failed=0 i
  shift 2
  for i in $(seq "$runs"); do
    if timeout 600 taskset -c "$cpus" cargo test --locked "$@" >"$logs/$name.$i.log" 2>&1
    then rm "$logs/$name.$i.log"; else failed=$((failed + 1)); fi
  done
  echo "$name: $runs runs, $failed failed" | tee -a "$logs/totals.txt"
}
repeat audit-disk 50 -p handfest-ledger --test ledger_tests audit_snapshot_stays_consistent
TMPDIR=/dev/shm repeat audit-memory 50 -p handfest-ledger --test ledger_tests audit_snapshot_stays_consistent
repeat mapping 50 -p handfest-mcp --test denial_receipt_tests mapping_denials_chain

# Sync-delay schedule, on a test program built beforehand (path printed by `--no-run`):
#   strace -f -o /dev/null -e trace=fdatasync,fsync \
#     -e inject=fdatasync,fsync:delay_exit=200000 <ledger_tests-program> audit_snapshot_stays_consistent

# Workspace, three times each, beside the load.
for n in 1 2 3; do
  timeout 3000 taskset -c "$cpus" cargo test --workspace --locked --no-fail-fast >"$logs/workspace.$n.log" 2>&1 ||
    echo "workspace.$n failed" | tee -a "$logs/totals.txt"
  timeout 3000 taskset -c "$cpus" cargo test --workspace --all-features --locked --no-fail-fast >"$logs/workspace-all.$n.log" 2>&1 ||
    echo "workspace-all.$n failed" | tee -a "$logs/totals.txt"
done

# FR-021, SC-009.
grep -n "wait for the lock" docs/security-model.md
git diff --name-only main -- '*.rs' | xargs wc -l
```

Run long parts in the background with their output in a file under `.brokkr/state/hf103`, and give each command its own time limit. A session ends after 7,200 seconds: commit each finished package.

## Expected results

- Format and Clippy pass.
- Every `repeat` line reports zero failures; `totals.txt` records each.
- Under its schedule each old fixture fails with the assertion named in the record, and the new one passes.
- With a guard removed the new fixture fails, and passes once restored.
- All six workspace runs pass, with no new ignored test.
- The FR-021 sentence is found; no edited test file reaches 2,000 lines and no production file 800.
