# Quickstart: HF-103

## Setup

Linux, the pinned Rust toolchain, `strace` for the sync-delay schedules, and a disk-backed checkout. Logs go to `.brokkr/state/hf103/logs`. Disposable copies go outside the checkout, each with its own `CARGO_TARGET_DIR`, and are deleted when finished. Never create `.brokkr/state/scratch`. Start long commands in the background with their output in a file under `.brokkr/state/hf103`, and give each command its own time limit.

```bash
set -euo pipefail
logs="$PWD/.brokkr/state/hf103/logs"
disk="$PWD/.brokkr/state/hf103/disk-tmp"
mkdir -p "$logs" "$disk"

timeout 1800 cargo fmt --all -- --check
timeout 1800 cargo clippy --workspace --all-targets --locked -- -D warnings
timeout 1800 cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
timeout 1800 cargo test --workspace --locked --no-run
timeout 1800 cargo test --workspace --all-features --locked --no-run

# Declared load, on the CPUs of this run only. L1: 8 busy loops and 1 sync writer.
# L2: 32 and 0. The second I-25 load: 32 and 2.
cpus=$(taskset -cp $$ | awk -F': ' '{print $2}')
load=()
stop_load() {
  if [ ${#load[@]} -gt 0 ]; then kill "${load[@]}" 2>/dev/null || true; fi
  load=()
  wait 2>/dev/null || true
  rm -f .brokkr/state/hf103/load.*.bin
}
trap stop_load EXIT
start_load() { # busy loops, sync writers, lifetime in seconds
  local i
  stop_load
  for ((i = 0; i < $1; i++)); do
    timeout "$3" taskset -c "$cpus" sh -c 'while :; do :; done' & load+=($!)
  done
  for ((i = 0; i < $2; i++)); do
    timeout "$3" taskset -c "$cpus" sh -c \
      'while :; do timeout 60 dd if=/dev/zero of="$0" bs=1M count=32 conv=fsync status=none || exit 1; done' \
      ".brokkr/state/hf103/load.$i.bin" & load+=($!)
  done
}
load_alive() { [ "$(jobs -rp | wc -l)" -eq ${#load[@]} ]; }

# A series of runs of a whole test program beside its own load. Every log is kept, compressed.
# A run without its load is void, and a series with a void run is measured again as a whole.
series() { # name, busy, writers, runs, limit per run in seconds, cargo test arguments...
  local name=$1 busy=$2 writers=$3 runs=$4 limit=$5 failed=0 void=0 i log
  shift 5
  start_load "$busy" "$writers" $((runs * limit + 600))
  for i in $(seq "$runs"); do
    log="$logs/$name.$(date +%s).$i.log"
    if load_alive; then
      timeout "$limit" taskset -c "$cpus" cargo test --locked "$@" >"$log" 2>&1 || failed=$((failed + 1))
      load_alive || { void=$((void + 1)); echo "void: the load stopped during the run" >>"$log"; }
    else
      void=$((void + 1)); echo "void: the load was not running" >"$log"
    fi
    gzip -f "$log"
  done
  stop_load
  echo "$name: load $busy+$writers, $runs runs, $failed failed, $void void" | tee -a "$logs/totals.txt"
}
TMPDIR="$disk" series ledger-disk 8 1 50 900 -p handfest-ledger --test ledger_tests
TMPDIR=/dev/shm series ledger-memory 8 1 50 900 -p handfest-ledger --test ledger_tests
TMPDIR="$disk" series ledger-lib-disk 8 1 50 900 -p handfest-ledger --lib
series mcp-denial 8 1 50 900 -p handfest-mcp --test denial_receipt_tests
series approver-lib 8 1 50 900 -p handfest-approver --lib
series approver-bin 8 1 50 900 -p handfest-approver --bin handfest-approver
series approver-managed 8 1 50 900 -p handfest-approver --test tmux_managed_binary_tests
series http-hf903 32 0 50 900 -p handfest-http --test hf903_http_tests
series run-broker 8 1 50 900 -p handfest-pep --test run_broker_tests
series mcp-round12 8 1 50 900 -p handfest-mcp --test round12_tests
series mcp-lib 8 1 50 900 -p handfest-mcp --lib

# Sync-delay schedule, on a test program built beforehand (path printed by `--no-run`):
#   timeout 600 strace -f -T -o "$logs/sync.txt" -e trace=fdatasync,fsync \
#     -e inject=fdatasync,fsync:delay_exit=200000 <ledger_tests-program> audit_snapshot_stays_consistent
# Sync times without injection, for the evidence gate: the same command without `-e inject`.

# S-19: the same ledger program on the last revision before HF-910, in a disposable copy
# with its own target directory, then under the sync-delay command above with 300000.
#   old=$(mktemp -d); git archive 89f3662 | tar -x -C "$old"
#   (cd "$old" && CARGO_TARGET_DIR="$old/target" timeout 1800 cargo test --locked --offline \
#      -p handfest-ledger --test hardening_and_denial_tests --no-run)

# Workspace, three times each, beside L1.
series workspace 8 1 3 3000 --workspace --no-fail-fast
series workspace-all 8 1 3 3000 --workspace --all-features --no-fail-fast

# FR-021, documents and SC-009.
grep -n "writer lock" docs/security-model.md
for check in scripts/check-hf2*-documents.py; do timeout 120 python3 -I "$check"; done
git diff --name-only 53731fd -- '*.rs' | xargs wc -l
```

The `series` lines above the workspace runs are examples. The delivery runs one series for each program that holds a repaired item, an I-27 target or a recheck target of the plan; ledger programs run on disk and in memory, and HTTP programs beside L2. A series can outlast one command and one coding attempt: put the functions in a script under `.brokkr/state/hf103` and start one series at a time in the background.

## Expected results

- Format, Clippy and the document checks pass.
- Every `series` line reports zero failures and zero void runs; `totals.txt` records each, and every log remains.
- Under its schedule each old fixture fails with the assertion named in the record, and the new one passes.
- With a guard removed the new fixture fails, and it passes once restored.
- All six workspace runs pass, with no new ignored test.
- The FR-021 sentence is found. No edited test file reaches 2,000 lines and no production file 800.
- A test that fails for a product reason is recorded as failed and left unchanged.
