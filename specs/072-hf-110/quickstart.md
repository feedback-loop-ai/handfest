# HF-110 verification quickstart

## Setup

This is the proof procedure for the implementation. None of the new tests or scripts exists yet and no command below has been run for this change. Use the toolchain pinned by `rust-toolchain.toml`, a clean disposable checkout, the locked dependencies and local test data. No live witness, signature device, service or publication is used.

Freeze the old fixtures before editing product code. Copy `calls.sqlite`, `sum.sqlite` and `both.sqlite` from the [C5 folder](../../.brokkr/state/tasks/handfest-roadmap/HF-110-C5/README.md), after its `SHA256SUMS` check, into `crates/handfest-ledger/tests/fixtures/hf110/`. Produce `v1_empty`, `v1_calls`, `v1_sum`, `v1_revoked` (revocations only, no receipt) and the two checkpoint logs with a disposable program built at `873183a6e`, using fixed requests, a test mock witness and fictional amounts. `v1_sum` records, in order, a permit, a revocation, a second permit and a denial, with sum totals and a real test-key signature. `v1_revoked` holds two revocations. Each checkpoint log covers every permit and revocation of its ledger, so that removing its last lines in a copy gives the uncovered cases. Commit the generator source and new digests. Commit no private key. Tests work only on copies; the write-ahead-log cases switch a copy's mode inside the test.

The C5 folder is ignored local state, so another checkout needs a copy. The prior-program check builds `873183a6e` and `04f08b8`, each with its own lock file and toolchain file. Fetch their locked dependencies beforehand. If either cannot be built, report SC-009 as unverified.

Record the pre-change inventory of test names and results so that changed expectations can be reviewed against it.

```bash
set -euo pipefail
(cd crates/handfest-ledger/tests/fixtures/hf110 && sha256sum --check SHA256SUMS)

cargo test --locked -p handfest-core --test receipt_v2_gate_tests
cargo test --locked -p handfest-ledger --test reconciliation_tests
cargo test --locked -p handfest-ledger --test transition_boundary_tests
cargo test --locked -p handfest-ledger --test revocation_evidence_tests
cargo test --locked -p handfest-ledger --test coverage_witness_tests
# A filter that matches nothing exits 0, so require a nonzero count (grep -c fails on 0).
for module in write::tests:: transition::tests::; do
    cargo test --locked -p handfest-ledger --lib "$module" -- --list | grep -c ': test$'
done
cargo test --locked -p handfest-ledger --lib -- write::tests:: transition::tests::
cargo test --locked -p handfest-cli --test transition_cli_tests
cargo test --locked -p handfest-cli --test witness_cli_tests
cargo test --locked -p handfest-cli --test revocation_cli_tests
for crate in handfest-exec handfest-http handfest-mcp; do
    cargo test --locked -p "$crate" --test transition_required_tests
done

disk_tmp=$(mktemp -d "$PWD/target/hf110-disk.XXXXXX")
mem_tmp=$(mktemp -d /dev/shm/hf110.XXXXXX)
cargo test --locked -p handfest-ledger --test reconciliation_tests \
    four_writer_races -- --exact --list | grep -c ': test$'
cargo test --locked -p handfest-ledger --test transition_boundary_tests \
    transition_writer_races -- --exact --list | grep -c ': test$'
for dir in "$disk_tmp" "$mem_tmp"; do
    stat -f -c %T "$dir"
    TMPDIR="$dir" cargo test --locked -p handfest-ledger --test reconciliation_tests \
        four_writer_races -- --exact --nocapture
    TMPDIR="$dir" cargo test --locked -p handfest-ledger --test transition_boundary_tests \
        transition_writer_races -- --exact --nocapture
done

python3 -I scripts/check-hf110-prior-program.py \
    --prior 873183a6ef778cfbb07e911806e718e6e95fcade \
    --wal-prior 04f08b8815fd377af64281e6550fe104ab2a7696

cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
bash plugins/tests/test-hooks.sh
```

The prior-program script makes its own temporary worktrees, target directories, keys and ledgers, and runs each case on a transitioned and on a new ledger. For `873183a6e` it runs the old `handfest` commands and an old `handfest-mcp` started before the transition, and compares file digests around every attempt. For `04f08b8` it runs the old `check` and `audit` and compares all rows and schema objects. On the same files it then runs the `873183a6e` `check --require-existing-ledger`, `check` and `audit`, in that order, requires each to be refused, compares rows and schema objects again and records the journal-mode header bytes after each. Last, it has a current writer record the next decision and audits the totals.

### Named checkpoint cases

The `write::tests` module (`write_tests.rs`) kills a child process or injects a fault at each point, with a mock witness, for a new and an existing log, a permit and a revocation:

| Test | Kill or fault | Expected |
| --- | --- | --- |
| `abort_after_staging_leaves_log_unchanged` | After the staged sync, before `COMMIT` | Log bytes and ledger unchanged. The next write removes the staged file |
| `abort_after_commit_is_published_by_next_write` | After `COMMIT`, before the append | Audit reports an uncovered tail, then passes after the next witnessed write |
| `abort_during_append_is_completed` | Part of the line appended | Recovery appends the remainder only |
| `abort_before_staged_removal_publishes_once` | After the append | One record, no duplicate |
| `failed_publication_returns_checkpoint_unpublished` | Append error | Typed error, charge kept, later write publishes |
| `retry_after_unpublished_revocation` | Append error, then each retry on a fresh copy | An identical envelope adds no entry. A later effective time adds a second entry. The same ID with other signature bytes is refused. All three publish the staged record |
| `reader_never_observes_commit_without_record` | Reader during publication | Blocks, then sees both |
| `log_ahead_of_ledger_is_refused_and_not_truncated` | Older ledger, with and without a staged file | Rollback refusal, log bytes unchanged |
| `torn_log_without_matching_staged_record_is_refused` | Partial line, absent or other staged file | Present integrity error, both files unchanged |

`revocation_cli_tests` covers the staged path: `revoke_out_refuses_staged_checkpoint` aims `--out` at it directly, through a symlink and through a hard link, with and without a symlinked ledger path. Each is refused with the staged bytes unchanged, and an absent staged file is not created.

`transition_cli_tests` covers the signer: `revoke_refuses_before_loading_signer` runs `revoke --ledger --out` with a `--key` path that does not exist on copied v1 and pre-revocation ledgers. The report is the ledger refusal, not a key error, no `--out` file appears and the ledger is unchanged. The control on a v2 ledger reports the key error, and a missing ledger is not created.

`transition_boundary_tests` covers the transition side of the tail rule: `transition_without_log_claims_no_coverage`, `transition_accepts_trailing_denials`, `transition_refuses_uncovered_permit`, `transition_refuses_uncovered_revocation`, `transition_refuses_empty_log` and `transition_refuses_log_ahead_of_ledger`.

`coverage_witness_tests` covers the audit side: `audit_without_log`, `audit_reports_position_before_trailing_denials`, `audit_refuses_uncovered_permit_with_position`, `audit_refuses_uncovered_revocation_with_position`, `audit_refuses_empty_log`, `audit_refuses_log_ahead_without_coverage` and `audit_withholds_coverage_on_pin_mismatch`. The existing CLI test `audit_verify_witness_detects_sidecar_tail_truncation_after_two_ots_permits` keeps its assertions and also checks `through_seq` 1.

### Coverage

Follow the instrumented LLVM procedure in the [HF-109 quickstart](../071-hf-109/quickstart.md#affected-production-coverage) with branch coverage, applied to every changed production file. Report line and branch counts separately. Report MCP failures caused by client session shutdown timing apart from ledger outcomes. Name each uncovered line with its reason, including Windows-only quoting that a Linux run cannot reach.

### Mutation and review controls

Apply each mutation to a disposable copy, run the named test, confirm that it ran, expect failure and restore the source.

| Mutation | Must fail |
| --- | --- |
| Remove one reached revocation observation while keeping the verdict | `revocation_evidence_tests` digest assertion |
| Take counter deltas from request facts and drop one charge | `reconciliation_tests` totals |
| Skip the boundary hash comparison, then the entry hash comparison | tamper cases |
| Omit a tombstone view, or keep the old revocation table name | the raw old-statement cases |
| Accept a checkpoint without the ledger tip after the boundary | `coverage_witness_tests` |
| Skip revocation authentication or witness verification in the transition | failing-source cases |
| Set the journal mode before classifying | write-ahead-log refusal digests |
| Omit `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` | pre-revocation and v1 cases with frames left by a killed child |
| Remove the mode restore from the transition | write-ahead-log source case |
| Evaluate the reason separately from the frame using an altered snapshot | stored reason case |
| Append to the log before `COMMIT` | `write_tests` abort between staged sync and commit |
| Release the write lock before publishing | `write_tests` concurrent reader case |
| Truncate the log during recovery, or publish a staged record that does not match the ledger | `write_tests` rollback cases |
| Skip recovery | `write_tests` abort after commit |
| Drop the staged path from the refused `--out` paths | `revoke_out_refuses_staged_checkpoint` |
| Load the signer before opening the ledger | `revoke_refuses_before_loading_signer` |
| Verify the transition's log without the strict tail | `transition_boundary_tests` uncovered cases |
| Attach coverage to a rollback or mismatch refusal | `coverage_witness_tests` |

Review the integration commit itself and record the result in `docs/research/hf-110-evidence.md`.

```sh
git rev-list --parents -n 1 238033ed6
git show --remerge-diff 238033ed6
git diff 238033ed6^1 238033ed6 -- crates/handfest-core/src/revocation.rs
git diff 238033ed6^2 238033ed6 -- crates/handfest-core/src/revocation.rs
```

## Expected results

- Fixture digests match before and after every refused write, read-only audit and transition attempt on the pre-revocation files.
- In the US1 scenario exactly one of four retries permits. The root shows 2 calls and 5 USD. The child shows 2 calls, 5 USD and 3 EUR. A separate process sees the same totals and the further request is denied without charge.
- All 48 races on each filesystem stay within budget and equal the committed charges. Any lock or hot-journal refusal is printed and counted with no retry, and leaves no partial state.
- Each injected failure leaves prior counts, tip, counters and log bytes. The next accepted record links to the prior tip.
- Each alteration returns `LedgerError::Integrity` and leaves the file digest unchanged. The unaltered control passes.
- A writer killed before commit leaves the checkpoint log byte-identical, and no case truncates a log.
- Each uncovered permit or revocation fails the audit with the covered position and refuses the transition.
- A transitioned fixture keeps every old cell and hash, verifies its old checkpoint and reports partial history with carried, committed and stored amounts. A new ledger reports complete history.
- Revocation pairs give permit at 10:04:59 and denial at 10:10 and 10:15, with the oracle's digest and frame for the winning envelope.
- Old programs from `873183a6e` are refused and every file digest is unchanged.
- The `04f08b8` program is refused with every row and schema object unchanged. The `873183a6e` program is then refused on the same files with rows and schema objects still unchanged; its plain `check` may restore rollback mode. A current writer then records the next decision.
- The write-ahead-log v1 copy transitions with the same rows and hashes.
- The command printed by a refusal completes the transition, after which the same request and revocation are recorded.
- All gates pass. A failure is reported with its output.

Not covered: programs built from `ea58445`, `60f105e`, `631936b` and the revisions between `4400ae3` and the planning revision, whose old statements are only replayed as raw SQL; real OpenTimestamps confirmation; Windows execution; and correctness of carried amounts.
