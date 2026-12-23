# HF-110 verification quickstart

## Confirm first (T002)

Before any product edit, observe every row of this table, whatever its ids run to, on the bundled SQLite 3.54.1, with a disposable probe under `.brokkr/state/hf110` built on the workspace's `rusqlite` 0.41.1, on disposable files. Record the probe, the library version it prints and its output in `docs/research/hf-110-evidence.md`. The replays in [research](research.md) ran on SQLite 3.46.1 and are not observations of the bundled build. That ledgers written by the old and new SQLite open in both directions, which the operator has seen, replaces no row. A SQLite assumption that fails returns to design.

An earlier delivery run made these observations on 23 December 2026 and [recorded them](../../docs/research/hf-110-evidence.md#t002-assumptions-on-sqlite-3541). Every row held or was observed, and S7 is worded as observed. The combination with HF-108 moved neither the SQLite version nor any row, so T002 records its result against these rows from that record and measures again only a row whose wording, SQLite version or filesystem has changed.

| Id | Assumption the design relies on | Used by |
| --- | --- | --- |
| S1 | `PRAGMA locking_mode = EXCLUSIVE`, set inside the transaction, keeps the write lock past `COMMIT`; a second connection, a read-only one included, is refused until `NORMAL` and one read, or until the connection closes. In the normal mode an open connection with no transaction holds no lock. On an in-memory database both statements run, though it goes on reporting `exclusive`, and the next transaction works | Publication under the lock, a failed lock release, `revoke` opening before its signer |
| S2 | A writer killed while it holds that lock leaves a journal that `preflight.rs` classifies as clean, and a read-only connection sees the committed row | Read-only audit after a kill |
| S3 | In the exclusive mode, which failed sync during `COMMIT` returns an error for a row that persisted. Fail each sync in turn and read from a new connection | The failed-commit rule |
| S4 | The same in the normal mode, for a row insert and for the layout change | Which [commit-error design](data-model.md#a-commit-error-where-no-checkpoint-is-anchored) is built |
| S5 | `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` is exposed, and with it open, read and close of a write-ahead-log file with frames left by a killed writer leave the main file byte-identical | Opening order |
| S6 | Reading `sqlite_master` of a write-ahead-log file with an empty log leaves its bytes unchanged, and `journal_mode = DELETE` fails while another connection holds that mode | Refusals and the transition |
| S7 | The statements of the earlier revisions fail on the views without changing a schema object; those of `04f08b8` change no row and no schema object, and in the file only database-header fields: the journal versions (18 and 19), the change counter (24 to 27), the version-valid-for number (92 to 95) and, where another SQLite version writes, the writer version (96 to 99); the next rollback-journal open restores 18 and 19 only | FR-011, SC-009 |
| S8 | An ordinary open recovers an interrupted transaction, one that holds DDL included, to the committed bytes | The definition of an unchanged file, a killed transition |
| S9 | On a rollback-journal file, one `BEGIN EXCLUSIVE` transaction creates `AUTOINCREMENT` tables, fills them by `INSERT ... SELECT` with explicit `seq`, drops the old tables and index and creates views of the old table names. After `COMMIT`, `sqlite_sequence` holds one row with the highest `seq` for each non-empty new table, none for a dropped name, and no row or a row of 0 for an empty one; `sqlite_master` holds the new tables, their automatic indexes, `sqlite_sequence` and the two views with the SQL as written; the next insert without a `seq` takes the highest plus one. A `ROLLBACK` instead, also after pages have spilled into the file under a small `cache_size`, leaves the file byte-identical | [Transition](data-model.md#transition) steps 6 to 9, audit invariant 1 |
| S10 | On a v1 file in write-ahead-log mode with frames left by a killed writer, checkpoint-on-close disabled, `BEGIN EXCLUSIVE` reads the committed rows, a second connection's `BEGIN EXCLUSIVE` is refused, and `ROLLBACK` and close leave the main file byte-identical. The same two statements on a rollback-journal file leave it byte-identical | Repair changes no ledger and serializes (FR-022, FR-024) |
| S11 | With checkpoint-on-close disabled, `journal_mode = DELETE` on a write-ahead-log file with such frames succeeds, keeps every committed row of them, leaves the header in rollback mode and leaves no `-wal` file | The transition's first step, a current writer after `04f08b8` |

A way to fail one sync is `strace -f -e inject=fsync,fdatasync:error=EIO:when=N`; where that is unavailable, a VFS shim in the probe, outside the workspace. If neither can be had, S3 and S4 are not met: report it and do not build on them.

Two calls outside SQLite are confirmed in the same step, and a failure changes only the one function that uses them: that `io::ErrorKind::InvalidFilename` is stable on Rust 1.89 and reported for a 256-byte name and an over-long path (otherwise match the raw `ENAMETOOLONG` code there), and that `rustix` 1.1.6 `fgetxattr` gives the answers the [access rule](data-model.md#ruling-out-an-access-list) reads: for `system.posix_acl_access` a value on a listed file, `ENODATA` on a plain one and `ENOTSUP` on `/proc/self/status`, and for `system.nfs4_acl` `ENOTSUP` on the test filesystem. A different answer on the test filesystem returns to design.

## Setup

This is the proof procedure for the delivery. The product change, its tests and its scripts are committed at the start, apart from the cases that [this section](#policy-refusal-and-open-limit-cases) marks as to be added. An earlier delivery ran these commands on a tree without HF-108; that record is history, and every command is run again. No command was run for this design. Use the toolchain pinned by `rust-toolchain.toml`, a clean disposable checkout, the locked dependencies and local test data. No live witness, signature device, service or publication is used.

The stopped run froze the old fixtures at `94a8248`, before any product edit. Check them with their [digest list](../../crates/handfest-ledger/tests/fixtures/hf110/SHA256SUMS) and do not write them again. They were made as follows. Copy `calls.sqlite`, `sum.sqlite` and `both.sqlite` from the [C5 folder](../../.brokkr/state/tasks/handfest-roadmap/HF-110-C5/README.md), after its `SHA256SUMS` check, into `crates/handfest-ledger/tests/fixtures/hf110/`. Produce `v1_empty`, `v1_calls`, `v1_sum`, `v1_revoked` (revocations only, no receipt) and the two checkpoint logs with a disposable program built at `a5c4eb9`, using fixed requests, a test mock witness and fictional amounts. `v1_sum` records, in order, a permit, a revocation, a second permit and a denial, with sum totals and a real test-key signature. The generator also copies that ledger after its first permit, as `v1_sum_before_revocation`; the older log is the first line of the `v1_sum` log, so it needs no file. `v1_revoked` holds two revocations. Each checkpoint log covers every permit and revocation of its ledger, so that removing its last lines in a copy gives the uncovered cases. The generator source and digests are committed, and no private key. Tests work only on copies; the write-ahead-log cases switch a copy's mode inside the test.

The C5 folder is ignored local state, so another checkout needs a copy. The prior-program check builds the planning revision `6264fec`, `a5c4eb9`, `77b81c18d` and `04f08b8`, each with its own lock file and toolchain file. The last two lock `libsqlite3-sys` 0.30.1. Fetch their locked dependencies beforehand. If one cannot be built, report SC-009 as unverified for it.

Record the pre-change inventory of test names and results so that changed expectations can be reviewed against it.

```bash
set -euo pipefail
(cd crates/handfest-ledger/tests/fixtures/hf110 && sha256sum --check SHA256SUMS)

cargo test --locked -p handfest-core --test receipt_v2_gate_tests
cargo test --locked -p handfest-ledger --test reconciliation_tests
cargo test --locked -p handfest-ledger --test transition_boundary_tests
cargo test --locked -p handfest-ledger --test revocation_evidence_tests
cargo test --locked -p handfest-ledger --test coverage_witness_tests
cargo test --locked -p handfest-ledger --test checkpoint_repair_tests
cargo test --locked -p handfest-ledger --test lost_checkpoint_tests
cargo test --locked -p handfest-ledger --test log_file_tests
cargo test --locked -p handfest-ledger --lib log_files::tests:: -- --list | grep -c ': test$'
cargo test --locked -p handfest-ledger --lib log_files::tests::
cargo test --locked -p handfest-ledger --test lost_checkpoint_tests \
    lost_published_revocation_refuses_writes_and_witnessed_audit -- --exact --list | grep -c ': test$'
cargo test --locked -p handfest-cli --bin handfest \
    hf107_downstream_ledger_error_example -- --list | grep -c ': test$'
cargo test --locked -p handfest-cli --bin handfest hf107_downstream_ledger_error_example
# SC-019 holds without the witness feature; the witnessed refusal lines need it.
cargo test --locked -p handfest-cli --test repair_cli_tests
cargo test --locked -p handfest-cli --features witness-ots --test repair_cli_tests
cargo test --locked -p handfest-ledger --test checkpoint_repair_tests \
    audit_reports_every_unpublished_state -- --exact --list | grep -c ': test$'
cargo test --locked -p handfest-cli --test transition_cli_tests \
    upgrade_warning_precedes_install_step -- --exact --list | grep -c ': test$'
cargo test --locked -p handfest-cli --test repair_cli_tests \
    documentation_describes_lost_checkpoint -- --exact --list | grep -c ': test$'
cargo test --locked -p handfest-cli --features witness-ots --bin handfest repair::tests:: -- --list | grep -c ': test$'
cargo test --locked -p handfest-cli --features witness-ots --bin handfest repair::tests::
# A filter that matches nothing exits 0, so require a nonzero count (grep -c fails on 0).
for module in write::tests:: transition::tests:: repair::tests::; do
    cargo test --locked -p handfest-ledger --lib "$module" -- --list | grep -c ': test$'
done
cargo test --locked -p handfest-ledger --lib -- write::tests:: transition::tests:: repair::tests::
cargo test --locked -p handfest-cli --test transition_cli_tests
cargo test --locked -p handfest-cli --test witness_cli_tests
cargo test --locked -p handfest-cli --test revocation_cli_tests
cargo test --locked -p handfest-cli --test revocation_pair_cli_tests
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
    --prior 6264feccfb6b4ed03dce19e90afb80116ada3665 \
    --prior a5c4eb9fea6bb54c58dc34999d622922454ceba4 \
    --prior 77b81c18d7a02b0979e6d5b4a2559ae901d36a36 \
    --wal-prior 04f08b8815fd377af64281e6550fe104ab2a7696

cargo fmt --all -- --check
cargo check -p handfest-core --no-default-features --locked
cargo check -p handfest-core --no-default-features --locked --target thumbv7em-none-eabihf
cargo clippy -p handfest-core --all-targets --no-default-features --locked -- -D warnings
cargo test -p handfest-core --no-default-features --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
bash plugins/tests/test-hooks.sh
# packaging/README.md and packaging/pages/index.html are read by heading and substring here.
bash scripts/test-packaging.sh
```

If `scripts/test-packaging.sh` lacks a tool it needs, report it as not run.

The prior-program script makes its own temporary worktrees, target directories, keys and ledgers, and runs each case on a transitioned and on a new ledger. A built source that holds `crates/handfest-pep/src/trust.rs` is given `--unpinned`; on its transitioned ledger it first records one policy refusal, whose v1 row the script requires unchanged after the transition, with a passing audit. For each of `6264fec`, `a5c4eb9` and `77b81c18d` it runs the old `handfest` commands and an old `handfest-mcp` started before the transition, and compares file digests around every attempt. For `04f08b8` it runs the old `check` and `audit` and compares all rows and schema objects. On the same files it then runs the `check --require-existing-ledger`, `check` and `audit` of each of the three rollback-journal programs, in that order, requires each to be refused, compares rows and schema objects again and records the journal-mode header bytes after each. Last, it has a current writer record the next decision and audits the totals.

### Named checkpoint cases

The `write::tests` module (`write_tests.rs`) kills a child process or injects a fault at each point, with a mock witness, for a new and an existing log, a permit and a revocation. "Repair" means `repair_checkpoint`.

| Test | Kill or fault | Expected |
| --- | --- | --- |
| `abort_after_staging_needs_explicit_set_aside` | After the staged sync, before `COMMIT`, also for a permit whose record would be the first to cover an earlier revocation that the ledger holds | Log and ledger unchanged. Writes refused. Plain repair refuses; with the option the record is retained and the next write links to the prior tip |
| `abort_after_commit_before_mark` | After `COMMIT`, before the rename | Writes refused. Plain repair publishes |
| `abort_after_mark_before_append` | After the rename | Writes refused. Plain repair publishes |
| `abort_during_append_is_completed_by_repair` | Part of the line appended | Repair appends the remainder only |
| `abort_before_staged_removal_publishes_once` | After the append | `already_published`, one record |
| `failed_publication_returns_checkpoint_unpublished` | Append error | `Committed`, charge kept, writes refused until repair |
| `failed_mark_and_append_returns_unmarked` | Rename and append errors | `CommittedUnmarked` |
| `failed_mark_and_retention_is_not_plain_success` | A revocation: the mark fails, the append succeeds, the retention rename fails; then only the directory sync after that rename fails | `CommittedUnmarked` both times, never a revocation ID. The log holds one line. In the first, writes are refused and repair reports `already_published`; in the second nothing is staged |
| `first_covering_record_is_retained` | A published revocation; a permit that covers none; under `BatchEvery(2)` without revocation anchoring, a revocation and then the permit that anchors | Copies for the first and the last, none for the other permits |
| `commit_error_after_persist_keeps_record` | Commit, then report an error | `CommittedWithError`, staged file kept and marked, repair covers it once |
| `commit_error_without_persist_leaves_prior_state` | Report an error without committing | The present storage error, no staged file, the next write goes on |
| `commit_error_unreadable_keeps_record` | Report an error and fail the reading | `Unknown`, staged file kept |
| `failed_cleanup_leaves_the_staged_file_for_repair` | A failure before `COMMIT`, and a commit error that persisted nothing, each with the removal of the staged file failing | The original error and `.pending` kept. Witnessed writes refused; plain repair refuses `unconfirmed_record_not_in_ledger`, the option sets the file aside |
| `failed_lock_release_closes_the_handle` | The release after publication fails | The write's success. A later call on that handle returns the [closed-handle error](data-model.md#checkpoint-publication); a second handle writes |
| `reader_never_observes_commit_without_record` | Reader during publication | Blocks, then sees both |
| `retry_after_unpublished_revocation` | Append error, then repair and each retry on a fresh copy | Before repair all are refused. After it an identical envelope adds no entry, a later effective time adds a second and other signature bytes are refused |

`checkpoint_repair_tests` uses the public API. Where a case needs an unmarked record whose write committed, it lets the writer publish and then moves that line from the log to `<log>.pending`, removing its retained copy if it has one, which are the files of a writer killed between commit and mark:

| Test | Setup | Expected |
| --- | --- | --- |
| `witnessed_writes_refused_until_repair` | Unpublished permit and revocation | Permit, both denial kinds, revocation and idempotent revocation all refuse with `RepairRequired`; files unchanged |
| `opening_audit_and_next_write_do_not_recover` | The same | Every file keeps its bytes |
| `repair_refuses_older_ledger_after_unpublished_revocation` | Copy the ledger, fail the append of a revocation, restore the copy | Writes refused, witnessed audit fails, repair refuses `committed_record_not_in_ledger` with and without the option, log and staged bytes unchanged |
| `repair_refuses_older_ledger_after_unpublished_permit` | The same for a permit, with and without later writes by a host that does not witness | The same |
| `repair_offers_no_choice_for_a_restored_batched_revocation` | `BatchEvery(2)` without revocation anchoring: publish a record, copy the ledger, record a revocation (reported as stored), permit until a record covers it, leave that record unmarked, restore the copy. Again after permits by a host that does not witness have taken the lost positions | Writes return `RepairRequired`, witnessed audit fails, repair refuses `ledger_restored_or_altered` with and without the option, every file unchanged |
| `repair_offers_no_choice_beside_a_v1_copy` | A transitioned ledger with no v2 receipt, then an unmarked revocation record; and one with an unmarked permit record; each beside its v1 copy, which lacks only one position | `ledger_restored_or_altered` with and without the option, files unchanged |
| `repair_offers_no_choice_when_more_than_the_own_entry_is_lacking` | An unmarked record beside a ledger short of two entries on one side; a record that names, at a position the last log record covers, another hash than that record and the ledger hold; beside one with the record's receipt under another ledger tip | The same |
| `set_aside_is_offered_only_for_the_own_entry` | An unmarked permit record, one of them the first to cover a revocation the ledger still holds, and an unmarked revocation record, each beside the ledger restored to just before that write, also after a host that does not witness has written another entry there | Plain repair refuses `unconfirmed_record_not_in_ledger`; with the option `set_aside`, and every revocation the ledger held is still enforced |
| `repair_publishes_revocation_recorded_again` | After the restore, record the identical revocation without a witness | Plain repair publishes it |
| `repair_publishes_below_later_unwitnessed_records` | Unpublished permit, then permits and a revocation by a host that does not witness | Plain repair publishes it and reports `uncovered_tail` |
| `repair_sets_aside_partly_staged_record_unasked` | An empty and a half-written `.pending`, log unchanged | `set_aside` without the option, bytes retained under their digest, the next write goes on |
| `repair_refuses_partly_appended_record_missing_from_ledger` | Partial line, restored ledger, unmarked staged file | `committed_record_not_in_ledger` |
| `repair_refusals_change_no_file` | One case for each other code | Exact code, all digests equal |
| `repair_twice_changes_nothing` | A repaired ledger | `nothing_to_repair` |
| `audit_reports_every_unpublished_state` | Unmarked, marked, partly staged, both and unreadable, the last also as an empty marked file and one without its final newline, each beside a ledger that holds the write and one that lacks it | `audit_snapshot_with_checkpoint_path` gives the kind and `true` or `false` for a well-formed single record and unknown otherwise; every digest is unchanged; each of the three witnessed verifiers fails, also with no log. With an empty `.pending` beside a ledger and log that otherwise verify, each returns `RepairRequired` |
| `batch_every_interrupted_write_refuses_all_writes_then_resumes` | `BatchEvery(2)`, interrupted anchoring permit | Below-threshold permits and denials refused; after repair they succeed and the next checkpoint is gained |

The `repair::tests` module (`repair_tests.rs`) kills a child at each repair step, during the append, between the syncs and around moving the staged file, and requires the files of one uninterrupted run after a second run. `sync_failure_keeps_the_staged_record` fails the log sync and then the directory sync, once after repair appends the line and once on a line it finds published, and requires `storage_error` with the staged file at its path and the log unchanged beyond that line. Every successful status that moves a record leaves a byte-identical copy. It also runs two repairs at once, and a third after them, which changes nothing. A set-aside name that already holds other bytes refuses `invalid_staged_record`.

`transition_cli_tests` also holds `upgrade_warning_precedes_install_step`. It reads the [eight pages](contracts/README.md#compatibility) and requires the warning sentence before the first line of each Markdown page that contains `cargo build`, `cargo install` or `README.md#install`, and before the APT heading of the HTML page. A page with no such line or heading fails, so a renamed step cannot pass unnoticed. `documentation_describes_lost_checkpoint` in `repair_cli_tests` requires, in `docs/reference/cli.md`, the two headings that the refusal messages name, with the [way out](contracts/README.md#way-out) and the [step for an unreadable file](contracts/README.md#unreadable-unpublished-checkpoint) under them, and in `docs/security-model.md` the statement of what stays unprotected.

### Named lost-record cases

`lost_checkpoint_tests` uses the public API and a mock witness. An unpublished record is made by the files a writer leaves when it is killed after its mark. A case starts with a witnessed permit, so that a shortened log is never empty unless the case wants it.

| Test | Setup | Expected |
| --- | --- | --- |
| `lost_published_revocation_refuses_writes_and_witnessed_audit` | Witnessed permit and a first witnessed revocation, copy the ledger, leave a second revocation unpublished, repair it, check with a denial and a witnessed audit, which append no record, remove its line, restore the ledger copy | A permit, both denial kinds, a new revocation and a repeat of the first revocation, which the restored ledger holds, return `PublishedRecordLost`. So does each of `checkpoint_count`, `verify_witness_checkpoints`, `verify_ledger_witness_checkpoints` and `verify_audit_snapshot_with_witness`, asserted one by one. Every file keeps its bytes. With the check removed all are accepted, so the test fails |
| `current_ledger_with_a_removed_line_refuses` | Line removed, ledger current, under `SyncStrict` and under `BatchEvery(2)` without revocation anchoring; then the same files under `Disabled` | The same error. It precedes the tail rule under `SyncStrict` and is the only refusal under `BatchEvery`. Under `Disabled` the count and the verifiers still refuse and a write succeeds |
| `older_log_with_older_ledger_refuses` | Copy ledger and log, then publish a revocation, once by repair and once by its writer; restore both | `not_in_log`; a control without writer retention fails the second |
| `missing_or_empty_log_refuses` | Log removed, then emptied, also beside a ledger with no permit or revocation | `not_in_log` from the count and all three verifiers, `verify_ledger_witness_checkpoints` with both requirements off included; not `missing_sidecar` and not zero checkpoints |
| `restored_v1_copy_refuses_audit_and_transition` | A v1 ledger beside a retained copy its log lacks | Witnessed audit and transition return the error; writers return `TransitionRequired` |
| `batched_permit_record_that_first_covers_a_revocation_is_kept` | `BatchEvery(2)` without revocation anchoring: copy ledger and log, revoke, permit until a record is published; restore both | `not_in_log` from writers and witnessed audit. A control that keeps copies only for revocation writers and repair passes the audit, so it fails the test |
| `revocation_published_before_transition_is_held` | Transition a copy of `v1_sum` with its log, once at the canonical path and once at a host's own path in another directory with no canonical log; then put `v1_sum_before_revocation` and the first log line in their places | Witnessed audit and transition of that log refuse `not_in_log`. A control whose transition keeps no copy fails, and one whose transition reads only the canonical log fails the own-path run |
| `damaged_copy_refuses` | Changed byte, truncated, empty, two lines, wrong suffix, mode 000, symlink, directory | The named fault for each, also while the log still holds the record. Run the mode case as a user that the mode binds |
| `lost_record_comes_before_unpublished_record` | A faulty copy and a staged file | Writers return `PublishedRecordLost`; repair returns it and leaves the staged file |
| `set_aside_record_is_not_required` | Set aside a partly staged and a complete unconfirmed record | Writes and audit pass. A control that requires them fails |
| `repair_never_restores_a_lost_line` | Line removed, nothing staged | Repair refuses, not `nothing_to_repair`; the log is unchanged. A control that appends from the copy fails |
| `unwitnessed_write_and_plain_audit_do_not_refuse` | The restored older ledger | A `SqliteLedger` write succeeds; plain audit lists the copy and changes nothing; witnessed audit still fails |
| `appending_the_copy_restores_the_record` | Log ending before the record, and ending in part of its line | After the append, writes and audit pass, the revocation is enforced and the copy is unchanged |
| `moving_the_copy_gives_the_record_up` | Older ledger and log | After the move, writes and audit pass, the copy bytes are unchanged, and the revocation recorded again is enforced and retained |
| `log_moved_with_its_copies_leaves_no_refusal` | Move log and copies together, then back | No lost-record refusal either way |
| `many_copies_are_all_checked` | At least 64 witnessed revocations | All present passes; removing any one line names that copy |
| `moving_an_unreadable_unpublished_file_resumes_writes` | After a witnessed permit, a complete line that is not a record at `.pending`, then a truncated record without its newline at `.committed`; then the same where the file was the only record of a committed revocation | Writes refused; repair returns `invalid_staged_record` with every file unchanged. After the file is moved into a folder it is byte-identical there, and on the covered ledger writes and audit pass. On the uncovered one the strict tail rule still refuses. A repair that moves such a file itself fails the case |

The command-line suite repeats the refusal lines, exit statuses, the `lost_checkpoints` array and the repair and transition codes.

### Policy refusal and open-limit cases

The combination's committed suites run first. They give the record, code, charge, counters, reason, audit and checkpoint results of a policy refusal through the library, the gate engine, `check`, the hook and the three proxies.

```bash
set -euo pipefail
cargo test --locked -p handfest-core --test trust_gate_tests
cargo test --locked -p handfest-ledger --test trust_ledger_tests
cargo test --locked -p handfest-pep --test trust_engine_tests
cargo test --locked -p handfest-cli --test trust_cli_tests
cargo test --locked -p handfest-cli --features witness-ots --test trust_cli_tests
cargo test --locked -p handfest-cli --test trust_compat_tests
for crate in handfest-exec handfest-http handfest-mcp; do
    cargo test --locked -p "$crate" --test "trust_${crate#handfest-}_tests"
done
for name in two_policies_give_one_receipt_and_two_reasons changed_policy_reason_fails_audit \
    policy_bound_call_gets_the_unpinned_refusal; do
    cargo test --locked -p handfest-ledger --test trust_ledger_tests "$name" -- --exact --list | grep -c ': test$'
done
for name in layout_refusals_are_one_line_in_every_command trust_choice_comes_before_the_layout_refusal \
    documentation_states_open_limits; do
    cargo test --locked -p handfest-cli --test transition_cli_tests "$name" -- --exact --list | grep -c ': test$'
done
```

The six new names are to be added.

| Test | Setup | Expected |
| --- | --- | --- |
| `two_policies_give_one_receipt_and_two_reasons` | Byte copies of one ledger. Two policies with different bytes, and two tenants of one multi-tenant policy, refuse one request; a further copy permits it unpinned | In each pair the encoded receipts are equal and the stored reasons differ, each naming its policy identity and tenant. The evidence digest equals the unpinned permit's |
| `changed_policy_reason_fails_audit` | Change the stored reason of a refusal; then recompute every local hash with the shared independent helper; then the same on a witnessed ledger whose later permit's checkpoint covers the record | `Integrity` and an unchanged file; after rehashing the local audit passes and only the witnessed verification refuses |
| `policy_bound_call_gets_the_unpinned_refusal` | An admitting and a refusing binding, each against the unpinned call: a handle whose file is turned into the v1 layout by raw SQL after it was opened; an untransitioned and a pre-revocation copy at opening; a witnessed ledger beside an unpublished record; and beside a faulty retained copy | The same error variant and message as the unpinned call, with every file unchanged |
| `layout_refusals_are_one_line_in_every_command` | Untransitioned and pre-revocation copies at a path that holds a line break: `check` with and without `--require-existing-ledger`, with a policy and with `--unpinned`, `revoke`, `init`, `audit` with and without `--verify-witness`, `verify --ledger`; on the pre-revocation copy also `transition-ledger` and `repair-checkpoint` | Every layout refusal that applies is one line, the same with either choice; files unchanged. Where a report is JSON, the assertion reads the decoded `message`: it holds no line break and not the raw path, since JSON escaping alone would hide one. `audit` and `verify` still read the untransitioned copy |
| `trust_choice_comes_before_the_layout_refusal` | The same copies, `check` with neither choice and with both | HF-108's refusal; files and directory listing unchanged |
| `documentation_states_open_limits` | The command reference and the security model | The path sentence of the [contract](contracts/README.md#ledgers-that-do-not-open), and the descriptor limit with its error text |

The three `transition_required_tests` gain, on an untransitioned and a pre-revocation copy at a path with a line break: a start with a policy, which gives the same one-line `ledger_open` report as `--unpinned`, and a start with neither choice and with both, which gives HF-108's code with every file unchanged. The hook checks the choice before it runs `handfest`, which `test-hooks-trust.sh` proves with a stand-in binary.

The capture script refuses this tree's program and still reproduces the capture with the planning revision's.

```bash
set -euo pipefail
mkdir -p .brokkr/state/hf110
out=$(mktemp -d "$PWD/.brokkr/state/hf110/capture.XXXXXX")
cargo build --locked -p handfest-cli --bin handfest
status=0
python3 -I scripts/hf108-compat-capture.py target/debug/handfest --unpinned >"$out/new" 2>"$out/err" || status=$?
test "$status" = 1
test ! -s "$out/new"
grep -F 'must not be replaced' "$out/err"
mkdir "$out/parent"
git archive 6264feccfb6b4ed03dce19e90afb80116ada3665 | tar -x -C "$out/parent"
(cd "$out/parent" && CARGO_TARGET_DIR="$out/target" cargo build --locked --offline -p handfest-cli --bin handfest)
python3 -I scripts/hf108-compat-capture.py "$out/target/debug/handfest" --unpinned >"$out/steps"
python3 -I - "$out/steps" crates/handfest-cli/tests/trust_compat_tests.rs <<'PY'
import json, sys
steps = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
text = open(sys.argv[2], encoding="utf-8").read().split('const CAPTURE: &str = r#"', 1)[1].split('"#;', 1)[0]
assert len(steps) == 12 and steps == [json.loads(line) for line in text.strip().splitlines()]
PY
git diff 6264fec HEAD -- specs/070-hf-108
```

The last command must show the listed corrections and nothing else. Then read each page that names an evidence revision against the delivered tree, the statements on HF-106 and HF-108 among them, and record the reading.

The review packet of HF-106 is run and recorded as it is, without a change to it: `python3 -I scripts/check-review-packet.py` and `python3 -I scripts/test-review-packet.py`. The runner's reviewed-files block is expected to fail for the five files that HF-108 and HF-110 changed. Its own test, `scripts/test-review-packet.py`, is expected to fail too, inherited from HF-108: the analysis counted 48 failures at `26863dc` and at `6264fec`, against 5 at `096e087`, on a host without Cargo. Record the count that this run observes. Any other failure is recorded with its output and owner.

### Changed expectations in existing suites

No existing test, assertion or timeout is removed, relaxed, ignored, serialized or retried (SC-005). Where this change makes an expectation false, it is restated to the required behavior, checks at least as much and is listed by name with its reason in `docs/research/hf-110-evidence.md`. The classes below come from reading the tests; the baseline inventory and the first run settle the list. A further case that fails for one of these reasons is restated the same way, and any other changed expectation is a defect.

**A raw query of an old table name can now pass without checking anything.** On a v2 ledger `receipts` and `revocations` are views of one row, so `SELECT COUNT(*)` answers 1. Before the first run, every raw statement in a test that names either table on a ledger made by a current writer is found by search and aimed at `receipts_v1`, `receipts_v2` or `revocation_log`. No product query reads a view.

| Class | Why the expectation changes | Restatement |
| --- | --- | --- |
| HF-108's comparison of the captured hashes with the programs' output (`trust_compat_tests.rs`) | The programs print v2 hashes | Each captured hash is compared with the v1 receipt rebuilt from the recorded decision, chained over the earlier ones, and the two modes must record the same v2 receipts |
| A test alters rows of a current writer's ledger (`ledger_tests.rs`, `hardening_and_denial_tests.rs`, `sqlite_tests.rs`, `revocation_tests.rs`, `receipt_version_compatibility_tests.rs`, both witness suites) | The names are views | The same alteration on the new table, or on the frame, `detail` or `entry_hash` where there is no column, with the same exact error variant and the message of the check that now refuses it. A test about v1 behavior keeps its statements on a v1 ledger built from frozen data |
| The HF-107 guard `rehashed_revocation_row_with_invalid_proof_binding_is_refused_not_dropped` | It edits `revocations` rows | Aimed at `revocation_log`, with the same exact refusals |
| `verify_hash` on a receipt that a write or a gate returned | It is a `ReceiptV2` | `ReceiptV2::decode(&receipt.encode()) == Ok(receipt)`, which recomputes the hash over every field and requires the canonical form |
| A verdict or field read from such a receipt | Fields are accessors and a denial holds a code | The accessor. A reason is asserted on the returned verdict or on the recorded decision's `reason()`, and the exact code beside it |
| HF-107's two listed receipts in `revocation_cli_tests.rs` | `list_receipts` yields recorded decisions | `receipt().verdict()` with the exact code, `reason()` equal to the case's reason, and the decode round trip of `receipt().as_v2()` |
| An existing case that expects writes to go on after a failure between commit and publication | FR-021 | Requires `RepairRequired`, repairs, then keeps its assertions |

These cases remove or rewrite a log line that first covered a revocation, so with the retained copies present they now meet `PublishedRecordLost` first. Each asserts that error, then deletes the copies, which is the case of someone who removed the protection, and keeps its present assertion unchanged.

| Suite | Test |
| --- | --- |
| `witness_tests.rs` | `tampered_prev_record_hash_record_hash_non_monotonic_and_zero_receipt_hash_fail_closed` |
| `witness_tests.rs` | `detects_revocation_tip_hash_mismatch_duplicate_seq_and_invalid_record_hash`, in its duplicate-sequence and invalid-hash steps |
| `witness_tests.rs` | `sync_strict_tail_truncation_and_expected_checkpoint_head`, in its revocation step |
| `witness_rollback_tests.rs` | `batch_every_policy_enforces_tail_coverage_and_sidecar_presence_on_reads_and_writes`, steps 1 to 3 |
| `witness_rollback_tests.rs` | `batch_every_sync_revocations_only_fails_closed_for_missing_and_empty_sidecar` |

`witness_tests.rs` has 1,999 lines, so its builders move into the shared module first. A test outside this story that fails is recorded with its output and owner.

### Name, access, coverage and way-out cases

`log_file_tests` uses the public API and a mock witness, on a filesystem that allows 255 bytes.

| Test | Proves |
| --- | --- |
| `longest_ledger_name_completes_every_step` | With a ledger name of 162 bytes: a witnessed permit and revocation, a repair that publishes and one that sets aside. With a host's own log name of 180 bytes: a witnessed write |
| `one_byte_longer_refuses_before_commit` | With 163 bytes, and with a host's log name of 181: each witnessed write that would publish, under `SyncStrict` and `BatchEvery`, returns `CheckpointNameUnavailable`; rows, log and directory listing are unchanged, the witness is not called, and writes without a witness work |
| `transition_and_repair_refuse_unavailable_names` | A v1 ledger and log under a long name, whose log needs a copy, refuse the transition with nothing changed; a staged file renamed with its ledger to a long name refuses repair; under a short name both run |
| `documented_rename_moves_every_file` | The documented rename of a ledger with its log, unpublished record, retained copy and set-aside record: nothing is left under the old name, writes stay refused for the unpublished record, and after repair writes and audit pass |
| `beside_files_take_the_logs_mode` | For a log at 0600 and at 0644, after a write, a repair and a transition: the unpublished record, retained copy and set-aside record have no bit the log lacks and have its mode. The same after the log's mode was narrowed before the repair. It first requires that the test filesystem rules a list out for the log; off Linux it expects the owner bits |
| `first_revocation_without_a_log_keeps_an_owner_only_copy` | With no log yet, the retained copy has no group or other bit |
| `access_list_keeps_new_files_owner_only` | Linux: a log with an access list whose group entry denies read, and separately a log without one in a directory with a default list, give copies with no group or other bit. The test sets both lists with `rustix` and fails where the filesystem refuses them |
| `unreadable_copy_and_staged_file_refuse_until_mode_restored` | Mode 000: each refuses with every file unchanged; restoring the mode restores writes and audit with nothing moved. Run as a user that the mode binds |

`log_files::tests::` covers the mode table, the group that cannot be set and a list not ruled out included, every row of the [answers](data-model.md#ruling-out-an-access-list) that rule a list out or not, as a pure rule over the two results, and each result of the name check. It also holds these refusals:

| Test | Fault | Expected | Control that must fail it |
| --- | --- | --- | --- |
| `log_files::tests::mode_that_cannot_be_set_removes_the_new_file` | The injected mode step fails while a file is created beside a log | A storage error, no file at the path, the log unchanged | Keep the file |
| `log_files::tests::failed_mode_change_stops_repair_only_on_extra_bits` | The pure rule over the file's mode and the allowed mode: equal, narrower, one bit more in each class | Only a bit outside the allowed mode stops | Stop on any difference, or never |
| `repair::tests::failed_mode_change_moves_only_a_narrow_file` | Repair's mode step fails beside a log at mode 0600, on a staged file that the test sets to 0400 and then to 0640 | The narrower file is moved. The wider one gives `storage_error` with the staged file at its path with its mode, and the log and ledger unchanged | Move the wider file |
| `log_files::tests::unexaminable_staged_path_is_a_storage_error` | The examination of a staged path below a regular file, of a 256-byte name, of an absent name and of a symlink and a directory | A storage error for the first, absent for the next two, present for the last two. It needs no particular account | Read every error as absent |

A change of owner needs a second account, and macOS, NFSv4 and other filesystems that cannot rule a list out were not run; report each as not exercised. No real failure to set a mode is produced; the two cases above inject it.

Further cases:

- `every_staged_record_carries_the_ledger_tip` in `coverage_witness_tests`: after a permit, after a revocation alone on a transitioned ledger with no v2 receipt and after repair, each staged and published record holds the field (SC-012).
- `transition_refuses_unverifying_policy` in `transition_boundary_tests`: on v1 copies whose log leaves a permit uncovered and whose log is emptied, one of them in write-ahead-log mode, the library transition under `Disabled` and under `BatchEvery` with a threshold of 0 returns its [argument refusal](data-model.md#transition), with every file unchanged. The same uncovered copy under `SyncStrict` returns the uncovered tail. A control without either argument check transitions or changes a file and fails (SC-007).
- `empty_log_path_is_refused` in `checkpoint_repair_tests`: `repair_checkpoint` and `audit_snapshot_with_checkpoint_path` with an empty log path return the storage error with the ledger unchanged. A control without the check returns a result and fails (FR-022, FR-025).
- `audit_reports_every_unpublished_state` also asserts coverage: with the unpublished record as the only fault each verifier returns `RepairRequired` and no coverage; with a partial log line it returns the log error and none; with an uncovered permit, the truncation with its covered position (SC-020).
- `moving_the_copy_gives_the_record_up_on_v1` in `lost_checkpoint_tests`: an older v1 ledger and log beside a copy made after the transition. Recording before the transition is refused with nothing changed; moving the copy, transitioning and recording again enforces the revocation (SC-023).
- `documentation_describes_lost_checkpoint` also requires, in both manual procedures, the permission step bounded by the log's access before the move step; the transition step in the way out; the `Checkpoint file name limit` heading with both limits, both refused ranges and the rename; the account requirement; and the statement of where new files are owner-only with the access-list exception (SC-024, SC-025).

### Commit errors without a checkpoint

Run these only if T002 shows that a failed commit can persist in the normal locking mode. Otherwise record the probe result as the evidence that FR-026 does not reach these writes.

| Test | Proves |
| --- | --- |
| `write::tests::normal_commit_error_after_persist_is_unconfirmed` | A denial, a permit below a batch threshold, an unwitnessed permit and revocation return `CommitUnconfirmed` `Present`, once in the ledger, with no staged file, and the next write goes on |
| `write::tests::normal_commit_error_without_persist_leaves_prior_state` | The present storage error and the prior state |
| `write::tests::normal_commit_error_unreadable_is_unconfirmed` | `Unreadable` |
| `transition::tests::commit_error_after_persist_is_unconfirmed` | `CommitUnconfirmed`, never success, and already transitioned on a rerun |
| Host cases in the CLI `repair_tests.rs`, `mcp_tests.rs`, `proxy_e2e_tests.rs` and `exec_proxy_and_cli_tests.rs` | With a ledger double or a rendering call, each report of the [host table](contracts/README.md#commit-errors-without-a-checkpoint): no failure prefix, no checkpoint or repair text, no tool or command run |

A control that keeps a host's failure prefix, and one that reports a persisted write as the storage error, must each fail.

### Command-line, transition and audit cases

`repair_cli_tests` seeds the staged state on disposable files. The library cases build it with a mock witness. The command needs no witness feature to repair, but the witnessed `check` and `revoke` lines exist only in a `witness-ots` build; their refusal comes before any `ots` call. It asserts the exact refusal line of `check` and `revoke`, the success JSON of each status, each refusal code with exit 1, exit 2 for a usage error and the `unpublished_checkpoint` object of both audits. The refusal is one line for a path ending in a newline, and its command runs under `sh`. A test in the CLI `repair_tests.rs` renders the `check` and `revoke` lines for every `UnpublishedState` and requires that only `Committed` says no new revoke is needed and that `CommittedUnmarked` and `Unknown` say to revoke again after a restore. `revocation_cli_tests` covers the output path: `revoke_out_refuses_staged_checkpoint` aims `--out` at `.pending`, `.committed`, `.copying`, a published file and a set-aside file directly, through a symlink and through a hard link, with and without a symlinked ledger path. Each is refused with those bytes unchanged and nothing recorded, and an absent file of each name is not created. A log directory that can be written but not listed also refuses, with a storage error and no `--out` file; run that case as a user that the mode binds. `write_tests` also covers `log_ahead_of_ledger_is_refused_and_not_truncated` and `torn_log_without_matching_staged_record_is_refused`.

`transition_cli_tests` requires the whole transition refusal, the file it names and its command, to be one line: from the library message and as the whole stderr line of `check` and `revoke`, for a path with a quote and a space, with a control character, with a byte that is not UTF-8 and with a trailing newline. `init` words a ledger that it cannot open through `open_message`, so it prints `error: ` and the library message alone. The committed `init_refuses_a_v1_ledger_and_writes_no_profile` requires that as one whole line of stderr, with no `failed to verify` prefix, the ledger unchanged and no profile written, for a home folder with a quote and a space, with a control character and with a line break. `init` refuses a directory that is not UTF-8 before it opens a ledger, and its ledger file name is fixed, so neither a byte that is not UTF-8 nor a trailing newline of the file name arises there.

`repair_cli_tests` also covers names in JSON fields: `json_names_that_are_not_utf8_are_marked` repairs a ledger whose path holds a byte that is not UTF-8, and audits a ledger beside a retained copy whose suffix holds one. Each report is complete, valid JSON with the shell word and `"encoding": "shell"`, and the word names the real file under `dash` and `bash` with no variable set. The suffixes include one that starts with a hyphen and one that ends in a newline. The same runs on UTF-8 names, one of them with a quote and a newline, give the exact name and no `encoding`. Run it on a file system that accepts such names, as on Linux.

`transition_cli_tests` also covers the signer: `revoke_refuses_before_loading_signer` runs `revoke --ledger --out` with a `--key` path that does not exist on copied v1 and pre-revocation ledgers. The report is the ledger refusal, not a key error, no `--out` file appears and the ledger is unchanged. The control on a v2 ledger reports the key error, and a missing ledger is not created.

`transition_boundary_tests` also covers the transition's copies. `transition_keeps_copies_of_first_covering_records` transitions `v1_sum` (one copy) and `v1_revoked` (two), each byte-identical to its log line, with the log unchanged. `refused_transition_leaves_no_copy` runs every refusal of a check and finds no `.published-` or `.copying` file that was not there before. The later faults need injection, which the integration suite does not have: the test of the same name in `transition::tests` fails the write, sync and rename of the second copy, the directory sync and the commit, with the same result. Also in `transition::tests`, a child killed at each point of the copying leaves only whole copies of logged lines, or a `.copying` file that nothing reads, and a rerun completes with the same files.

The library transition is also run with a log at a host's own path: `transition_checks_the_named_log` requires `unpublished_checkpoint` for a staged file there, `published_record_lost` for a lost copy there and the tail rule of that log, ignores a canonical log, and keeps its copies beside the named log. `transition_boundary_tests` covers the transition side of the tail rule: `transition_without_log_claims_no_coverage`, `transition_accepts_trailing_denials`, `transition_refuses_uncovered_permit`, `transition_refuses_uncovered_revocation`, `transition_refuses_empty_log`, `transition_refuses_log_ahead_of_ledger`, `transition_refuses_unpublished_checkpoint`, `transition_refuses_unverifying_policy`, `transition_batch_every_accepts_within_threshold` and `transition_batch_every_refuses_beyond_threshold`. The last two cover the latest permit at N-1 and N positions past the last checkpoint, a missing log below N, and uncovered revocations with and without anchoring of revocations; the accepted ledger then gains a checkpoint.

`coverage_witness_tests` covers the audit side: `audit_without_log`, `audit_reports_position_before_trailing_denials`, `audit_refuses_uncovered_permit_with_position`, `audit_refuses_uncovered_revocation_with_position`, `audit_refuses_empty_log`, `audit_refuses_log_ahead_without_coverage` and `audit_withholds_coverage_on_pin_mismatch`. The existing CLI test `audit_verify_witness_detects_sidecar_tail_truncation_after_two_ots_permits` keeps its assertions and also checks `through_seq` 1.

### Coverage

Follow the instrumented LLVM procedure in the [HF-109 quickstart](../071-hf-109/quickstart.md#affected-production-coverage) with branch coverage, applied to every changed production file. Report line and branch counts separately. Report MCP failures caused by client session shutdown timing apart from ledger outcomes. Name each uncovered line with its reason, including Windows-only quoting that a Linux run cannot reach.

### Mutation and review controls

Apply each mutation to a disposable copy, run the named test, confirm that it ran, expect failure and restore the source.

| Mutation | Must fail |
| --- | --- |
| Put the raw path ahead of the error where the refusal is reported after the opening: plain `audit` (the `audit integrity check failed` text in `execute_audit_with_registry`), witnessed `audit` (the error that `audit_snapshot_with_witness` returns) and `verify` (the `failed to load ledger revocations` text in `load_verify_revocations`), each on its own | `layout_refusals_are_one_line_in_every_command` |
| Give `init` back a prefix with the raw path before the library message | `init_refuses_a_v1_ledger_and_writes_no_profile` |
| Let the policy rule before the gate, or on its denials | `trust_gate_tests` |
| Record a policy refusal with a charge, or with another code | `policy_refusal_round_trips_as_a_v2_record` |
| Put the policy text into the frame's evidence or request fields | `two_policies_give_one_receipt_and_two_reasons` |
| Leave the reason out of the entry hash | `changed_policy_reason_fails_audit` |
| Skip the retained-copy or staged-file check where a binding is given | `policy_bound_call_gets_the_unpinned_refusal` |
| Change one captured hash, then one recorded reason | `hf108_both_modes_reproduce_the_parent_capture` |
| Remove the v2 refusal from the capture script | the capture block above |
| Remove the descriptor limit or the path sentence from the documents | `documentation_states_open_limits` |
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
| Publish or discard a staged record in a witnessed write's pre-check | `opening_audit_and_next_write_do_not_recover` |
| Set aside or discard every staged record that the ledger lacks, with or without the option | `repair_refuses_older_ledger_after_unpublished_revocation` |
| Skip the mark | The same test, where the option would then set the record aside |
| Offer the choice for every unmarked record the ledger lacks | `repair_offers_no_choice_for_a_restored_batched_revocation` |
| Drop the v1-format condition from the own-entry rule | `repair_offers_no_choice_beside_a_v1_copy` |
| Let a side at a position the last log record covers count as the write's own, or ignore the number of entries before it | `repair_offers_no_choice_when_more_than_the_own_entry_is_lacking` |
| Refuse the choice for a permit record that first covers a revocation the ledger holds | `set_aside_is_offered_only_for_the_own_entry` |
| Let the transition read the canonical log instead of the named one | `transition_checks_the_named_log` and the own-path run of `revocation_published_before_transition_is_held` |
| Write a leading hyphen literally in the `printf` format, or use `${nl%_}` in a JSON word | `json_names_that_are_not_utf8_are_marked` |
| Set an unconfirmed record aside without the option | `abort_after_staging_needs_explicit_set_aside` |
| Require the staged record to be at the current ledger tip | `repair_publishes_below_later_unwitnessed_records` |
| Say that no new revoke is needed for an unmarked state | the `UnpublishedState` line test in the CLI `repair_tests.rs` |
| Remove the staged file on any commit error | `commit_error_after_persist_keeps_record` |
| Move the staged file without syncing the log or its directory | `sync_failure_keeps_the_staged_record` |
| Unlink a published record instead of retaining it | the retained-copy assertions of `repair_tests` |
| Publish, mark, move or remove the record from read-only audit | `audit_reports_every_unpublished_state` |
| Remove the warning from any of the eight pages, or move it below the step | `upgrade_warning_precedes_install_step` |
| Remove the retained-copy check | `lost_published_revocation_refuses_writes_and_witnessed_audit` |
| Skip the check in `checkpoint_count`, in each of the three witnessed verifiers and in the writers, one at a time | that entry point's assertion in `lost_published_revocation_refuses_writes_and_witnessed_audit` |
| Skip the staged-file refusal in one witnessed verifier at a time | `audit_reports_every_unpublished_state` |
| Remove the staged revocation record instead of retaining it | the writer-published case of `older_log_with_older_ledger_refuses` |
| Retain only for the records of revocation writers and repair | `batched_permit_record_that_first_covers_a_revocation_is_kept` |
| Keep no copy in the transition | `revocation_published_before_transition_is_held` |
| Write the transition's copy directly at its retained name | the killed-child copy case in `transition::tests` |
| Leave the copies or the copying file of a failed transition | `transition::tests::refused_transition_leaves_no_copy`, which injects the faults; the `transition_boundary_tests` case of that name sees only refusals that come before any copy |
| Write a JSON file name as lossy text, or leave out its `encoding` | `json_names_that_are_not_utf8_are_marked` |
| Write either path of the transition refusal without the quoting function | the one-line assertion of `transition_cli_tests` |
| Report plain success when a revocation's mark and retention both fail | `failed_mark_and_retention_is_not_plain_success` |
| Retain a published record under the set-aside name | `lost_published_revocation_refuses_writes_and_witnessed_audit` |
| Require set-aside records in the log | `set_aside_record_is_not_required` |
| Skip a copy that is not a regular file or cannot be read | `damaged_copy_refuses` |
| Treat a missing log as nothing to compare | `missing_or_empty_log_refuses` |
| Let repair or a write append the line from the copy | `repair_never_restores_a_lost_line` |
| Check the copies after the log policy checks | `missing_or_empty_log_refuses` |
| Remove either procedure heading or the statement of what stays unprotected | `documentation_describes_lost_checkpoint` |
| Truncate the log, or publish a record that does not match the ledger | `checkpoint_repair_tests` restore and partial-line cases |
| Let audit succeed with a staged file | `repair_refuses_older_ledger_after_unpublished_revocation` |
| Delete instead of retaining a set-aside record | `abort_after_staging_needs_explicit_set_aside` |
| Accept a missing or extra stored reason | the two reason cases of `reconciliation_tests` |
| Sum the charges without the carried amount | the large-sum case of `reconciliation_tests` |
| Fill v1 evidence or charges in the ledger reader | `transition_boundary_tests` unavailable assertion |
| Drop the staged files from the refused `--out` paths | `revoke_out_refuses_staged_checkpoint` |
| Drop the copying path or either retained prefix from the refused paths, or ignore a listing error | `revoke_out_refuses_staged_checkpoint` |
| Load the signer before opening the ledger | `revoke_refuses_before_loading_signer` |
| Verify the transition's log without the strict tail | `transition_boundary_tests` uncovered cases |
| Attach coverage to a rollback or mismatch refusal | `coverage_witness_tests` |
| Attach coverage to an unpublished-record refusal | `audit_reports_every_unpublished_state` |
| Run the name check after `COMMIT`, or probe only a name as long as `.committed` | `one_byte_longer_refuses_before_commit` |
| Create the files beside the log with mode 0600 whatever the log has | `beside_files_take_the_logs_mode` |
| Skip the access-list row | `access_list_keeps_new_files_owner_only` |
| Read `ENOTSUP` for the POSIX name, or a value for the NFSv4 name, as ruled out | the answer rule in `log_files::tests::` |
| Keep the group bits where the group differs | the mode table in `log_files::tests::` |
| Leave `ledger_tip_hash` out of a revocation-only record | `every_staged_record_carries_the_ledger_tip` |
| Remove the permission step or the transition step from the procedures | `documentation_describes_lost_checkpoint` |
| Remove the `Disabled` refusal or the policy validation from the library transition | `transition_refuses_unverifying_policy` |
| Keep the new file after a mode that cannot be set | `log_files::tests::mode_that_cannot_be_set_removes_the_new_file` |
| Move a staged file that keeps a bit the rule does not allow after a failed mode change | `repair::tests::failed_mode_change_moves_only_a_narrow_file` |
| Count a staged path that cannot be examined as absent | `log_files::tests::unexaminable_staged_path_is_a_storage_error` |
| Accept an empty log path in repair or in the audit function | `empty_log_path_is_refused` |

### Published pages and the product brief

The product brief and `specs/architecture.md` are corrected with the pages. The checks are HF-101's own [document check](../063-hf-101/quickstart.md#document-check) and section check, copied from its quickstart into scratch files; nothing of that change is edited.

```sh
set -euo pipefail
mkdir -p .brokkr/state/hf110
scratch=$(mktemp -d .brokkr/state/hf110/pages.XXXXXX)
evidence=$(grep -oE 'main revision `[0-9a-f]{40}`' docs/product-brief.md | grep -oE '[0-9a-f]{40}')
git merge-base --is-ancestor "$evidence" HEAD
git diff --exit-code "$evidence" HEAD -- crates Cargo.toml Cargo.lock scripts
# The check block with the new revision, run with no index edition.
awk '/^## Document check/{f=1} f && /^```bash/{g=1;next} g && /^```/{exit} g' \
    specs/063-hf-101/quickstart.md |
    awk "/<<'PY'/{p=1;next} /^PY\$/{p=0} p" |
    sed "s/^REVISION = .*/REVISION = \"$evidence\"/" > "$scratch/document.py"
test -s "$scratch/document.py"
python3 -I "$scratch/document.py"
awk '/^The section check below/{f=1} f && /^```bash/{g=1;next} g && /^```/{exit} g' \
    specs/063-hf-101/quickstart.md > "$scratch/section.sh"
test -s "$scratch/section.sh"
bash "$scratch/section.sh"
# Each line-anchored link of the brief, with the lines it now points at.
grep -oE '\.\./[^)# ]+#L[0-9]+(-L[0-9]+)?' docs/product-brief.md | sort -u |
    while IFS='#' read -r file span; do
        first=${span%%-*}; last=${span##*-}
        printf '== %s#%s\n' "$file" "$span"
        sed -n "${first#L},${last#L}p" "docs/$file"
    done
```

The document check needs Python 3.11 or newer with markdown-it-py 3.x. It must print its matrix line and exit 0, and the section check must exit 0. A reader confirms that each printed range still shows what its sentence claims, and that no revision header names an older commit. The inventory half of the document check needs the seven recorded index editions, which this checkout does not hold, and no milestone membership changes; report that half unverified.

The brief says of edition 1 that six helper cases ran and passed on Linux. Edition 2 may say it only after the block below passes on Linux at a tree whose crates, manifests and scripts equal the evidence revision, which the script above has checked. A passing Cargo run alone is not evidence for an individual case.

```bash
set -euo pipefail
test "$(uname -s)" = Linux
named_passes() {
    package=$1 target=$2
    shift 2
    output=$(cargo test --locked -p "$package" --test "$target" 2>&1) && status=0 || status=$?
    printf '%s\n' "$output"
    for case_name; do
        grep -Fxq "test $case_name ... ok" <<< "$output" ||
            { printf 'no named pass: %s\n' "$case_name"; status=1; }
    done
    return "$status"
}
failed=0
named_passes handfest-approver webauthn_p256_tests \
    daemon_signs_with_the_biometric_bridge_only_after_operator_approval \
    daemon_fails_closed_when_the_biometric_bridge_refuses_or_skips_verification \
    signer_resolution_fails_closed_on_bad_credentials_and_unsupported_hosts || failed=1
named_passes handfest-cli webauthn_p256_cli_tests \
    cli_webauthn_p256_end_to_end_sign_delegate_check_revoke_and_audit \
    cli_refuses_touch_only_assertions_replays_and_helper_failures \
    cli_touch_id_bridge_fails_closed_off_macos_before_running_any_helper || failed=1
test "$failed" = 0
```

Record each case's line in `docs/research/hf-110-evidence.md`. If one does not pass, record its output and owner, name it in the brief as unverified and report the block as failed. Do not run it again for a different answer.

Review the integration commit itself and record the result in `docs/research/hf-110-evidence.md`.

```sh
git rev-list --parents -n 1 238033ed6
git show --remerge-diff 238033ed6
git diff 238033ed6^1 238033ed6 -- crates/handfest-core/src/revocation.rs
git diff 238033ed6^2 238033ed6 -- crates/handfest-core/src/revocation.rs
```

## Expected results

- A policy refusal is one v2 record with code 29, no charge and no checkpoint; two policies give one receipt and two reasons; a policy-bound call gets the refusals of the unpinned call.
- The capture script exits 1 on this tree with no step line, and the planning revision's program reproduces the twelve captured steps.
- Fixture digests match before and after every refused write, read-only audit and transition attempt on the pre-revocation files.
- In the US1 scenario exactly one of four retries permits. The root shows 2 calls and 5 USD. The child shows 2 calls, 5 USD and 3 EUR. A separate process sees the same totals and the further request is denied without charge.
- All 48 races on each filesystem stay within budget and equal the committed charges. Any lock or hot-journal refusal is printed and counted with no retry, and leaves no partial state.
- Each injected failure that did not persist leaves prior counts, tip, counters and log bytes. The next accepted record links to the prior tip, after a repair where a staged file was left. A commit error after persisting keeps the write and its staged record.
- Each alteration returns `LedgerError::Integrity` and leaves the file digest unchanged. The unaltered control passes.
- A writer killed before commit leaves the checkpoint log byte-identical, and no case truncates a log.
- Every leftover staged file stops witnessed writes until one repair, and no other operation changes it.
- Repair deletes no record. Where a sync fails it reports `storage_error` and the staged file keeps its path.
- An older ledger restored after an unpublished revocation stays refused.
- The set-aside choice is offered only where the ledger lacks nothing but the unconfirmed write's own entry.
- An unreadable unpublished file stays where it is until the documented manual step, which keeps its bytes.
- Each refusal that names a path with control characters, non-UTF-8 bytes or trailing newlines is one whole line, and its printed command runs under `sh`.
- Each uncovered permit or revocation fails the audit with the covered position and refuses the transition.
- A transitioned fixture keeps every old cell and hash, verifies its old checkpoint and reports partial history with carried, committed and stored amounts. A new ledger reports complete history.
- Revocation pairs give permit at 10:04:59 and denial at 10:10 and 10:15, with the oracle's digest and frame for the winning envelope.
- Old programs from `6264fec`, `a5c4eb9` and `77b81c18d` are refused and every file digest is unchanged.
- The `04f08b8` program is refused with every row and schema object unchanged. Each of those three programs is then refused on the same files with rows and schema objects still unchanged; its plain `check` may restore rollback mode. A current writer then records the next decision.
- The write-ahead-log v1 copy transitions with the same rows and hashes.
- A real failed journal sync is produced only by the T002 probe on the bundled SQLite. The suite injects its observed result.
- Every record that repair published or found published, and every record that first covered a revocation, those of a v1 log at its transition included, has an unchanged copy, and a log that lacks one refuses every witnessed write and audit until the documented procedure is followed. The refusal is produced by removing lines; no test loses real cached data.
- `hf107_downstream_ledger_error_example` compiles the page's example with the new arms, and its control still fails.
- The command printed by a refusal completes the transition, after which the same request and revocation are recorded.
- A ledger name of 162 bytes completes every witnessed step and a host's log name of 180 a witnessed write; 163 and 181 refuse before commit with rows, log and directory listing unchanged.
- No file beside the log has a permission bit that the log lacks, one with a list not ruled out has no group or other bit, and an unreadable one refuses until its mode is restored.
- No existing test, assertion or timeout is removed, relaxed, ignored, serialized or retried; every restated expectation is listed with its reason.
- Each of the six helper cases that the brief reports for its edition has a named pass at the evidence revision, or the brief names it as unverified.
- The brief, the status matrix, the security model, both architecture pages and the command reference state the delivered behavior at one evidence revision; HF-101's document and section checks pass, and every HF-907 and HF-911 note is still in place.
- All gates pass. A failure is reported with its output and its owner. The gate keeps temporary test files in memory, so its passing runs say nothing about slow disks, which HF-910 owns.

Not covered: a change of a file's owner between accounts; a real failure to set a file's mode; access lists on macOS, NFSv4 and other network or stacked filesystems, and mandatory access control labels; programs built from `ea58445`, `60f105e`, `631936b` and the other revisions between `4400ae3` and the planning revision, whose old statements are only replayed as raw SQL; real OpenTimestamps confirmation; Windows execution; and correctness of carried amounts.
