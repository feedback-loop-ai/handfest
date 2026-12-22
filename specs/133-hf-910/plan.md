# HF-910 plan: read a ledger beside a healthy writer

## Approach

### Current behaviour (base `4e64623`)

- `open_read_only` (`crates/handfest-ledger/src/sqlite.rs`) calls `open_read_only_guarded`, which calls `check_rollback_journal_sidecar_in` (`crates/handfest-ledger/src/preflight.rs`) before SQLite opens. That check calls a journal hot when any of its first 28 bytes is non-zero, ignores locks and refuses after 500 ms.
- The same open then runs two autocommit reads (`PRAGMA journal_mode` and the `sqlite_master` probe), each with its own 5 s SQLite busy wait.
- Read operations on an open reader (`crates/handfest-ledger/src/audit.rs`, and the revocation reads in `sqlite.rs`) run no journal check. They wait with SQLite's default busy handler, whose sleeps grow to 100 ms.

### Causes

| ID | Cause | Standing |
| --- | --- | --- |
| C1 | A live uncommitted writer holds a journal whose magic is zeroed and whose remaining header is not. Preflight refuses it as requiring recovery. A writer killed at that point leaves the same bytes. | Observed with SQLite controls in `research.md`. Confirm with the Rust controls on the base. |
| C2 | A reader misses the short gaps between back-to-back `BEGIN EXCLUSIVE` transactions because it sleeps up to 100 ms between attempts, and reports `database is locked`. | Hypothesis. Confirm or refute as described under Verification before claiming it. |
| C3 | With a writable handle in the same process, `maybe_defer_fd` keeps every probed journal descriptor. A kept descriptor pins its deleted inode, so more than 64 observed journals reach `deferred raw-open fd cap (64) reached`. | Found by reading `preflight.rs`. Prove with a failing test on the base. |
| C4 | An open reader meeting a persisted hot journal reports `Storage` (`SQLITE_READONLY_ROLLBACK`), or reads through it when the magic is zeroed. | Observed with SQLite controls in `research.md`. |

### Design

One read gate, used by every read on a read-only handle, replaces the preflight hot-journal loop.

1. **Structural preflight stays first.** `open_read_only_guarded` still calls `probe_rollback_journal_once` before SQLite opens, so symlinked, non-file, unreadable and database-header journals are refused at once, with or without a writer. The gate runs the same probe on every pass, so an already open reader now refuses them too, with the same integrity error (FR-009). It no longer decides whether a journal is hot.
2. **Gate.** A new `read_gate.rs` loops under one deadline, entry plus 5 s. Each pass probes the journal, then tries to take SQLite's SHARED lock in a deferred transaction with a zero busy timeout, then, for a hot journal, asks who holds it.
3. **Writer lookup.** A new `writer_lock.rs` answers one of three values for the handle's device and inode. A missing entry in the lock table is not by itself proof that no writer exists.

| Answer | Condition |
| --- | --- |
| `Held` | The table lists a granted `WRITE` lock in SQLite's lock bytes. This is positive evidence in any environment. |
| `Absent` | No such lock, and all of: Linux; the reader is in the initial PID namespace (`/proc/self/ns/pid` reads `pid:[4026531836]`); and the table lists this process's own SHARED lock under the same device and inode. |
| `Unknown` | Everything else. |

4. **Recovery established.** Two observations count, and each needs the same journal stamp on a probe before and after it:
   - SQLite answers `SQLITE_READONLY_ROLLBACK` and no writer is listed. SQLite tests the writer's RESERVED lock itself, so this needs no table visibility.
   - SQLite grants SHARED and the lookup answers `Absent`. This covers the zero-magic journal SQLite would read through.

   Neither is reported from one pass. `Integrity` "requires recovery" needs the same stamp observed this way on every pass for 500 ms. The deadline has no rule that shortens this.
5. **Writer not established.** SQLite grants SHARED, the journal is hot and the lookup answers `Unknown`. An already open reader returns the transaction at once, as on the base. A new open does not accept it and waits for the journal to clear or a writer to be listed.
6. **Deadline.** When a pass at or after the deadline neither returns a transaction nor completes the 500 ms of item 4, that pass names the result. A new open whose last pass is the case of item 5 gets `Storage` "writer not established", which says the journal may need recovery. Every other case is `Storage` "ledger busy".
7. **Where the gate runs.** `open_read_only` (as a new open) and every read operation on the handle it returns (as an open reader). Writable handles keep their present behaviour.
8. **Poll interval.** The gate sleeps 50 µs between passes. This addresses C2 without a longer bound. The operator chose this interval on 2026-12-22 after the comparison in [research](research.md#poll-interval-and-slow-disks).
9. **Descriptor pinning.** Before a journal open, the handle registry releases retained descriptors whose inode has no links left and is not counted by any handle. An already open reader's journal descriptors go into a second retained set that the cap of 64 does not count, so a full cap cannot refuse a read that the base accepted. They are retained under the same rule and never closed early. New opens and header checks meet the same cap as on the base. The order of lookups is in `data-model.md`.

The full pass table is in `data-model.md`. `decide` is a pure function of one pass's observation, the caller kind, the recovery record, the current instant and the deadline, so the deadline rows are tested with exact instants.

### Why a missing lock is trusted only under these conditions

- **PID namespaces.** `/proc/locks` omits a lock whose owner is not visible in the namespace of that `/proc`. Only the initial namespace sees every local process, so any other answers `Unknown`. A process in the initial namespace cannot resolve `/proc/self` through another namespace's `/proc`, so the link read also covers the mount.
- **Identity mismatch.** btrfs subvolumes and some overlay mounts list a different device than `stat` returns, and a sandbox can supply an empty table. The reader holds SHARED at the moment of the lookup, so its own entry must be there. If it is not, the table cannot speak about this file.
- **Non-atomic table.** One read returns about 4 KiB, so a large table is read in pieces and can skip an entry. A lookup that finds neither a writer nor its own lock reads again, at most three reads in all. A lock skipped while the own lock is found is why one lookup never decides: recovery needs 500 ms of consecutive lookups, and at least two.
- **Other hosts.** A writer on another host is not local (spec assumption). A reader may refuse its journal, which fails closed.

The kernel's namespace filtering and the constant `4026531836` come from knowledge of the kernel source and were not measured here (`research.md`). A wrong constant yields `Unknown`, never a false recovery report. The public-API test checks it against an independent oracle.

The per-call maximum for waiting on writers is 5 s for every read-only operation, counting the recovery grace and every lock attempt. Today an open can spend 500 ms and then two separate 5 s waits, which is documented nowhere. The 5 s lock wait and 500 ms grace keep their values.

### Writer side (conditional)

No writer change is planned. It is triggered only if a writer step in a preserved concurrency test fails on the base or the candidate. Record the writer's wait and the commits other writers completed during it.

- If at least one other commit completed during the failed wait, the writer missed a free lock. Replace `busy_timeout` in `SqliteLedger::init` with a `busy_handler` that sleeps 1 ms and gives up after the same 5 s. Add a test for it.
- If no commit completed, a single transaction outlasted the bound. Report upstream. Do not raise the bound inside this story.

The same rule applies to C2. If a failing reader saw no commit during its wait, C2 is refuted, the busy report is accurate and the story goes upstream.

### Exceptions

- **Writer not established.** These conditions answer `Unknown` when no writer is listed: no lock table (missing or permission denied, which includes every non-Linux host such as the shipped macOS binaries); a reader outside the initial PID namespace, which includes most containers, or an unreadable namespace link; and a table without the reader's own lock. A writer in the reader's process or namespace is still listed and accepted.
  - A healthy writer is read by an open reader and waited for by a new open. A new open reports "writer not established" only when the journal outlasts 5 s.
  - An abandoned zero-magic journal is still refused at a new open, but after 5 s as a storage error instead of after 500 ms as recovery required. An open reader reads through it, as on the base. A writer's next committed transaction removes it.
  - A journal SQLite requires rolled back is still recovery required at both.
- **Lock evidence errors.** Not found and permission denied mean unavailable. Any other error reading the table or the namespace link is returned as `Storage` on first occurrence.

### Files

Existing files to change: `crates/handfest-ledger/src/lib.rs` (module declarations), `crates/handfest-ledger/src/preflight.rs`, `crates/handfest-ledger/src/preflight_tests.rs`, `crates/handfest-ledger/src/sqlite.rs`, `crates/handfest-ledger/src/audit.rs`, and `crates/handfest-ledger/src/anchored.rs` for rustdoc only.

Proposed files:

- `crates/handfest-ledger/src/read_gate.rs`, the gate loop and the pure `decide`
- `crates/handfest-ledger/src/read_gate_tests.rs`, scripted and signal-ordered gate tests
- `crates/handfest-ledger/src/writer_lock.rs`, the lookup, its parser and unit tests
- `crates/handfest-ledger/src/sqlite_read.rs`, a child module of `sqlite` holding `open_read_only` and the read methods, so `sqlite.rs` (791 lines) stays under 800
- `crates/handfest-ledger/tests/read_beside_writer_tests.rs`, public-API controls that also compile on the base

`sqlite_tests.rs`, `ledger_tests.rs`, `witness_tests.rs`, `hardening_and_denial_tests.rs` and `preflight_open.rs` are not edited. In `anchored.rs` only the rustdoc of `verify_audit_snapshot_with_witness` and `verify_ledger_witness_checkpoints` changes; no code line does.

Existing tests in `preflight_tests.rs` change only where the loop they call has moved, where `JournalProbe::Hot` gains a value and where a journal probe call gains the caller kind. Existing calls pass the new-open kind. The file also gains the descriptor tests of T003 and T004. Existing assertions keep their strength.

### Requirement coverage

| Requirement | How the design meets it |
| --- | --- |
| FR-001 | The gate returns a committed snapshot beside a non-blocking writer and waits out a blocking writer up to the deadline. A new open beside a journal whose writer is not established waits for it to clear within the same bound. C3 is fixed, and a full descriptor cap does not refuse an open reader. |
| FR-002 | A listed writer excuses its journal. A missing entry counts only with proven visibility. SQLite's rollback answer counts only with an unchanged journal. Both need 500 ms of consecutive passes, so a commit or rollback during inspection, a skipped table entry or a transient `SQLITE_READONLY_ROLLBACK` does not produce the report. |
| FR-003 | The rustdoc of `SqliteLedger`, `open_read_only`, each read method and the two public witness audits in `anchored.rs` states the 5 s per-call maximum and what it counts. The witness audits say that it applies when the ledger is a read-only handle and that reading and verifying the witness file is not counted. The `SqliteLedger` and `open_read_only` rustdoc also state when a writer is not established and what each read then reports. |
| FR-004 | Neither the 5 s value nor the 500 ms value changes. One open now shares a single 5 s deadline across its former two waits. Record the longest wait of any successful call on base and candidate to justify that. A healthy case that needed more goes upstream. The one longer refusal, of a journal whose writer is not established, is FR-007's and uses the same bound. The correction itself is lock-aware classification and a shorter poll. |
| FR-005 | Busy and writer-not-established are `LedgerError::Storage`, recovery is `LedgerError::Integrity`, each with its own message. No new variant. |
| FR-006 | The gate runs at open and before every later read. Recovery is reported when established by SQLite or by a proven `Absent`. Reader locks never count as a writer. |
| FR-007 | `Unknown` with a journal SQLite reads through: a new open refuses at the bound and not before, an open reader returns the snapshot. A blocking writer is reported busy from SQLite's answer alone. |
| FR-008 | The reader stays `SQLITE_OPEN_READ_ONLY` with `query_only`. The gate only stats and reads. |
| FR-009 | Structural refusals run before and inside the gate. Two accepted cases change, both on an open reader: beside an established persisted hot journal, and beside a symlinked, non-file, unreadable or database-header journal. These and the re-reported refusals are in `contracts/README.md`. A journal that clears within the grace stays accepted and symlinked ledgers resolve as before. Errors other than busy and `SQLITE_READONLY_ROLLBACK` leave the gate on first occurrence. |
| FR-010 | The campaign and the three controls under Verification. |
| FR-011 | The guard table under Verification. |
| FR-012 | The four named test files are untouched. `run_audit_tx` stays as a test-only wrapper so `sqlite_tests.rs` keeps its call sites. No test is ignored, serialized, removed or retried. |
| FR-013 | The campaign in `quickstart.md`, declared before it runs. |
| FR-014 | Every listed path is in `crates/handfest-ledger`. Local disposable data only, no network or signing. |

## House rules

- **Seams and ownership.** The journal probe stays in `preflight.rs`, waiting policy in `read_gate.rs` and lock evidence in `writer_lock.rs`. No trait is added. The handle carries a crate-private `LockSource` (the two evidence paths), so tests withhold or supply evidence through the real code. `open_read_only` passes the system paths to a crate-private opener that tests call with others.
- **Fail closed.** Accepting a hot journal needs SQLite's SHARED lock and either a listed writer or, on an already open reader, the base behaviour that FR-007 preserves. Taking a `WRITE` lock needs a descriptor open for writing, so a principal who could fake a writer can already alter the ledger.
- **No new dependency, no `unsafe`, no suppression.** `rusqlite` and `std` suffice.
- **Typed errors.** SQLite results are matched by code and extended code, never by message.
- **Ceilings.** Split the gate into observe and decide functions. Keep production files under 800 lines and test files under 2,000.
- **Coverage.** The lookup body and its parser are compiled for Linux (and the parser for tests). Other targets answer `Unknown`.
- **Deterministic.** No randomness or heuristic. The gate's only time inputs are the deadline and the grace.

## Verification

Declare each load and repetition count before running it. Report every failure. Run base and candidate alternately on the same host. Commands are in `quickstart.md`. Record the PID namespace each run used.

### Base reproduction and cause (FR-010, SC-006)

1. Run stage A on unchanged `4e64623`: 20 rounds of every ledger test binary, per feature set, on ext4 and tmpfs.
2. If stage A shows no disk failure, declare and run stage B, the same with the competing load, 40 rounds. Report both.
3. Copy `read_beside_writer_tests.rs` into a disposable base checkout and run it. It separates the three cases: an exclusive lock without a journal, a live writer's nonempty journal (C1), and a journal left by a killed writer (C4). Expected base results are in `quickstart.md`.
4. For C2 and any writer failure, instrument a disposable base copy to record each failed wait and the commits completed during it. Apply the rule under Writer side.
5. For C3, run the descriptor test against the base registry and record the cap error.

### Deterministic tests and their guards (FR-011, SC-007)

Gate tests use a real read-only connection and real journals. They supply lock evidence through `LockSource`: the real table with a symlink reading `pid:[4026531836]` gives proven visibility in any namespace, and a missing table withholds it. The substitution is sound in these controls because every writer is in the test's own processes or already dead.

| Test | Guard removed on a disposable copy |
| --- | --- |
| Exclusive lock, no journal: busy at open and on an open reader, not before 5 s and within 6 s | The deadline, then the busy message |
| Live uncommitted writer, same and separate process, held past 500 ms: open and audit succeed | The listed-writer acceptance |
| Blocking writer with a journal and no lock table: busy, never recovery or not established | The busy row, replaced by the lookup and classification used after a granted lock |
| Recovery observation, then busy for more than 500 ms, then the same stamp again: no refusal on that pass | The reset of the recovery record |
| Killed writer, zeroed magic, proven visibility, new open and open reader, with and without a second reader: `Integrity`, bytes unchanged | The recovery refusal, then the gate on open readers |
| Killed writer, synced magic, with and without evidence: `Integrity` at both | The `SQLITE_READONLY_ROLLBACK` mapping |
| Killed writer, zeroed magic, no table: new open `Storage` not established, not before 5 s and within 6 s; open reader returns the snapshot | The not-established result, replaced by busy; then the open-reader acceptance |
| Same journal, namespace link reading another value: not established | The namespace condition |
| Same journal, a table without the reader's own lock, or with it under another device: not established | The own-lock condition |
| Live uncommitted writer, no table: open reader returns the snapshot; new open returns it when the writer ends before the bound, else not established | The clean-journal acceptance, then the not-before-deadline condition |
| One recovery observation followed by a listed writer: no refusal | The 500 ms grace, set to zero |
| Journal replaced or removed between the two probes: no refusal | The second probe |
| Deadline with a recovery record younger than 500 ms, clean plus rollback, listed writer plus rollback, changed stamp, or busy after an older record: `Storage`, `ledger busy:` | The deadline rule, replaced in turn by recovery on any rollback code, recovery on any unheld pass, and remembering an earlier pass |
| Lock table lines: reader locks, waiters, other inodes, other devices and other byte ranges do not count; device numbers above 8 bits decode | Each filter in turn |
| Lookup whose first read lacks the own lock and second holds it: `Absent` | The reread |
| Not found and permission denied give `Unknown`; a directory as table gives `Storage` | The error mapping |
| Writer releases on the gate's first busy result: snapshot returned | The retry after busy |
| Symlinked, non-file, unreadable and database-header journals on an open reader, each with and without a live writer: `Integrity`, bytes unchanged | The structural probe inside the gate |
| Attempts during a 200 ms busy window number at least 10 | The 50 µs poll, set to 100 ms |
| More than 64 journal generations beside a writable handle: no cap error | The descriptor release |
| 64 linked retained descriptors, a writable handle, a live writer's journal: an open reader returns the snapshot over several journal generations, and a new open of an uncached ledger still gets the cap error | The second set, replaced by the capped one |
| A linked journal probed by an open reader beside a writable handle stays retained until the last handle drops, and is released once unlinked | The retention, replaced by closing; then the release |

The public-API killed-writer test with zeroed magic runs on the real environment. It expects `Integrity` when both hold: `/proc/2/comm` reads `kthreadd` (the initial namespace), and while a separate read-only connection of the test holds a read transaction, `/proc/locks` lists a lock with the test's process ID and the device and inode that `stat` gives for the ledger. Otherwise it expects the not-established result, with one undecided case. When `/proc/2/comm` cannot be read, `/proc/mounts` shows a `hidepid` option on `/proc` and the second condition holds, the test cannot tell the namespace. It then accepts either exact outcome, requires the new open and the open reader to agree on it, and prints which one was seen. An unreadable name without `hidepid` means another namespace. The second condition covers btrfs subvolumes and overlay mounts, where a correct build cannot prove absence. The test reads the table with its own code until the lock appears, at most 100 times, and closes the connection before it kills the writer. Every branch asserts exact variants and messages and prints which condition decided. The oracle is independent of the lookup and its constant.

The full-cap test fills the process-wide registry, so it runs in a child process of the test binary, as `sqlite_tests.rs` already does for such cases.

Signals and channels order every event between actors. A test that measures a bound holds its lock until the call under test returns.

### Campaign host

By operator decision of 2026-12-22 the full SC-002 and SC-003 campaigns and the FR-004 wait measurement run on a second Linux host with ext4 and tmpfs in the initial PID namespace, because the disk of the development host is shared with unrelated heavy work. They are a condition of the merge, not a step of the implementation run: the operator runs the quickstart script there at the delivered revision and records the revision, host facts, load, counts and every failure log. The merge waits for zero failures. The record counts only when `crates/handfest-ledger` is byte-identical at the measured and the merged revision. A failure, or a healthy wait longer than the bound, returns the story to implementation. Failures seen on the development host are still reported and are not replaced by the campaign.

The workspace gate of the delivery engine keeps temporary test files in memory. It is no evidence about disks.

### Success criteria

| Criterion | Check |
| --- | --- |
| SC-001 | The live-writer and release-before-bound tests pass on Linux ext4, including the held-past-500 ms and separate-process cases. None reports recovery. |
| SC-002 | Zero failures in 20 rounds of every binary, per feature set, on ext4 and tmpfs, 24 threads on six CPUs, fresh `TMPDIR` per process. The operator runs this campaign before the merge, as [campaign host](#campaign-host) states. |
| SC-003 | The four named tests each pass 100 consecutive ext4 runs per feature set under the competing load. |
| SC-004 | The busy and hot-journal tests assert category, elapsed time, unchanged bytes and a successful later audit. |
| SC-005 | Existing tests cover symlink, non-file, unreadable, database-header, WAL, truncated, non-SQLite, replaced path, integrity errors, symlinked ledger and the clearing journal. The new tests add the reader-lock, not-established and writer-held cases. Record the test name per case. |
| SC-006 | The stage A or B record, the three controls and the cause table with each entry marked confirmed or refuted. |
| SC-007 | A removed-guard failure and restored pass for every row of the guard table. |
| SC-008 | Format, locked Clippy and locked tests with default and all features pass. `git diff --stat` against the approval commit shows only listed paths and task marks. Evidence is recorded per brief criterion. No medium or higher finding remains. |
| SC-009 | The withheld-evidence, namespace, own-lock and killed-writer rows above, with unchanged bytes. The record names the three conditions under Exceptions and the test for each. |

This design was prepared without a Rust toolchain. No Rust test was compiled or run.
