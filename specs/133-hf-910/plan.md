# HF-910 plan: read a ledger beside a healthy writer

## Approach

### State of the checkout

Run `hf-910-residual-correction-make--f463a9a4` implemented most of this design and stopped as blocked. Its code and tests are in the checkout. This plan confirms that design, records what the run measured and applies the operator decisions of 2026-12-22. The implementation run that follows checks each finished task against the code before it marks it.

### Current behaviour (base `4e64623`)

- `open_read_only` (`crates/handfest-ledger/src/sqlite.rs`) calls `open_read_only_guarded`, which calls `check_rollback_journal_sidecar_in` (`crates/handfest-ledger/src/preflight.rs`) before SQLite opens. That check calls a journal hot when any of its first 28 bytes is non-zero, ignores locks and refuses after 500 ms.
- The same open then runs two autocommit reads (`PRAGMA journal_mode` and the `sqlite_master` probe), each with its own 5 s SQLite busy wait.
- Read operations on an open reader (`crates/handfest-ledger/src/audit.rs`, and the revocation reads in `sqlite.rs`) run no journal check. They wait with SQLite's default busy handler, whose sleeps grow to 100 ms.
- Writable handles (`SqliteLedger::init` in `sqlite.rs`) wait with the same handler, through a 5 s `busy_timeout`.

### Causes

| ID | Cause | Standing |
| --- | --- | --- |
| C1 | A live uncommitted writer holds a journal whose magic is zeroed and whose remaining header is not. Preflight refuses it as requiring recovery. A writer killed at that point leaves the same bytes. | Confirmed on the base by the Rust controls. |
| C2 | A reader or a writer misses the short gaps between back-to-back transactions because it sleeps up to 100 ms between attempts, and reports `database is locked`. | Confirmed on the instrumented base: most failed waits saw other commits complete. Waits that saw none are the slow-disk limit. |
| C3 | With a writable handle in the same process, `maybe_defer_fd` keeps every probed journal descriptor. A kept descriptor pins its deleted inode, so more than 64 observed journals reach `deferred raw-open fd cap (64) reached`. | Confirmed on the base by a failing test. |
| C4 | An open reader meeting a persisted hot journal reports `Storage` (`SQLITE_READONLY_ROLLBACK`), or reads through it when the magic is zeroed. | Confirmed on the base by the Rust controls: `Storage` for the synced journal, the snapshot for the zeroed one. |

The counts behind the Standing column are in [research](research.md#results-recorded-by-the-earlier-run).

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
7. **Where the gate runs.** `open_read_only` (as a new open) and every read operation on the handle it returns (as an open reader). Writable handles skip it; the only change to them is how they wait ([writer side](#writer-side)).
8. **Poll interval.** The gate sleeps 50 µs between passes. This addresses C2 for readers without a longer bound. The operator chose this interval on 2026-12-22 after the comparison in [research](research.md#poll-interval-and-slow-disks).
9. **Descriptor pinning.** Before a journal open, the handle registry releases retained descriptors whose inode has no links left and is not counted by any handle. An already open reader's journal descriptors go into a second retained set that the cap of 64 does not count, so a full cap cannot refuse a read that the base accepted. They are retained under the same rule and never closed early. New opens and header checks meet the same cap as on the base. The order of lookups is in `data-model.md`.

The full pass table is in `data-model.md`. `decide` is a pure function of one pass's observation, the caller kind, the recovery record, the current instant and the deadline, so the deadline rows are tested with exact instants.

### Why a missing lock is trusted only under these conditions

- **PID namespaces.** `/proc/locks` omits a lock whose owner is not visible in the namespace of that `/proc`. Only the initial namespace sees every local process, so any other answers `Unknown`. A process in the initial namespace cannot resolve `/proc/self` through another namespace's `/proc`, so the link read also covers the mount.
- **Identity mismatch.** btrfs subvolumes and some overlay mounts list a different device than `stat` returns, and a sandbox can supply an empty table. The reader holds SHARED at the moment of the lookup, so its own entry must be there. If it is not, the table cannot speak about this file.
- **Non-atomic table.** One read returns about 4 KiB, so a large table is read in pieces and can skip an entry. A lookup that finds neither a writer nor its own lock reads again, at most three reads in all. A lock skipped while the own lock is found is why one lookup never decides: recovery needs 500 ms of consecutive lookups, and at least two.
- **Other hosts.** A writer on another host is not local (spec assumption). A reader may refuse its journal, which fails closed.

The constant `4026531836` was checked against `linux/nsfs.h`. The kernel's namespace filtering comes from knowledge of the kernel source and was not confirmed ([research](research.md#behaviour-relied-on)). A wrong constant yields `Unknown`, never a false recovery report. The public-API test checks it against an independent oracle.

The per-call maximum for waiting on writers is 5 s for every read-only operation, counting the recovery grace and every lock attempt. At the base an open can spend 500 ms and then two separate 5 s waits, which is documented nowhere. The 5 s lock wait and 500 ms grace keep their values.

### Writer side

The writer correction applies only where measurement shows a writer failing in a preserved concurrency test. That condition is met. The earlier run declared and ran 150 rounds of the witness writers test and 60 of the hardening test on the instrumented base. 10 failed writer waits saw one to five other commits complete, so the writer missed a free lock. 6 saw none ([research](research.md#writer-side-evidence)).

`SqliteLedger::init` therefore installs a `busy_handler` in place of `busy_timeout`. It sleeps 1 ms between attempts and gives up once 5 s of measured time have passed. The error, its category and the bound are those of the base. The handler is in the checkout and stays. It applies to every writable and in-memory handle.

A failed wait that saw no commit no longer stops the story, for writers or readers. It is one transaction or sync outlasting the bound, which is the slow-disk limit of FR-003 (operator decision 3 and the specification's clarifications). The bound is not raised.

### Slow disks

The 5 s includes the time other writers spend syncing to disk. Where one sync takes about 100 ms or more, healthy contention can exceed it and is reported as busy. The "Reading beside a writer" section of the `SqliteLedger` rustdoc in `crates/handfest-ledger/src/sqlite.rs` states this, with the figure and the `ledger busy:` report. `open_read_only` and each read method already refer to that section (FR-003, SC-010). The text is not in the checkout yet.

### Exceptions

- **Writer not established.** These conditions answer `Unknown` when no writer is listed: no lock table (missing or permission denied, which includes every non-Linux host such as the shipped macOS binaries); a reader outside the initial PID namespace, which includes most containers, or an unreadable namespace link; and a table without the reader's own lock. A writer in the reader's process or namespace is still listed and accepted.
  - A healthy writer is read by an open reader and waited for by a new open. A new open reports "writer not established" only when the journal outlasts 5 s.
  - An abandoned zero-magic journal is still refused at a new open, but after 5 s as a storage error instead of after 500 ms as recovery required. An open reader reads through it, as on the base. A writer's next committed transaction removes it.
  - A journal SQLite requires rolled back is still recovery required at both.
- **Lock evidence errors.** Not found and permission denied mean unavailable. Any other error reading the table or the namespace link is returned as `Storage` on first occurrence.
- **Omitted own lock.** While a large lock table changes, a lookup can miss the reader's own lock three times. An open reader then returns the snapshot beside an abandoned zero-magic journal, as on the base (spec assumption). The earlier run saw this once in a gate test that read the live table, and that test now reads a copy. The public-API killed-writer test has to read the live table. The earlier run's records show it only outside the initial PID namespace, where it does not expect `Integrity`. A failure of it on the campaign host counts like any other: nothing is retried, and the record gives the table's size.

### Files

Files that exist at the base and change: `crates/handfest-ledger/src/lib.rs` (module declarations), `crates/handfest-ledger/src/preflight.rs`, `crates/handfest-ledger/src/preflight_tests.rs`, `crates/handfest-ledger/src/sqlite.rs`, `crates/handfest-ledger/src/audit.rs`, and `crates/handfest-ledger/src/anchored.rs` for rustdoc only.

Files this change adds. Each is already in the checkout.

- `crates/handfest-ledger/src/read_gate.rs`, the gate loop and the pure `decide`
- `crates/handfest-ledger/src/read_gate_tests.rs`, scripted and signal-ordered gate tests
- `crates/handfest-ledger/src/writer_lock.rs`, the lookup, its parser and unit tests
- `crates/handfest-ledger/src/sqlite_read.rs`, a child module of `sqlite` holding `open_read_only` and the read methods, which keeps `sqlite.rs` under 800 lines
- `crates/handfest-ledger/tests/read_beside_writer_tests.rs`, public-API controls; the separated controls of FR-010 also compile on the base

`sqlite_tests.rs`, `ledger_tests.rs`, `witness_tests.rs`, `hardening_and_denial_tests.rs` and `preflight_open.rs` are not edited. In `anchored.rs` only the rustdoc of `verify_audit_snapshot_with_witness` and `verify_ledger_witness_checkpoints` changes; no code line does.

Existing tests in `preflight_tests.rs` change only where the loop they call has moved, where `JournalProbe::Hot` gains a value and where a journal probe call gains the caller kind. Existing calls pass the new-open kind. The file also gains the descriptor tests. Existing assertions keep their strength. `preflight.rs` is at 800 lines, so no line can be added to it without removing one.

### Requirement coverage

| Requirement | How the design meets it |
| --- | --- |
| FR-001 | The gate returns a committed snapshot beside a non-blocking writer and waits out a blocking writer up to the deadline. A new open beside a journal whose writer is not established waits for it to clear within the same bound. C3 is fixed, and a full descriptor cap does not refuse an open reader. |
| FR-002 | A listed writer excuses its journal. A missing entry counts only with proven visibility. SQLite's rollback answer counts only with an unchanged journal. Both need 500 ms of consecutive passes, so a commit or rollback during inspection, a skipped table entry or a transient `SQLITE_READONLY_ROLLBACK` does not produce the report. |
| FR-003 | The rustdoc of `SqliteLedger`, `open_read_only`, each read method and the two public witness audits in `anchored.rs` states the 5 s per-call maximum and what it counts. The witness audits say that it applies when the ledger is a read-only handle and that reading and verifying the witness file is not counted. The `SqliteLedger` and `open_read_only` rustdoc also state when a writer is not established and what each read then reports. The `SqliteLedger` section states the [slow-disk limit](#slow-disks). |
| FR-004 | Neither the 5 s value nor the 500 ms value changes. One open now shares a single 5 s deadline across its former two waits, and a writable handle keeps 5 s for its lock waits. The correction is lock-aware classification and shorter polls. The one longer refusal, of a journal whose writer is not established, is FR-007's and uses the same bound. The operator measures the longest successful wait on base and delivered revision on the campaign host ([method](#wait-measurement)); this run prepares it and records it as open. A healthy case that needs more than the bound there returns the story to implementation. |
| FR-005 | Busy and writer-not-established are `LedgerError::Storage`, recovery is `LedgerError::Integrity`, each with its own message. No new variant. |
| FR-006 | The gate runs at open and before every later read. Recovery is reported when established by SQLite or by a proven `Absent`. Reader locks never count as a writer. |
| FR-007 | `Unknown` with a journal SQLite reads through: a new open refuses at the bound and not before, an open reader returns the snapshot. A blocking writer is reported busy from SQLite's answer alone. |
| FR-008 | The reader stays `SQLITE_OPEN_READ_ONLY` with `query_only`. The gate only stats and reads. |
| FR-009 | Structural refusals run before and inside the gate. Two accepted cases change, both on an open reader: beside an established persisted hot journal, and beside a symlinked, non-file, unreadable or database-header journal. These and the re-reported refusals are in `contracts/README.md`. A journal that clears within the grace stays accepted and symlinked ledgers resolve as before. Errors other than busy and `SQLITE_READONLY_ROLLBACK` leave the gate on first occurrence. |
| FR-010 | The campaign and the three controls under Verification. |
| FR-011 | The guard table under Verification. |
| FR-012 | The four named test files are untouched. `run_audit_tx` stays as a test-only wrapper so `sqlite_tests.rs` keeps its call sites. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. |
| FR-013 | The campaign in `quickstart.md`, declared before it runs: stage A on the base and every development-host run already recorded, then base and delivered revision alternating on the campaign host, on disk and in memory, default and all features. Every failure is reported. The workspace gate keeps temporary files in memory and is no evidence about disks. |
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

### Where each check runs

By operator decision 2 of 2026-12-22 the evidence is split.

| Place | Runs | Leaves open |
| --- | --- | --- |
| Implementation run, development host | Deterministic controls, guard removals, workspace gates, one round of the campaign scripts, the measurement patches | SC-002, SC-003 and the FR-004 figures |
| Campaign host, by the operator, at the delivered revision | The SC-002 and SC-003 campaigns and the FR-004 measurement | Nothing; the merge waits for it |

On the development host, whose disk is shared with unrelated work, two kinds of failure are reported with their logs, do not stop the run and meet no criterion: a preserved test that fails only because a lock wait exceeded the bound (`ledger busy` or `database is locked`), and, in a disk-backed run only, the same for `opens_and_audits_during_back_to_back_transactions_stay_consistent`, which stays unchanged. Every other failure, such as an integrity error, a recovery report or a wrong count, is a defect on either host. The workspace gates of SC-008 must pass.

**Ceiling overrun.** A busy or not-established call that returns the right error one second or more after the bound is neither of the two kinds. The specification classes it as a defect on either host. This host has shown it: in round 27 of the instrumented candidate run, a new open whose writer was not established took 6.44 s and an open reader beside a blocking writer took 6.38 s ([research](research.md#results-recorded-by-the-earlier-run)). The cause was not established. If it happens again, the run keeps the log, records the call, elapsed time and load, and looks for the cause in the crate. It changes no assertion and repeats nothing to get a pass: a later pass does not replace the failure. The task stays unmarked until a correction in the crate accounts for it. If none is found, the run stops and reports to the operator. Treating such an overrun like the two kinds above would need a change to the specification.

### Base reproduction and cause (FR-010, SC-006)

The base campaign and controls are done and are not repeated ([research](research.md#results-recorded-by-the-earlier-run)). Stage A recorded disk failures and none in memory, so stage B was not needed to reproduce. The controls separate an exclusive lock without a journal, a live writer's nonempty journal (C1) and a journal left by a killed writer (C4). C2 rests on the instrumented base copy and C3 on the descriptor test run against the base registry. The implementation run copies these results, with revision, host, filesystems, load, repetitions and every failure, into its run notes.

### Deterministic tests and their guards (FR-011, SC-007)

Gate tests use a real read-only connection and real journals. They supply lock evidence through `LockSource`, or script the lookup. A copy of the system table, taken while a ledger read held SHARED, with a symlink reading `pid:[4026531836]`, gives proven visibility in any namespace; a missing table withholds it. A copy cannot lose an entry while other tests change their locks. The substitution is sound in these controls because every writer is in the test's own processes or already dead.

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
| A blocked read-only handle and a blocked writable handle each take the lock within 40 ms of its release | The 50 µs poll, set to 100 ms; then the writer handler, replaced by the base `busy_timeout` |
| A blocked writable handle fails as `database is locked` no earlier than 5 s and within 6 s | The handler's time limit, doubled |
| More than 64 journal generations beside a writable handle: no cap error | The descriptor release |
| 64 linked retained descriptors, a writable handle, a live writer's journal: an open reader returns the snapshot over several journal generations, and a new open of an uncached ledger still gets the cap error | The second set, replaced by the capped one |
| A linked journal probed by an open reader beside a writable handle stays retained until the last handle drops, and is released once unlinked | The retention, replaced by closing; then the release |

The public-API killed-writer test with zeroed magic runs on the real environment. It expects `Integrity` when both hold: `/proc/2/comm` reads `kthreadd` (the initial namespace), and while a separate read-only connection of the test holds a read transaction, `/proc/locks` lists a lock with the test's process ID and the device and inode that `stat` gives for the ledger. Otherwise it expects the not-established result, with one undecided case. When `/proc/2/comm` cannot be read, `/proc/mounts` shows a `hidepid` option on `/proc` and the second condition holds, the test cannot tell the namespace. It then accepts either exact outcome, requires the new open and the open reader to agree on it, and prints which one was seen. An unreadable name without `hidepid` means another namespace. The second condition covers btrfs subvolumes and overlay mounts, where a correct build cannot prove absence. The test reads the table with its own code until the lock appears, at most 100 times, and closes the connection before it kills the writer. Every branch asserts exact variants and messages and prints which condition decided. The oracle is independent of the lookup and its constant.

The full-cap test fills the process-wide registry, so it runs in a child process of the test binary, as `sqlite_tests.rs` already does for such cases.

Signals and channels order every event between actors. A test that measures a bound holds its lock until the call under test returns.

### Campaign host

By operator decision 2 of 2026-12-22 the full SC-002 and SC-003 campaigns and the FR-004 wait measurement run on a second Linux host with ext4 and tmpfs in the initial PID namespace. They are a condition of the merge, not a step of the implementation run. The operator runs the quickstart blocks on a clean checkout of the delivered revision and records the revision, the tree hash of `crates/handfest-ledger`, host facts, load, counts and every failure log. The merge waits for zero failures. The record counts only while `crates/handfest-ledger` is byte-identical at the measured and the merged revision. A failure, or a healthy wait longer than the bound, returns the story to implementation. Failures seen on the development host are still reported and are not replaced by the campaign.

### Wait measurement

Load declared here, before any run: 20 rounds of every ledger test binary for each feature set on ext4, 24 test threads on six CPUs, under the quickstart competing load, base and delivered revision alternating.

The implementation run writes two disposable patches, `.brokkr/state/hf910/fr004-base.patch` and `fr004-candidate.patch`, and the operator takes them to the campaign host. Neither is committed, and both are applied only to disposable copies.

**Which lines count.** Many tests hold locks on purpose, some past 5 s, so a line must say whose wait it is. Each patch gives the ledger of every measured test a file name of its own that begins `measured-`, replacing the old name wherever that test uses it and changing no assertion. The back-to-back test seeds its ledger through a shared helper, so its patch renames the seeded file. Each line holds the revision label (`base` or `cand`, written into that patch), the process ID, the ledger's file name, the statement or figure, the outcome and the time. Only lines whose file name begins `measured-` count. That leaves out every deliberate control in the other tests. All binaries still run, so the load is the declared one.

| Measured test | Revisions |
| --- | --- |
| The four preserved tests that SC-003 names | both |
| `concurrent_multi_thread_open_on_fresh_database_initializes_schema_cleanly` (writable opens of one fresh database) | both |
| `concurrent_connections_enforce_delete_journal_and_atomic_quota_without_race` (two writers) | both |
| `opens_and_audits_during_back_to_back_transactions_stay_consistent` | delivered revision only, reported apart: the campaign base has no such test |

Two preserved tests contain a short deliberate step. The transient-journal test plants a journal for about 30 ms, and the snapshot isolation test holds its read for 50 ms against a writer. Their lines count and are far below the bound.

**What is timed.** Both patches log at the same statements, so each line has a ledger.

| Figure | Base `4e64623` | Candidate | Bound |
| --- | --- | --- | --- |
| Read-only call | The preflight journal loop plus each statement that takes SHARED | Entry of `ReadGate::begin_with` to the returned transaction | 5 s per call |
| Writable lock wait, every write | `BEGIN EXCLUSIVE` of the four write paths in `sqlite.rs` | the same statements | 5 s per lock wait |
| Writable lock wait, writable open | `BEGIN IMMEDIATE` of the schema check (`verify_existing_schema` or `initialize_or_verify_schema` in `schema.rs`), `PRAGMA journal_mode = DELETE` and the `COMMIT` of that schema transaction | the same statements | 5 s per lock wait |
| Writable lock wait, read on a writable handle | The first statement of its transaction that reads | the same statements | 5 s per lock wait |
| Recovery observation | not applicable | The longest time one recovery record lived before another observation cleared it | 500 ms grace |

A base figure for a writable handle is the time of the whole statement. It is marked as an upper bound, because it includes work and syncs. The candidate logs that time too and, beside it, the largest elapsed time its busy handler saw inside the statement, which is the wait figure. A wait that gave up is listed as failed.

A successful candidate call cannot wait much past 5 s, so what refutes the bound is a healthy call or writer that fails as busy under this load. A live writer reported as needing recovery refutes the grace.

### Success criteria

| Criterion | Check |
| --- | --- |
| SC-001 | The live-writer and release-before-bound tests pass on Linux ext4, including the held-past-500 ms and separate-process cases. None reports recovery. |
| SC-002 | The operator runs 20 rounds of every binary, per feature set, on ext4 and tmpfs, 24 threads on six CPUs, fresh `TMPDIR` per process, with zero failures before the merge. This run shows with one round that the script builds, runs every binary and reports a failure, and records the campaign as open. |
| SC-003 | The operator runs the four named tests 100 consecutive times each on ext4, per feature set, under the competing load. This run shows that each runs and that a skipped one is reported, and records the campaign as open. |
| SC-004 | The busy and hot-journal tests assert category, elapsed time, unchanged bytes and a successful later audit. The one-second ceiling above the bound stays, also inside the SC-002 campaign. An overrun on the development host is [a defect](#where-each-check-runs). |
| SC-005 | Existing tests cover symlink, non-file, unreadable, database-header, WAL, truncated, non-SQLite, replaced path, integrity errors, symlinked ledger and the clearing journal. The new tests add the reader-lock, not-established and writer-held cases. Record the test name per case. |
| SC-006 | The recorded stage A, the three controls, the cause table and every development-host failure. The candidate campaigns and the FR-004 figures are recorded as open with the campaign host as their source, and no result is claimed for them. |
| SC-007 | A removed-guard failure and restored pass for every row of the guard table. |
| SC-008 | Format, locked Clippy and locked tests with default and all features pass. `git diff --stat` against the approval commit shows only listed paths and task marks. Evidence is recorded per brief criterion, campaign items as open. No medium or higher finding remains. |
| SC-009 | The withheld-evidence, namespace, own-lock and killed-writer rows above, with unchanged bytes. The record names the three conditions under Exceptions and the test for each. |
| SC-010 | The `SqliteLedger` rustdoc states the limit, the figure of about 100 ms per sync and the `ledger busy:` report. Check with `grep -n '100 ms' crates/handfest-ledger/src/sqlite.rs` and by reading the section. No test binds prose. |

### Integration

HF-109 has merged into main and HF-107 is still in review. Neither's merged source is in this checkout, so nothing is claimed for them. At integration, and again if HF-107 merges first:

1. `git diff --exit-code <measured> <merged> -- crates/handfest-ledger`. Any difference voids the campaign record: repeat SC-002, SC-003 and the FR-004 measurement at the merged revision.
2. Run format, Clippy and tests with default and all features at the merged revision.
3. Every read operation of a read-only handle that either story adds or changes must start through `begin_read`; any new writable open or lock wait must go through `SqliteLedger::init`, so it keeps the bound.
4. The four preserved test files keep their assertions and the four SC-003 tests keep their names. The HF-107 candidate `5c1d37e` replaced two direct calls in the concurrent hardening test with a helper that retries storage errors. FR-012 forbids that; if the merged tree has it, take it to the operator.
5. Check new ledger error variants, schema or receipt changes and command-line error classification against the four changed reports in [contracts](contracts/README.md#compatibility).

No Rust was compiled or run for this revision of the plan. Test and measurement statements about the checkout come from the earlier run's records.
