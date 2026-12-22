# HF-910 plan: read a ledger beside a healthy writer

## Approach

### Current behaviour (base `4e64623`)

- `open_read_only` (`crates/handfest-ledger/src/sqlite.rs`) calls `open_read_only_guarded`, which calls `check_rollback_journal_sidecar_in` (`crates/handfest-ledger/src/preflight.rs`) before SQLite opens. That check calls a journal hot when any of its first 28 bytes is non-zero, ignores locks and refuses after 500 ms.
- The same open then runs two autocommit reads (`PRAGMA journal_mode` and the `sqlite_master` probe), each with its own 5 s SQLite busy wait.
- Read operations on an open reader (`crates/handfest-ledger/src/audit.rs`, and the revocation reads in `sqlite.rs`) run no journal check. They wait with SQLite's default busy handler, whose sleeps grow to 100 ms.

### Causes

| ID | Cause | Standing |
| --- | --- | --- |
| C1 | A live uncommitted writer holds a journal whose magic is zeroed and whose remaining header is not. Preflight refuses it as requiring recovery. A writer killed at that point leaves the same bytes, so only lock state separates the two. | Observed with SQLite controls in `research.md`. Confirm with the Rust controls on the base. |
| C2 | A reader misses the short gaps between back-to-back `BEGIN EXCLUSIVE` transactions because it sleeps up to 100 ms between attempts, and reports `database is locked`. | Hypothesis. Confirm or refute as described under Verification before claiming it. |
| C3 | With a writable handle in the same process, `maybe_defer_fd` keeps every probed journal descriptor. A kept descriptor pins its deleted inode, so more than 64 observed journals reach `deferred raw-open fd cap (64) reached`. | Found by reading `preflight.rs`. Prove with a failing test on the base. |
| C4 | An open reader meeting a persisted hot journal reports `Storage` (`SQLITE_READONLY_ROLLBACK`), or reads through it when the magic is zeroed. | Observed with SQLite controls in `research.md`. |

### Design

One read gate, used by every read on a read-only handle, replaces the preflight hot-journal loop.

1. **Structural preflight stays first.** `open_read_only_guarded` still calls `probe_rollback_journal_once` before SQLite opens, so symlinked, non-file, unreadable and database-header journals are refused at once, with or without a writer. It no longer decides whether a journal is hot.
2. **Gate.** A new `read_gate.rs` loops under one deadline, entry plus 5 s. Each pass probes the journal and then tries to take SQLite's SHARED lock in a deferred transaction with a zero busy timeout.
   - Lock busy: a writer holds PENDING or EXCLUSIVE. Wait and try again.
   - Lock taken and journal clean: return the transaction.
   - Lock taken, journal hot by preflight's rule, and the kernel lock table lists a writer on this inode: return the transaction.
   - Journal hot, no listed writer, and a second probe shows the same journal: it is unheld. The lock is not accepted, even when SQLite would read through it.
   - Anything else, including a journal that changed between the two probes: wait and try again.
3. **Refusals.** The same journal unheld for 500 ms is `Integrity` with the existing "requires recovery" message. At the deadline the last pass alone decides, and `unheld` needs no minimum age there. If that pass confirmed an unheld journal (no listed writer and the same stamp on the second probe), the result is that `Integrity` error. Every other last pass is `Storage` with a "ledger busy" message, including a clean journal or a listed writer beside `SQLITE_READONLY_ROLLBACK`, and a changed stamp. `SQLITE_READONLY_ROLLBACK` alone never yields the recovery report, and earlier passes are not remembered. A healthy writer that keeps rolling back produces that code transiently (`research.md`).
4. **SQLite stays the authority.** A lock table entry never overrides `SQLITE_READONLY_ROLLBACK`. It only excuses the zero-magic journal that preflight's stricter rule would refuse.
5. **Lock evidence.** A new `writer_lock.rs` reads `/proc/locks` on Linux and looks for a `WRITE` lock on the handle's device and inode inside SQLite's lock bytes. Reader locks and blocked waiters do not count. It writes nothing and needs no new dependency or `unsafe`.
6. **Where the gate runs.** `open_read_only` and every read operation on the handle it returns. Writable handles keep their present behaviour.
7. **Poll interval.** The gate sleeps 1 ms between passes. This addresses C2 without a longer bound.
8. **Descriptor pinning.** Before a journal open, the handle registry releases retained descriptors whose inode has no links left and is not counted by any handle. Nothing else about deferral changes.

The second probe makes the unheld verdict sound for a rollback-journal writer. It holds its lock from before it creates the journal until after it deletes it. A journal present unchanged on both sides of a lock check with no writer listed was therefore not held by a live writer.

`decide` is a pure function of one pass's observation, the unheld record, the current instant and the deadline. The deadline rows are tested on it with exact instants.

The per-call maximum for waiting on writers is 5 s for every read-only operation, counting the recovery grace and every lock attempt. Today an open can spend 500 ms and then two separate 5 s waits, which is documented nowhere. The 5 s lock wait and 500 ms grace keep their values.

### Writer side (conditional)

No writer change is planned. It is triggered only if a writer step in a preserved concurrency test fails on the base or the candidate. Record the writer's wait and the commits other writers completed during it.

- If at least one other commit completed during the failed wait, the writer missed a free lock. Replace `busy_timeout` in `SqliteLedger::init` with a `busy_handler` that sleeps 1 ms and gives up after the same 5 s. Add a test for it.
- If no commit completed, a single transaction outlasted the bound. Report upstream. Do not raise the bound inside this story.

The same rule applies to C2. If a failing reader saw no commit during its wait, C2 is refuted, the busy report is accurate and the story goes upstream.

### Exceptions

- **Writer that cannot be observed.** Non-Linux hosts (the release workflow ships macOS), a writer in another PID namespace or on another host, and filesystems whose lock table device differs from `stat` (btrfs subvolumes, some overlay mounts). FR-007 governs this case over FR-001, FR-002 and the FR-009 accepted cases.
  - *New open*, uncommitted writer's journal: refused as recovery required, as on the base.
  - *Already open reader*, same journal: **a regression.** The base runs no journal check there and returns the committed snapshot. The candidate returns `Integrity` "requires recovery" after 500 ms, although the writer is healthy. A writer that commits or rolls back within that time does not trigger it.
  - A writer that blocks readers is still reported busy, because SQLite proves it.

  The regression is the price of FR-006 there. Without lock evidence an abandoned zero-magic journal and a live writer's journal look the same, and FR-007 requires the refusal when a writer cannot be established. Keeping the base behaviour for open readers would instead let them read through an abandoned journal. Changing that trade needs a ruling on FR-006 and FR-007 in the specification. The public documentation states the limit (FR-003).
- **Lock table read error.** A missing table is no evidence. Any other read error is returned as `Storage` on first occurrence.
- **Abandoned zero-magic journal.** New opens already refuse it. Open readers now refuse it too (FR-006). It stays until a writer's next committed transaction removes it.

### Files

Existing files to change: `crates/handfest-ledger/src/lib.rs` (module declarations), `crates/handfest-ledger/src/preflight.rs`, `crates/handfest-ledger/src/preflight_tests.rs`, `crates/handfest-ledger/src/sqlite.rs`, `crates/handfest-ledger/src/audit.rs`.

Proposed files:

- `crates/handfest-ledger/src/read_gate.rs`, the gate loop with injected probe, lock attempt and writer lookup
- `crates/handfest-ledger/src/read_gate_tests.rs`, scripted and signal-ordered gate tests
- `crates/handfest-ledger/src/writer_lock.rs`, the lock table parser and its unit tests
- `crates/handfest-ledger/src/sqlite_read.rs`, a child module of `sqlite` holding `open_read_only` and the read methods, so `sqlite.rs` (791 lines) stays under 800
- `crates/handfest-ledger/tests/read_beside_writer_tests.rs`, public-API controls that also compile on the base

`sqlite_tests.rs`, `ledger_tests.rs`, `witness_tests.rs`, `hardening_and_denial_tests.rs`, `anchored.rs` and `preflight_open.rs` are not edited.

`preflight_tests.rs` changes only where the loop it calls has moved and where `JournalProbe::Hot` gains a value. Its assertions keep their strength.

### Requirement coverage

| Requirement | How the design meets it |
| --- | --- |
| FR-001 | The gate returns a committed snapshot beside a non-blocking writer at once, and waits out a blocking writer up to the deadline. In-process and other-process writers both appear in the lock table. C3 is fixed. Where the writer cannot be observed, FR-007 governs, as set out under Exceptions. |
| FR-002 | A listed writer excuses its journal. A commit or rollback during inspection changes the second probe or clears the journal. A transient `SQLITE_READONLY_ROLLBACK` is retried at lock acquisition only, before any verification, and never yields the recovery report on its own, at the deadline included. Exceptions are listed above. |
| FR-003 | The rustdoc of `SqliteLedger`, `open_read_only` and each read method states the 5 s per-call maximum and what it counts. The `SqliteLedger` and `open_read_only` rustdoc also state the platform limit: where the writer cannot be observed, an uncommitted writer's journal held for 500 ms is refused as recovery required, at open and on an open reader. |
| FR-004 | Neither the 5 s value nor the 500 ms value changes. One open now shares a single 5 s deadline across its former two waits. Record the longest wait of any successful call on base and candidate to justify that. A healthy case that needed more goes upstream. The correction itself is lock-aware classification and a shorter poll. |
| FR-005 | Busy is `LedgerError::Storage`, recovery is `LedgerError::Integrity`, each with its own message. No new variant. |
| FR-006 | The gate runs at open and before every later read. Reader locks are ignored, so another reader cannot hide a hot journal. |
| FR-007 | No listed writer, or no table, keeps the refusal. An unexpected read error is returned unchanged. |
| FR-008 | The reader stays `SQLITE_OPEN_READ_ONLY` with `query_only`. The gate only stats and reads. |
| FR-009 | Structural refusals run before and inside the gate. The 500 ms grace is kept, except that a journal first confirmed unheld less than 500 ms before the deadline is refused at the deadline. The one accepted case not preserved everywhere is the open reader beside an unobservable uncommitted writer (Exceptions). Symlinked ledgers resolve as before. Errors other than busy and `SQLITE_READONLY_ROLLBACK` leave the gate on first occurrence. |
| FR-010 | The campaign and the three controls under Verification. |
| FR-011 | The guard table under Verification. |
| FR-012 | The four named test files are untouched. `run_audit_tx` stays as a test-only wrapper so `sqlite_tests.rs` keeps its call sites. No test is ignored, serialized, removed or retried. |
| FR-013 | The campaign in `quickstart.md`, declared before it runs. |
| FR-014 | Every listed path is in `crates/handfest-ledger`. Local disposable data only, no network or signing. |

## House rules

- **Seams and ownership.** The journal probe stays in `preflight.rs`, waiting policy in `read_gate.rs` and lock evidence in `writer_lock.rs`. No trait is added. The gate takes closures so tests can order events.
- **Fail closed.** The new acceptance needs positive evidence: SQLite grants SHARED and either the journal is clean or a writer is listed. Taking a `WRITE` lock needs a descriptor open for writing, so a principal who could fake a writer can already alter the ledger.
- **No new dependency, no `unsafe`, no suppression.** `rusqlite` and `std` suffice.
- **Typed errors.** SQLite results are matched by code and extended code, never by message.
- **Ceilings.** Split the gate into observe and decide functions. Keep production files under 800 lines and test files under 2,000.
- **Deterministic.** No randomness or heuristic. The gate's only time inputs are the deadline and the grace.

## Verification

Declare each load and repetition count before running it. Report every failure. Run base and candidate alternately on the same host. Commands are in `quickstart.md`.

### Base reproduction and cause (FR-010, SC-006)

1. Run stage A on unchanged `4e64623`: 20 rounds of every ledger test binary, per feature set, on ext4 and tmpfs.
2. If stage A shows no disk failure, declare and run stage B, the same with the competing load, 40 rounds. Report both.
3. Copy `read_beside_writer_tests.rs` into a disposable base checkout and run it. It separates the three cases: an exclusive lock without a journal, a live writer's nonempty journal (C1), and a journal left by a killed writer (C4). Expected base results are in `quickstart.md`.
4. For C2 and any writer failure, instrument a disposable base copy to record each failed wait and the commits completed during it. Apply the rule under Writer side.
5. For C3, run the descriptor test against the base registry and record the cap error.

### Deterministic tests and their guards (FR-011, SC-007)

| Test | Guard removed on a disposable copy |
| --- | --- |
| Exclusive lock, no journal: busy at open and on an open reader, not before 5 s and within 6 s | The deadline, then the busy message |
| Live uncommitted writer, same and separate process, held past 500 ms: open and audit succeed | The listed-writer acceptance |
| Blocking writer with a journal and no lock table: busy, never recovery | The reset of the unheld clock on a busy lock |
| Journal from a killed writer, zeroed magic, new open and open reader, with and without a second reader: `Integrity`, bytes unchanged | The unheld refusal, then the gate on open readers |
| Journal from a killed writer after cache spill (synced magic): same assertions | The `SQLITE_READONLY_ROLLBACK` mapping |
| Journal replaced or removed between the two probes: no refusal | The second probe |
| Deadline with a last pass of clean journal plus `SQLITE_READONLY_ROLLBACK`, listed writer plus that code, or a changed stamp: `Storage`, `ledger busy:` | The confirmed-unheld condition, replaced by any rollback code or hot journal |
| Deadline with a busy last pass after an earlier rollback code or unheld pass: `Storage` | Deciding on the last pass alone, by remembering either |
| Deadline with a confirmed unheld last pass younger than 500 ms: `Integrity` | The deadline's recovery branch |
| Real read-only connection, real uncommitted writer, lookup returning no evidence: `Integrity` with the recovery message after 500 ms (the outcome chosen for open readers where the writer cannot be observed) | The writer condition on acceptance, so that a granted lock is enough |
| Writer releases on the gate's first busy result: snapshot returned | The retry after busy |
| Lock table lines: reader locks, waiters, other inodes and other byte ranges do not count | Each filter in turn |
| Lock table read error returns `Storage`, a missing table returns recovery | The error mapping |
| Symlinked and database-header journals refused while a writer holds its lock | The structural probe inside the gate |
| Attempts during a 200 ms busy window number at least 10 | The 1 ms poll, set to 100 ms |
| More than 64 journal generations beside a writable handle: no cap error | The descriptor release |

Signals and channels order every event between actors. A test that measures a bound holds its lock until the call under test returns.

### Success criteria

| Criterion | Check |
| --- | --- |
| SC-001 | The live-writer and release-before-bound tests pass on Linux ext4, where the writer is observable, including the held-past-500 ms and separate-process cases. |
| SC-002 | Zero failures in 20 rounds of every binary, per feature set, on ext4 and tmpfs, 24 threads on six CPUs, fresh `TMPDIR` per process. |
| SC-003 | The four named tests each pass 100 consecutive ext4 runs per feature set under the competing load. |
| SC-004 | The busy and hot-journal tests assert category, elapsed time, unchanged bytes and a successful later audit. |
| SC-005 | Existing tests cover symlink, non-file, unreadable, database-header, WAL, truncated, non-SQLite, replaced path, integrity errors, symlinked ledger and the clearing journal. The new tests add the reader-lock, cannot-establish and writer-held cases. Record the test name per case. |
| SC-006 | The stage A or B record, the three controls and the cause table with each entry marked confirmed or refuted. |
| SC-007 | A removed-guard failure and restored pass for every row of the guard table. |
| SC-008 | Format, locked Clippy and locked tests with default and all features pass. `git diff --stat` against the approval commit shows only listed paths and task marks. Evidence is recorded per brief criterion. No medium or higher finding remains. |

This design was prepared without a Rust toolchain. No Rust test was compiled or run.
