# HF-910 research

## Decision

Classify a journal with lock evidence, in one bounded gate that every read-only operation passes through. Readers ask again every 50 µs and writers every 1 ms, under the same 5 s. What a slow disk can still exceed is stated, not hidden.

No single lookup decides against an abandoned journal: an open reader returns a snapshot beside an unlisted writer only where the environment rules out a proof of absence, or where every lookup over the whole 500 ms grace missed its own lock. Lookups are at least 1 ms apart, while the lock is still asked for every 50 µs. At the bound, SQLite's last answer decides between busy and writer not established. The descriptor registry's mutex guards memory only, and a mutex per inode that owns that inode's retained descriptors keeps the protection of SQLite's POSIX locks.

SQLite already separates a hot journal from a writer's journal: it needs a non-empty journal with a non-zero first byte and no RESERVED lock. Handfest's preflight is stricter, because it also refuses a journal whose magic is zeroed. The design keeps that refusal for abandoned journals where the reader can prove no writer holds them, excuses a listed writer, and otherwise follows FR-007. A missing lock table entry alone proves nothing.

### Evidence gathered in design

Disposable databases on ext4, Linux 7.0, Python's SQLite 3.46.1. The crate then bundled SQLite 3.46.0 through `libsqlite3-sys` 0.30.1; since main `c529404` it bundles 3.54.1, on which they were [repeated](#repeated-on-the-merged-checkout). The Rust controls repeat them in the implementation run.

| State | Journal header | `/proc/locks` on the database | Read-only new or open connection |
| --- | --- | --- | --- |
| Live uncommitted update | 8 zero bytes, then non-zero nonce and sizes | `WRITE` on byte 1073741825, `READ` on the shared range | reads the committed snapshot |
| Same writer killed | unchanged | none | reads the committed snapshot |
| Live update after cache spill | magic `d9d505f920a163d7` | `WRITE` on 1073741824 to 1073742335 | `SQLITE_BUSY` |
| Same writer killed | unchanged | none | `SQLITE_READONLY_ROLLBACK`, also beside a second reader |
| Live exclusive, no write | no journal | `WRITE` on 1073741824 to 1073742335 | `SQLITE_BUSY` |

Database and journal bytes were unchanged after the read-only attempts against the three killed writers. A writer in the reader's own process appeared in the table with the same entries.

### Visibility of writers

Measured in a disposable directory outside the worktree, Python SQLite 3.46.1, in a non-initial PID namespace (`pid:[4026534006]`):

- While a read-only connection held SHARED, `/proc/locks` listed its `POSIX READ` lock on 1073741826 to 1073742335 with its own process ID and the device and inode that `stat` returned. A child process's uncommitted writer was listed too. So a positive control works, and writers in the same or a descendant namespace are visible even here.
- A journal of real magic followed by junk gave `SQLITE_READONLY_ROLLBACK`. A zeroed magic and ten zero bytes were read through.
- With 300 locks held, a 1 MiB `read` of `/proc/locks` returned at most 4,081 bytes, so the table took four reads. A larger buffer cannot make the read atomic.
- The analysis phase measured the effect: with 24 processes churning locks and a small first read, a lock held throughout was missing from 2,207 of 50,000 lookups.

`unshare` failed in this box, so the omission of an outer namespace's locks was not reproduced.

### Behaviour relied on

The design first took these from knowledge of the SQLite pager and the Linux kernel. The earlier run checked them. In the bundled SQLite 3.46.0 the hot-journal check uses `F_GETLK` on the RESERVED byte and treats a journal it cannot open as hot, and the EXCLUSIVE lock is taken before the journal magic is written. `PID_NS_INIT_INO` is `0xEFFFFFFC` in `linux/nsfs.h`. The namespace filtering of `fs/locks.c` was not confirmed: no kernel source was available.

- A writer writes the journal magic only after it has the EXCLUSIVE lock, under `synchronous = FULL`.
- SQLite's hot-journal check asks for the RESERVED lock with `F_GETLK`, which sees holders in any PID namespace. When it then cannot open the journal, it assumes the journal is hot. This explains the transient results below.
- `/proc/locks` skips a lock whose owner has no process ID in the namespace of that `/proc` (`fs/locks.c`).
- The initial PID namespace has inode `0xEFFFFFFC`, which the link shows as `pid:[4026531836]`. The campaign host confirms it with `readlink /proc/self/ns/pid`.

### Transient rollback-required results

A healthy writer in a second process looped a transaction, one `INSERT` and `ROLLBACK` on ext4. A zero-timeout read-only connection probed the journal, took a read lock, looked up the writer and probed again, for 8 s per writer mode (SQLite 3.46.1).

| Writer mode | Attempts | `SQLITE_READONLY_ROLLBACK` | Of those: writer listed | Of those: confirmed unheld |
| --- | --- | --- | --- | --- |
| `BEGIN IMMEDIATE` | 53,053 | 96 | 96 | 0 |
| `BEGIN EXCLUSIVE` | 75,983 | 0 (69,643 `SQLITE_BUSY`) | 0 | 0 |

The analysis phase's separate control saw the same code 9,847 times in about 613,000 attempts with `IMMEDIATE` and none with `EXCLUSIVE`. So one such result is no proof of a persisted journal. The design reports recovery only from two observations of one journal stamp at least 500 ms apart with nothing against them. Passes between them may keep the record without observing the journal abandoned: an unasked pass that SQLite refused, and, after a proof of absence, an unproven or unasked pass that it granted. Every other pass that is not itself an observation clears it ([pass order](data-model.md#pass-table)). So one transient answer cannot establish recovery. The explanation that SQLite's hot check races the journal deletion is recalled, not read from the source. These controls are Python and do not replace the Rust tests.

### Poll interval and slow disks

The operator compared reader intervals on a second host with a fast disk: 126 rounds, 504 test runs per option, no failure for any. The longest reader wait was 1.72 s at 1 ms, with 102 waits above 1 s, and 0.53 s at 50 µs, with none above 1 s. Pausing writers for 2 ms or 5 ms after a commit gave 0.50 s and 0.43 s and was not chosen, because it slows every writer.

A second comparison delayed each `fsync` and `fdatasync` through a preloaded library, on the same binaries. The counts are failed runs of the four preserved tests' binaries. The samples are small.

| Added delay per sync | 1 ms poll | 50 µs poll |
| --- | --- | --- |
| none | 0 of 8 | 0 of 8 |
| 100 ms | 8 of 10 | 2 of 8 |
| 200 ms | 8 of 8 | 4 of 8 |
| 300 ms | 16 of 16 | 9 of 12 |
| 500 ms | 16 of 16 | 12 of 16 |

At 100 ms the failures left at 50 µs were in `audit_snapshot_stays_consistent_under_concurrent_writes`. A further run with the writer handler also at 50 µs gave no clear gain: at 200 ms the concurrent writers test failed 10 of 10 with the 1 ms writer handler and 9 of 10 with 50 µs. So on a disk where one sync takes about 100 ms or more, healthy contention can exceed the 5 s bound. The busy report is then accurate. This story does not raise the bound, and the public documentation states the limit.

### Results recorded by the earlier runs

The first table is from run `hf-910-residual-correction-make--f463a9a4`. [Later evidence](#evidence-against-the-26f7d9c-design) is from the run that followed it and from the campaign host.

Run `hf-910-residual-correction-make--f463a9a4`, 2026-12-22. Development host: Linux 7.0.0-38-generic, ext4 and tmpfs, 24 test threads on CPUs 8 to 13, fresh `TMPDIR` per process, a shared host with unrelated load, outside the initial PID namespace. Logs are in `.brokkr/state/hf910` of this checkout and are not committed.

| Run | Revision and load | Result |
| --- | --- | --- |
| Stage A (`stageA.txt`): 20 rounds of all 7 ledger test binaries, default and all features | base `4e64623`, no added load | disk: 20 of 280 processes failed (hardening 12, ledger 4, unit 3, witness 1). Memory: 0 of 280. |
| Instrumented base (`instr-base.txt`): 20 rounds, all binaries, default features | base, no added load | disk: 2 of 140 processes failed (hardening). Memory: 0 of 140. |
| Instrumented base (`instr-base-load.txt`): 40 rounds, default features, ext4 | base, competing load | 36 of 280 processes failed. |
| Separated controls, earlier version of the file (`base-controls-default.log`) | base, public-API file | 4 tests failed, 1 passed. |
| Separated controls (`base-controls-full.log`) | base, public-API file | 11 tests failed, 3 passed. Exclusive lock without a journal: `database is locked` after 5.0 s. Live writer's journal, new open: recovery required after 500 ms; open reader: snapshot. Killed writer, synced magic: recovery required at open, a storage error on an open reader. Killed writer, zeroed magic: recovery required at open, snapshot on an open reader. |
| Descriptor test (`t003-base.log`) | base registry | Failed at journal generation 64 with `deferred raw-open fd cap (64) reached`. |
| Full campaign (`sc002.txt`), default features only | `4e64623` and candidate `0b453f9` | Base: disk 10 of 140 failed, memory 0 of 140. Candidate: disk 4 of 160, memory 1 of 160. |
| Instrumented candidate (`instr-cand.txt`): 30 rounds, all binaries, default features, ext4 | copy of `0b453f9`, no added load | 9 of 240 processes failed, [listed below](#candidate-failures). |
| Prototypes under load (`variants.txt`): 15 rounds, the concurrency tests of 4 binaries, 60 processes for each option, ext4 | instrumented copies of `0b453f9`, competing load | Failed processes: 1 ms reader poll 2 (back-to-back overrun); 50 µs, the chosen poll, 1 (back-to-back overrun); 2 ms writer pause 1 (hardening, `ledger busy`); 5 ms pause 0. |
| Prototypes, ambient (`variants-ambient.txt`): 20 rounds, 80 processes for each option, ext4 | the same, no added load | 1 ms poll 4 (hardening 2 and ledger 2, `ledger busy`); 50 µs 0; 2 ms pause 1 (the preserved ledger test's own 10 s writer timer); 5 ms pause 2 (that timer 1, back-to-back overrun 1). |

The writer-side run is in [the next section](#writer-side-evidence). Guard removals fail on purpose and are not listed. The instrumented copies write a log line for every wait, so their counts are not comparable with the uninstrumented runs.

Stage A's disk failures were `database is locked`, in preserved tests, in fresh writable opens and in a child process of a quota test, and the base recovery refusal of a live writer's journal (C1, C2).

### Candidate failures

No candidate run so far meets SC-002 or SC-003.

- `sc002.txt`, five processes: three lock waits over the bound in the preserved hardening and witness tests, and two gate tests that depended on machine load (a journal reported as needing recovery when it should have cleared, and a live lock table that omitted the reader's own lock).
- `instr-cand.txt`, nine processes: the preserved ledger snapshot test twice and the preserved hardening test twice (`ledger busy`); the clearing-journal gate test once (recovery reported); and the public-API file four times. Three of those four are overruns of `opens_and_audits_during_back_to_back_transactions_stay_consistent` (rounds 20, 21 and 23).
- The fourth, round 27, is two ceiling overruns: `killed_writer_journal_with_zeroed_magic_follows_what_the_reader_can_prove` (new open not established, 6.44 s) and `blocking_writer_with_a_journal_is_busy_at_open_and_on_an_open_reader` (open reader, 6.38 s). Both returned the right error, later than the one-second ceiling above the bound. That public-API binary took 20 s where it usually took about 10 s, and the hardening binary of the same round took 59 s. The cause was not established. The [plan](plan.md#where-each-check-runs) says how a recurrence is handled.
- The prototype runs, in the table above. The 50 µs prototype is the closest to the committed poll.

`5396d22` made the two load-dependent gate tests independent of load. The earlier run later stopped as blocked when the back-to-back test exceeded the reader bound under heavy disk load. That log is not in `.brokkr/state/hf910`; the record is the stopped run's report.

### Evidence against the `26f7d9c` design

**Campaign host, `26f7d9c`** (ext4 and tmpfs, initial PID namespace, kernel 7.0.14-30-pve; logs, scripts and the declaration in `.brokkr/state/hf910/campaign-26f7d9c`). SC-002: base 0 of 560 processes failed, candidate 2 of 640. SC-003: 0 of 800 failed, none skipped. FR-004 under load: base 20 of 280 failed, candidate 0 of 320; longest successful candidate read-only call 1.71 s, writer wait 0.50 s, recovery record 50 ms. This is evidence for `26f7d9c` only.

Both failures are `killed_writer_journal_with_zeroed_magic_follows_what_the_reader_can_prove` on an open reader. In `s2.3.1.cand.default.shm.read_beside_writer_tests-*.log` the oracle reported absence provable, the new open refused after 506 ms, the first open reader returned `Ok(1)` after 233 ms, and the next two reads of the same run refused after about 500 ms. So lookups proved absence for 233 ms and one lookup then did not.

**Campaign host, `855e1b0`** (early campaign, reported by the operator; logs not in this checkout): 3 of 80 candidate runs of that binary returned the snapshot after 239, 444 and 168 ms.

**Development host** (reported by the operator, not rerun): a held lock was missed in 0.4 to 3 percent of single reads under lock churn, and no three misses in a row were seen in about 1,400 lookups.

**Review at `26f7d9c`** (`review-780.json`): the ceiling overrun recurred under load 160 to 200. An instrumented copy showed gate calls of 5.47 to 5.99 s, mutex holds up to 916 ms and queues up to 807 ms, and one 2.45 s stall of the SHARED attempt that no crate lock explains. Lookups stalled up to 230 ms. The failing runs' exact elapsed values were not saved.

### Findings of the tasks phase

The tasks phase of this run returned the design of `57d8826` with three findings and changed nothing.

| ID | Finding | Correction |
| --- | --- | --- |
| T1, high | The release took shared (`Arc`) handles of retained descriptors and `fstat`ed them unlocked. A drain and a new registration could intervene, and the release's drop was then the last one: a close of a counted inode, which drops SQLite's locks. | Descriptors are never shared. They are reached and closed only under their inode's slot, so no close can follow the protection. |
| T2, medium | The drain claimed every retained inode at once and ended the claims after closing, so one ledger's close held back another's registration. | One slot at a time, busy slots skipped, none held across another's close. |
| T3, low | A pending writer does not wait for claims, so an access that reserved nothing could retain at the cap. | It does so and fails closed; the bound is stated as 64 plus the accesses in flight. |

The POSIX step of T1 was checked by the tasks phase with a Python probe: closing a second descriptor of the file removed the listed `WRITE` lock. The interleaving comes from reading the design.

The design relies on `open_conn` taking no file lock, because a writable connection is opened before its registration. Probe in `.brokkr/state/hf910/design-open.2DTxcX` (Python SQLite 3.46.1, rollback-journal database on ext4): `/proc/locks` listed no lock of the process on the file after a read-write or read-only open, and its `READ` lock after the first read. The result was [repeated](#repeated-on-the-merged-checkout) on 3.54.1; the held-close test takes its lock after registration and does not depend on it.

### Findings of the analysis

The analysis of `59aa471` found three low points. The first two are design errors and are corrected here. The third concerns task order: the plan now states that the baseline is recorded before any change to the crate, and the task list has to carry it in its dependencies.

| Point | Correction | Simpler or other choice not taken |
| --- | --- | --- |
| A failed `fstat` of a new descriptor was given `Storage`, a seventh changed report that FR-005 and FR-009 do not allow | The descriptor is still left open and any reservation given back, but the call returns the base's `Integrity` error and text (`preflight.rs`, `inspect_sqlite_header_from_file` and `read_rollback_journal_from_file`) | `Storage` would need a change of the specification and of its six changed reports. Closing the descriptor, as the base does, can drop SQLite's lock on a counted ledger |
| An open reader's journal probe could be read as reserving a place under the cap | Only an access that the capacity check applies to reserves. `retain_regular_file` puts a reader's descriptor in `reader_journal_fds`, which the cap does not count | Counting reader probes would make a new open fail at 63 retained descriptors where the base accepts it |

### Where the registry lock is held

Read from `preflight.rs` at the starting commit. The mutex is held across the journal `stat`, the `fstat` of every retained descriptor, the open, read and close of the journal and the ledger header, the read-only `open_conn` and the writable `open_conn`.

It is **not** held while `SqliteLedger::init` runs. `PendingWriterGuard::commit` consumes the guard, so its `MutexGuard` drops when `open_writable_guarded` returns, and `open` and `open_existing` (`sqlite.rs`) call `init` after that. FR-016 and SC-012 are unaffected: the lock is still held across the connection open, and SC-012's case of a writable open waiting for a writer's lock is built with an `open_conn` that waits for one.

### Release without a sync

Measured in a disposable directory (`.brokkr/state/hf910/design-sync.h5pYeX`), Python SQLite 3.46.1 under `strace`, on ext4, with the SQL of `SPILLED_WRITE`.

| Writer | Journal magic | Read-only reader | Syncs before release | Syncs during `ROLLBACK` |
| --- | --- | --- | --- | --- |
| `synchronous = FULL` | `d9d505f920a163d7` | `database is locked` | 3 | 1 |
| `PRAGMA synchronous = OFF` first | `d9d505f920a163d7` | `database is locked` | 0 | 0 |

So the same case, a blocking writer with a real journal, releases without waiting for the disk's sync. The result was [repeated](#repeated-on-the-merged-checkout) on 3.54.1, and the changed test observes it in Rust.

### Writer-side evidence

Declared and run on the instrumented base (`t019.txt`, waits in `waits-base-writer.log`): 150 rounds of the witness writers test and 60 of the hardening writers test, ext4, CPUs 8 to 13, competing load, commits counted only after they completed. 25 of 150 witness rounds and 0 of 60 hardening rounds failed, with `database is locked` or the base recovery refusal.

| Failed waits | Saw another commit complete | Saw none |
| --- | --- | --- |
| Writer lock waits | 10, with one to five commits | 6 |
| Reader lock waits | 15 | 3 |

So writers, like readers, miss free moments while SQLite's handler sleeps up to 100 ms. This is the condition for replacing the writers' `busy_timeout`. A handler polling at 50 µs for writers gave no clear gain over 1 ms ([Poll interval and slow disks](#poll-interval-and-slow-disks)), so writers poll every 1 ms.

SQLite passes its handler a retry count. Measured with Python on SQLite 3.46.1: the count starts again for a separately prepared statement and continues across two lock waits of one statement. The handler times from the count's zero, so two waits inside one statement share 5 s. SQLite's own timeout handler works from the same count, so this is unchanged from the base and only ever shortens a wait.

### Repeated on the merged checkout

The specify pass of 2026-12-23 repeated the library observations with probes against the 3.54.1 library of the crate build, on ext4 ([table](spec.md#confirmed-on-the-merged-checkout); `.brokkr/state/hf910/specify-sqlite.OwnWlw`). The design pass of the same day built a shared library from the same build's `libsqlite3.a` and ran two of the probes again (`.brokkr/state/hf910/design-obs.t4kOSJ`, outside the initial PID namespace).

| Observation the design rests on | 3.54.1 |
| --- | --- |
| Live, killed and planted journals; own-process writer; which journals need rollback, also when the journal cannot be opened | Both passes: as in the tables above |
| Opening a connection takes no file lock; the first read takes SHARED | Both passes |
| Rollback required beside a healthy `IMMEDIATE` writer, none beside `EXCLUSIVE` | Specify: 1,515 of 30,645, writer listed in 1,512. Design: 1,773 of 30,461, listed in 1,772. The rest had a changed or missing journal. `EXCLUSIVE`: none of 47,985 and of 50,201 |
| RESERVED is queried before the journal is opened; EXCLUSIVE is held before the magic is written | Specify, by system call trace |
| The busy handler's retry count, and no sync during `ROLLBACK` under `synchronous = OFF` | Specify |

The design needs no change for the new library. The poll-interval and slow-disk comparisons were not repeated and keep their 3.46.0 basis. No SQLite source was read for 3.54.1.

### Descriptor shortage on an open reader

The specify pass after the analysis of `9b92b16` ran a probe with Python's SQLite 3.46.1, not a bundled library of either revision (`.brokkr/state/hf910/specify-openreader.eOwoPc`). With every descriptor taken (`errno` 24), a read-only connection that was already open returned the committed snapshot beside a live uncommitted writer, and `SQLITE_READONLY_ROLLBACK` once that writer was killed. So the gate's journal probe takes a snapshot away in the first case only (FR-009 (d)).

### A ledger moved or removed under an open reader

Probe of this design pass, 2026-12-23: Python against a shared library built from the crate build's SQLite 3.54.1 (`.brokkr/state/hf910/design-obs.t4kOSJ/lib`), outside the initial PID namespace; script and output in `.brokkr/state/hf910/design-replaced.esnuEf`. A read-only connection read once, its database was then replaced by a rename or removed, and a journal was planted at the old path.

| Database | Planted journal | The open connection |
| --- | --- | --- |
| Replaced | none | reads the held file |
| Replaced | zeroed magic | reads the held file |
| Replaced | real magic | `SQLITE_READONLY_ROLLBACK` |
| Removed | none | reads the held file |
| Removed | zeroed or real magic | `SQLITE_IOERR_FSTAT` |

So with the database replaced, the zeroed journal is the case the base read through and the gate judges for the held file. With the database removed, SQLite refuses by itself. The probe says nothing about the lookup or the gate; the replaced-ledger test binds those. A file moved away with nothing written at the path was not run.

### A required rollback without a descriptor

The analysis of `d401525` (finding G) and the clarify pass after it showed, with Python's SQLite 3.46.1, that a reader with no free descriptor is told to roll back a journal it otherwise reads through (`.brokkr/state/hf910/clarify-fd.wyZY2Z`). This design pass repeated it on the bundled 3.54.1, on ext4, with an idle read-write connection in the same process and `RLIMIT_NOFILE` at 64 (`.brokkr/state/hf910/design-gh.rd21fq`).

| Journal | Open reader, descriptors free | None free |
| --- | --- | --- |
| zeroed magic, 28 zero bytes, ten zero bytes | reads | `SQLITE_READONLY_ROLLBACK` |
| empty | reads | reads |
| real magic | `SQLITE_READONLY_ROLLBACK` | the same |

With none free, opening the null device failed with `EMFILE`, and so did opening a path that does not exist. So a lookup under a shortage does not see a missing table as missing: it reports the shortage. The test of the correction therefore scripts the lookup. Journal bytes were unchanged.

| Choice not taken for the check | Why not |
| --- | --- |
| Check only after a reused descriptor or a journal SQLite would read through, the two conditions as worded. | The probe would have to return both facts, and each condition would need its own test to be bound. Checking every required rollback is one call with one guard and covers them. It differs only for a real-magic journal under a shortage. |
| Duplicate an open descriptor. No path is opened. | Meets the per-process limit only, not the system-wide one. |
| Open the journal once more. The closest to what SQLite does. | The descriptor would fall under the retention rules, so every such pass would add to the retained set, or it would be closed against them. |
| Create an unbound socket. No path either. | Unix only, and a sandbox may forbid it. SQLite's own Unix layer already relies on the null device (recalled, not read). |
| Check before asking SQLite. | A shortage that starts between the check and SQLite's open would pass unseen. Checking afterwards catches every shortage that lasts past SQLite's answer. |

### Two waits in one call

The same probe held SHARED on one connection and ran `BEGIN EXCLUSIVE` on another in a second thread. A third connection's read became busy while the exclusive lock was not yet granted. It stayed busy when SHARED was released and after the writer got the lock. So a pending request keeps new readers out, and a test can hand a call from one wait to the next without timing.

A test with one writer that holds the lock throughout would not tell a restarted wait from one deadline, and a second wait that started by a sleep could let the reader in between. A first phase of 2 s leaves a restarted wait at 7 s or more, clear of the 6 s ceiling.

### Findings of the analysis of `9b92b16`

The analysis found that FR-009 did not list every accepted case the design turns into a refusal. The specification was corrected (`29e0e61`, `ff9efec`): an open reader's descriptor shortage and lock-evidence error, the single bound of a new open, overlapping accesses at the cap, and an open reader whose file was moved or removed. The design maps each to a test ([plan](plan.md#cases-that-become-refusals)).

### Findings of the analysis of `de0f08a`

One low and three info findings, none about security. The probes of this design pass ran on ext4, outside the initial PID namespace, as user ID 1000.

**The null device.** The design of `9c8846f` ended a required rollback as `Storage` whenever the check could not open the null device. Where the device is absent or denied, that turned a persisted synced journal at a new open from recovery required into a storage error, a report that FR-009 does not list and the operator's ruling does not ask for. The check now refuses for a shortage only. A probe gave these answers (`.brokkr/state/hf910/design-null.uhbe4R`), as the analysis had found:

| Path opened | A descriptor free | None free (`RLIMIT_NOFILE` 64) |
| --- | --- | --- |
| `/dev/null` | opened | `EMFILE` |
| absent path | `ENOENT` | `EMFILE` |
| mode 000 file | `EACCES` | `EMFILE` |
| path under a regular file | `ENOTDIR` | `EMFILE` |

So on Linux the per-process limit is reported ahead of these errors. The system-wide limit was not probed, since reaching it needs privilege, and no kernel source was read.

| Choice | Tradeoff |
| --- | --- |
| Refuse for a shortage only (taken). | One condition fewer and no new report. On a target that reported another error ahead of a shortage, that shortage would go unseen, and the pass would still end in a refusal. |
| Keep the refusal for every failed open. | Fails louder where the device is missing, but needs a further changed report in FR-009 and the contract, and takes recovery required away from a new open there. |

**A retained descriptor of a journal that may no longer be read.** A probe with the bundled 3.54.1 library and Python (`.brokkr/state/hf910/design-mode.kNtKuY`) opened a read-only connection, planted a journal and removed its read permission:

| Journal | Mode 600 | Mode 000 |
| --- | --- | --- |
| zeroed magic, 28 zero bytes | reads | `SQLITE_READONLY_ROLLBACK` |
| real magic | `SQLITE_READONLY_ROLLBACK` | the same |

The descriptor check passes, so the call is named as for any required rollback, and it still refuses. The plan and contract state the condition. Detecting it was not chosen: it takes another open of the journal, whose descriptor the retention rules would keep on every such pass. A test of the permission bits would guess at what this user may open.

**A shortage beside a hot journal.** The plan's statement that the lookup fails for the same shortage holds only where the lookup opens a file. It now says so and names the outcome elsewhere.

**Task order.** The public test file can have two authors at once, through T017 and T019. That is for the tasks phase: T017 becomes a prerequisite of T019 in both places. The same phase carries the shortage-only check into T013 and T014 (`preflight_tests.rs`: the check passes for a path that does not exist and for the null device, and fails that test when every failed open is refused), and into T028's list of what remains.

### Tradeoffs accepted

- Proof that no writer exists needs Linux, the initial PID namespace and a table that shows the reader's own lock. Elsewhere, including most containers and macOS, an abandoned zero-magic journal is refused at a new open only as writer not established, after 5 s, and an open reader reads through it. This gives up naming recovery there so that a healthy writer is never misreported. FR-007 requires it.
- Recovery always costs 500 ms of observation. A call that reaches the deadline with a younger observation is named by SQLite's last answer: busy where SQLite still refuses the read, writer not established where it grants it. That covers a proof of absence that arrives with less than 500 ms left. The next call reports recovery of a journal that is still abandoned and can be proven so.
- An open reader on a filesystem that lists another file identity now waits 500 ms, or until the journal clears, for the snapshot the base returned at once.
- A table that omits the reader's own lock from every lookup of a grace still yields a snapshot beside an abandoned journal. At 1 ms spacing a normal grace holds up to 501 lookups of up to three reads each; stalls, or a stretch that SQLite answers busy, can leave two. No probability is claimed.
- A call that had a proof of absence and then only misses refuses a healthy writer at 5 s as writer not established. This takes a table that missed the writer once while listing the reader, then missed the reader for seconds.
- Passes between lookups take SHARED and probe the journal without learning who holds it. That is the work of `26f7d9c` less the lookup, and it keeps the operator's poll for every waiting reader.
- The slot per inode adds state and new tests to the descriptor registry. The alternative that adds none leaves FR-016 unmet.
- The release still calls `fstat` for other ledgers on the same filesystem, and the process's last handle drop closes for all of them. Both are stated limits.
- A descriptor skipped by a drain because its slot was busy stays until a later last drop.
- A 50 µs poll wakes a blocked reader up to 100,000 times in the worst case. It does not guarantee a turn, because SQLite has no queue for readers. The campaign measures whether it is enough.
- A principal with write access to the database can hold a lock and excuse a journal. That principal can already delete the journal or rewrite the ledger.

## Alternatives

| Alternative | Why not |
| --- | --- |
| Drop the preflight hot test and let SQLite decide. The simplest change: about one branch and one error mapping. | SQLite read through the killed writer's zero-magic journal above. That removes a refusal the story requires (FR-006, FR-009). |
| Lengthen the 500 ms grace or the 5 s wait | A writer's journal can outlast any grace (2.91 s observed). The story forbids a wider timeout as the only correction. |
| Retry the whole read on any storage error | Hides real I/O and integrity failures, as the fixture measurements showed, and would run a witness callback twice. |
| Probe for RESERVED with a read-write connection and `BEGIN IMMEDIATE` | Needs write permission, takes the writer's lock away from writers and can recover a journal, which FR-008 forbids. |
| `F_GETLK` through a new dependency | A dependency change is out of scope. `F_GETLK` also does not report the caller's own process, so an in-process writer stays invisible. |
| Ask SQLite for RESERVED through a second alias of the database with a planted journal | Creates files and links the ledger inode. |
| WAL journal mode | Changes the storage format and read-only deployment, both out of scope. |
| Keep SQLite's `busy_timeout` on writable handles. The simplest form: no writer code. | The measured writer waits above missed free moments, and a preserved test failed on them. |
| Pause writers for 2 ms or 5 ms after a commit | Slows every writer, including those with no reader. The operator did not choose it. |
| Change the back-to-back test or raise the bound so the loaded disk passes | Hides the slow-disk limit. Operator decision 3 states it instead. |
| Skip the zero-magic refusal on every open reader and let SQLite decide | Those readers would read through an abandoned journal even where the reader can prove no writer holds it, against FR-006. |
| Trust any lock table that lists no writer (the earlier design) | A writer outside the reader's PID namespace is omitted, so a healthy writer would be reported as needing recovery, against FR-002. |
| Never conclude absence from the table; report recovery only on SQLite's answer. The simpler form: no namespace or own-lock check. | Fails safe and is smaller, but on an ordinary Linux host every abandoned zero-magic journal would be writer not established and open readers would read through it. FR-006 and SC-004 require refusal where the reader can see every writer. |
| Read the table once into a large buffer | The kernel returns about one page per read, so a large table is still read in pieces. |
| Decide recovery from the last pass at the deadline (the earlier design) | One skipped table entry or one transient answer would decide. |
| On every read, check that the path still holds the file the handle opened | Not asked by FR-009. It adds a `stat` to every pass, and refusing reads with no journal to judge would take away cases the base accepts. |
| Look up the writer of whatever file is now at the path | The reader's own lock is on the held file, so the table could not prove absence, and a writer of another ledger would excuse a journal. A replaced file would then be read past after 500 ms. |
| Accept the omitted own lock as a limit (the `26f7d9c` design) | The operator refused it: a snapshot was returned beside an abandoned journal on a host that can prove absence. |
| Read the table more times in one lookup. The smallest change: one constant. | A lookup can still miss, and one inconclusive lookup would still decide, which FR-015 forbids. |
| Never accept on a missed own lock | Fails safe and is smaller, but a filesystem that lists another identity would refuse every read beside a healthy writer's journal at 5 s, against FR-007. |
| Accept after N consecutive misses | A count has no time basis: stalls and churn cluster misses, and the specification defines the grace. |
| Restart the count of misses after a busy pass or on a new journal | Requires more evidence, but the specification counts it over the call. A reader on a filesystem that lists another identity could be refused beside back-to-back writers, against FR-007. |
| Sleep after a lookup until the next one is due (the design of `ff48fed`). The smaller change: no new pass kind. | A reader that SQLite refuses with a required rollback, and a new open waiting on a journal with unprovable evidence, would ask every 1 ms, against FR-017 and operator decision 1. The second is every new open beside a writer outside the initial PID namespace, where the back-to-back test has overrun; it would meet a gap between transactions about twenty times less often. |
| Ask at once on the pass that reaches the deadline | Adds a lookup that can break the one-per-millisecond limit of FR-017, to change the report only within about 1 ms of the bound, between two storage errors or a later recovery. |
| Keep one `Unknown` answer and let the gate infer the reason | The gate cannot tell an unprovable environment from a missed own lock, and the `shared_held` wiring stays unobservable. |
| Report a rollback under a shortage as a stated limit | The operator ruled that it is corrected. |
| A claim per inode with a condition variable, the descriptors shared as `Arc` handles (the `57d8826` design) | T1 to T3 above: the protection depended on every holder of a handle keeping the claim, which nothing enforced. |
| Keep the claims, one inode at a time, and forbid a handle to outlive its claim (the correction the tasks phase proposed) | Meets the findings, but still needs the claim set, the waiters and a guard that restores descriptors on every path. A mutex that owns the descriptors gives the same waits and lets the compiler enforce the rule. |
| Release only the descriptors opened from the probed journal's own path | Touches no other ledger's file, but needs an index from path to inode, breaks an existing retention test that releases through another journal, and leaves a descriptor behind for a ledger never probed again. |
| Move only the journal probe out of the registry mutex | Header reads, connection opens and closes would still hold it. |
| A read-write lock on the registry | A slow reader of the lock still blocks every registration. |
| Try the registry lock until the call's deadline, then refuse | Unrelated reads would fail instead of complete. |
| One registry per ledger path | A journal path hard-linked or swapped to another ledger's database would close a descriptor that ledger's lock depends on. Existing tests cover this. |
| Never close a raw descriptor | Exhausts the cap on the second ledger generation. |
| Keep the release-before-bound test and name it in the development-host rule | Leaves it able to fail the campaign. |
| Run that test on tmpfs | It would no longer test the case on the campaign's disk. |
| Keep the preflight loop and add lock evidence only there | Leaves open readers without the hot refusal (C4) and keeps two separate waiting policies and bounds. |
