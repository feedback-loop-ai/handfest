# HF-910 research

## Decision

Classify a journal with lock evidence, in one bounded gate that every read-only operation passes through. Readers ask again every 50 µs and writers every 1 ms, under the same 5 s. What a slow disk can still exceed is stated, not hidden.

SQLite already separates a hot journal from a writer's journal: it needs a non-empty journal with a non-zero first byte and no RESERVED lock. Handfest's preflight is stricter, because it also refuses a journal whose magic is zeroed. The design keeps that refusal for abandoned journals where the reader can prove no writer holds them, excuses a listed writer, and otherwise follows FR-007. A missing lock table entry alone proves nothing.

### Evidence gathered in design

Disposable databases on ext4, Linux 7.0, Python's SQLite 3.46.1. The crate bundles SQLite through `libsqlite3-sys` 0.30.1, so the Rust controls must repeat these observations.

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

The analysis phase's separate control saw the same code 9,847 times in about 613,000 attempts with `IMMEDIATE` and none with `EXCLUSIVE`. So one such result is no proof of a persisted journal. The design reports recovery only when the same stamp is observed on every pass for 500 ms, which a transient cannot do. The explanation that SQLite's hot check races the journal deletion is recalled, not read from the source. These controls are Python and do not replace the Rust tests.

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

### Results recorded by the earlier run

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

### Candidate failures

No candidate run so far meets SC-002 or SC-003.

- `sc002.txt`, five processes: three lock waits over the bound in the preserved hardening and witness tests, and two gate tests that depended on machine load (a journal reported as needing recovery when it should have cleared, and a live lock table that omitted the reader's own lock).
- `instr-cand.txt`, nine processes: the preserved ledger snapshot test twice and the preserved hardening test twice (`ledger busy`); the clearing-journal gate test once (recovery reported); and the public-API file four times. Three of those four are overruns of `opens_and_audits_during_back_to_back_transactions_stay_consistent` (rounds 20, 21 and 23).
- The fourth, round 27, is two ceiling overruns: `killed_writer_journal_with_zeroed_magic_follows_what_the_reader_can_prove` (new open not established, 6.44 s) and `blocking_writer_with_a_journal_is_busy_at_open_and_on_an_open_reader` (open reader, 6.38 s). Both returned the right error, later than the one-second ceiling above the bound. That public-API binary took 20 s where it usually took about 10 s, and the hardening binary of the same round took 59 s. The cause was not established. The [plan](plan.md#where-each-check-runs) says how a recurrence is handled.
- The prototype runs, in the table above. The 50 µs prototype is the closest to the committed poll.

`5396d22` made the two load-dependent gate tests independent of load. The earlier run later stopped as blocked when the back-to-back test exceeded the reader bound under heavy disk load. That log is not in `.brokkr/state/hf910`; the record is the stopped run's report.

Stage A's disk failures were `database is locked`, in preserved tests, in fresh writable opens and in a child process of a quota test, and the base recovery refusal of a live writer's journal (C1, C2).

### Writer-side evidence

Declared and run on the instrumented base (`t019.txt`, waits in `waits-base-writer.log`): 150 rounds of the witness writers test and 60 of the hardening writers test, ext4, CPUs 8 to 13, competing load, commits counted only after they completed. 25 of 150 witness rounds and 0 of 60 hardening rounds failed, with `database is locked` or the base recovery refusal.

| Failed waits | Saw another commit complete | Saw none |
| --- | --- | --- |
| Writer lock waits | 10, with one to five commits | 6 |
| Reader lock waits | 15 | 3 |

So writers, like readers, miss free moments while SQLite's handler sleeps up to 100 ms. This is the condition for replacing the writers' `busy_timeout`. A handler polling at 50 µs for writers gave no clear gain over 1 ms ([Poll interval and slow disks](#poll-interval-and-slow-disks)), so writers poll every 1 ms.

SQLite passes its handler a retry count. Measured with Python on SQLite 3.46.1: the count starts again for a separately prepared statement and continues across two lock waits of one statement. The handler times from the count's zero, so two waits inside one statement share 5 s. SQLite's own timeout handler works from the same count, so this is unchanged from the base and only ever shortens a wait.

### Tradeoffs accepted

- Proof that no writer exists needs Linux, the initial PID namespace and a table that shows the reader's own lock. Elsewhere, including most containers and macOS, an abandoned zero-magic journal is refused at a new open only as writer not established, after 5 s, and an open reader reads through it. This gives up naming recovery there so that a healthy writer is never misreported. FR-007 requires it.
- Recovery always costs 500 ms of observation. A recovery journal first seen less than 500 ms before the deadline is reported busy, which is true of the wait, and the next call reports recovery.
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
| Keep the preflight loop and add lock evidence only there | Leaves open readers without the hot refusal (C4) and keeps two separate waiting policies and bounds. |
