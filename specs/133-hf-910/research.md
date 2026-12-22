# HF-910 research

## Decision

Classify a journal with lock evidence, in one bounded gate that every read-only operation passes through.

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

### Behaviour relied on but not measured here

These come from knowledge of the SQLite pager and the Linux kernel, whose sources are not in this checkout. The implementer confirms them against the bundled source and the kernel documentation or source.

- A writer writes the journal magic only after it has the EXCLUSIVE lock, under `synchronous = FULL`.
- SQLite's hot-journal check asks for the RESERVED lock with `F_GETLK`, which sees holders in any PID namespace. When it then cannot open the journal, it assumes the journal is hot. This explains the transient results below.
- `/proc/locks` skips a lock whose owner has no process ID in the namespace of that `/proc` (`fs/locks.c`).
- The initial PID namespace has inode `0xEFFFFFFC`, which the link shows as `pid:[4026531836]` (`include/linux/proc_ns.h`). Confirm with `readlink /proc/self/ns/pid` on a host outside any container.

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
| Skip the zero-magic refusal on every open reader and let SQLite decide | Those readers would read through an abandoned journal even where the reader can prove no writer holds it, against FR-006. |
| Trust any lock table that lists no writer (the earlier design) | A writer outside the reader's PID namespace is omitted, so a healthy writer would be reported as needing recovery, against FR-002. |
| Never conclude absence from the table; report recovery only on SQLite's answer. The simpler form: no namespace or own-lock check. | Fails safe and is smaller, but on an ordinary Linux host every abandoned zero-magic journal would be writer not established and open readers would read through it. FR-006 and SC-004 require refusal where the reader can see every writer. |
| Read the table once into a large buffer | The kernel returns about one page per read, so a large table is still read in pieces. |
| Decide recovery from the last pass at the deadline (the earlier design) | One skipped table entry or one transient answer would decide. |
| Keep the preflight loop and add lock evidence only there | Leaves open readers without the hot refusal (C4) and keeps two separate waiting policies and bounds. |
