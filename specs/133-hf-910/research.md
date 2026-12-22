# HF-910 research

## Decision

Classify a journal with lock evidence, in one bounded gate that every read-only operation passes through.

SQLite already separates a hot journal from a writer's journal: it needs a non-empty journal with a non-zero first byte and no RESERVED lock. Handfest's preflight is stricter, because it also refuses a journal whose magic is zeroed. That strictness is a refusal the story must keep for abandoned journals, so the design keeps it and excuses only journals with a listed writer.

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

### Behaviour relied on but not measured here

These come from knowledge of SQLite's pager, whose source is not in this checkout. The implementer confirms them against the bundled source.

- A writer writes the journal magic only after it has the EXCLUSIVE lock, under `synchronous = FULL`.

### Transient rollback-required results

A healthy writer in a second process looped a transaction, one `INSERT` and `ROLLBACK` on ext4. A zero-timeout read-only connection probed the journal, took a read lock, looked up the writer and probed again, for 8 s per writer mode (SQLite 3.46.1).

| Writer mode | Attempts | `SQLITE_READONLY_ROLLBACK` | Of those: writer listed | Of those: confirmed unheld |
| --- | --- | --- | --- | --- |
| `BEGIN IMMEDIATE` | 53,053 | 96 | 96 | 0 |
| `BEGIN EXCLUSIVE` | 75,983 | 0 (69,643 `SQLITE_BUSY`) | 0 | 0 |

The analysis phase's separate control saw the same code 9,847 times in about 613,000 attempts with `IMMEDIATE` and none with `EXCLUSIVE`. So one such result is no proof of a persisted journal, and the deadline rule requires a confirmed unheld last pass. The explanation that SQLite's hot check races the journal deletion is inferred, not read from the source. These controls are Python and do not replace the Rust tests.

### Tradeoffs accepted

- Linux-only lock evidence. Elsewhere a new open refuses an uncommitted writer's journal as today, and an open reader, which today returns the snapshot, now refuses it too. This is a regression taken for FR-006 and FR-007.
- A 1 ms poll wakes a blocked reader up to 5,000 times in the worst case. It does not guarantee a turn, because SQLite has no queue for readers. The campaign measures whether it is enough.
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
| Skip the zero-magic refusal on open readers, or only where no lock table exists, and let SQLite decide | Avoids the open-reader regression, but those readers then read through an abandoned journal, against FR-006 and FR-007. A missing table also does not identify PID namespaces or btrfs, where the table exists. |
| Keep the preflight loop and add lock evidence only there | Leaves open readers without the hot refusal (C4) and keeps two separate waiting policies and bounds. |
