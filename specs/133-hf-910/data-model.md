# HF-910 data model

## State and constraints

Nothing is persisted. The database schema, receipt format, sidecar files and journal mode are unchanged. All state is transient and private to the crate.

### Handle state

`SqliteLedger` has one optional field, set only by `open_read_only`:

| Field | Meaning |
| --- | --- |
| journal path | canonical ledger path plus `-journal` |
| identity | the `FileIdentity` of the handle's registry guard, so lock evidence is about the file the handle reads |
| lock source | the namespace link and lock table paths. `open_read_only` passes `/proc/self/ns/pid` and `/proc/locks`; only tests pass others |

Writable and in-memory handles have no such field and skip the gate. A read-only connection gets busy timeout 0 at open.

### Writer lock wait

Writable and in-memory connections install a busy handler in place of the 5 s busy timeout.

| Value | Constraint |
| --- | --- |
| wait start | one instant per thread, taken anew when SQLite's retry count is zero |
| limit | the handler gives up once 5 s have passed since the wait start |
| poll | 1 ms |

A thread is inside at most one SQLite call while it waits. SQLite restarts the count for each separately prepared statement and continues it across two lock waits of one statement, which then share the 5 s.

### Journal observation

`JournalProbe` in `preflight.rs` is `Clean` or `Hot`. `Hot` carries a stamp: the file length and the zero-padded first 28 bytes. Two equal stamps mean the same journal state.

`Clean` covers no journal, an empty journal and 28 zero bytes. A journal shorter than 28 bytes is `Hot`. Structural refusals and read errors other than an interruption are errors and end the call before the pass is decided. An interrupted header read is resumed.

### Writer lookup

| Answer | Constraint |
| --- | --- |
| `Held` | a counted writer line exists |
| `Absent` | no counted writer line, the namespace link reads `pid:[4026531836]`, and the same read holds this process's own lock |
| `Unprovable` | no counted writer line and any of: no file identity, table or link not found or not permitted, another namespace, non-Linux target |
| `OwnLockMissed` | none of the above, SHARED held, own lock in none of three reads |
| `NoReadLock` | none of the above, SHARED not held, own lock not in the one read |

A counted writer line: type `POSIX` or `OFDLCK`, mode `WRITE`, not a blocked waiter, device and inode equal to the handle identity, byte range intersecting `0x40000000` to `0x400001FF`. Its process ID is ignored.

The own lock: type `POSIX`, mode `READ`, granted, this process ID, same device and inode, range intersecting `0x40000002` to `0x400001FF`.

The device is compared as major and minor numbers decoded from `st_dev`. An unparsable line counts as neither. A read with a writer line ends the lookup as `Held`. Errors other than not found and permission denied are `Storage`.

### Gate state, one call

| Value | Constraint |
| --- | --- |
| caller | `Open` (inside `open_read_only`) or `Reader` (a later read) |
| deadline | entry + 5 s, never extended |
| shown | `Nothing`, `MissedSince(instant)`, `Writer` or `Absence`; transitions below |
| recovery record | journal stamp and the instant it was first observed |
| recovery grace | 500 ms |
| poll | 50 µs |
| lookup spacing | a pass that looked up and retries sleeps until at least 1 ms after that lookup began, and at least the poll |

`shown` transitions. No other transition exists, so it never moves back.

| From | On | To |
| --- | --- | --- |
| `Nothing` | `OwnLockMissed` on a granted pass | `MissedSince(now)` |
| `Nothing`, `MissedSince` | `Held` | `Writer` |
| any | `Absent` | `Absence` |

`Unprovable` and `NoReadLock` change nothing.

### Pass table

| Probe | Lock attempt | Lookup | Second probe | Pass observes |
| --- | --- | --- | --- | --- |
| Clean | taken | not asked | none | accept |
| Clean | busy or rollback | not asked | none | wait |
| Hot | busy | not asked | none | wait |
| Hot | taken | `Held` | none | accept |
| Hot | rollback | `Held` | none | listed, wait |
| Hot | taken | `Unprovable`, `OwnLockMissed` or `NoReadLock` | none | unproven |
| Hot | taken | `Absent` | same stamp | unheld, with proof |
| Hot | rollback | `Absent` | same stamp | unheld, with proof |
| Hot | rollback | any other but `Held` | same stamp | unheld, without proof |
| Hot | taken or rollback | as the unheld rows | other | changed |

Each pass is then decided in this order.

1. Update `shown`.
2. Accept and return the transaction for: a clean granted pass; a listed granted pass; or an unproven pass of a `Reader` with either `Unprovable` while `shown` is not `Absence`, or `OwnLockMissed` while `shown` is `MissedSince(t)` and `now - t >= 500 ms`.
3. Recovery record. An unheld pass keeps the record of the same stamp or starts one. An unproven pass keeps the record of the same stamp when `shown` is `Absence` and clears it otherwise. Every other pass clears it.
4. Recovery: only on an unheld pass, with a record at least 500 ms old: `Integrity`, requires recovery.
5. At or after the deadline: an unproven pass gives `Storage`, writer not established; everything else gives `Storage`, ledger busy.
6. Otherwise roll back and sleep.

So recovery is never reported from one observation or on an inconclusive lookup, a snapshot never follows a proof of absence while the journal stays unlisted, and the deadline adds no shorter path to either. Verification and any witness callback run once, inside the returned transaction.

### Descriptor registry

One process-wide mutex guards these values. It is never held across a filesystem call or a connection open.

| Value | Meaning |
| --- | --- |
| `counts` | open handles per `FileIdentity` |
| `active_writers` | pending and open writable handles |
| `deferred_fds` | retained descriptors per `(dev, ino)`, shared (`Arc`), counted by the cap of 64 |
| `reader_journal_fds` | the same for journals probed by an open reader, not counted |
| claimed | inodes with a raw access or a close in flight, each marked whether it reserves a slot |
| released | condition variable signalled when a claim ends |

Invariants:

1. A descriptor is closed only while its inode is claimed by the closing thread, or when it has no link and no handle counts it.
2. A first count is added only while its inode is unclaimed. A further count of an already counted ledger is added in the critical section that found it counted; no close of a counted inode can be pending. With invariant 1, no descriptor of a registered file is closed while the registration lasts.
3. An entry of a claimed inode is never removed by a drain or a release.
4. No thread waits for a claim while it holds one.
5. The capacity check counts retained entries plus reserved slots. The pool can exceed 64 only through paths swapped during a raw access, by at most the accesses then in flight.

Which descriptor is retained is unchanged: whenever `active_writers > 0`, the inode is counted or already retained. An open reader's journal descriptor goes to `reader_journal_fds` instead.

| Raw open | Order |
| --- | --- |
| Journal, `Reader` | reuse a descriptor of that inode from either set; else open without a capacity check |
| Journal, `Open`, and every ledger header | reuse from `deferred_fds`; else the capacity check; else reuse from `reader_journal_fds`; else open |

Release: before a journal raw open, entries on that journal's device whose descriptors have no link and whose inode is uncounted and unclaimed are removed and closed.

Drain: when a dropped handle or a failed pending writer leaves no writer and no count, every unclaimed entry of both sets is claimed, removed and closed, and the claims end.

On Unix, reads of a shared descriptor are positional from offset 0, so two readers have no seek position to share.

A linked journal retained for an open reader stays until the last handle drops or it is unlinked. If something with write access keeps old journals linked under other names and the process runs out of descriptors, the next open fails and the call refuses with `Storage`.
