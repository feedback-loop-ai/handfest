# HF-910 data model

## State and constraints

Nothing is persisted. The database schema, receipt format, sidecar files and journal mode are unchanged. All state is transient and private to the crate.

### Handle state

`SqliteLedger` has one optional field, set only by `open_read_only`:

| Field | Meaning |
| --- | --- |
| journal path | canonical ledger path plus `-journal` |
| identity | the `FileIdentity` of the handle's registry guard, so lock evidence is about the file the handle reads, also after another file is written at the path |
| lock source | the namespace link and lock table paths. `open_read_only` passes `/proc/self/ns/pid` and `/proc/locks`; only tests pass others |

Writable and in-memory handles have no such field and skip the gate. A read-only connection gets busy timeout 0 at open.

The journal path and the identity are both fixed at the open and are never compared. If the ledger file is moved away or removed afterwards, the journal probed at that path need not belong to the file the handle reads. The pass table applies unchanged and a writer of another file never excuses such a journal, so it may be refused, by the gate or by SQLite's own error. With a journal that SQLite would read through, such as one with a zeroed magic, the gate refuses only where absence can be proven; where the evidence is permanently unavailable the reader returns the snapshot of the file it holds (FR-009 (h)).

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

### Descriptor check after a required rollback

SQLite answers `SQLITE_READONLY_ROLLBACK` also when it has no descriptor to open the journal with. So when that is its answer, the lock attempt opens the null device and closes it before the pass is built. It keeps no state.

| The open | Constraint |
| --- | --- |
| succeeds | the answer stands |
| fails with `ENFILE` or `EMFILE`, or the Windows equivalent | the call ends as `Storage`, no free descriptor |
| fails otherwise | the answer stands and the error is dropped |

A shortage ends the call before the lookup, the second probe and the decision, so `shown` and the recovery record are not touched. Dropping another error admits no read: a pass with a required rollback never returns a transaction.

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
| last lookup | the instant the call's last lookup began, none before the first |
| recovery record | journal stamp and the instant it was first observed |
| recovery grace | 500 ms |
| poll | 50 µs, the one pause after every retry |
| lookup spacing | a hot pass with a granted or rollback-required answer asks only if there is no last lookup or it began at least 1 ms ago |
| table spacing | since the [later change](plan.md#later-change-the-table-is-read-more-rarely): a lookup reads the table only if it is due, first after 1 ms and then after twice as long each time, up to 32 ms. It is due at once when the recovery record is 500 ms old, or when another process was found writing at the last lookup that had an answer |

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
| Hot | taken or rollback | not due, or no other process writes and the table is not due | none | unasked, granted if taken |
| Hot | taken | `Held` | none | accept |
| Hot | rollback | `Held` | none | listed, wait |
| Hot | taken | `Unprovable`, `OwnLockMissed` or `NoReadLock` | none | unproven |
| Hot | taken | `Absent` | same stamp | unheld, granted, with proof |
| Hot | rollback | `Absent` | same stamp | unheld, refused, with proof |
| Hot | rollback | any other but `Held` | same stamp | unheld, refused, without proof |
| Hot | taken or rollback | as the unheld rows | other | changed, granted if taken |

An unasked pass holds the stamp and whether SQLite granted the read, and no transaction: its own is rolled back when the pass is built.

Every `rollback` in the lock-attempt column has passed the [descriptor check](#descriptor-check-after-a-required-rollback).

Each pass is then decided in this order.

1. Update `shown`, where the pass made a lookup.
2. Accept and return the transaction for: a clean granted pass; a listed granted pass; or an unproven pass of a `Reader` with either `Unprovable` while `shown` is not `Absence`, or `OwnLockMissed` while `shown` is `MissedSince(t)` and `now - t >= 500 ms`.
3. Recovery record. An unheld pass, whose second probe shows the same stamp, keeps the record of that stamp or starts one. A changed pass is not an unheld pass: it clears the record. An unproven pass and a granted unasked pass keep the record of the same stamp when `shown` is `Absence` and clear it otherwise. A refused unasked pass keeps the record of the same stamp. Neither an unproven nor an unasked pass starts a record. Every other pass clears it.
4. Recovery: only on an unheld pass, never on a changed one, with a record at least 500 ms old: `Integrity`, requires recovery.
5. At or after the deadline, by SQLite's answer on this pass: granted (an unproven pass, a granted unheld, changed or unasked pass) gives `Storage`, writer not established; refused (busy or rollback required, whatever was listed) gives `Storage`, ledger busy.
6. Otherwise roll back and sleep.

So recovery is never reported from one observation, on an inconclusive lookup or on a pass without a lookup, a snapshot never follows a proof of absence while the journal stays unlisted, and the deadline adds no shorter path to either. Verification and any witness callback run once, inside the returned transaction.

### Descriptor registry

Two levels. The registry mutex guards memory only and is never held across a filesystem call, path resolution included, or a connection open. A slot is the mutex of one file identity; it is held across that file's disk calls.

| Value | Where | Meaning |
| --- | --- | --- |
| `counts` | registry | open handles per `FileIdentity` |
| `active_writers` | registry | pending and open writable handles |
| `deferred_fds` | registry | per `(dev, ino)`, the number of retained descriptors, counted by the cap of 64; an inode with none has no entry |
| `reader_journal_fds` | registry | the same for journals probed by an open reader, not counted |
| reserved | registry | places taken by raw opens that the capacity check applies to, that will retain and have not decided yet. An open reader's journal probe never takes one |
| slots | registry | per `(dev, ino)`, a reference to its slot |
| the two descriptor lists | slot | the retained descriptors themselves, never shared and removed only to be closed under this slot |

Invariants:

1. A raw descriptor whose inode is unknown because its `fstat` failed is never closed while the process runs, and the call that opened it returns the site's existing `Integrity` error. Any other raw descriptor of a file is closed only by a thread that holds the slot of the descriptor's own inode, and only after finding under the registry mutex that no handle counts that inode or that there is no writer and no count at all.
2. A first count is added only while holding the inode's slot. A further count of an already counted ledger is added in the critical section that found it counted. With invariant 1, no descriptor of a registered file is closed while the registration lasts.
3. The registry's numbers equal the lengths of the slot's lists. Both change only while the slot is held and under the registry mutex.
4. A thread holds at most one slot, and never waits for a slot while holding the registry mutex.
5. Slot references are cloned only under the registry mutex. A slot is removed only when its lists are empty and no other reference exists, so one inode has at most one slot in use.
6. The capacity check counts retained descriptors plus reserved places. The pool is at most 64 plus the raw accesses in flight, not counting files handed to the closing thread, which a path swapped during an access, or a writer becoming pending between check and decision, can reach.

Which descriptor is retained is unchanged: whenever `active_writers > 0`, the inode is counted or already retained. An open reader's journal descriptor goes to the second list instead.

| Raw open | Order |
| --- | --- |
| Journal, `Reader` | reuse a descriptor of that inode from either list; else open without a capacity check |
| Journal, `Open`, and every ledger header | reuse from the capped list; else the capacity check; else reuse from the other list; else reserve, if it will retain, and open |

Release: before a journal raw open, for each inode on that journal's device that retains a descriptor and is not counted, one at a time and skipping a busy slot: if none of its descriptors has a link and it is still uncounted, they leave the registry and go to the closing thread.

Closing thread, one per process (`ledger-close`), behind a queue of 64 files. It takes the slot of each file's inode, retains the descriptors again in `deferred_fds` if a handle counts the inode by then, and otherwise closes them. Without a thread, or with a full queue, the releasing call closes them under the slot it holds. The cap does not count a file from the hand-over on: at most 64 wait and one is being closed.

| Descriptor | Closed by |
| --- | --- |
| opened by an access and not retained | that access, under the slot |
| retained, file deleted, found by a journal probe | the closing thread; the probing call without a thread or with a full queue |
| retained when the last handle or a failed pending writer goes, deleted or not | the dropping thread, before the drop returns |
| inode unknown because its `fstat` failed | nobody while the process runs |

The closing thread was added to this model by the operator's amendment of 2026-12-23 ([plan](plan.md#descriptor-registry-without-disk-calls)).

Drain: when a dropped handle or a failed pending writer leaves no writer and no count, each slot is taken in turn, skipping a busy one. Under the slot the drain rechecks that there is still no writer and no count, stops if either exists, and closes that slot's descriptors itself.

A descriptor is used by one thread at a time, so it is rewound and read as before. Platforms without retained descriptors have no slots.

A linked journal retained for an open reader stays until the last handle drops or it is unlinked. If something with write access keeps old journals linked under other names and the process runs out of descriptors, the next open fails and the call refuses with `Storage`.
