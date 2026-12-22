# HF-910 data model

## State and constraints

Nothing is persisted. The database schema, receipt format, sidecar files and journal mode are unchanged. All new state is transient and private to the crate.

### Handle state

`SqliteLedger` gains one optional field, set only by `open_read_only`:

| Field | Meaning |
| --- | --- |
| journal path | canonical ledger path plus `-journal` |
| identity | the `FileIdentity` of the handle's registry guard, so lock evidence is about the file the handle reads |
| lock source | the namespace link and lock table paths. `open_read_only` passes `/proc/self/ns/pid` and `/proc/locks` to a crate-private opener; only tests pass others |

Writable and in-memory handles have no such field and skip the gate. A read-only connection gets busy timeout 0 at open.

### Writer lock wait

Writable and in-memory connections install a busy handler in place of the 5 s busy timeout.

| Value | Constraint |
| --- | --- |
| wait start | one instant per thread; taken anew when SQLite's retry count is zero |
| limit | the handler gives up once 5 s have passed since the wait start |
| poll | 1 ms |

A thread is inside at most one SQLite call while it waits, so connections on one thread cannot mix their starts. SQLite restarts the count for each separately prepared statement and continues it across two lock waits of one statement, which then share the 5 s ([research](research.md#writer-side-evidence)).

### Journal observation

`JournalProbe` in `preflight.rs` stays `Clean` or `Hot`. `Hot` now carries a stamp: the file length and the zero-padded first 28 bytes. Two equal stamps mean the same journal state. The header nonce differs between transactions.

`Clean` covers no journal, an empty journal and 28 zero bytes, as today. Structural refusals stay errors. Inside the gate such an error ends the call on first occurrence, for a new open and an open reader alike, before the pass is decided.

### Writer lookup

| Answer | Constraint |
| --- | --- |
| `Held` | a counted writer line exists |
| `Absent` | no counted writer line, the namespace link reads `pid:[4026531836]`, and the same read holds this process's own lock |
| `Unknown` | otherwise, including every non-Linux target |

A counted writer line: type `POSIX` or `OFDLCK`, mode `WRITE`, not a blocked waiter, device and inode equal to the handle identity, and a byte range that intersects `0x40000000` to `0x400001FF` (pending, reserved and shared bytes). Its process ID is ignored.

The own lock: type `POSIX`, mode `READ`, granted, this process ID, same device and inode, range intersecting the shared bytes `0x40000002` to `0x400001FF`. It exists only while the reader holds SHARED, so after `SQLITE_READONLY_ROLLBACK` the answer is `Held` or `Unknown`.

The device is compared as the major and minor numbers decoded from `st_dev`. An unparsable line counts as neither. One read may return only part of the table. A read with a writer line ends the lookup as `Held`. Otherwise, while the namespace condition holds and SHARED is held, a lookup without the own lock reads the table again, at most three times in all.

Not found and permission denied on the link or the table give `Unknown`. Any other error is `Storage`.

### Gate state, one call

| Value | Constraint |
| --- | --- |
| caller | `Open` (inside `open_read_only`) or `Reader` (a later read) |
| deadline | entry + 5 s. Never extended. |
| recovery record | the stamp and the time it was first observed. Kept only while every consecutive pass observes recovery with that stamp. |
| recovery grace | 500 ms |
| poll | 50 µs |

| Probe | Lock attempt | Lookup | Second probe | Caller | Pass observes |
| --- | --- | --- | --- | --- | --- |
| Clean | taken | not asked | none | either | accept |
| Clean | busy or rollback | not asked | none | either | wait |
| Hot | busy | not asked | none | either | wait |
| Hot | taken | `Held` | none | either | accept |
| Hot | taken | `Unknown` | none | `Reader` | accept |
| Hot | taken | `Unknown` | none | `Open` | not established |
| Hot | taken | `Absent` | same stamp | either | recovery |
| Hot | rollback | `Unknown` or `Absent` | same stamp | either | recovery |
| Hot | taken | `Absent` | other | either | wait |
| Hot | rollback | `Unknown` or `Absent` | other | either | wait |
| Hot | rollback | `Held` | none | either | wait |

Each pass is then decided in this order:

1. `accept`: return the transaction.
2. `recovery` with a record of that stamp at least 500 ms old: `Integrity`, requires recovery. Otherwise keep or start the record. Any other observation clears it.
3. At or after the deadline: `not established` gives `Storage`, writer not established; everything else gives `Storage`, ledger busy.
4. Otherwise roll back and sleep.

So recovery is never reported from one pass, and the deadline adds no shorter path to it. Verification and any witness callback run once, inside the returned transaction.

### Descriptor registry

`ActiveHandleRegistry.deferred_fds` keeps its rules. Added: before a journal raw open, an entry is dropped when its descriptors have link count zero and no handle counts that inode. No path can reach such a file, so closing it releases no lock another opener depends on.

Also added: `reader_journal_fds`, a second set with the same key, for journals opened by an already open reader. The cap of 64 does not count it. The base ran no journal probe there, so the probe must not bring a cap refusal to a read the base accepted.

| Raw open | Order |
| --- | --- |
| Journal, `Reader` | reuse a descriptor of that inode from either set; else open without a capacity check, then retain it in `reader_journal_fds` when the base rule would defer it or either set holds the inode, else close it |
| Journal, `Open`, and every ledger header | reuse from `deferred_fds`; else the unchanged capacity check, which ignores the second set; else reuse from `reader_journal_fds`; else open, and defer by the unchanged rule |

A descriptor opened for an inode that turns out to be in `reader_journal_fds` is retained there and never closed early. The unlinked release applies to both sets, and both are cleared when the last handle drops.

The second set holds at most one linked journal per ledger with an open reader, because SQLite unlinks or reuses its journal. It can grow further only if something with write access to the directory keeps old journals linked under other names. If the process then runs out of descriptors, the probe fails to open the journal and refuses with the existing integrity error.
