# HF-910 data model

## State and constraints

Nothing is persisted. The database schema, receipt format, sidecar files and journal mode are unchanged. All new state is transient and private to the crate.

### Handle state

`SqliteLedger` gains one optional field, set only by `open_read_only`:

| Field | Meaning |
| --- | --- |
| journal path | canonical ledger path plus `-journal` |
| identity | the `FileIdentity` of the handle's registry guard, so lock evidence is about the file the handle reads |

Writable and in-memory handles have no such field and skip the gate. A read-only connection gets busy timeout 0 at open. Writable connections keep 5,000 ms.

### Journal observation

`JournalProbe` in `preflight.rs` stays `Clean` or `Hot`. `Hot` now carries a stamp: the file length and the zero-padded first 28 bytes. Two equal stamps mean the same journal state. The header nonce differs between transactions.

`Clean` covers no journal, an empty journal and 28 zero bytes, as today. Structural refusals stay errors.

### Gate state, one call

| Value | Constraint |
| --- | --- |
| deadline | entry + 5 s. Never extended. |
| unheld since | the stamp and the time it was first seen unheld. Cleared by any pass that is busy, sees a listed writer, sees another stamp or sees a clean journal. |
| recovery grace | 500 ms of continuous unheld observation |
| poll | 1 ms |

| Probe | Lock attempt | Writer listed | Second probe | Outcome |
| --- | --- | --- | --- | --- |
| Clean | taken | not asked | none | return the transaction |
| Clean | busy | not asked | none | wait |
| Clean | read-only rollback | not asked | none | wait, remember recovery |
| Hot | busy | not asked | none | wait |
| Hot | taken | yes | none | return the transaction |
| Hot | read-only rollback | yes | none | wait, remember recovery |
| Hot | taken or read-only rollback | no | same stamp | unheld |
| Hot | taken or read-only rollback | no | other | wait |

A transaction that is not returned is rolled back before the sleep. Verification and any witness callback run once, inside the returned transaction.

### Writer evidence

A lock table line counts when all of these hold: type `POSIX`, mode `WRITE`, not a blocked waiter, device and inode equal to the handle identity, and a byte range that intersects `0x40000000` to `0x400001FF` (pending, reserved and shared bytes). Process ID is ignored. An unparsable line never counts.

### Descriptor registry

`ActiveHandleRegistry.deferred_fds` keeps its rules. Added: before a journal raw open, an entry is dropped when its descriptors have link count zero and no handle counts that inode. No path can reach such a file, so closing it releases no lock another opener depends on.
