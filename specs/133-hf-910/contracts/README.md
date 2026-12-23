# HF-910 contracts

## Interface

No public type, method, signature, error variant or feature changes. `handfest-cli` needs no edit.

The operations covered are `SqliteLedger::open_read_only` and, on the handle it returns, `verify_integrity`, `audit_snapshot`, `track_record`, `list_receipts`, `load_revocations`, `list_stored_revocations`, `verified_chain_hashes`, `with_read_snapshot` and `audit_full_snapshot`, their `ReceiptLedger` and `ReadSnapshotLedger` forms, and the witness audits built on them.

Documented waiting contract: one call waits for writers for at most 5 s in total. The limit includes the 500 ms recovery grace and every lock attempt. It does not include verification work or a caller's witness callback.

Documented slow-disk limit: the 5 s includes the time other writers spend syncing to disk. Where one sync takes about 100 ms or more, healthy contention can exceed it and is reported as `ledger busy:`.

Writable and in-memory handles: the same 5 s for a lock wait, the same error (`LedgerError::Storage`, `database is locked`), now asked again every 1 ms. Two lock waits inside one statement share the 5 s, as with SQLite's own timeout.

Documented evidence limit: the writer of a journal that SQLite would read through is established only from the Linux lock table. Without a listed writer, absence is trusted only in the initial PID namespace with a table that lists the reader's own lock. A new open whose writer is not established waits for the journal and fails at 5 s. An open reader returns the committed snapshot only where the evidence is permanently unavailable: at once where the environment rules out a proof (no table, not permitted, not Linux, another PID namespace), and after 500 ms where repeated lookups never list its own lock. Once a call has had a proof of absence, or if it reaches 5 s first, it fails instead.

A waiting call looks up the lock table at most once per millisecond waited, plus the first time. Every waiting reader, whether SQLite refuses it or its journal is still undecided, asks for the lock again after 50 µs.

At the bound, a call with nothing to return and no established recovery reports by SQLite's last answer: refused is busy, granted is writer not established.

Documented independence: the crate holds no process-wide lock across a disk call or a connection open, so a ledger whose disk does not answer does not hold back opens and audits of another ledger. Calls that need the same file wait for one another. Two exceptions are named in the [plan](../plan.md#descriptor-registry-without-disk-calls): the release of unlinked files calls `fstat` on descriptors retained for other ledgers on the same filesystem, which a network filesystem can stall, and the drop of the process's last handle closes every retained descriptor before it returns. Locks inside SQLite and the kernel are not covered.

| Situation | Result | Message |
| --- | --- | --- |
| Writer does not block readers, and either no hot journal exists or the writer is listed | committed snapshot | none |
| Open reader, evidence permanently unavailable | committed snapshot, at once or after 500 ms as above | none |
| Blocking writer releases within 5 s | committed snapshot | none |
| New open, writer not established, journal clears within 5 s | committed snapshot | none |
| New open, writer not established, journal still there at 5 s | `LedgerError::Storage` | starts `writer not established:`, names the journal and says it may need recovery |
| Open reader, neither a writer nor permanently unavailable evidence established at 5 s | `LedgerError::Storage` | the same `writer not established:` message |
| SQLite still refuses the read at 5 s and recovery is not established, as while a writer blocks readers, listed or not | `LedgerError::Storage` | starts `ledger busy:` and names the 5 s wait |
| SQLite grants the read at 5 s, the journal looks abandoned and that observation is younger than 500 ms or changed | `LedgerError::Storage` | the `writer not established:` message |
| Recovery established and nothing against it for 500 ms | `LedgerError::Integrity` | existing `hot rollback journal '<path>' requires recovery before read-only audit` |
| Symlinked, non-file, unreadable or database-header journal, new open or open reader, with or without a writer | `LedgerError::Integrity`, first occurrence | the existing new-open message |
| Journal header read fails other than by interruption | `LedgerError::Integrity`, first occurrence | `cannot read non-empty rollback journal '<path>': <error>` |
| Journal header read interrupted | resumed, no result of its own | none |
| Ledger or journal open fails for lack of file descriptors | `LedgerError::Storage`, first occurrence | the existing open-failure text with the OS error |
| A newly opened ledger or journal descriptor cannot be `fstat`ed | `LedgerError::Integrity`, first occurrence, as on the base; the descriptor is left open | existing `failed to stat open read-only ledger '<path>': <error>` or `cannot stat open rollback journal '<path>': <error>` |
| WAL sidecar, bad header, replaced path | unchanged | unchanged |
| Lock evidence read fails other than not found or permission denied | `LedgerError::Storage` | names the path and the I/O error |
| Any other SQLite or verification error | unchanged category, first occurrence | unchanged |

`Storage` and `Integrity` tell waiting outcomes from recovery without message text. On the command line only `audit --verify-witness` emits codes for a read-only ledger: `storage_error` for waiting outcomes, and for recovery `invalid_or_corrupt_ledger` at the open or `integrity_or_rollback_mismatch` during the audit. Plain `audit` and the ledger read in `verify` print the library message without a code. Plain `audit` opens the ledger first. An error at the open, where most busy and recovery reports and every writer-not-established report arise, prints `failed to open ledger '<path>':` before the library message. Only an error after the open prints `audit integrity check failed:`, busy included. This story does not change that text, so its reader must use the `ledger busy:`, `writer not established:` or `requires recovery` part of the message.

No refusal returns a partial snapshot or changes the database or a sidecar.

### Trust boundaries

The database, its journal, the lock table and the namespace link are local inputs. The table and link are kernel data, read only when a journal looks hot, and one table read can omit entries. A listed writer excuses a journal only when SQLite also grants the read lock. The evidence paths are not configurable through any public API. All hash chain, quota and revocation verification still runs on every accepted snapshot.

## Compatibility

No migration. Existing ledgers, receipts, checkpoints and witness files are read as before. The minimum Rust version of 1.89 and the bundled SQLite 3.54.1 come from merged main, not from this story; the base of the table below is `4e64623` with SQLite 3.46.0.

"Established" below means the reader can prove whether a writer exists. "Unavailable" means no listed writer and evidence that is permanently unavailable. Six reports change by intent: (1) an open reader's invalid journal is `Integrity`; (2) an open reader's persisted hot journal is `Integrity`; (3) an open reader that reaches its bound without establishing either case is `Storage`; (4) a busy writer is no longer recovery required; (5) a new open with the writer not established is `Storage` at the bound; (6) descriptor shortage at an open of the ledger or journal is `Storage`.

| Case | Base | Candidate |
| --- | --- | --- |
| Uncommitted writer, listed, new open | `Integrity` after 500 ms | committed snapshot |
| Uncommitted writer, unavailable, new open | `Integrity` after 500 ms | snapshot when the journal clears within 5 s, else `Storage`, writer not established |
| Uncommitted writer, open reader | committed snapshot | same |
| Writer blocking with a synced journal, new open | `Integrity` after 500 ms | wait, then snapshot or busy |
| Persisted synced journal, new open | `Integrity` after 500 ms | same |
| Persisted synced journal, open reader | `Storage` | `Integrity` after 500 ms |
| Abandoned zero-magic journal, established, new open | `Integrity` after 500 ms | same |
| Abandoned zero-magic journal, established, open reader | snapshot | `Integrity` after 500 ms |
| Abandoned zero-magic journal, unavailable, new open | `Integrity` after 500 ms | `Storage`, writer not established, after 5 s |
| Abandoned zero-magic journal, unavailable by environment, open reader | snapshot | same |
| Abandoned zero-magic journal, own lock never listed, open reader | snapshot | snapshot after 500 ms |
| Abandoned zero-magic journal, proof then only misses until the bound, either caller | `Integrity` at open, snapshot on a reader | `Storage`, writer not established, after 5 s |
| Open reader that reaches its bound without establishing either case | snapshot | `Storage` |
| Journal header read fails (not interrupted) | taken for hot | `Integrity` at once |
| No file descriptor left at the journal or ledger header open | `Integrity` | `Storage` |
| Symlinked, non-file, unreadable or database-header journal, new open | `Integrity` | same |
| Symlinked, non-file, unreadable or database-header journal, open reader | snapshot beside a live writer; otherwise snapshot or `Storage` | `Integrity` |
| Open reader in a process that retains 64 descriptors beside a writable handle | snapshot | same |
| New open in that process, uncached file | `Storage`, descriptor cap | same |
| Busy message on a read-only handle | `database is locked` | `ledger busy: ...` |
| Persisted zero-magic journal whose proof of absence comes less than 500 ms before the bound | `Integrity` at open, snapshot on a reader | `Storage`, writer not established; the next call reports recovery |
| Longest writer wait in one open | about 10.5 s | 5 s |
| Writable handle behind a lock | asks again after sleeps of up to 100 ms; `database is locked` after 5 s | asks again every 1 ms; same error and bound |

A call on one ledger no longer waits for another ledger's descriptor work or connection open, apart from the two exceptions above. The cap of 64 retained descriptors refuses as before. A place is reserved only by an access that the cap applies to, so an open reader's journal probe in flight makes no new open fail. Under concurrency the pool can exceed it by at most the accesses in flight, through a path swapped during an access or a writer that became pending while one ran; that access fails with the cap error. A descriptor whose inode is busy when the last handle drops stays until a later last drop.

Containers usually run outside the initial PID namespace, and macOS has no lock table. There, an abandoned zero-magic journal is still refused at a new open, but it is no longer named as needing recovery, and each such open takes 5 s.
