# HF-910 contracts

## Interface

No public type, method, signature, error variant or feature changes. `handfest-cli` needs no edit.

The operations covered are `SqliteLedger::open_read_only` and, on the handle it returns, `verify_integrity`, `audit_snapshot`, `track_record`, `list_receipts`, `load_revocations`, `list_stored_revocations`, `verified_chain_hashes`, `with_read_snapshot` and `audit_full_snapshot`, their `ReceiptLedger` and `ReadSnapshotLedger` forms, and the witness audits built on them.

Documented waiting contract: one call waits for writers for at most 5 s in total. The limit includes the 500 ms recovery grace and every lock attempt. It does not include verification work or a caller's witness callback.

Documented slow-disk limit: the 5 s includes the time other writers spend syncing to disk. Where one sync takes about 100 ms or more, healthy contention can exceed it and is reported as `ledger busy:`.

Writable and in-memory handles: the same 5 s for a lock wait, the same error (`LedgerError::Storage`, `database is locked`), now asked again every 1 ms. Two lock waits inside one statement share the 5 s, as with SQLite's own timeout.

Documented evidence limit: the writer of a journal that SQLite would read through is established only from the Linux lock table. Without a listed writer, absence is trusted only in the initial PID namespace with a table that lists the reader's own lock. Otherwise a new open waits for the journal and fails at 5 s as writer not established, and an open reader returns the committed snapshot.

| Situation | Result | Message |
| --- | --- | --- |
| Writer does not block readers, and either no hot journal exists or the writer is listed | committed snapshot | none |
| Writer not established, already open reader | committed snapshot | none |
| Blocking writer releases within 5 s | committed snapshot | none |
| New open, writer not established, journal clears within 5 s | committed snapshot | none |
| New open, writer not established, journal still there at 5 s | `LedgerError::Storage` | starts `writer not established:`, names the journal and says it may need recovery |
| Writer blocks beyond 5 s, listed or not | `LedgerError::Storage` | starts `ledger busy:` and names the 5 s wait |
| Recovery established on every pass for 500 ms | `LedgerError::Integrity` | existing `hot rollback journal '<path>' requires recovery before read-only audit` |
| Symlinked, non-file, unreadable or database-header journal, new open or already open reader, with or without a writer | `LedgerError::Integrity`, first occurrence | the existing new-open message |
| WAL sidecar, bad header, replaced path | unchanged | unchanged |
| Lock evidence read fails other than not found or permission denied | `LedgerError::Storage` | names the path and the I/O error |
| Any other SQLite or verification error | unchanged category, first occurrence | unchanged |

`Storage` and `Integrity` tell waiting outcomes from recovery without message text. On the command line only `audit --verify-witness` emits codes for a read-only ledger: `storage_error` for waiting outcomes, and for recovery `invalid_or_corrupt_ledger` at the open or `integrity_or_rollback_mismatch` during the audit. Plain `audit` and the ledger read in `verify` print the library message without a code. Plain `audit` opens the ledger first. An error at the open, where most busy and recovery reports and every writer-not-established report arise, prints `failed to open ledger '<path>':` before the library message. Only an error after the open prints `audit integrity check failed:`, busy included. This story does not change that text, so its reader must use the `ledger busy:`, `writer not established:` or `requires recovery` part of the message.

No refusal returns a partial snapshot or changes the database or a sidecar.

### Trust boundaries

The database, its journal, the lock table and the namespace link are local inputs. The table and link are kernel data, read only when a journal looks hot. A listed writer excuses a journal only when SQLite also grants the read lock. The evidence paths are not configurable through any public API. All hash chain, quota and revocation verification still runs on every accepted snapshot.

## Compatibility

No migration. Existing ledgers, receipts, checkpoints and witness files are read as before.

"Established" below means the reader can prove whether a writer exists. "Not established" means no listed writer and one of: no table, a non-initial PID namespace, or a table without the reader's own lock.

| Case | Base | Candidate |
| --- | --- | --- |
| Uncommitted writer, listed, new open | `Integrity` after 500 ms | committed snapshot |
| Uncommitted writer, not established, new open | `Integrity` after 500 ms | snapshot when the journal clears within 5 s, else `Storage`, writer not established |
| Uncommitted writer, open reader | committed snapshot | same |
| Writer blocking with a synced journal, new open | `Integrity` after 500 ms | wait, then snapshot or busy |
| Persisted synced journal, new open | `Integrity` after 500 ms | same |
| Persisted synced journal, open reader | `Storage` | `Integrity` after 500 ms |
| Abandoned zero-magic journal, established, new open | `Integrity` after 500 ms | same |
| Abandoned zero-magic journal, established, open reader | snapshot | `Integrity` after 500 ms |
| Abandoned zero-magic journal, not established, new open | `Integrity` after 500 ms | `Storage`, writer not established, after 5 s |
| Abandoned zero-magic journal, not established, open reader | snapshot | same |
| Symlinked, non-file, unreadable or database-header journal, new open | `Integrity` | same |
| Symlinked, non-file, unreadable or database-header journal, open reader | snapshot beside a live writer; otherwise snapshot or `Storage` | `Integrity` |
| Open reader in a process that retains 64 descriptors beside a writable handle | snapshot | same |
| New open in that process, uncached file | `Storage`, descriptor cap | same |
| Busy message on a read-only handle | `database is locked` | `ledger busy: ...` |
| Longest writer wait in one open | about 10.5 s | 5 s |
| Writable handle behind a lock | asks again after sleeps of up to 100 ms; `database is locked` after 5 s | asks again every 1 ms; same error and bound |

Containers usually run outside the initial PID namespace, and macOS has no lock table. There, an abandoned zero-magic journal is still refused at a new open, but it is no longer named as needing recovery, and each such open takes 5 s.
