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

Documented independence: the crate holds no process-wide lock across a disk call or a connection open, so a ledger whose disk does not answer does not hold back opens and audits of another ledger. Calls that need the same file wait for one another. Two exceptions are named in the [plan](../plan.md#descriptor-registry-without-disk-calls): the release of unlinked files calls `fstat` on descriptors retained for other ledgers on the same filesystem, which a network filesystem can stall, and the drop of the process's last handle closes every retained descriptor before it returns, deleted files included. Locks inside SQLite and the kernel are not covered.

Documented limit of the bound: the 5 s, and the one second above it that the tests allow, do not cover the last close of a deleted file, which a busy disk can hold up. Three such closes can fall inside a call. A refused `open_read_only` that drops the process's last handle closes every retained descriptor before it returns the error. In a process with no writable handle, a read closes the journal descriptor it opened, and that is the last close if the writer deleted the journal meanwhile. Retained deleted files that a journal probe finds are closed by a separate thread, `ledger-close`. Third, if that thread cannot be started, or 64 files already wait for it, the probing call closes them. (Operator's amendment of 2026-12-23.)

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
| Symlinked, non-file, unreadable or database-header journal, new open or open reader, with or without a writer; unreadable where the check has to open it | `LedgerError::Integrity`, first occurrence | the existing new-open message |
| Journal that lost read permission after the crate retained a descriptor of it, new open or open reader | the check reads through that descriptor. Unless a writer holds its lock, SQLite requires a rollback and the rows for that answer apply: busy for 28 zero bytes, recovery required for a hot journal with no listed writer | the message of that report |
| Journal header read fails other than by interruption | `LedgerError::Integrity`, first occurrence | `cannot read non-empty rollback journal '<path>': <error>` |
| Journal header read interrupted | resumed, no result of its own | none |
| Ledger or journal open fails for lack of file descriptors | `LedgerError::Storage`, first occurrence | the existing open-failure text with the OS error |
| SQLite requires a rollback and no file descriptor is free, whatever the journal | `LedgerError::Storage`, first occurrence; not busy, recovery required or writer not established | `no file descriptor is free to open rollback journal '<path>': <error>` |
| SQLite requires a rollback and the check for a free descriptor fails for another reason, as where the null device is absent or denied | no result of its own: SQLite's answer stands | none |
| Journal cannot be inspected, as where the ledger's directory was made unsearchable or replaced after the open | `LedgerError::Integrity`, first occurrence | existing `cannot inspect rollback journal '<path>': <error>` |
| A newly opened ledger or journal descriptor cannot be `fstat`ed | `LedgerError::Integrity`, first occurrence, as on the base; the descriptor is left open | existing `failed to stat open read-only ledger '<path>': <error>` or `cannot stat open rollback journal '<path>': <error>` |
| WAL sidecar, bad header, path replaced or linked during the open | unchanged | unchanged |
| Open reader whose ledger file was replaced at the path, journal there that no writer of the held file holds | `LedgerError::Integrity` after 500 ms where absence is provable or SQLite requires a rollback | existing `requires recovery` message, which does not name the replacement |
| The same with a journal that SQLite would read through and permanently unavailable evidence | the held file's committed snapshot | none |
| Lock evidence read fails other than not found or permission denied | `LedgerError::Storage` | names the path and the I/O error |
| Any other SQLite or verification error | unchanged category, first occurrence | unchanged |

`Storage` and `Integrity` tell waiting outcomes from recovery without message text. On the command line only `audit --verify-witness` emits codes for a read-only ledger: `storage_error` for waiting outcomes, and for recovery `invalid_or_corrupt_ledger` at the open or `integrity_or_rollback_mismatch` during the audit. Plain `audit` and the ledger read in `verify` print the library message without a code. Plain `audit` opens the ledger first. An error at the open, where most busy and recovery reports and every writer-not-established report arise, prints `failed to open ledger '<path>':` before the library message. Only an error after the open prints `audit integrity check failed:`, busy included. This story does not change that text, so its reader must use the `ledger busy:`, `writer not established:` or `requires recovery` part of the message.

No refusal returns a partial snapshot or changes the database or a sidecar.

### Trust boundaries

The database, its journal, the lock table and the namespace link are local inputs. The table and link are kernel data, read only when a journal looks hot, and one table read can omit entries. A listed writer excuses a journal only when SQLite also grants the read lock. The evidence paths are not configurable through any public API. All hash chain, quota and revocation verification still runs on every accepted snapshot.

## Compatibility

No migration. Existing ledgers, receipts, checkpoints and witness files are read as before. The minimum Rust version of 1.89 and the bundled SQLite 3.54.1 come from merged main, not from this story; the base of the table below is `4e64623` with SQLite 3.46.0.

"Established" below means the reader can prove whether a writer exists. "Unavailable" means no listed writer and evidence that is permanently unavailable. Reports that change by intent: (1) an open reader's invalid journal is `Integrity`; (2) an open reader's persisted hot journal is `Integrity`; (3) an open reader that reaches its bound without establishing either case is `Storage`; (4) a busy writer is no longer recovery required; (5) a new open with the writer not established is `Storage` at the bound; (6) descriptor shortage at a new open of the ledger or journal is `Storage`. Every case the base accepted and the candidate refuses is in FR-009, (a) to (h) ([plan](../plan.md#cases-that-become-refusals)). An open reader needs permission to read the journal: where its check has to open a journal it may not read, the read is `Integrity`, as a new open already is. The retained-descriptor case has its own row under Interface.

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
| No file descriptor left at the journal or ledger header open, new open | `Integrity` | `Storage` |
| Open reader that has to open the journal with no descriptor left, beside a live writer that does not block readers | committed snapshot | `Storage` |
| The same where SQLite needs the journal too (no live writer) | `Storage` | `Storage` |
| Lock evidence unreadable other than not found or permission denied, on a read that consults it | no lookup: an open reader gets the snapshot or SQLite's error; a new open succeeds if the journal clears within 500 ms and is otherwise `Integrity` | `Storage`, first occurrence, either caller |
| Open reader, ledger file replaced at the path, zeroed-magic journal there | snapshot of the held file | `Integrity` where absence is provable; the same snapshot where the evidence is permanently unavailable |
| Open reader that holds a descriptor of the journal, no descriptor left, no live writer, a journal SQLite reads through with one free | `Storage` (SQLite's rollback answer) | `Storage`, no free descriptor |
| Open reader, ledger file removed, non-empty journal at the old path | `Storage` (SQLite cannot open the journal) | same |
| Open reader, ledger file moved or removed, no journal at the path | snapshot of the held file | same |
| Symlinked, non-file, unreadable or database-header journal, new open | `Integrity` | same |
| Symlinked, non-file, unreadable or database-header journal, open reader | snapshot beside a live writer; otherwise snapshot or `Storage` | `Integrity` |
| Open reader in a process that retains 64 descriptors beside a writable handle | snapshot | same |
| New open in that process, uncached file | `Storage`, descriptor cap | same |
| Busy message on a read-only handle | `database is locked` | `ledger busy: ...` |
| Persisted zero-magic journal whose proof of absence comes less than 500 ms before the bound | `Integrity` at open, snapshot on a reader | `Storage`, writer not established; the next call reports recovery |
| Writers that hold the lock one after another during one new open | success after up to about 10.5 s of waits | busy once the total passes 5 s |
| Writable handle behind a lock | asks again after sleeps of up to 100 ms; `database is locked` after 5 s | asks again every 1 ms; same error and bound |

A call on one ledger no longer waits for another ledger's descriptor work or connection open, apart from the two exceptions above. The cap of 64 retained descriptors refuses as before, and accesses that now overlap, with each other or with a writable open, can meet it where the base ran them in turn. A place is reserved only by an access that the cap applies to, so an open reader's journal probe in flight makes no new open fail. Under concurrency the pool can exceed it by at most the accesses in flight, through a path swapped during an access or a writer that became pending while one ran; that access fails with the cap error. A descriptor whose inode is busy when the last handle drops stays until a later last drop.

Containers usually run outside the initial PID namespace, and macOS has no lock table. There, an abandoned zero-magic journal is still refused at a new open, but it is no longer named as needing recovery, and each such open takes 5 s.
