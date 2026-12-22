# HF-910 contracts

## Interface

No public type, method, signature, error variant or feature changes. `handfest-cli` needs no edit.

The operations covered are `SqliteLedger::open_read_only` and, on the handle it returns, `verify_integrity`, `audit_snapshot`, `track_record`, `list_receipts`, `load_revocations`, `list_stored_revocations`, `verified_chain_hashes`, `with_read_snapshot` and `audit_full_snapshot`, their `ReceiptLedger` and `ReadSnapshotLedger` forms, and the witness audits built on them.

Documented waiting contract: one call waits for writers for at most 5 s in total. The limit includes the 500 ms recovery grace and every lock attempt. It does not include verification work or a caller's witness callback.

Documented platform limit: a live writer is observed only through the Linux lock table. Where it cannot be observed, an uncommitted writer's journal held for 500 ms is refused as recovery required, both at a new open and on an already open reader.

| Situation | Result | Message |
| --- | --- | --- |
| Writer does not block readers, and either no hot journal exists or the writer is observed | committed snapshot | none |
| Blocking writer releases within 5 s | committed snapshot | none |
| Writer blocks beyond 5 s, or the last pass at the deadline is anything but a confirmed unheld journal | `LedgerError::Storage` | starts `ledger busy:` and names the 5 s wait |
| Unheld hot journal for 500 ms, or confirmed unheld by the last pass at the deadline | `LedgerError::Integrity` | existing `hot rollback journal '<path>' requires recovery before read-only audit` |
| Symlinked, non-file, unreadable or database-header journal, WAL sidecar, bad header, replaced path | unchanged | unchanged |
| Lock table read fails other than not found | `LedgerError::Storage` | names the lock table and the I/O error |
| Any other SQLite or verification error | unchanged category, first occurrence | unchanged |

`Storage` and `Integrity` tell busy from recovery without message text. The command line already reports them as `storage_error` and `invalid_ledger`.

No refusal returns a partial snapshot or changes the database or a sidecar.

### Trust boundaries

The database, its journal and the lock table are local inputs. The lock table is kernel data, read only when a journal looks hot. It can excuse a journal only when SQLite also grants the read lock. All hash chain, quota and revocation verification still runs on every accepted snapshot.

## Compatibility

No migration. Existing ledgers, receipts, checkpoints and witness files are read as before.

Intended behaviour changes:

| Case | Base | Candidate |
| --- | --- | --- |
| Uncommitted writer, new open, Linux | `Integrity` after 500 ms | committed snapshot |
| Writer blocking with a synced journal, new open | `Integrity` after 500 ms | wait, then snapshot or busy |
| Persisted synced journal, open reader | `Storage` | `Integrity` |
| Abandoned zero-magic journal, open reader | snapshot | `Integrity` |
| Busy message on a read-only handle | `database is locked` | `ledger busy: ...` |
| Longest writer wait in one open | about 10.5 s | 5 s |

Where the writer cannot be observed (non-Linux hosts including the shipped macOS binaries, another PID namespace or host, btrfs subvolumes and some overlay mounts):

| Case | Base | Candidate |
| --- | --- | --- |
| Uncommitted writer, new open | `Integrity` after 500 ms | same |
| Uncommitted writer, already open reader | committed snapshot | `Integrity` after 500 ms (**regression**) |
| Abandoned zero-magic journal, open reader | snapshot | `Integrity` after 500 ms |

The second row is a healthy writer reported as needing recovery. FR-007 requires the refusal and governs over FR-001 and the FR-009 accepted case. A caller can retry once the writer has committed or rolled back. No file is changed.
