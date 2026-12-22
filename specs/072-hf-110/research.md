# HF-110 research and decision

## Decision

Record v2 frames in a new table, keep v1 history frozen beside it, commit the boundary and the refusal text in a ledger hash chain, and let checkpoints commit to that chain's tip. Move the old table names out of the way. [Plan](plan.md) · [Data](data-model.md)

The evidence is in the code at `873183a6e`:

- `quotas.rs` computes new totals from request facts while `sqlite.rs` records a v1 receipt that holds no amount. `audit.rs` can therefore check sum rows for shape only.
- `LedgerCheckpoint` in `witness.rs` holds receipt and revocation tips. Sum rows are outside both.
- `authorize_v2_with_revocations` returns no reason text, and `LegacySink` and `V2Sink` in `gate/evaluation.rs` already separate what is kept from how it is evaluated.
- `ReceiptCursor` in `receipt/mod.rs` already refuses a v1 record after a v2 record and links across the two.
- `record_revocation_atomic` inserts into `revocations` without touching `receipts`, so renaming only the receipt table would leave an unchecked write path open to a build that skips the layout check.

The main tradeoff is cost against what an auditor can rely on. The design changes a public receipt type across four hosts, adds a checkpoint field and rebuilds the layout. In return an earlier program cannot quietly keep writing, and one retained checkpoint covers carried amounts, later charges and refusal text.

It does not make carried amounts true. Someone who can rewrite the file can recompute every local hash, so only an externally retained checkpoint detects that, and only up to its position. Until a witnessed permit or revocation follows the transition, nothing external covers the boundary. Audit says so.

### Earlier programs

Git history gives three groups.

| Revisions | On an upgraded ledger |
| --- | --- |
| `ea58445` to `873183a6e`: rollback journal with revocations, checks the layout in write transactions | Refused by the layout check. The renamed tables and tombstones refuse the same SQL without it. |
| `60f105e` and `631936b`: rollback journal before revocations, check only on open | Cannot open a current v1 ledger or an upgraded one, because they reject unknown objects. |
| `04f08b8`: write-ahead log, no layout check | Refused, but rewrites the journal mode first. See below. |

A disposable trial used Python's SQLite 3.46.1 on an empty file with the two counter tables and two views named `receipts` and `revocations`. The old reads failed with `no such column`, the old inserts failed with `cannot modify ... because it is a view`, and the file digest was unchanged. The `04f08b8` sequence then ran: `PRAGMA journal_mode = WAL` succeeded, `CREATE TABLE IF NOT EXISTS receipts` did nothing, `CREATE INDEX IF NOT EXISTS idx_receipts_actor_key ON receipts(actor_key)` failed with `views may not be indexed`, and header bytes 18 and 19 had changed from 1 to 2. This is why the new layout defines no index with that name. The trial shows SQLite behavior. It does not run the old program. A current writer returns the file to rollback mode after classifying it. Read-only audit refuses the write-ahead header until then.

## Alternatives

**Add charges to the present `receipts` table (simplest).** Keep the v1 row, add a charge or frame column and a boundary row, leave names and checkpoints alone. This is a much smaller change. It fails four requirements: the v1 row hash does not cover the new column; checkpoints would not cover the boundary, carried amounts or refusal text (FR-014, FR-018); revocation writes from a build without a per-write check would still succeed (FR-011); and audit could not tell a v1 permit whose amount was stripped from one that never had it. Rejected.

**Keep v1 writing and add a separate charge log.** Smaller public API change. It contradicts FR-001 and the HF-109 rollout, and leaves two descriptions of one decision that can disagree. Rejected.

**Keep v2 rows as columns.** Store every frame field in SQL columns. It eases ad hoc queries but needs a second encoding and an agreement check for each field. No current query needs it. Rejected in favor of the frame.

**Evaluate twice for the reason text.** Call the v1 and v2 evaluators on the same inputs. No core change, but it breaks the clarified rule that text and receipt come from one evaluation. Rejected.

**Write the transitioned ledger to a new path.** The source stays untouched, but it also stays writable by the old program, which splits the budget. Rejected.

**Put the boundary into a synthetic receipt.** No checkpoint change, but it adds a decision that never happened to history and track records. Rejected.

**Fold the ledger tip into the checkpoint's existing `receipt_hash`.** No new field, but the same field would mean two things and old records could not be told apart. Rejected.

**Block the write-ahead-log build with altered SQLite header bytes.** It depends on undocumented handling and would break the current header preflight. Rejected, and FR-011 is returned instead.
