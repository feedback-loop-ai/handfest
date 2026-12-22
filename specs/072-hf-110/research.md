# HF-110 research and decision

## Decision

Record v2 frames in a new table, keep v1 history frozen beside it, commit the boundary and the refusal text in a ledger hash chain, and let checkpoints commit to that chain's tip. Move the old table names out of the way. [Plan](plan.md) · [Data](data-model.md)

The evidence is in the code at `873183a6e`:

- `quotas.rs` computes new totals from request facts while `sqlite.rs` records a v1 receipt that holds no amount. `audit.rs` can therefore check sum rows for shape only.
- `LedgerCheckpoint` in `witness.rs` holds receipt and revocation tips. Sum rows are outside both.
- `authorize_v2_with_revocations` returns no reason text, and `LegacySink` and `V2Sink` in `gate/evaluation.rs` already separate what is kept from how it is evaluated.
- `ReceiptCursor` in `receipt/mod.rs` already refuses a v1 record after a v2 record and links across the two.
- `record_revocation_atomic` inserts into `revocations` without touching `receipts`, so renaming only the receipt table would leave an unchecked write path open to a build that skips the layout check.
- `SqliteLedger::init` with `allow_create_schema` runs `PRAGMA journal_mode = DELETE` before any layout check. FR-012 and FR-013 need the opposite order.

The main tradeoff is cost against what an auditor can rely on. The design changes a public receipt type across four hosts, adds a checkpoint field and rebuilds the layout. In return an earlier program cannot quietly keep writing, and one retained checkpoint covers carried amounts, later charges and refusal text.

It does not make carried amounts true. Someone who can rewrite the file can recompute every local hash, so only an externally retained checkpoint detects that, and only up to its position. Until a witnessed permit or revocation follows the transition, nothing external covers the boundary. Audit says so.

### Earlier programs

Read from each revision's source. None of these programs was built or run.

| Revisions | First thing each path does on an upgraded ledger |
| --- | --- |
| `4400ae3` to `873183a6e` (rollback journal) | Every read and write transaction checks the exact layout and refuses the unknown objects. |
| `ea58445` (rollback journal, writes unchecked) | Reads check the layout. `evaluate_and_record*` and `record_denial` first select `receipt_hash` from `receipts`: `no such column`. `record_revocation` first selects by ID from `revocations`: `no such column`. It never reaches the `COUNT(*)` that a view would answer. |
| `60f105e`, `631936b` (rollback journal, no revocations, writes unchecked) | Reads and opening check the layout. An already open writer's `evaluate_and_record` and `record_denial` first select `receipt_hash` from `receipts`: `no such column`. |
| `04f08b8` (write-ahead log, no layout check) | Opening switches the journal mode, skips `CREATE TABLE IF NOT EXISTS receipts`, then fails at `CREATE INDEX`: `views may not be indexed`. Its read-only audit fails at `SELECT seq`. |

A `04f08b8` process cannot hold a ledger open across the transition: it keeps the file in write-ahead-log mode, and the transition cannot restore rollback mode while that connection exists.

### SQLite replays

Run with Python's SQLite 3.46.1 on disposable files holding the two counter tables and two views named `receipts` and `revocations`. They show SQLite behavior, not Handfest behavior.

- The old selects and inserts failed with `no such column` or `cannot modify ... because it is a view`; the file digest did not change.
- The `04f08b8` statements changed header bytes 18 and 19 from 1 to 2 and failed at the index statement. This is why the new layout has no index of that name.
- Reading `sqlite_master` of a write-ahead-log file with an empty log left its bytes unchanged.
- With frames left by a killed writer, an ordinary open, read and close changed the main file, because closing checkpoints. With `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` set it stayed byte-identical.
- While one write-ahead-log connection was open, `PRAGMA journal_mode=DELETE` on a second one failed with `database is locked`.

### The remaining FR-011 sequence

On the file left by the `04f08b8` replay, a new connection ran `PRAGMA journal_mode=DELETE`, the first statement of `SqliteLedger::open` that can write. Header bytes returned from 2 to 1 and the file differed from its bytes before the `04f08b8` attempt.

```sh
python3 -I - <<'EOF'
import sqlite3, hashlib, os, tempfile
p = os.path.join(tempfile.mkdtemp(), "l.sqlite")
def run(*sql):
    c = sqlite3.connect(p, isolation_level=None)
    for q in sql:
        c.execute(q).fetchall()
    c.close()
    b = open(p, "rb").read()
    print(b[18], b[19], hashlib.sha256(b).hexdigest()[:12])
run("CREATE VIEW receipts AS SELECT 'handfest-ledger-v2' AS ledger_format")
run("PRAGMA journal_mode=WAL", "CREATE TABLE IF NOT EXISTS receipts (x)")
run("PRAGMA journal_mode=DELETE")
EOF
```

The three lines show versions 1, 2 and 1 with three different digests.

## Alternatives

**Add charges to the present `receipts` table (simplest).** Keep the v1 row, add a charge or frame column and a boundary row, leave names and checkpoints alone. This is a much smaller change. It fails four requirements: the v1 row hash does not cover the new column; checkpoints would not cover the boundary, carried amounts or refusal text (FR-014, FR-018); revocation writes from a build without a per-write check would still succeed (FR-011); and audit could not tell a v1 permit whose amount was stripped from one that never had it. Rejected.

**Keep v1 writing and add a separate charge log.** Smaller public API change. It contradicts FR-001 and the HF-109 rollout, and leaves two descriptions of one decision that can disagree. Rejected.

**Keep v2 rows as columns.** Store every frame field in SQL columns. It eases ad hoc queries but needs a second encoding and an agreement check for each field. No current query needs it. Rejected in favor of the frame.

**Evaluate twice for the reason text.** Call the v1 and v2 evaluators on the same inputs. No core change, but it breaks the clarified rule that text and receipt come from one evaluation. Rejected.

**Write the transitioned ledger to a new path.** The source stays untouched, but it also stays writable by the old program, which splits the budget. Rejected.

**Put the boundary into a synthetic receipt.** No checkpoint change, but it adds a decision that never happened to history and track records. Rejected.

**Fold the ledger tip into the checkpoint's existing `receipt_hash`.** No new field, but the same field would mean two things and old records could not be told apart. Rejected.

**Block the write-ahead-log build with altered SQLite header bytes.** A higher write version would make the file read-only for current writers too and would break the current header preflight. Rejected. FR-011 now allows that build's mode rewrite, so nothing needs blocking.

**Classify with an ordinary open.** One connection setting fewer, but a killed writer's log would be checkpointed into a ledger that FR-012 requires to stay unchanged. Rejected.

**Refuse a write-ahead-log v1 ledger.** Simpler than restoring its mode, but FR-007 names it as a source and no other program path could then repair it. Rejected.
