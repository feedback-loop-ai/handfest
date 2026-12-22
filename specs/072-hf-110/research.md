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

Read from each revision's source. None of these programs was built or run. The table describes a ledger in rollback-journal mode. The [mode sequence](#the-fr-011-mode-sequence) covers the other case.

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

### The FR-011 mode sequence

`SqliteLedger::open` in the rollback-journal revisions runs `PRAGMA journal_mode = DELETE` before it reads the layout. On a file that `04f08b8` has left in write-ahead-log mode it therefore restores the mode and then refuses. `open_existing`, where a revision has it, reads the layout first. No content of the ledger file can change either order. FR-011 allows the rewrite and keeps receipts, revocations, counters, rows and schema objects fixed.

The replay below runs the statements of each kind of program on a stand-in with one counter row and one view. It shows SQLite behavior, not that of the old programs.

```sh
python3 -I - <<'EOF'
import sqlite3, hashlib, os, tempfile
p = os.path.join(tempfile.mkdtemp(), "l.sqlite")
def attempt(*sql):
    c = sqlite3.connect(p, isolation_level=None)
    for q in sql:
        try:
            c.execute(q).fetchall()
        except sqlite3.OperationalError as e:
            print("  refused:", e)
            break
    if c.in_transaction:
        c.execute("ROLLBACK")
    c.close()
def state(tag):
    digest = lambda data: hashlib.sha256(data).hexdigest()[:8]
    b = open(p, "rb").read()
    c = sqlite3.connect(f"file:{p}?mode=ro&immutable=1", uri=True)
    content = c.execute("SELECT type, name, sql FROM sqlite_master ORDER BY name").fetchall()
    content += c.execute("SELECT * FROM quota_calls").fetchall()
    c.close()
    print(tag, b[18], b[19], "file", digest(b), "content", digest(repr(content).encode()))
attempt("CREATE TABLE quota_calls (mandate_id TEXT PRIMARY KEY, calls INTEGER)")
attempt("INSERT INTO quota_calls VALUES ('m', 2)")
attempt("CREATE VIEW receipts AS SELECT 'handfest-ledger-v2' AS ledger_format")
state("upgraded")
rollback = ["PRAGMA journal_mode=DELETE", "BEGIN IMMEDIATE",
            "SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1"]
wal = ["PRAGMA journal_mode=WAL", "CREATE TABLE IF NOT EXISTS receipts (x)",
       "CREATE INDEX IF NOT EXISTS idx_receipts_actor_key ON receipts(actor_key)"]
for tag, sql in [("rollback", rollback), ("wal", wal), ("rollback", rollback), ("rollback", rollback)]:
    attempt(*sql)
    state(tag)
EOF
```

Run with SQLite 3.46.1, the content digest is the same on every line. The first rollback refusal leaves the file digest unchanged. The write-ahead-log attempt moves the header versions from 1 to 2. The next rollback refusal returns them to 1, with a file digest different from the original. The last refusal leaves it unchanged.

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
