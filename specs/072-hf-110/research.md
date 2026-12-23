# HF-110 research and decision

## Decision

Record v2 frames in a new table, keep v1 history frozen beside it, commit the boundary and the refusal text in a ledger hash chain, and let checkpoints commit to that chain's tip. Move the old table names out of the way. Stage each checkpoint beside the log and append it only after the commit, under the same lock. Refuse witnessed writes while a staged record is left over, until a repair command resolves it. Keep every published record that is the first to cover a revocation, and every record that repair publishes, as a copy beside the log, also for the records a v1 log holds at the transition, and refuse witnessed work while the log lacks one. Keep the audit's strict tail refusal, apply it to the transition and report the covered position with it. Try the longest name beside the log before a write commits, and give each new file the log's access and never more. [Plan](plan.md) · [Data](data-model.md)

The evidence is in the code at `873183a6e`, rechecked at `77b81c18d`, where HF-105 and HF-107 changed none of the behavior below, and again at `a5c4eb9`, where the one change in the ledger's shipping source is the spelling of the read-only check in `sqlite.rs`. `d02429f` adds only a test file under `crates/`. The list describes the tree before this story's product edits; the planning revision is now `6264fec`, which holds the same ledger layout and v1 receipt bytes and adds the trust policy of HF-108:

- `quotas.rs` computes new totals from request facts while `sqlite.rs` records a v1 receipt that holds no amount. `audit.rs` can therefore check sum rows for shape only.
- `LedgerCheckpoint` in `witness.rs` holds receipt and revocation tips. Sum rows are outside both.
- `authorize_v2_with_revocations` returns no reason text, and `LegacySink` and `V2Sink` in `gate/evaluation.rs` already separate what is kept from how it is evaluated.
- `ReceiptCursor` in `receipt/mod.rs` already refuses a v1 record after a v2 record and links across the two.
- `record_revocation_atomic` inserts into `revocations` without touching `receipts`, so renaming only the receipt table would leave an unchecked write path open to a build that skips the layout check.
- `SqliteLedger::init` with `allow_create_schema` runs `PRAGMA journal_mode = DELETE` before any layout check. FR-012 and FR-013 need the opposite order.
- `append_checkpoint_to_file` in `checkpoint_store.rs` syncs the record before `commit_tx_or_rollback_guard` runs `COMMIT`. Only `PendingSidecarAppend::drop` removes it, and a killed process runs no drop. SC-003 cannot pass with that order, and the extra record then reads as rollback.
- `cmd_revoke` in the CLI `revoke.rs` calls `resolve_signer` and signs before `SqliteLedger::open`, and `FORBIDDEN_LEDGER_OUT_SUFFIXES` names each file beside the ledger that `--out` may not replace. A new file beside the log is not in that list.
- `record_revocation_tx` returns without inserting only for an identical envelope. The same ID with other signature or proof bytes is an integrity error.
- `commit_tx_or_rollback_guard` in `sqlite.rs` treats every `COMMIT` error as nothing persisted.
- `verify_policy_tail_coverage` in `anchored.rs` has a `BatchEvery` arm that accepts uncovered records below its threshold.
- `Decimal::checked_add` is exact and returns nothing when the result does not fit.
- `record_revocation` in `anchored.rs` anchors nothing under `BatchEvery` without `sync_revocations`, and `build_checkpoint_from_hashes` in `checkpoint_store.rs` puts the current revocation tip into the record of a later permit.
- `hf107_downstream_ledger_error_example` in the CLI `main_tests.rs` compiles an exhaustive `LedgerError` match printed in `docs/reference/verified-evidence.md`, so a new variant breaks a test unless that page changes.
- `audit_snapshot_with_witness` in the CLI passes `require_strict_tail=true`, so a permit or revocation after the last record fails. `witness_cli_tests.rs` requires that failure for a truncated log, which looks the same as a log that never covered those records.

The main tradeoff is cost against what an auditor can rely on. The design changes a public receipt type across four hosts, adds a checkpoint field and rebuilds the layout. In return an earlier program cannot quietly keep writing, and one retained checkpoint covers carried amounts, later charges and refusal text.

It does not make carried amounts true. Someone who can rewrite the file can recompute every local hash, so only an externally retained checkpoint detects that, and only up to its position. Until a witnessed permit or revocation follows the transition, nothing external covers the boundary. Audit says so.

### Earlier programs

Read from each revision's source. When this was written none of these programs had been built or run. The stopped run has since [run those of `04f08b8` and `77b81c18d`](../../docs/research/hf-110-evidence.md#output-of-the-earlier-programs) on a disposable v2-shaped ledger, which does not prove SC-009 on the real layout. The table describes a ledger in rollback-journal mode. The [mode sequence](#the-fr-011-mode-sequence) covers the other case.

| Revisions | First thing each path does on an upgraded ledger |
| --- | --- |
| `4400ae3` to `6264fec` (rollback journal) | Every read and write transaction checks the exact layout and refuses the unknown objects. |
| `ea58445` (rollback journal, writes unchecked) | Reads check the layout. `evaluate_and_record*` and `record_denial` first select `receipt_hash` from `receipts`: `no such column`. `record_revocation` first selects by ID from `revocations`: `no such column`. It never reaches the `COUNT(*)` that a view would answer. |
| `60f105e`, `631936b` (rollback journal, no revocations, writes unchecked) | Reads and opening check the layout. An already open writer's `evaluate_and_record` and `record_denial` first select `receipt_hash` from `receipts`: `no such column`. |
| `04f08b8` (write-ahead log, no layout check) | Opening switches the journal mode, skips `CREATE TABLE IF NOT EXISTS receipts`, then fails at `CREATE INDEX`: `views may not be indexed`. Its read-only audit fails at `SELECT seq`. |

A `04f08b8` process cannot hold a ledger open across the transition: it keeps the file in write-ahead-log mode, and the transition cannot restore rollback mode while that connection exists.

### SQLite replays

The bundled library is now SQLite 3.54.1, through `rusqlite` 0.41.1 and `libsqlite3-sys` 0.39.1. None of the replays below ran on it; what did run on it is [recorded after them](#observed-on-sqlite-3541). The operator has seen that ledgers written by the old and new SQLite open in both directions with quota, revocation and audit intact. That shows the two builds share data; it observes none of the behaviors below.

Run with Python's SQLite 3.46.1 on disposable files holding the two counter tables and two views named `receipts` and `revocations`. They show SQLite behavior, not Handfest behavior.

- The old selects and inserts failed with `no such column` or `cannot modify ... because it is a view`; the file digest did not change.
- The `04f08b8` statements changed header bytes 18 and 19 from 1 to 2, raised the change counter and the version-valid-for number, and failed at the index statement. A program with another SQLite version also changes the writer version. The next rollback-journal open restores 18 and 19 only. This is why the new layout has no index of that name.
- Reading `sqlite_master` of a write-ahead-log file with an empty log left its bytes unchanged.
- With frames left by a killed writer, an ordinary open, read and close changed the main file, because closing checkpoints. With `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE` set it stayed byte-identical.
- While one write-ahead-log connection was open, `PRAGMA journal_mode=DELETE` on a second one failed with `database is locked`.

Run during design after the analysis of `33da5e3`, again with Python's SQLite 3.46.1 on stand-ins, with checkpoint-on-close disabled. They are the basis of the quickstart rows S9 to S11 and of additions to S1, not observations of them.

- A rebuild that copies two tables with explicit `seq`, drops them and creates same-named views left `sqlite_sequence` with the copied table's highest value, a row of 0 for the table copied from an empty one and no row for an empty table that nothing was inserted into or for a dropped name. The present `verify_sqlite_sequence_hwm` accepts the 0.
- The same rebuild rolled back after pages had spilled into the file left it byte-identical.
- On a write-ahead-log file with frames of a killed writer, `BEGIN EXCLUSIVE`, a read and `ROLLBACK` left the main file byte-identical, and a second connection was refused meanwhile. `journal_mode=DELETE` on such a file kept the frame's row.
- An idle connection held no lock, closing a connection in the exclusive mode released its lock, and an in-memory database went on reporting `exclusive` after `locking_mode=NORMAL`.

### Observed on SQLite 3.54.1

The delivery run that stopped on row S7 observed every row of the [quickstart table](quickstart.md#confirm-first-t002) on the bundled build, with disposable probes, on 23 December 2026. [Evidence](../../docs/research/hf-110-evidence.md#t002-assumptions-on-sqlite-3541) This phase reran nothing.

| Rows | Result |
| --- | --- |
| S1, S2, S5, S6, S8 to S11 | Held. A table filled from an empty one has a sequence row of 0 |
| S3, exclusive mode | A failed fifth sync returns an error for a write that persisted. The failed-commit rule is needed |
| S4, normal mode | No failed commit persisted, for rows and for the layout change. No type, code or message is added for writes without a checkpoint |
| S7 | Failed as first worded and matches the corrected row: header bytes 18, 19, 27 and 95 change, and 98 and 99 with the older SQLite of `04f08b8`; the next rollback-journal open restores 18 and 19 only; no row or schema object changes |
| `InvalidFilename` on Rust 1.89, `rustix` `fgetxattr` | Held |

The observations also show `COMMIT` returning success after a failed second sync, the directory's, in both modes. The design rests no claim on that sync; a loss of cached data stays unproven, as R16 states.

### Holding the lock past commit

Publication after commit is safe only if no one can read between them. This replay, on SQLite 3.46.1, shows the lock behavior the design relies on. It is not a run of the bundled library or of Handfest.

```sh
python3 -I - <<'EOF'
import sqlite3, os, tempfile
p = os.path.join(tempfile.mkdtemp(), "l.sqlite")
def other(tag):
    c = sqlite3.connect(p, isolation_level=None, timeout=0.2)
    try:
        print(tag, c.execute("SELECT count(*) FROM t").fetchall())
    except sqlite3.OperationalError as e:
        print(tag, e)
    c.close()
c = sqlite3.connect(p, isolation_level=None)
c.execute("CREATE TABLE t(x)")
c.execute("BEGIN EXCLUSIVE")
c.execute("INSERT INTO t VALUES (1)")
c.execute("PRAGMA locking_mode=EXCLUSIVE").fetchall()
c.execute("COMMIT")
with open(p + "-journal", "rb") as j:
    print("journal header", j.read(8).hex())
other("after commit:")
c.execute("PRAGMA locking_mode=NORMAL").fetchall()
other("after pragma:")
c.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
other("after read:")
print("journal exists", os.path.exists(p + "-journal"))
EOF
```

It prints a zeroed journal header, `database is locked` after the commit and again after the pragma alone, one row after the read and no journal. A second run killed the writer while it held the lock: the zeroed journal stayed, a read-only connection saw the committed row and `read_rollback_journal_from_file` in `preflight.rs` classifies an all-zero header as clean.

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

Run with SQLite 3.46.1, the content digest is the same on every line. The first rollback refusal leaves the file digest unchanged. The write-ahead-log attempt moves the header versions from 1 to 2 and raises the change counter and the version-valid-for number. The next rollback refusal returns them to 1, with a file digest different from the original. The last refusal leaves it unchanged.

## Alternatives

### The combination with HF-108

HF-108 added a ruling under a trust policy in its own evaluation path, which wrote v1 receipts with the cause in the hashed reason. HF-110 writes v2 frames. The merge `01288f3` had to join them.

| Alternative | Tradeoff | Choice |
| --- | --- | --- |
| Keep HF-108's v1 path beside the v2 path for policy hosts | The smallest merge, and the receipt hash still covers the reason. But a policy host records no charges, needs its own copy of the layout, unpublished-record and lost-record checks, and puts v1 records after v2 ones, which the cursor refuses | Rejected (FR-001, FR-005, FR-031) |
| Two v2 transactions, one with a policy and one without | No optional argument, but every refusal and the anchoring step have two homes that can drift | Rejected |
| One transaction with an optional binding, a new refusal code and the reason stored beside the frame | One home for each check. The receipt names a trust policy as the source and not which one; the policy identity is protected as far as every stored reason is | **Chosen** |
| Put the policy identity, tenant and cause into the frame or the evidence digest | The receipt alone would attribute fully. It changes v2 bytes or what the digest means, which is a non-goal and needs an operator decision | Rejected |

### The points the combination left open

- **Open messages of `audit` and `verify`.** The combination left these as printing the raw path ahead of a pre-revocation refusal, and an earlier revision of this design planned `LedgerError::open_message` at both opening calls. Analysis showed that a read-only opening raises no layout refusal, so that edit would change nothing and its control could not fail. Wording the later read's error without its prefix (the simplest edit of the right place) was also rejected: the prefixes name no path, one is required by an existing test, and the requirement already holds. **Prove the present behavior** is chosen, with a control at each of the three reports. No product code changes for it.
- **Other open errors.** The simplest change quotes the path that `open_message` puts first. It does not give one line, because the storage errors of the preflight modules name the path inside their own text, and rewording about twenty messages changes error text that existing callers and tests hold. The limitation is recorded instead.
- **The capture script.** The simplest answer is a sentence wherever the script is documented. A refusal is chosen: it is a few lines, it cannot be skipped and the parent's program still runs it. It reads the layout of the ledger that the program just wrote, so it needs no version flag or option that a caller could set wrongly.
- **The descriptor cap.** Raising or removing it changes the preflight's lock protection, which is outside this story. It is stated.

### The planning revision of the prior-program check

`a5c4eb9` stood for the planning revision while their product sources were equal. `6264fec` differs from it by HF-106's records and HF-108's product code, so it is built as a program of its own and the other two stay. Dropping `a5c4eb9` would save one build and lose the only program with the current SQLite that needs no trust choice; it is kept.

### The product brief

HF-101's brief states what works at one evidence revision. This delivery makes several of its statements false.

- **Leave it out of the delivery (simplest).** It would publish that persisted receipts record no charges and that HF-110 is proposed, beside pages saying otherwise. Rejected.
- **Correct the HF-110 sentences and keep the evidence revision.** Smaller, but it attributes behavior to a revision that does not hold it, against the brief's own definition of delivered. Rejected.
- **Correct the claims and move the evidence revision.** Chosen. It is what HF-101's integration rechecks ask. The cost is a reread of every line link and of the statements the new revision changes, HF-101's own state among them. Since `0be4a67` the only changes under `crates/`, `scripts/` and the manifests are this delivery's, so its diff bounds the reread.

`specs/architecture.md` is added for the same reason: HF-101 wrote into it that audit only checks the structure of sum counters.

A diff does not bound a statement of what was run. The brief says that six helper cases ran and passed for its edition. Attributing that result to edition 1 is simpler and needs no run, but it leaves edition 2 with no observed helper result although the workspace gate runs those tests anyway. **Require a named pass of each case at the new evidence revision** is chosen. It costs two test targets. A case that does not pass is named as unverified, with its owner.

**Add charges to the present `receipts` table (simplest).** Keep the v1 row, add a charge or frame column and a boundary row, leave names and checkpoints alone. This is a much smaller change. It fails four requirements: the v1 row hash does not cover the new column; checkpoints would not cover the boundary, carried amounts or refusal text (FR-014, FR-018); revocation writes from a build without a per-write check would still succeed (FR-011); and audit could not tell a v1 permit whose amount was stripped from one that never had it. Rejected.

**Keep v1 writing and add a separate charge log.** Smaller public API change. It contradicts FR-001 and the HF-109 rollout, and leaves two descriptions of one decision that can disagree. Rejected.

**Keep v2 rows as columns.** Store every frame field in SQL columns. It eases ad hoc queries but needs a second encoding and an agreement check for each field. No current query needs it. Rejected in favor of the frame.

**Evaluate twice for the reason text.** Call the v1 and v2 evaluators on the same inputs. No core change, but it breaks the clarified rule that text and receipt come from one evaluation. Rejected.

**Write the transitioned ledger to a new path.** The source stays untouched, but it also stays writable by the old program, which splits the budget. Rejected.

**Put the boundary into a synthetic receipt.** No checkpoint change, but it adds a decision that never happened to history and track records. Rejected.

**Fold the ledger tip into the checkpoint's existing `receipt_hash`.** No new field, but the same field would mean two things and old records could not be told apart. Rejected.

**Let the library transition accept `Disabled` as "no log to judge".** The present tail functions accept everything under it, so an uncovered or emptied log would become carried amounts unreported. Rejected. The refusal reuses `WitnessError::InvalidConfig`, which the same policy value already produces when it is invalid; a new `TransitionRefused` case would add a public variant for an argument that the command cannot pass.

**Block the write-ahead-log build with altered SQLite header bytes.** A higher write version would make the file read-only for current writers too and would break the current header preflight. Rejected. FR-011 now allows that build's mode rewrite, so nothing needs blocking.

**Classify with an ordinary open.** One connection setting fewer, but a killed writer's log would be checkpointed into a ledger that FR-012 requires to stay unchanged. Rejected.

**Refuse a write-ahead-log v1 ledger.** Simpler than restoring its mode, but FR-007 names it as a source and no other program path could then repair it. Rejected.

### Interrupted witnessed writes

The operator decided on 2026-12-22 that there is no automatic recovery: a write interrupted or failing between commit and publication stops later witnessed writes until a repair command runs. The design choices left were where the evidence of the write lives, and what repair may do when the ledger lacks it.

**Where the evidence lives.** The record is staged beside the log before commit, so every committed witnessed write has a record outside the ledger file, and an older ledger cannot take it away. It is renamed once the commit returns. The rename is the mark that separates a write known to have committed from one that may not have. A partial append to the log proves the same, since appending only follows a commit.

**The case no file can decide.** A writer killed before its commit and one killed after it but before the mark, followed by a restore to the previous state, leave identical files. Four answers were compared.

- **Set it aside automatically when repair runs (simplest).** One command clears every leftover, but a committed revocation could then be dropped from the live checks by an operator who was asked nothing. Rejected.
- **Never set it aside.** Fail closed, but a single kill before commit would stop witnessed writes for good. Rejected.
- **Commit an intent row to the ledger before each witnessed write.** A ledger holding the row and lacking the write would show that it never committed. It adds a second committed transaction to every witnessed write and a table to the layout, and a file copy taken while the write was in flight still defeats it. Rejected.
- **Refuse, and set aside only on an explicit option, keeping the record.** Chosen. The operator makes the one judgment the software cannot, the message says what to establish first, and nothing is deleted.

**How far the choice reaches.** A record does not say whether a permit or a revocation staged it. Three rules were compared.

- **Offer the choice for every unmarked record the ledger lacks (simplest).** An earlier draft did this. Review found that it reaches a batched permit's record that first covers a revocation reported as stored: on a ledger from before that revocation the operator could set the record aside, and witnessed audit would then pass without it. Rejected.
- **Record the kind of write in the staged file's name.** Repair would know which entry is the write's own. It doubles the staged names and every check that names them, and it adds nothing where the files come from a restore: a permit's receipt follows every revocation it read and a revocation follows every receipt its record commits to, so only an altered file holds the later entry without the earlier one. Rejected.
- **Offer it only where the ledger lacks nothing but one entry that can be the write's own.** Chosen. A side can be the write's own only past the last published record; both chains are hash-linked; and a record staged on v2 never gets the choice on a v1 copy. A ledger from before a revocation that a later permit first covered lacks that permit's receipt too, so it gets none. What remains is that a record shows only the position of the entry before its own write's, which FR-028 requires to be stated ([rule](data-model.md#repair)). The refusal has its own code and message, since `committed_record_not_in_ledger` would claim a commit that no file shows.

**An unpublished file that cannot be read.** Repair could set such a file aside on the same option (simplest), but the option's meaning is that the write may never have committed, and nothing can be read from the file to judge that. A second command would be one more thing to run when writes stop. A documented manual step is chosen, of the same kind as for a lost record: it keeps the file and needs only the authority that could delete it.

**The restored ledger.** The earlier draft recovered on the next witnessed write and discarded a staged record that did not match the ledger. It claimed that no caller had been told of such a record. That was false: a caller of `CheckpointUnpublished` had been told that the revocation was stored. Restoring an older ledger then removed the only record of it, permitted the revoked mandate and passed witnessed audit. The review held the plan on this, and both the recovery and the claim are gone.

**The commit that fails and persists.** The review reproduced, on SQLite 3.46.1 with an injected sync failure, that in the exclusive locking mode `COMMIT` can return an error while the row persists. The present `commit_tx_or_rollback_guard` treats every commit error as nothing persisted. Removing the staged record on that basis would leave a committed permit with no record anywhere. The writer therefore reads the ledger again on a new connection before it removes anything. Rereading on the failed connection was rejected, since its cache may not match the disk. Leaving every failed commit for repair was rejected, since an ordinary full disk would then need an operator.

**What the unmarked results say.** A caller whose write is in the ledger without a mark, or cannot be read back, is told to record a revocation again after any restore. Only a marked write is described as needing no new revoke, since only its record has no override.

**Marking a write read back after a commit error.** Leaving it unmarked would let an operator set it aside although the ledger had held it. Marking it keeps the refusal closed. The cost is that a failed sync followed by power loss can leave a permit that nothing can restore.

**What repair does with a record it has published.** A writer removes its own staged record after the sync that it made itself succeeded. Repair finds a line that another process wrote, whose sync may never have run or may have failed.

- **Remove it once the line can be read (simplest).** A readable line can still be only in the page cache, and the record would then have no copy. Rejected; FR-022 excludes it.
- **Sync the log and its directory, then unlink.** It covers a line never synced. After a failed sync, Linux can mark the pages clean, so a later sync can succeed without writing them. This is recalled kernel behavior, not looked up or tested here. Rejected as the only guard.
- **Rewrite the line, then sync.** It would dirty the pages again, but rewrites bytes of the log, which the commission forbids. Rejected.
- **Sync, then move the staged file to a retained name.** Chosen. A sync error keeps the record at its staged path, and an unnoticed loss still leaves a copy. The cost is one small file for each repair. The copy protects only because it is read: see [a log that loses a saved record](#a-log-that-loses-a-saved-record). No test here produces a real loss of cached data; the tests remove the line.

**Matching a staged record.** Repair compares the record with the ledger at the record's own positions. Requiring it to be the current tip would be simpler, but a host that does not witness moves the tip and would leave repair refusing for good.

**What this does not solve.** Staging cannot rebuild a lost write, since a checkpoint holds hashes. Someone who can delete the staged file removes the evidence, as with the log. Hosts that do not witness keep writing and are not protected by any of it.

### Commit errors where no checkpoint is anchored

FR-026 reaches these writes only if the bundled SQLite can report a commit error for a persisted one. The review's replay on 3.46.1 found none in the normal locking mode, and [the bundled build showed none](#observed-on-sqlite-3541).

- **Treat every commit error as nothing persisted (simplest).** It is the present behavior and needs no code. It was to be kept only if T002 confirmed the replay on the bundled build, which [it since has](#observed-on-sqlite-3541).
- **Build the typed outcome regardless.** One path for every write, but a public variant and messages that no real run may ever produce, which the house rules call speculative. Rejected.
- **Condition it on T002.** Chosen. The design is complete for both results, so the probe selects one without returning the plan.

The outcome is separate from `CheckpointUnpublished`, whose states tell an operator to repair. Reporting a persisted transition as success was rejected: it claims durability that was not confirmed.

### A log that loses a saved record

A line that repair synced can still be lost, after a failed sync, and a restored older ledger then agrees with the shortened log. The operator ruled on 2026-12-22 that every witnessed write and audit must then refuse until someone has investigated, and that a revocation reported as stored must not go unenforced under a passing witnessed audit, with or without an older log. The retained copy is what every witnessed operation reads. The choices left were what else to remember, where, and how the refusal ends.

**Which records must stay.**

- **Those that repair published or found published (simplest).** It covers the failed sync. A revocation that its own writer published and reported as stored would still vanish when an older ledger and an older log are restored together. Rejected.
- **Those, and the records that revocation writers publish.** Right under strict witnessing. A `BatchEvery` host that does not anchor revocations first covers them with the record of a later permit, which that rule would not keep. Rejected.
- **Those, and every record that is the first to cover a revocation.** Chosen. One comparison of `revocation_seq` with the record before it, the same for writers and the transition. It costs a rename in place of a removal, at most one small file for each revocation, and reading those files on each witnessed operation.
- **Every published record.** It would also detect the loss of permits, and so spent budget, after such a restore. One file and one read for each permit ever witnessed grows without bound on the path of every write. Restored budget stays the planning revision's boundary, found by a head kept elsewhere. Rejected; the ruling speaks of records that repair published and of revocations.

**Records published before this change.** A v1 log can hold revocations that an earlier program reported as stored.

- **Keep nothing for them (simplest).** No new write path, but an older ledger with an older log would drop such a revocation under a passing witnessed audit. Rejected by the ruling.
- **A separate command that makes the copies.** It can be forgotten, and until it runs the protection is absent. Rejected.
- **Make them in the transition, from the log it has just verified.** Chosen. The transition is already required once per ledger. It is the one writer of a retained name that has no staged file, so it writes a temporary file, syncs it and renames it: a partly written copy at a retained name would refuse every later witnessed write. It makes the copies after every check and before the commit, and removes its own if the run fails.

**Which log the library transition reads.** Reading only the canonical log (simplest) keeps one path for the command and the library, but a host with its own path would get no copy, and an older ledger with its older log would then drop a revocation published before this change. **Take the log path from the caller** is chosen, as repair and the path-taking audit already do. A log that was moved aside or deleted before the transition, or one that the transition is not given, is not read, so its revocations get no copy. FR-028 requires that to be stated.

**When a revocation may be reported as plainly stored.** The log line is not enough, since it can be lost. A writer that anchors the revocation therefore reports success only with a mark or a confirmed copy. A revocation that a batching host records without anchoring is reported as stored with neither: no record covers it until a later one does, and that record is then saved. Until then the log has nothing to lose for it. Treating a published line as success, which the earlier design did, leaves an unmarked staged record that an operator could set aside on a restored ledger while its revoker was told nothing. Rejected; the writer returns `CommittedUnmarked`.

**Where it is remembered.**

- **A copy beside the log.** Chosen. It is the staged file, already synced, under a new name; no new bytes are written and it survives a restore of the ledger or of the log.
- **A list in the ledger.** One place to read, but restoring an older ledger removes the list with the revocation. Rejected.
- **One append-only list beside the log.** Fewer files, but another file whose torn or unsynced tail needs rules of its own, and it can itself be restored older with the log. Rejected.
- **A head kept in another directory or host.** It would also survive a restore of the whole directory, but it needs a configured location that no host has. `--expected-checkpoint` remains the operator's tool for that. Rejected.

**Telling the kinds apart.** A name of its own was chosen over reading the record against the log or the ledger: a set-aside record and a lost saved record can look identical to both. A field inside the file would change the record's bytes.

**What is compared.** Each copy's bytes against the complete lines of the log. Comparing only positions or record hashes would accept a rewritten line with a copied hash until a later check; comparing with the ledger would repeat the present record checks and would accept a ledger that holds the write beside a log that does not.

**How the refusal ends.**

- **Repair writes the line back.** The record is in the copy, but a restore or an edit would then be undone by a routine command, and nothing recovers on its own. Rejected.
- **A command that releases a copy.** Typed and checkable, but it is one more thing to run when writes stop, and it would look like a second repair. Rejected.
- **A documented manual procedure.** Chosen. Appending the copy keeps the protection. Moving the copy out gives it up, visibly, with the file kept. Both need only the authority that could delete the copy anyway.

**What this does not solve.** Deleting or renaming the copies, restoring the whole directory, and copying ledger and log elsewhere without them all remove the protection. A revocation that no record covered has none, nor has one whose log the transition did not see, earlier programs read none, and a copy holds hashes, so it shows that a write is missing and cannot restore the ledger.

### Checkpoint publication

**Keep the append before commit and trim the log at the next start (simplest).** A log ahead of its ledger is also what a rollback looks like, so trimming it would hide one. Rejected.

**Keep the append before commit and record an intent to trim.** Truncation would be limited to one named record, but the log would stop being append-only and an intent left after a commit would authorize removing a real record. Rejected.

**Append after commit with no staged record.** Nothing to repair after a kill before commit, but a kill after commit leaves no evidence outside the ledger, and a restore removes the write unnoticed. Rejected.

**Queue the record in a ledger table and append it after commit.** Atomic with the decision, but a restore of the ledger removes the queue with the write. Rejected.

**Replace the log by renaming a new copy over it.** No partial line can occur, but every publication rewrites existing records, which FR-019 forbids. Rejected.

**Publish after releasing the lock, taking it again.** No locking-mode change, but a reader or writer can see a commit without its record, so a concurrent audit would report truncation. Present tests guard against that. Rejected.

The chosen order costs a second file, a rename and directory syncs in each anchoring write, a repair command and new outcomes after commit. It changes one present behavior: a returned publication error used to trim the log and let later writes continue.

### Names beside the log

A retained copy and a set-aside record add 75 bytes to the log's name, and the canonical log adds 18 to the ledger's. Observed during design on the temporary and worktree filesystems here, both allowing 255 bytes: a ledger name of 162 bytes gives a retained name of 255, which is created; 163 gives 256, and both a lookup and a creation fail as too long, while the log, `.pending` and `.committed` names still fit. So a write could commit and then fail to retain its record.

- **Shorten the names (simplest for callers).** A shorter digest or suffix moves the limit. It does not remove it, and a shortened digest weakens the check that a copy matches its name. Rejected; the specification keeps the names.
- **Compare with 255.** Wrong on a filesystem with another limit. Asking for the limit needs `pathconf`, which means `unsafe` or a dependency. Rejected.
- **Look the longest name up before commit.** No side effect, but a filesystem may report a name absent and still refuse to create it. Rejected.
- **Create and remove it.** Chosen. It asks the question that matters, covers the path limit and costs two directory operations on a write that already makes several synced ones. The probe uses a set-aside name, so a leftover needs no new rule.

The cost is a compatibility change. The present write opens only the log, whose name adds 18 bytes, so where names may have 255 bytes, ledgers named with 163 to 237 bytes and a host's own logs named with 181 to 255 witness today and are refused until renamed. The range ending at 227 in the earlier review was that of the reviewed design, which could not have staged a longer one.

### Access of the files beside the log

Today one file, the log, keeps its mode and owner across appends. A staged file is new, so it takes its writer's, and a retained copy is that file renamed. The design gives it the log's mode, owner and group.

Observed during design: on a log with mode 0600 and an access list that names one user, the mode reads 0640 although the list's group entry denies everything. A copy of that mode without the list gives the owning group read. A directory with a default list puts a list on each new file.

Also observed here: a new file in a directory with a default list carries a list although it is created with mode 0600. `system.posix_acl_access` answers `ENODATA` for a plain file on the ext4 worktree and temporary filesystem and `ENOTSUP` for a file under `/proc`; `system.nfs4_acl` answers `ENOTSUP` on both.

- **Copy the mode bits and ignore lists.** It widens access in the observed case, against FR-030. Rejected.
- **Always give owner bits only (simplest).** No list is read and no dependency is added. FR-030 requires the log's mode where a list can be ruled out, and a log that a service group reads would lose that reader on Linux. Rejected.
- **Read the lists with a direct system call.** Needs `unsafe`, which the workspace forbids. Rejected.
- **Read them with `rustix`.** Chosen. It is a safe wrapper, `tempfile` already brings version 1.1.6 into `Cargo.lock`, and it is used on Linux only to ask whether a file carries a list. The mode is copied only on a plain answer that it does not; every other answer and every other platform give owner bits. The call was not compiled when this was chosen; the stopped run has since [compiled it and observed its answers](#observed-on-sqlite-3541). The dependency is a new runtime edge, which the house rules require to be justified: std cannot read an extended attribute.

**Which answer rules a list out.** Treating a filesystem that does not support the POSIX attribute as having no list, as the earlier design did, gives group bits where FR-030 requires owner-only, so it is rejected. The POSIX name alone may not be enough either: recalled from the kernel and not run here, an NFSv4 mount can answer `ENODATA` for it while the server's list applies. Asking `system.nfs4_acl` too costs one call. An allow list of filesystem types would be a second source of truth that goes stale and was rejected, with the stated limit that a filesystem which reports neither name while enforcing its own list is not detected.

**macOS.** Removing an inherited entry, or reading whether one is there, needs `unsafe` or a further dependency, and refusing witnessed writes would stop witnessing on both released macOS builds. The design gives owner-only mode bits and documents the exception that FR-030 allows. Copying a list itself would preserve listed readers, at the price of writing access lists from parsed data; they are told to grant access instead.

### Batched witnessing

`verify_policy_tail_coverage` lets a `BatchEvery` host leave permits uncovered below its threshold, and revocations when it does not anchor them, and `healthy_batch_every_below_threshold_allows_missing_and_zero_byte_sidecar` writes on such a ledger. A strict transition rule would refuse it. **Pass the host's policy to the library transition** is chosen. **Add batching options to the command** would create a surface for a host that no shipped program is. **Always apply the strict rule and tell the operator to move the log aside** breaks that host's writer. Repair needs no policy, because it publishes one record that the writer had already anchored.

### Committed sums

Three answers to a committed amount that no decimal holds. **Report it as not representable and reconcile by folding from the carried amount** is chosen. **Refuse the permit that would cause it** adds a refusal to a ledger whose total still fits, against FR-003. **Widen the decimal type** changes core for a report field.

### Printed commands

`$'...'` is not POSIX. `dash`, the `/bin/sh` here, keeps it literal and so names another file. `"$(printf '...')"` with octal escapes gave the same bytes under `dash` as the intended path in a check during planning, including a tab, `%`, a backslash, a quote, a non-UTF-8 byte and a newline. A format whose first byte is a hyphen is refused by both `dash` and `bash` as an option, checked during design; writing that hyphen as `\055` gave the intended bytes. The command line prints absolute paths; a name suffix in a JSON field, or a relative log path that a library host names, can start so. Such a word cannot rely on an `nl` variable either, so its trailing newlines are appended as single-quoted literals, which gave the same bytes in both shells. A trailing newline needs more, since command substitution drops it. A single-quoted literal newline splits the refusal over two lines, which FR-021 forbids. Setting `nl=$(printf '\012_')` before the command and appending `${nl%_}` keeps one line; a check during design ran that form under `dash` and `bash`. **Naming bash in the message** was rejected, since a minimal host may not have it.

### `revoke` before the signer

**Leave the order and narrow SC-014 (simplest).** No code moves, but a signing key is read, or a hardware device used, for a revocation that is then refused. The requirement is achievable, so there is no defect to return. Rejected.

**Add a classify-only ledger call.** It states the intent, but adds a public function that opening already performs. Rejected.

**Open every ledger before signing.** One code path, but a failed signature would leave a newly created ledger. Rejected.

The chosen order opens only what already exists, with the present `SqliteLedger::open`. It costs the `--out` file when that open fails for any reason.

For the staged file, adding it to the refused paths through one helper keeps the publisher and the CLI in agreement. Having recovery spare files that are not checkpoint records was rejected: a killed writer leaves exactly such a partial file, and the overwrite would already have happened.

### Witness tail rule

**Report success with the covered position for any log that verifies.** It reads SC-013 most directly, but a truncated log would then pass audit and transition. That weakens a present refusal, which needs a decision this change does not have. Rejected.

**Keep the refusal and report nothing more.** No output change, but a partly witnessed ledger would get no position, which SC-013 and FR-020 require. Rejected.

**Keep the refusal for audit and let the transition accept any verified prefix.** A partly and strictly witnessed v1 ledger would move without a manual step. A history rewritten after the last retained record, with the log cut to match, would become carried amounts unreported. Rejected; the operator moving the log aside is a visible act with the same stated result as a ledger never witnessed.
