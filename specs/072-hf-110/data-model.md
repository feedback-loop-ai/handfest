# HF-110 data model

## State and constraints

### Layouts

The layout is identified by exact DDL, as now. There is no version flag to disagree with the tables.

| Layout | Objects | Writable | Audit | Transition |
| --- | --- | --- | --- | --- |
| Pre-revocation | `receipts`, `quota_calls`, `quota_sums` and the receipt index | No, `PreRevocation` | Refused | Refused |
| v1 | The present schema | No, `TransitionRequired` | Read-only | Accepted |
| v2 | Below | Yes | Yes | `AlreadyTransitioned` |
| Anything else | Altered, partial or extra objects | No, `Integrity` | Refused | Refused |

An empty file becomes v2 with an empty boundary in one transaction.

### Opening order

Every writable open and the transition:

1. open the connection, set the busy timeout and `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`;
2. classify in one read transaction;
3. refuse `PreRevocation`, `Integrity` or, for writers, `TransitionRequired` without running any other statement;
4. only for v2 or an empty file, set `journal_mode = DELETE`, `synchronous` and `foreign_keys`, then check or create the layout under `BEGIN IMMEDIATE`.

Refusals therefore leave a cleanly closed file byte-identical in either journal mode, and do not checkpoint a write-ahead log into the file. A hot rollback journal is still recovered by the first read, as at the planning revision, which restores the last committed state.

`handfest revoke --ledger` loads a signing credential, so it opens the ledger first. Unless `fs::metadata` reports the path as not found, it runs `SqliteLedger::open` before it resolves the signer, stops on any error with no credential loaded and no `--out` file, and keeps the handle for recording. An idle handle holds no lock while the signer waits. If the path is not found it opens after signing, as now, so a failed signature creates no ledger. Each write transaction still repeats the layout check. The one remaining interval is a ledger that an earlier program creates at a missing path during signing: recording then refuses it.

### v2 objects

```sql
CREATE TABLE receipts_v1 (  -- same columns and constraints as the v1 receipts table
    seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_receipt_hash TEXT,
    receipt_hash TEXT NOT NULL UNIQUE, chain_ids_json TEXT NOT NULL, actor_key TEXT NOT NULL,
    action TEXT NOT NULL, resource_kind TEXT NOT NULL, resource_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL, verdict TEXT NOT NULL, deny_reason TEXT);
CREATE TABLE receipts_v2 (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, frame BLOB NOT NULL, detail TEXT,
    entry_hash TEXT NOT NULL);
CREATE TABLE coverage_boundary (
    id INTEGER PRIMARY KEY CHECK (id = 1), v1_count INTEGER NOT NULL CHECK (v1_count >= 0),
    v1_tip_hash TEXT, boundary_hash TEXT NOT NULL);
CREATE TABLE carried_calls (
    mandate_id TEXT PRIMARY KEY, calls INTEGER NOT NULL CHECK (calls >= 0));
CREATE TABLE carried_sums (
    mandate_id TEXT NOT NULL, unit TEXT NOT NULL, field TEXT NOT NULL, total TEXT NOT NULL,
    PRIMARY KEY (mandate_id, unit, field));
CREATE VIEW receipts AS SELECT 'handfest-ledger-v2' AS ledger_format;
CREATE VIEW revocations AS SELECT 'handfest-ledger-v2' AS ledger_format;
```

`revocation_log` has the columns and constraints of the v1 `revocations` table. `quota_calls` and `quota_sums` keep their names, DDL and rows. `idx_receipts_actor_key` is not recreated: no query uses it, and its absence makes an old `CREATE INDEX` fail on the view. SQLite's automatic indexes and `sqlite_sequence` are checked as now.

`receipts_v1` receives rows only from the transition. A record's global position is its `receipts_v1.seq`, or `v1_count + receipts_v2.seq`. Checkpoint `receipt_seq` is that global position.

### Records

| Field | Constraint |
| --- | --- |
| `frame` | A canonical HF-109 frame. Its predecessor is the previous receipt hash, or `v1_tip_hash` for the first. |
| `detail` | The caller's reason text. Present exactly when the frame's verdict is a denial. Never part of the frame. |
| `entry_hash` | `SHA-256("HANDFEST-LEDGER-ENTRY-v1\0", previous, receipt_hash, detail)`. `previous` is the prior `entry_hash`, or `boundary_hash` for the first. `detail` is a presence byte followed, if present, by a `u64` big-endian length and the UTF-8 bytes. |
| `boundary_hash` | `SHA-256("HANDFEST-LEDGER-BOUNDARY-v1\0", v1_count, optional v1 tip, calls list, sums list)`. Counts and lengths are `u64` big-endian. Lists are ordered by mandate bytes, unit bytes and field bytes. Decimals are canonical text. |

### Invariants checked by audit

1. Sequence numbers in each table are contiguous from 1 and match `sqlite_sequence`.
2. The `receipts_v1` row count and tip equal `v1_count` and `v1_tip_hash`. A later v1 row is therefore refused.
3. Every record passes core's `ReceiptCursor`. Current v1 error text is kept.
4. `carried_calls` equals the calls reconstructed from v1 permits. `carried_sums` rows have valid keys, canonical non-negative decimals and a mandate with a v1 permit.
5. The recomputed boundary and entry hashes equal the stored values.
6. The `quota_calls` keys and values equal carried calls plus one per mandate per v2 permit.
7. The `quota_sums` keys equal carried keys and charged keys, and each value equals the carried amount plus the exact sum of charges. A charged zero creates a row. A missing row never compares equal to zero.
8. The revocation chain verifies as now.

On a v1 layout, checks 1, 3, 6 and 8 and the present structural sum checks apply.

### One decision

Within one `BEGIN EXCLUSIVE` transaction: check the layout, run the witness pre-check, read the tip, read usage, load and merge revocations, evaluate once, compute new totals from the frame's charges, insert the record, apply counters, run the witness pre-commit and commit. Any error or process death before commit leaves every row and every byte of the checkpoint log as before. A witnessed write then publishes its checkpoint, as below, before it returns.

### Checkpoint publication

A checkpoint for a file log is in one of two places. A published record is a line of `<log>`. A staged record is the single line of `<log>.pending`, mode 0600, opened without following links like the log. In-memory checkpoint storage has no staged state.

The staged path is reserved: recovery may remove whatever is there. `checkpoint_staged_path` is its one definition, used by publication, recovery and `revoke --out`. With `--ledger`, `--out` refuses the staged path beside every form of the ledger path, directly or through a symlink or hard link, as it refuses `<log>`. Without `--ledger` no ledger is named and, as for the log today, nothing is checked.

A witnessed write that anchors a checkpoint does this inside its transaction:

1. anchor and validate the proof;
2. if `<log>` exists, open it for append, so that an unwritable log refuses before commit; create and change nothing;
3. write the record to `<log>.pending`, sync the file and, on Unix, its directory;
4. set `PRAGMA locking_mode = EXCLUSIVE` and commit, which keeps the write lock. A refused commit removes the staged file;
5. with the lock still held, append the line to `<log>`, creating it if absent, sync it (and the directory if created) and remove `<log>.pending`;
6. set `locking_mode = NORMAL` and read once, which releases the lock. This runs on every path, and a failed release is a storage error;
7. return the decision or revocation ID.

No other process can observe the commit without the published record unless the writer died or step 5 failed. A permit or revocation is returned to a caller only after its record is in the log. If step 5 fails, the call returns `LedgerError::CheckpointUnpublished`. The decision and its charge stay committed, the staged record stays, and nothing runs.

**Recovery.** Every witnessed write runs one recovery step in its pre-check, under its exclusive lock and before it reads the log for policy. Call the complete lines of `<log>` R, any bytes after the last newline t, and the staged line S. A staged record is publishable when S is one complete well-formed record, R followed by it passes the existing record-chain validation (sequence, previous record hash, proof shape and monotonic position) and its checkpoint matches the committed ledger chains, including the ledger tip.

| State | Action |
| --- | --- |
| No staged file | Nothing. The present rules judge the log, so bytes in t are still refused |
| t empty, S equals the last line of R | Remove the staged file |
| S publishable, t empty or a proper prefix of S | Append the rest of S, sync, remove the staged file |
| t empty, any other S, including a partial or malformed one | Remove the staged file. The log is unchanged |
| t not a prefix of a publishable S | Refuse with the present integrity error. Keep both files |

Recovery appends to the log and never truncates, rewrites or reorders it. Death during step 5 leaves a partial last line that only the matching staged record completes. A failed append during recovery refuses the write before evaluation. Read-only audit and `checkpoint_count` never recover and judge the log alone, so after death between commit and publication the audit reports an uncovered tail, or after a partial append the present integrity error, until the next witnessed write.

**Why this cannot hide a rollback.** Every published record is still checked against the ledger, and a log ahead of its ledger is still refused. Recovery only discards a record that was never published, so no caller was told of its decision. The one difference from today: if a writer dies between commit and publication and someone restores an older ledger before the next witnessed write, that one unreturned decision disappears unnoticed.

### Witness coverage rules

A permit or revocation is uncovered when it is later than the last record of the log. Denials never need their own checkpoint. These rules apply to v1 and v2 ledgers.

| State of the canonical log, every present record checked | `audit --verify-witness` | Transition |
| --- | --- | --- |
| No file, no permit and no revocation | Passes, 0 checkpoints | Proceeds |
| No file, a permit or revocation exists | Refused, `missing_sidecar`, as now | Proceeds and claims no coverage. A deleted log cannot be told from a ledger never witnessed |
| Empty file, no permit and no revocation | Passes, 0 checkpoints | Proceeds |
| Empty file, a permit or revocation exists | Refused as truncation, as now | Refused, `uncovered_checkpoint_tail` |
| Only denials after the last record | Passes. Coverage ends at the last record | Proceeds |
| A permit or revocation after the last record | Refused as tail truncation, as now | Refused, `uncovered_checkpoint_tail` |
| Log ahead of the ledger, hash mismatch, broken log or unverified proof | Refused, as now | Refused, `invalid_ledger` or `witness_error` |

A later permit or revocation from a path that does not witness cannot be told from a truncated log, so it is not reported as success. The refusal reports the covered position when every present record verified, any expected head matched and the only fault is an uncovered permit or revocation, or a missing or empty log. No other failure reports coverage.

Witnessed writers keep their present policy checks after recovery. Under them a ledger with an uncovered permit or revocation, or with permits and no log, accepts no further witnessed write. This change does not alter that.

### Transition

`v1 -> v2` is the only state change and has no reverse. First classify as above. For a v1 ledger only, set `journal_mode = DELETE`; this is the one change that may precede the checks, and it fails while another connection holds the file in write-ahead-log mode. Everything after it, including DDL, is one transaction:

1. classify again inside the lock;
2. run the full v1 audit and collect chain hashes and stored revocations;
3. authenticate the revocations through the host's function;
4. verify the checkpoint log at the canonical path, if a file is there, with the host's witness registry and the tail rule above. A staged file beside a v1 ledger is not part of the log and is ignored;
5. create the new tables, copy `receipts` and `revocations` rows with their `seq`, insert the carried rows from `quota_calls` and `quota_sums` and the boundary, drop the old tables and create the views;
6. run the v2 audit;
7. commit.

A killed process leaves a rollback journal, since the mode is restored before the transaction starts. The next writable open recovers the v1 ledger and then refuses it again with `TransitionRequired`. Read-only audit refuses a hot journal until then, as now.

### Checkpoints

`LedgerCheckpoint.ledger_tip_hash` is optional. When set, it is `boundary_hash` if `receipt_seq` equals `v1_count`, or the `entry_hash` at that global position.

| Ledger | Checkpoint without the field | Checkpoint with the field |
| --- | --- | --- |
| v1 | Verified as now | Refused |
| v2 | Accepted only if `receipt_seq <= v1_count` | Position must be at least `v1_count` and the tip must match |

The first row includes `receipt_seq = 0` with `v1_count = 0`, which a revocation-only v1 ledger produces. Such a record proves nothing about the boundary. In a log, a record without the field may not follow one with it. Digest with the field: `SHA-256("handfest-v2-checkpoint\0", the present fields, ledger_tip_hash)`. Without it the present digest is unchanged, and so are stored record hashes.

### Transient types

| Type | Content |
| --- | --- |
| `RecordedDecision` | A core `VerifiedReceipt` and the optional reason. `Debug` omits the reason. |
| `LedgerCoverage` | Layout, history state, boundary position and per-key carried, committed and stored values. See the [interface](contracts/README.md). |
| `LedgerChainHashes` | Adds, for v2, `v1_count`, `boundary_hash` and the entry hashes. |
| `WitnessCoverage` | Verified checkpoint count, covered receipt and revocation positions and boundary inclusion. |
| `WitnessAuditFailure` | The `LedgerError` with its present variant and message, and `WitnessCoverage` only in the cases named under the coverage rules. |
