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

Every writable open, the transition and repair:

1. open the connection, set the busy timeout and `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`;
2. classify in one read transaction;
3. refuse `PreRevocation`, `Integrity` or, for writers, `TransitionRequired` without running any other statement;
4. except in repair, which changes no journal mode, only for v2 or an empty file set `journal_mode = DELETE`, `synchronous` and `foreign_keys`, then check or create the layout under `BEGIN IMMEDIATE`.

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
| `detail` | The caller's reason text, a policy refusal's included. Present exactly when the frame's verdict is a denial. Never part of the frame. |
| `entry_hash` | `SHA-256("HANDFEST-LEDGER-ENTRY-v1\0", previous, receipt_hash, detail)`. `previous` is the prior `entry_hash`, or `boundary_hash` for the first. `detail` is a presence byte followed, if present, by a `u64` big-endian length and the UTF-8 bytes. |
| `boundary_hash` | `SHA-256("HANDFEST-LEDGER-BOUNDARY-v1\0", v1_count, optional v1 tip, calls list, sums list)`. Counts and lengths are `u64` big-endian. Lists are ordered by mandate bytes, unit bytes and field bytes. Decimals are canonical text. |

### Invariants checked by audit

1. Sequence numbers in each table are contiguous from 1 and match `sqlite_sequence`. An empty table has no row there or a row of 0, as the present check accepts; a transition leaves 0 for a table that it filled from an empty one.
2. The `receipts_v1` row count and tip equal `v1_count` and `v1_tip_hash`. A later v1 row is therefore refused.
3. Every record passes core's `ReceiptCursor`. Current v1 error text is kept.
4. `carried_calls` equals the calls reconstructed from v1 permits. `carried_sums` rows have valid keys, canonical non-negative decimals and a mandate with a v1 permit.
5. The recomputed boundary and entry hashes equal the stored values.
6. The `quota_calls` keys and values equal carried calls plus one per mandate per v2 permit.
7. The `quota_sums` keys equal carried keys and charged keys. For each key, audit starts from the carried amount (zero where there is none) and adds each charge in record order with the checked addition that writers use, and the result must equal the stored value. It never adds the charges up on their own, which can leave the decimal range on a valid ledger. A charged zero creates a row. A missing row never compares equal to zero.
8. The revocation chain verifies as now.
9. In `receipts_v2`, `detail` is present exactly when the frame's verdict is a denial. This is a check of its own, so it refuses even when every entry hash has been recomputed.

The reported committed amount is the exact difference of stored and carried. Where no decimal holds it, it is reported as not representable and audit still passes. Example: carried `0.9999999999999999999999999999`, then charges of `0.0000000000000000000000000001` and 10^37 store 10^37 + 1.

On a v1 layout, checks 1, 3, 6 and 8 and the present structural sum checks apply.

### One decision

Within one `BEGIN EXCLUSIVE` transaction: check the layout, run the witness pre-check (which refuses while a staged file exists), read the tip, read usage, load and merge revocations, evaluate once, where a trust policy is given let it rule on a permit, compute new totals from the frame's charges, insert the record, apply counters, run the witness pre-commit and commit. Any error or process death before commit leaves every row and every byte of the checkpoint log as before; a death after staging also leaves a staged file. A witnessed write then publishes its checkpoint, as below, before it returns.

`SqliteLedger::evaluate_in_transaction` is this transaction, with or without a `TrustBinding`. HF-108's choice is made by the caller before the ledger is opened; nothing about it is stored.

| Ruling | Record | Counters | Checkpoint |
| --- | --- | --- | --- |
| The gate denies | A v2 denial with the gate's code and reason, the same bytes with or without a policy | Unchanged | None |
| The gate permits and no policy is given, or the policy admits it | A v2 permit with the gate's charges, the same bytes either way | The frame's charges | As the witness policy requires |
| The gate permits and the policy refuses | A v2 denial with code 29 (`TrustPolicy`), no charge group and the evidence digest of the gate's evaluation. `detail` is the `TrustDenial` text | Unchanged | None |

The `TrustDenial` text is `trust-policy sha256:<hex>[ tenant="<name>"] cause=...`. It reaches the file only as `detail`, so `entry_hash` covers it and `receipt_hash` does not. The policy identity, tenant and cause have no column and no frame field.

### Checkpoint publication

For a file log a checkpoint is in one of these files. All sit beside the log.

| File | Meaning |
| --- | --- |
| `<log>` | Published records, one line each. Only ever appended to |
| `<log>.pending` | The record of a write whose commit the writer has not confirmed |
| `<log>.committed` | The same file, renamed after the commit was confirmed |
| `<log>.published-<64 hex>` | A [retained copy](#saved-records-and-retained-copies) of a saved record that the log held when the copy was made. Read by every witnessed operation; the log must hold it |
| `<log>.copying` | Written only by the [transition](#transition), while it makes a retained copy. Never read |
| `<log>.set-aside-<64 hex>` | A record that repair set aside because its write never committed, or because the operator chose to. Never read again and not required in the log |

Both kinds of retained name end in the SHA-256 of the file's bytes, and neither is ever replaced by different bytes.

`<log>.pending` is created exclusively with mode 0600 and no link following, so no writer overwrites a staged record. `checkpoint_staged_paths` is the one definition of the two staged paths, the two retained prefixes and the copying path, used by writers, repair, audit, the transition and `revoke --out`. With `--ledger`, `--out` refuses each of them beside every form of the ledger path, directly or through a symlink or hard link, as it refuses `<log>`. Without `--ledger` no ledger is named and, as for the log today, nothing is checked. In-memory checkpoint storage has no staged state.

A staged file exists when anything is at either staged path: a regular file, a symlink or a directory. One function in `log_files.rs` reads the result of examining such a path without following a link:

| Examination | Reading |
| --- | --- |
| An entry of any kind | Present |
| `io::ErrorKind::NotFound`, or `InvalidFilename` for a name or path that is too long and so can hold nothing | Absent |
| Any other error | `LedgerError::Storage` with the path and that error |

Writers, repair, the transition, `audit_snapshot_with_checkpoint_path` and the three witnessed verifiers all use it. None reads an unexaminable path as absent: the call returns that error, a verifier where nothing else fails. Beside the canonical log this needs an I/O failure where the ledger itself opens, so plain `audit` keeps working wherever it works today. Repair and audit read a staged file without following a link and treat anything but a regular file as unreadable.

A witnessed write does this inside its transaction, after the layout check. Steps 1 to 7 apply only when it anchors a checkpoint.

0. Pre-check: first the [retained-copy check](#saved-records-and-retained-copies), which refuses with `PublishedRecordLost`. Then, if a staged file exists, refuse with `RepairRequired` before the log is read for policy and before evaluation. Every witnessed write runs this, including denials, idempotent revocations and batched permits that will not anchor. A host with `WitnessPolicy::Disabled` is not witnessed and runs none of this, as now.
1. Run the [name check](#names-and-the-name-check). Then anchor and validate the proof.
2. If `<log>` exists, open it for append, so that an unwritable log refuses before commit. Create and change nothing.
3. Create `<log>.pending` with the [access of the log](#access-of-the-files-beside-the-log), write the record and sync the file and, on Unix, its directory. Any failure from here up to `COMMIT` removes the file that this write created and refuses the write; a file that cannot be removed stays for repair. A failed exclusive creation removes nothing.
4. Set `PRAGMA locking_mode = EXCLUSIVE` and commit, which keeps the write lock. A commit error follows the next section.
5. Rename `<log>.pending` to `<log>.committed` and sync the directory. This is the mark, and it counts only when both succeed.
6. With the lock still held, append the line to `<log>`, creating it if absent, and sync it (and the directory if created).
7. Retain or remove. Where the record is the [first to cover a revocation](#saved-records-and-retained-copies), whatever kind of write anchored it, rename the staged file to `<log>.published-<SHA-256 of its bytes>` and sync the directory; the copy counts only when both succeed, and where that name already holds the same bytes the staged file is removed. Otherwise remove the staged file.
8. Set `locking_mode = NORMAL` and read once, which releases the lock. This runs on every path.

A failed mark does not stop step 6. These rules are for a write that anchors a checkpoint. A revocation that a `BatchEvery` host records without anchoring is reported as stored with neither mark nor copy, since no record covers it yet; the record that first covers it later is saved. A failure at step 7 leaves the published write successful, with one exception: a revocation write whose mark at step 5 and retention at step 7 both failed returns `CheckpointUnpublished` with `CommittedUnmarked`, although the log holds the line, because only a mark or a copy lets its caller be told it is plainly stored. Where the staged file is still in place, the next witnessed write is refused until repair, which retains the copy. A failure at step 8 after publication returns the outcome and closes the connection, which releases the lock. The handle refuses further use: every later call on it returns `LedgerError::Storage` with the one message `ledger handle is closed; open the ledger again`. A permit is returned as successful only after its record is in the log, and a revocation only after its record is in the log and it is marked or retained.

Nothing but steps 3 to 7 of the write that staged it, the failed-commit rule and the repair command touches a staged file: no later write, no opening and no audit. There is no automatic recovery.

### Files beside the log

One module, `log_files.rs`, names, probes and creates them.

#### Names and the name check

The longest derived names, `.published-` and `.set-aside-` with 64 hex digits, add 75 bytes to the log's file name. The staged and copying names add at most 10. The canonical log adds 18 bytes to the ledger's file name. Where a file name may have 255 bytes, the longest log name is therefore 180 bytes and the longest ledger name of a witnessed ledger 162. A filesystem with a smaller limit lowers both, and the limit on a whole path applies too.

The log itself adds 18 bytes, so the present limit is 237 bytes for a ledger and 255 for a host's log. Where a file name may have 255 bytes, ledgers named with 163 to 237 bytes and host logs named with 181 to 255 bytes witness today and are refused from this change on.

The check asks the filesystem instead of counting: it creates `<log>.set-aside-` followed by 64 zeros exclusively, with mode 0600 and no link following, and removes it.

| Result | Meaning |
| --- | --- |
| Created and removed | Passes |
| Something is already there | Passes; nothing is removed |
| `io::ErrorKind::InvalidFilename`: the name or path is too long | `LedgerError::CheckpointNameUnavailable` with the path and that error |
| Any other error, or the removal fails | Storage error |

| Caller | When |
| --- | --- |
| A write that anchors a checkpoint | Before it anchors, so before anything is staged or committed and before a witness is contacted |
| Repair | Where a staged file exists, after its other checks and before any change |
| Transition | Where a verified log line needs a copy, after the log is verified and before any DDL |

A write that publishes nothing, a write without a witness policy and in-memory checkpoint storage do not run it. A process killed between the two steps leaves an empty file at a set-aside name: it is never read, `revoke --out` refuses it like any set-aside name and it blocks nothing.

#### Access of the files beside the log

`<log>.pending` and `<log>.copying` take the log's access when they are created, before any byte is written. A retained copy or set-aside record is one of them under a new name, so it keeps that access.

1. Create the file exclusively with mode 0600 and no link following.
2. With no log, set mode 0600 and stop: owner-only, as a new log is.
3. Set the log's owner and group. Where that is refused, set the group alone. Then read back the file's group.
4. The mode is the first matching row.

| Case | Mode |
| --- | --- |
| An access list on the log or on the new file is not [ruled out](#ruling-out-an-access-list) | The log's owner bits only |
| The file's group is not the log's | The log's owner bits; no group bits; an `other` bit only where the log's group has it too |
| Otherwise | The log's permission bits (`mode & 0o777`) |

5. A mode that cannot be set refuses with a storage error, and the file that the operation created is removed. Setting the mode is one step that the in-crate tests can fail, as they fail the publication steps, since one account cannot make its own `chmod` fail.

Repair applies steps 3 to 5 again to a staged file that it is going to move, after all its checks, that of the target name included, and before it appends or moves anything, since the log's access may have changed since the write. There a mode that cannot be set refuses only if the file has a bit that the rule does not allow, which one pure function of the two modes decides; a file that is only narrower is moved as it is. The refusal is `storage_error`: the file keeps its path and permission bits, and the log and ledger are unchanged. A log that repair creates to publish a first record takes the staged record's owner and group where the repairing account can set them. Nothing else changes the access of an existing file. An operator who changes the log's mode or owner applies the change to every `<log>.*` file. On a platform without Unix permissions, no mode or owner is set and a new file gets what its directory gives, under the same exception. No release targets such a platform.

##### Ruling out an access list

The writer rules a list out for a file only where it has asked and been told that there is none. On Linux it reads two attributes of the open file with `fgetxattr`: `system.posix_acl_access` and `system.nfs4_acl`.

| Answer | Reading of the file |
| --- | --- |
| POSIX: `ENODATA`; NFSv4: `ENODATA` or `ENOTSUP` | Ruled out |
| Either returns a value | The file carries a list: not ruled out |
| POSIX: `ENOTSUP`, the filesystem cannot say | Not ruled out |
| Any other error on either | Storage error; the write, repair or transition refuses |
| A platform other than Linux, which is not asked | Not ruled out |

The NFSv4 name is asked because a filesystem can answer `ENODATA` for the POSIX name while its list applies through the other. So the new files are owner-only on macOS, on NFSv4 where the server keeps lists, and on a filesystem that cannot answer. A filesystem that gives both ruling-out answers while it enforces a list under neither name is not detected.

With a POSIX access list, the group bits of a file's mode are the list's mask and not the owning group's access, so copying them could give that group more than the log gives. A directory with a default list puts one on every new file, also at mode 0600, which the same row covers. No list is copied or removed: a reader of the log may then need access to these files granted by hand, and granted again for each new one.

Owner-only bits do not limit a list that applies apart from them, such as an entry that a directory passes to new files on macOS, or an inherited entry that an NFSv4 server keeps. The program does not remove one, so such a file can get access that the log no longer gives. This is the one exception that FR-030 states, and the documentation states it.

### Saved records and retained copies

A record of a file log is saved, and must stay in that log, when either:

- it is published and is the **first to cover a revocation**: its `revocation_seq` is greater than that of the record before it, or greater than zero for the first record; or
- repair published it or found it published.

The first case binds every writer. A revocation write that anchors always meets it. A permit write meets it under `BatchEvery` when revocations were recorded since the last record, with or without revocation anchoring. One function in `retained.rs` decides it, for the writers and the transition.

A writer's or repair's retained copy is the staged file itself under a new name, so retention writes no new bytes. The writer synced those bytes before its commit, and the rename happens only after the log has been synced. The record of a saved write is therefore at a staged path, which refuses witnessed writes, or at a retained name, which the log must match. A [transition](#transition) has no staged file and writes its copies from the lines of the log that it verified.

Every other record that its own writer published has no copy. A set-aside record is never required: it is told apart by its name. In-memory checkpoint storage has no log and no copy.

**The check.** It runs under the ledger lock that the log is read under.

1. List the log's directory. Every name that starts with the log's file name followed by `.published-` is a retained copy. A directory that cannot be listed is a storage error. Plain audit alone reports that it could not check, as [below](#transient-types), so that it keeps working wherever it works today.
2. With no copy, stop. Nothing else changes: an existing ledger without copies behaves and fails as before.
3. Read the log. The errors for a log that cannot be opened or read stay as they are. A missing log has no line.
4. Check each copy, in ascending byte order of names, against the first failure that applies.

| Fault | The copy |
| --- | --- |
| `not_regular_file` | Is a symlink, a directory or anything else that is not a regular file. It is not followed |
| `unreadable` | Cannot be opened or read |
| `malformed` | Has a name whose suffix is not the 64 lowercase hex digits of the SHA-256 of its bytes, is not exactly one newline-terminated line, or is not one well-formed checkpoint record with a matching record hash |
| `not_in_log` | Is not, byte for byte, one of the complete lines of the log |

Any fault is `LedgerError::PublishedRecordLost`, which carries every faulty copy and its fault in name order. Witness proofs are not verified here. The check compares the copy with the log only; the present checks then compare every log record with the ledger, so a current log beside an older ledger stays refused as rollback.

| Caller | When |
| --- | --- |
| Every anchored write under a witness policy | After the layout check, before the staged-file pre-check and the log's policy checks |
| `AnchoredLedger::checkpoint_count`, under any policy | Before the log's policy checks. It does not look at staged files |
| The three witnessed verifiers, `AnchoredLedger::verify_witness_checkpoints`, `verify_ledger_witness_checkpoints` and `verify_audit_snapshot_with_witness`, under any policy | After the ledger audit, before every log check, including a missing or empty log |
| Repair | After the ledger audit, before the log chain check and before anything moves |
| Transition | After the v1 audit and revocation authentication, before the staged-file check |
| `audit_snapshot_with_checkpoint_path` | Reports the faulty copies, or that it cannot check, and does not fail for either |

**Order.** Writers and verifiers do not check in the same order.

- A writer: ledger layout, retained copies, unpublished record, then the present log checks; a write that anchors then runs the name check. Where the retained-copy refusal applies it comes first (FR-021).
- The transition: ledger layout, v1 audit and revocation authentication, retained copies, unpublished record, then the log checks.
- A witnessed verifier: ledger layout and ledger audit, retained copies, then the log. The unpublished record is its failure only where nothing else fails (FR-025).
- Repair: the ordered checks of its [section](#repair).

A host with `WitnessPolicy::Disabled` writes without reading any of these files, and in-memory checkpoint storage has none. A host with its own log path has its copies beside that path.

**Cost.** One directory listing for each operation, and for each copy one open, read, hash and record parse. The complete lines of the log are compared as a set of raw byte strings, without validating the chain, so the work is linear in the log, which the present code already reads, plus the copies. There is at most one copy for each revocation that a record first covers and one for each repair that publishes; a permit adds one only when its record first covers revocations. Nothing is cached and there is no pruning.

### A commit that reports an error

In the exclusive locking mode a failed journal sync can make `COMMIT` return an error although the row persisted. The writer therefore gives up the failed connection's lock (rolling back if a transaction is still open, then closing; the handle then returns the closed-handle error of [publication](#checkpoint-publication)) and reads the ledger on a new connection, opened at the absolute path that the handle resolved when it opened, without creating a file. That connection takes an exclusive transaction and keeps it while the staged file is marked or removed. It touches a staged file only if its bytes are the record this write staged, since a repair and a later writer may have run in between. Where the entry is there and this write's staged file no longer is, there is nothing to mark and the state is `CommittedUnmarked`, which claims the least. An in-memory ledger has no second connection and reads on its own once the transaction has ended. The writer looks for the entry it meant to write at its position: the ledger entry hash at the receipt position, or the revocation entry hash at the revocation position. The failed connection's cache is not evidence.

| Reading | Action | Result |
| --- | --- | --- |
| The entry is there | Mark the staged file. Do not publish | `CheckpointUnpublished`, `CommittedWithError`, or `CommittedUnmarked` if the mark fails |
| It is not | Remove `<log>.pending` | The original storage error, as now. If removal fails, the file stays for repair |
| The lock or the reading fails | Keep `<log>.pending` | `CheckpointUnpublished`, `Unknown` |

Later writers cannot change the reading: witnessed writers are refused while the staged file exists, and other writers only append after that position. With in-memory checkpoint storage a persisted write keeps its record in memory and returns `CommittedWithError`; there is nothing to repair.

A mark after a commit error records that the entry was read back, not that it is durable. If power is then lost and the ledger reverts, repair refuses with no override. A revocation can be recorded again. A permit cannot, so witnessed writes on that log stay refused until a ledger copy holds it.

### A commit error where no checkpoint is anchored

This covers denials, batched permits below the threshold, unwitnessed permits and revocations, the transition and the creation of an empty layout. They commit in the normal locking mode. T002 decides which of two designs is built, by failing in turn each sync that such a `COMMIT` makes on the bundled SQLite, for a row insert and for the layout change, and reading the file from a new connection.

The stopped delivery run observed that [no failed commit persists](research.md#observed-on-sqlite-3541) on the bundled build, so this delivery builds the first row. The second stays for a base where the observation differs.

| T002 result | Design |
| --- | --- |
| No failed commit persists | The present commit path. No type, code or message is added |
| Any failed commit persists | The rule below, for all of these writes |

Under the rule, the writer rolls back if a transaction is still open, reads on a new connection and looks for what it meant to write: its entry at its position, or the v2 layout for the transition and layout creation. The handle then keeps the new connection. An in-memory ledger reads on its own.

| Reading | Result |
| --- | --- |
| Not there | The original storage error |
| There | `CommitUnconfirmed`, `Present` |
| The reading fails | `CommitUnconfirmed`, `Unreadable` |

No staged file exists for these writes, so neither result names a checkpoint or the repair command, and neither blocks a later write. An identical revocation that was already stored inserts nothing and keeps the present storage error. A permit reported this way has been charged and nothing runs.

### Unpublished states

| `UnpublishedState` | When | Staged file | What the caller may conclude |
| --- | --- | --- | --- |
| `Committed` | Commit succeeded and was marked; publication failed | `.committed` | Recorded and charged, or stored. A revocation needs no new `revoke` unless the ledger is restored from an older copy |
| `CommittedWithError` | Commit returned an error, the entry is in the ledger and was marked | `.committed` | In the ledger now. Durability across power loss is not confirmed; check with `audit` after repair |
| `CommittedUnmarked` | The entry is in the ledger and nothing confirms a mark: either the record is not published, or a revocation's record is in the log but its retained copy is not confirmed either | `.pending`; `.committed` where the rename happened and its directory sync failed; or none where only the sync after the retention rename failed | In the ledger now. The files may not show that the write committed, so after any restore of the ledger record the revocation again |
| `Unknown` | Commit returned an error and the ledger could not be read | `.pending` | May or may not be recorded. Check with `audit` after repair. Record a revocation again if it is absent, and after any restore of the ledger |

Only `Committed` says that a stored revocation needs no new `revoke`. In every case nothing runs. Retrying a `check` is a new decision with a new charge.

### Repair

`repair_checkpoint(ledger, log, set_aside_unconfirmed)` first refuses an empty log path, before it opens the ledger, with `LedgerError::Storage` and the present message `checkpoint sidecar path must not be empty`; `audit_snapshot_with_checkpoint_path` does the same. It then holds one exclusive ledger transaction from its first check to its last step. It classifies the layout first, as in the opening order, and again inside that transaction. It runs no statement that writes to the ledger or changes its journal mode, and ends by rolling back. Opening the ledger lets SQLite recover a hot journal left by a killed writer, which restores the last committed state. Read-only audit refuses such a ledger until then, as now. It accepts v1 and v2. Below, R is the complete lines of `<log>`, t any bytes after the last newline and S the staged record.

It checks, in order, and the first failure ends the run with nothing changed:

1. the ledger exists, has a v1 or v2 layout and passes the full ledger audit of that layout;
2. every retained copy passes the [retained-copy check](#saved-records-and-retained-copies), also where nothing is staged, so a lost record is never `nothing_to_repair` and repair never writes it back;
3. R passes the record-chain validation (sequence, previous record hash, proof shape, monotonic position) and every record matches the ledger chains. Witness proofs are not re-verified, as writers do not verify them; `audit --verify-witness` does;
4. at most one staged file exists;
5. where one exists, the [name check](#names-and-the-name-check) passes.

Then the first matching row applies.

The ledger holds S's write when it has at least `receipt_seq` receipts and `revocation_seq` revocations and, at those positions, the same receipt hash, revocation tip hash and `ledger_tip_hash` as S, each under the rules of [checkpoints](#checkpoints). Later entries do not matter: hosts that do not witness may have written since. A shorter or different history lacks the write.

**Which entry can be the write's own.** A permit adds one receipt and no revocation; a revocation write adds one revocation and no receipt. A record holds both positions and both tips, not which of the two wrote it. Call the receipt position with its `ledger_tip_hash` the receipt side and the revocation position the revocation side, and let P be the last record of R, or positions 0 and 0 with none.

- A side is **held** when the ledger has at that position what S records: the receipt or revocation hash and, on the receipt side, the `ledger_tip_hash`. Position 0 has no receipt or revocation hash.
- A side can be the write's own only if S's position on it is greater than P's. Check 3 has shown that the ledger holds everything up to P.
- A side is **own and absent** when it can be the write's own, the ledger does not have S's hash at that position and it does have at least the position before it. A receipt whose hash matches under a different `ledger_tip_hash` is not this case: an earlier entry was rewritten.

The ledger **lacks only the write's own entry** when one side is own and absent, the other is held, and the ledger is not a v1 ledger beside an S that carries `ledger_tip_hash`. Every other way of lacking S's write shows that the ledger was restored or altered: both sides absent, a ledger short by more than one entry on a side, a record that disagrees with the ledger at a position that P covers, a rewritten earlier entry, or the v1 format beside a record staged on v2.

What the choice can then drop is bounded. Both chains are hash-linked, so a held side holds every entry up to its position, and where the revocation side is held, setting aside drops no revocation that S commits to. A restore alone that takes the ledger back past an earlier revocation that S commits to removes that revocation and also the receipt or revocation of S's own write, which came after it: more than one entry, so there is no choice. A revocation that a batching host stored and that a later permit's record first covers is the main case. Only entries written after the restore can fill the earlier positions, and on the absent side S shows for them their number alone.

| Staged file and log | Action | Result |
| --- | --- | --- |
| No staged file, t empty | Nothing | `nothing_to_repair` |
| No staged file, t not empty | Refuse | `invalid_log` |
| Both staged files | Refuse | `invalid_staged_record` |
| `.pending` empty or without its final newline, t empty | Set aside. A commit only follows a complete synced line, so none ran | `set_aside` |
| S is not one complete well-formed record | Refuse | `invalid_staged_record` |
| S's line equals, byte for byte, the last line of R, t empty | Confirm durability, then retain the staged file as a retained copy | `already_published` |
| S does not extend R, or t is not a prefix of S's line | Refuse | `invalid_log` |
| The ledger holds S's write | Append the rest of S's line, confirm durability, then retain the staged file as a retained copy | `published` |
| The ledger lacks S's write, and the file is `.committed` or t is not empty | Refuse, with or without the option | `committed_record_not_in_ledger` |
| The ledger lacks S's write and more than the write's own entry, `.pending`, t empty | Refuse, with or without the option | `ledger_restored_or_altered` |
| The ledger lacks only the write's own entry, `.pending`, t empty, without the option | Refuse | `unconfirmed_record_not_in_ledger` |
| The same with `set_aside_unconfirmed` | Set aside | `set_aside` |

Repair deletes no record. Before it moves a staged file it applies the [access rule](#access-of-the-files-beside-the-log). Rows that publish move the staged file to `<log>.published-<SHA-256 of its bytes>`, and rows that set aside move it to `<log>.set-aside-<SHA-256 of its bytes>`; both then sync the directory. Where the target name already holds the same bytes, only the staged file is removed. A set-aside name that holds anything else refuses `invalid_staged_record`; a published name that holds anything else has already failed check 2. The status `set_aside` changes neither log nor ledger. Repair only appends to the log. It never truncates, rewrites or reorders it.

**Durability before a record moves.** A readable line is not proof that it is on disk. A writer may have been killed before it synced the line, or its sync may have failed, and a log that the writer had just created may have no durable directory entry. Both rows that move a record as published therefore do the same, in this order, whether repair appended the line or found it there:

1. open `<log>` for writing without creating or truncating it, and sync it;
2. on Unix, sync its directory;
3. only then move the staged file, and sync the directory again.

A failure at step 1 or 2 ends the run with `storage_error` and leaves the staged file at its staged path, so witnessed writes stay refused. Where the platform offers no directory sync, step 2 is skipped. On Linux, a sync that succeeds after an earlier one failed is not taken to show that the earlier bytes reached the disk ([basis](research.md#interrupted-witnessed-writes)). This is why the published copy is retained and not unlinked: a line lost in this way fails the retained-copy check, with or without an older ledger.

A storage error during a step ends the run with `storage_error` and leaves what an interruption at that point would leave. An interrupted repair leaves the starting files; or a longer prefix of S in t with the staged file intact, which the next run completes; or a published record with the staged file still there, which the next run syncs again and reports as `already_published`; or the finished state, with the record in the log and its copy retained. Two runs serialize on the ledger lock and the second finds nothing to repair.

The result also gives the covered receipt and revocation positions and whether a permit or revocation is later than the last record. Repair applies no witness policy. Where records stay uncovered, as after permits by a host that does not witness, a strict writer stays refused by its present tail rule.

**What a restore can and cannot hide.** A record is published only against a ledger that holds its write, and a log ahead of its ledger is still refused. An unpublished record whose commit is known, and one whose ledger lacks more than that record's own write, is refused for as long as the ledger lacks it, so restoring an older ledger after a caller was told that a revocation is stored leaves witnessed writes refused, witnessed audit failing and repair refusing. A restored copy from before the transition is a v1 ledger. It refuses every write and the transition refuses the staged file, so a lost revocation cannot be recorded in it and no current host permits anything from it. The way out is a ledger copy that holds the write; a complete record staged on v2 gets no choice on a v1 copy.

After publication the same restore is held by the retained copy. Where the log still holds the record, an older ledger is refused as rollback. Where the log has lost it, or an older log is restored with the older ledger, the copy is not in the log and every witnessed operation refuses. This holds a revocation whichever write first covered it, and one published before this change where the transition found its record in the log.

It does not hold what no record covered: a revocation stored without a witness, or waiting for a batch, gives the log nothing to lose. A revocation published before this change has no copy where its log was moved aside or deleted before the transition, or was not the log that the transition was given, as when the command runs although a host keeps its log elsewhere. Deleting or renaming copies, or restoring the whole directory, removes the protection. A record shows only the position of the entry before its own write's, so another entry written there after a restore satisfies it. Moving an unreadable unpublished file by the documented step ends the refusal that file caused, so a revocation that only it committed to is held again only once it is recorded again.

One case rests on the operator. A writer that died, or could not write the mark, between commit and publication leaves an unmarked record. If the ledger is then restored to just before that write and the operator chooses to set the record aside, the only live check on that write is gone. The record is kept. A writer that died returned nothing to its caller; one that returned `CommittedUnmarked` or `Unknown` told a revoker to record the revocation again after any restore. The choice does not reach further back. A batched permit's record that first covered revocations, neither marked nor retained, lacks more than its own receipt on a ledger from before those revocations, so it is refused with no override, although their callers were told nothing about restores.

#### An unpublished file that repair cannot read

A staged file that is not one well-formed record, such as one torn or damaged after its line was ended, stops witnessed writes and repair refuses it as `invalid_staged_record`. No writer leaves this: a partly staged record lacks its final newline, which repair sets aside, and a mark follows a synced line. The documented [step](contracts/README.md#unreadable-unpublished-checkpoint) is manual, keeps the file and is never for a record that repair can read. After it the present tail rule still applies: where the moved file was the only record of a committed permit or revocation, strict witnessed writes stay refused, as at the planning revision.

### Witness coverage rules

A permit or revocation is uncovered when it is later than the last record of the log. Denials never need their own checkpoint. These are the rules of `audit --verify-witness` and of the SyncStrict policy, on v1 and v2 ledgers. The transition column is what the command does.

| State of the canonical log, every present record checked | `audit --verify-witness` | Transition |
| --- | --- | --- |
| A retained copy fails its check, whatever the log and ledger hold | Refused, `published_record_lost`, with no coverage | Refused, `published_record_lost` |
| No file, no permit and no revocation | Passes, 0 checkpoints | Proceeds |
| No file, a permit or revocation exists | Refused, `missing_sidecar`, as now | Proceeds and claims no coverage. A deleted log cannot be told from a ledger never witnessed |
| Empty file, no permit and no revocation | Passes, 0 checkpoints | Proceeds |
| Empty file, a permit or revocation exists | Refused as truncation, as now | Refused, `uncovered_checkpoint_tail` |
| Only denials after the last record | Passes. Coverage ends at the last record | Proceeds |
| A permit or revocation after the last record | Refused as tail truncation, as now | Refused, `uncovered_checkpoint_tail` |
| Log ahead of the ledger, hash mismatch, broken log or unverified proof | Refused, as now | Refused, `invalid_ledger` or `witness_error` |
| A staged file, whatever the log holds | Refused: `unpublished_checkpoint` if nothing else fails, else the present failure under its own code; both carry the `unpublished_checkpoint` object | Refused, `unpublished_checkpoint` |

A later permit or revocation from a path that does not witness cannot be told from a truncated log, so it is not reported as success.

**Coverage on a failure.** This is the one rule, and it is keyed on the failure that is reported. A failed witnessed audit carries the covered position only where the failure it reports is an uncovered permit or revocation, or a missing or empty log, and every present record and any expected head verified. A failure reported as anything else carries none, an unpublished or a lost saved record included. So with an unpublished record as the only fault there is no coverage; with an uncovered permit beside it the truncation is reported with its position; with a partial log line beside it the log error is reported without one.

Writers keep their present policy checks. A SyncStrict writer accepts no further witnessed write on a ledger with an uncovered permit or revocation, or with a permit or revocation and no log. A `BatchEvery(N)` writer accepts more. Permits may be uncovered while the latest permit is fewer than N positions past the last checkpoint, the log may be missing or empty while the latest permit's position is below N, and uncovered revocations are accepted when it does not anchor revocations. Such a ledger gains later checkpoints in the normal way. This change alters neither policy.

### Transition

`v1 -> v2` is the only state change and has no reverse. The transition works on one checkpoint log, which its caller names: `handfest transition-ledger` passes the canonical log beside the ledger, and a library host passes the log that its writers use, the canonical path if it has none of its own. Below, `<log>` is that path. Every check, staged path and copy is at or beside it, and no other log is read. A path with no directory part is listed in the current directory.

Before the ledger is opened, the transition checks its two arguments that can be wrong, in the order below, so each refusal leaves every file unchanged, a v1 ledger in write-ahead-log mode included:

| Argument | Refusal |
| --- | --- |
| A policy that `WitnessPolicy::validate` rejects, `BatchEvery` with a threshold of 0 | `LedgerError::Witness` with that call's `WitnessError::InvalidConfig`, as `AnchoredLedger` construction returns |
| `WitnessPolicy::Disabled`, under which the present tail rule would accept any log, an emptied or short one included | `LedgerError::Witness(WitnessError::InvalidConfig)` with exactly `the transition needs SyncStrict or BatchEvery; Disabled would verify no checkpoint tail` |
| An empty log path | `LedgerError::Storage` with `checkpoint sidecar path must not be empty` |

The command passes `SyncStrict` and the canonical path and can raise none of them. First classify as above. For a v1 ledger only, set `journal_mode = DELETE`; this is the one change that may precede the checks, and it fails while another connection holds the file in write-ahead-log mode. Everything after it, including DDL, is one transaction:

1. classify again inside the lock;
2. run the full v1 audit and collect chain hashes and stored revocations;
3. authenticate every stored revocation, in sequence, with the host's `RevocationAuthenticator`, as a decision does; the first that fails refuses with its id and `seq`;
4. run the [retained-copy check](#saved-records-and-retained-copies) beside `<log>` and refuse `published_record_lost` on any fault; then refuse `unpublished_checkpoint` if a staged file exists beside `<log>`, since no writer can have left one on a ledger that stayed v1;
5. verify `<log>`, if a file is there, with the host's witness registry and the tail rule of the policy the caller passes. The command passes SyncStrict, the table above. A library host that batches passes its `BatchEvery`, under which an uncovered tail within the policy passes, as do a missing log and an empty log that the policy does not require. `Disabled` never reaches this step. Where a verified line needs a copy, run the [name check](#names-and-the-name-check) and refuse `checkpoint_name_unavailable`;
6. create the new tables, copy `receipts` and `revocations` rows with their `seq`, insert the carried rows from `quota_calls` and `quota_sums` and the boundary, drop the old tables and create the views;
7. run the v2 audit;
8. make the retained copies, below;
9. commit. A commit error follows [the rule above](#a-commit-error-where-no-checkpoint-is-anchored) where T002 requires it. A transition that persisted is not reported as success, and a rerun answers `already_transitioned`.

**Copies for records published before this change.** For every line of the log verified in step 5 whose record is the first to cover a revocation, the transition ensures `<log>.published-<SHA-256 of the line's bytes>`, using the raw bytes and never a new serialization. A name that already exists passed step 4 and holds them, so it is skipped. Otherwise the transition removes anything left at `<log>.copying` by an interrupted run, creates that file exclusively with the [access of the log](#access-of-the-files-beside-the-log), writes the line, syncs it and renames it to the retained name, so a partly written copy is never at a retained name. After the last copy it syncs the directory, on Unix. All of this precedes the commit. A copy that cannot be made or made durable refuses the transition with `storage_error`.

A refused transition leaves no new copy: every refusal that a check can raise comes before step 8, and a failure in step 8 or a commit error that left nothing persisted removes the copying file and the copies that this run created, and no other copy. Where a removal fails too, or the process is killed, what stays is a copy of a line that the log holds, which the check accepts and a rerun reuses, or the copying file, which nothing reads and a later run that makes a copy replaces. A persisted or unreadable commit keeps the copies.

A v1 denial that HF-108's programs recorded for a policy refusal is an ordinary v1 row: the transition copies its `deny_reason` and hash like any other, and no v2 record or code is made for it.

A killed process leaves a rollback journal, since the mode is restored before the transaction starts. The next writable open recovers the v1 ledger and then refuses it again with `TransitionRequired`. Read-only audit refuses a hot journal until then, as now.

### Checkpoints

`LedgerCheckpoint.ledger_tip_hash` is optional. When set, it is `boundary_hash` if `receipt_seq` equals `v1_count`, or the `entry_hash` at that global position.

**Writer obligation.** Every record that a current writer stages or publishes for a v2 ledger sets the field, whatever kind of write anchored it: a permit, or a revocation alone, also on a transitioned ledger that has no v2 receipt, where it is `boundary_hash`. `build_checkpoint_from_hashes` is the one constructor, and it sets the field whenever the chain hashes carry a boundary. Repair publishes the staged bytes unchanged. Absence is accepted below only so that old logs still verify, and repair's v1-copy rule relies on the field being there.

| Ledger | Checkpoint without the field | Checkpoint with the field |
| --- | --- | --- |
| v1 | Verified as now | Refused |
| v2 | Accepted only if `receipt_seq <= v1_count` | Position must be at least `v1_count` and the tip must match |

The first row includes `receipt_seq = 0` with `v1_count = 0`, which a revocation-only v1 ledger produces. Such a record proves nothing about the boundary. In a log, a record without the field may not follow one with it. Digest with the field: `SHA-256("handfest-v2-checkpoint\0", the present fields, ledger_tip_hash)`. Without it the present digest is unchanged, and so are stored record hashes.

### Transient types

| Type | Content |
| --- | --- |
| `RecordedDecision` | A core `VerifiedReceipt`, read by `receipt()`, and the optional reason, read by `reason()`. It has no hash check of its own: the reader yields it only after the receipt cursor has verified the hash and link. `Debug` omits the reason. |
| `LedgerCoverage` | Layout, history state, boundary position and per-key carried, committed and stored values. See the [interface](contracts/README.md). |
| `LedgerChainHashes` | Adds, for v2, `v1_count`, `boundary_hash` and the entry hashes. |
| `UnpublishedState` | The four states above. Exhaustive. |
| `CommitReading` | `Present` or `Unreadable`, carried by `CommitUnconfirmed`. Exists only if T002 requires it. Exhaustive. |
| `UnpublishedCheckpoint` | Audit's report: staged kind and whether the ledger holds its write (`true`, `false` or unknown). `pending` and `committed` are one well-formed record at that path. `partial` is a `.pending` that is empty or lacks its final newline. `both` is both staged paths. `unreadable` is anything that is not a regular file, cannot be read, is a complete line that is not a well-formed record, or is a `.committed` that is empty or lacks its final newline, which repair refuses as `invalid_staged_record`. The last three always report unknown. A path that cannot be examined at all is not reported: the call returns the [storage error](#checkpoint-publication). |
| `RepairOutcome` and `RepairRefusal` | The results and refusals of the repair table, `LedgerRestoredOrAltered` among the refusals. Exhaustive. A failed name check is `LedgerError::CheckpointNameUnavailable`, not a `RepairRefusal`, and the repair command maps it to its own code. |
| `LostRecord` and `RetainedCopyFault` | The path of a faulty retained copy and one of the four faults. `RetainedCopyFault` is exhaustive. `PublishedRecordLost` carries at least one `LostRecord`, in name order. Plain audit's report is an optional list, absent where the directory or, with a copy present, the log cannot be read. |
| `WitnessCoverage` | Verified checkpoint count, covered receipt and revocation positions and boundary inclusion. |
| `WitnessAuditFailure` | The `LedgerError` with its present variant and message, and `WitnessCoverage` only in the cases named under the coverage rules. |
