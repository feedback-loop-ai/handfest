# HF-110 evidence

This file records what was run for `072-hf-110`, on 23 December 2026. T001 and T002 of the [tasks](../../specs/072-hf-110/tasks/handfest.md) were done before any product edit. The current results are under [Delivery with HF-108](#delivery-with-hf-108).

**Status of T002: every row of the [Confirm first table](../../specs/072-hf-110/quickstart.md#confirm-first-t002) holds or is observed, judged against its present wording.** A first run stopped because row S7 did not hold as it was then written. The row now lists the header fields that were observed, so it holds. Row S4 found no persisted failed commit in the normal locking mode, so no type, code or message is added for commit errors without a checkpoint.

## T001: base

- HEAD contains `a5c4eb9fea6bb54c58dc34999d622922454ceba4` and `238033ed6` (`git merge-base --is-ancestor`).
- `git diff a5c4eb9 HEAD -- crates Cargo.toml Cargo.lock` was empty before the fixtures were added. It now lists only `crates/handfest-ledger/tests/fixtures/hf110/`.
- No commit subject on the branch names HF-910, HF-101, HF-106, HF-108, HF-201, HF-902, HF-904, HF-907 or HF-909, so no recheck table applies.
- The three C5 ledgers were copied after their published `SHA256SUMS` passed. The v1 ledgers, the checkpoint logs, the generator and all digests are frozen in the [fixture folder](../../crates/handfest-ledger/tests/fixtures/hf110/README.md). No private key is committed.

### Resumed run on main `d02429f`

Delivery resumed on a base that contains main `d02429fb4332cb7f8bcad3e5cf9f83cc09c9b99a`, merged at `4c2d22e`.

- `git merge-base --is-ancestor` succeeds for `d02429f`, `4c2d22e`, `a5c4eb9` and `238033ed6` against HEAD `fe74aea`.
- `git diff --stat d02429f HEAD -- crates Cargo.toml Cargo.lock rust-toolchain.toml scripts` lists only the 13 files of `crates/handfest-ledger/tests/fixtures/hf110/`.
- `git diff --stat a5c4eb9 d02429f` over the same paths lists one test file, `crates/handfest-anchors/tests/ssh_sk_tests.rs`.
- No commit subject of that history names HF-910, HF-106, HF-108, HF-201, HF-902, HF-903, HF-904, HF-907 or HF-911, so no recheck table applies.
- `sha256sum --check SHA256SUMS` passes for all 11 listed fixture files and for the C5 source folder. No fixture was written again.

An untouched `git archive` copy of `d02429f`, `rustc 1.98.0`, `cargo test --workspace --locked --offline --no-fail-fast`:

| Run | Temporary files | Passed | Failed |
| --- | --- | --- | --- |
| Default features | Memory (`/dev/shm`) | 1109 | 0 |
| All features | Memory (`/dev/shm`) | 1121 | 0 |
| Default features | Disk (`/tmp/h`, ext4) | 1108 | 1 |

The failure of the disk run is `mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons` in `crates/handfest-mcp/tests/denial_receipt_tests.rs:583`:

```text
assertion `left == right` failed
  left: 4
 right: 5
```

The client had sent five requests and got four responses. The suite then passed three times alone on the same disk (7 tests each). Which response was missing and why was not examined, so no cause or owning story is established. It is code that this change had not touched.

An earlier disk run of this session is not a result about the base. It used a temporary folder with a long path and failed 48 tests, 13 of whose messages say `path must be shorter than SUN_LEN`. It was replaced by the run above.

The test names are those at the [end of this file](#base-test-names) and two more in `ssh_sk_tests`: `ssh_sk_registry_propagates_strict_verification_errors` and `ssh_sk_revocation_propagates_strict_verification_errors`.

### Results on the first base

The runs used an untouched `git archive` copy of `a5c4eb9`, `rustc 1.98.0` and `cargo test --workspace --locked --offline --no-fail-fast`.

| Run | Temporary files | Passed | Failed |
| --- | --- | --- | --- |
| Default features | Disk (`/tmp`) | 1104 | 3 |
| Default features | Memory (`/dev/shm`) | 1107 | 0 |
| All features | Memory (`/dev/shm`) | 1119 | 0 |

The three failures of the disk run, in code that this change has not touched:

| Test | Output | Owner |
| --- | --- | --- |
| `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors`, ledger `hardening_and_denial_tests.rs` | "hot rollback journal … requires recovery before read-only audit" | HF-910 (slow disks) |
| `tmux_internal_popup_binary_rejects_nul_and_missing_display`, approver `tmux_and_auto_prompt_tests.rs` | "write stdin: BrokenPipe" | HF-103 |
| `tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup`, same file | "hung display-popup exceeded caller deadline: 1.843351436s" | HF-103 |

Both suites were then run alone three times each on disk, and passed every time (32 and 11 tests). The failures are therefore intermittent; their cause was not examined. The first result stands as recorded.

The passed counts are 2 higher than the 1105 and 1117 names that `cargo test -- --list` gives. The log holds two extra "running 1 test … 73 filtered out" results, printed by tests that start their own test binary again.

The [names](#base-test-names) are at the end of this file.

## T002: assumptions on SQLite 3.54.1

Two disposable programs outside the workspace, built on `rusqlite` 0.41.1 with its bundled SQLite and `rustix` 1.1.6, ran on disposable files. Both print `sqlite 3.54.1`. The first was built with Rust 1.89.0. The second also links the ledger crate of the base. Both ran on ext4 and on tmpfs, and the outputs differ only in paths. Syncs were failed one at a time with `strace -e inject=fsync,fdatasync:error=EIO:when=N`.

| Row | Result |
| --- | --- |
| S1 | Holds. |
| S2 | Holds. The base's `open_read_only` and `verify_integrity` return `Ok(3)` beside the journal of a killed writer. |
| S3 | Observed. With sync 5 failing, `COMMIT` returns "disk I/O error" and the write persists. Failures of syncs 1, 3 and 4 return an error and persist nothing. Failures of syncs 2 and 6 return success. Rows and layout changes behave alike. |
| S4 | Observed. **No failed commit persists**: failures of syncs 1, 3 and 4 return an error and persist nothing, and a failure of sync 2 (the directory) returns success. |
| S5, S6 | Hold. |
| S7 | Holds as the row is now written. It did not hold as first written. See below. |
| S8 to S11 | Hold. A table filled from an empty one has a sequence row of 0; `receipts_v2`, which is only created, has none. |
| `InvalidFilename` | Holds on Rust 1.89, for a 256-byte name and for an over-long path. A 255-byte name works. |
| `fgetxattr` | Holds on both filesystems. |

S4 selects the design without a commit-error type, code or message. By their own conditions T062, T063 and T064 are completed by this result: no variant, host text or test is added.

No row was measured again in the resumed run: the SQLite version, the filesystem and what each row must show are unchanged, and only the wording of S7 moved, to these observations.

### S7

At the first run the row said that the statements of `04f08b8` "change only header bytes 18 and 19" and that "the next rollback-journal open restores them". That was refuted. Observed:

| Writer of the statements | Changed bytes |
| --- | --- |
| SQLite 3.54.1, statements of `04f08b8` | 18, 19, 27, 95 |
| SQLite 3.46.1 through Python, on a file that it wrote itself | 18, 19, 27, 95 |
| The real `04f08b8` program (`libsqlite3-sys` 0.30.1) on a 3.54.1 file | 18, 19, 27, 95, 98, 99 |

- Bytes 24 to 27 are the file change counter, and bytes 92 to 95 record the counter value for which the writer version is valid. Both go up by one.
- Bytes 96 to 99 are the version of the SQLite library that wrote last. Here they went from 3054001 to 3046000.
- The next rollback-journal open restores bytes 18 and 19 to 1. It does not restore the others.
- 3.46.1 behaves the same, so this is not a change between the two SQLite versions.

The rest of the row holds. The old statements fail on the views, every row and schema object stays identical, and the statements of a rollback-journal program change no byte. The real `77b81c18d` program refuses the file in `audit` and `check` and changes no byte.

The row now lists those header fields and says that the next open restores bytes 18 and 19 only, which is what was observed.

### Output of the probes

The first `setfacl` call names a user id that this sandbox does not map, so it fails and that file has no access list. The second program repeats the check with a mapped group.

```text
## all
sqlite 3.54.1
S1 set exclusive -> exclusive
S1 after COMMIT: rw=ERR database is locked ro=ERR database is locked
S1 set normal -> normal; before read rw=ERR database is locked
S1 after one read: rw=2 ro=2
S1 after close: rw=3
S1 idle normal holds no lock: Ok(())
S1 memory: exclusive then exclusive, rows=2
S2 journal after kill: exists=true len=Some(21032) first 28 bytes zero=Some(true)
S2 read-only rows=2
S5 wal len=16512
S5 set=Ok(true) get=Ok(true)
S5 rows=2
S5 main same=true wal same=true
S5 control without the option: main same=false
S6 objects=11
S6 empty log main same=true
S6 DELETE beside another connection: ERR database is locked
S7 rollback: insert=Err("cannot modify receipts because it is a view") select=Err("no such column: seq in SELECT seq FROM receipts at offset 7") rev=Err("cannot modify revocations because it is a view") index=Err("views may not be indexed")
S7 rollback same=true
S7 04f08b8 mode=wal schema=Err("views may not be indexed")
S7 changed bytes=[18, 19, 27, 95] len same=true schema same=true rows=2
S7 next rollback open=delete
S7 header bytes [1, 1] schema same=true
S8 file changed by spill=true journal=true
S8 rows=3 objects=11
S8 recovered same=true
S9 n=3 sequence=[("receipts_v1", 3), ("revocation_log", 0)]
S9 objects=["table quota_calls", "table quota_sums", "view receipts", "table receipts_v1", "table receipts_v2", "table revocation_log", "view revocations", "index sqlite_autoindex_quota_calls_1", "index sqlite_autoindex_quota_sums_1", "index sqlite_autoindex_receipts_v1_1", "index sqlite_autoindex_revocation_log_1", "index sqlite_autoindex_revocation_log_2", "table sqlite_sequence"]
S9 view sql=Some("CREATE VIEW receipts AS SELECT 'handfest-ledger-v2' AS ledger_format") table sql verbatim=true
S9 next rowid=4
S9 n=0 sequence=[("receipts_v1", 0), ("revocation_log", 0)]
S9 objects=["table quota_calls", "table quota_sums", "view receipts", "table receipts_v1", "table receipts_v2", "table revocation_log", "view revocations", "index sqlite_autoindex_quota_calls_1", "index sqlite_autoindex_quota_sums_1", "index sqlite_autoindex_receipts_v1_1", "index sqlite_autoindex_revocation_log_1", "index sqlite_autoindex_revocation_log_2", "table sqlite_sequence"]
S9 view sql=Some("CREATE VIEW receipts AS SELECT 'handfest-ledger-v2' AS ledger_format") table sql verbatim=true
S9 next rowid=1
S9 spilled=true
S9 rollback same=true
S10 wal rows=2 second=Err("database is locked")
S10 wal main same=true
S10 rollback rows=2 second=Err("database is locked")
S10 rollback main same=true
S11 mode=delete rows=2
S11 header=[1, 1] wal exists=false reopened rows=2
IO 256-byte name: InvalidFilename Some(36)
IO lstat 256-byte name: InvalidFilename
IO over-long path: InvalidFilename
IO 255-byte name: Ok(())
setfacl: <worktree>/.brokkr/state/hf110/t002/listed: Invalid argument
XATTR setfacl Ok(ExitStatus(unix_wait_status(256)))
XATTR plain posix=Err("Os { code: 61, kind: Uncategorized, message: \"No data available\" }") nfs4=Err("Os { code: 95, kind: Unsupported, message: \"Operation not supported\" }")
XATTR listed posix=Err("Os { code: 61, kind: Uncategorized, message: \"No data available\" }") nfs4=Err("Os { code: 95, kind: Unsupported, message: \"Operation not supported\" }")
XATTR status posix=Err("Os { code: 95, kind: Unsupported, message: \"Operation not supported\" }") nfs4=Err("Os { code: 95, kind: Unsupported, message: \"Operation not supported\" }")
## probe2
sqlite 3.54.1
S2 journal bytes=8720 header zero=true
S2 journal left=true base open_read_only+audit=Ok(3)
S7 SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1 -> Err("no such column: receipt_hash in SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1 at offset 7")
S7 SELECT canonical_words FROM revocations WHERE revocation_id = 'x' -> Err("no such column: canonical_words in SELECT canonical_words FROM revocations WHERE revocation_id = 'x' at offset 7")
S7 INSERT INTO receipts (receipt_hash) VALUES ('x') -> Err("cannot modify receipts because it is a view")
S7 INSERT INTO revocations (entry_hash) VALUES ('x') -> Err("cannot modify revocations because it is a view")
S7 rollback statements: changed bytes []
S7 04f08b8 schema -> Err("views may not be indexed")
S7 04f08b8 statements: changed bytes [18, 19, 27, 95], 18-19 [1, 1] -> [2, 2], 24-27 [0, 0, 0, 6] -> [0, 0, 0, 7], 92-95 [0, 0, 0, 6] -> [0, 0, 0, 7]
S7 next rollback open: 18-19 [1, 1], still changed [27, 95]; rows and schema same=true
setfacl Some(0)
setfacl -d Some(0)
XATTR <worktree>/.brokkr/state/hf110/t002/plain: posix=Err(Os { code: 61, kind: Uncategorized, message: "No data available" }) nfs4=Err(Os { code: 95, kind: Unsupported, message: "Operation not supported" })
XATTR <worktree>/.brokkr/state/hf110/t002/listed: posix=Ok(44) nfs4=Err(Os { code: 95, kind: Unsupported, message: "Operation not supported" })
XATTR <worktree>/.brokkr/state/hf110/t002/d/new: posix=Ok(44) nfs4=Err(Os { code: 95, kind: Unsupported, message: "Operation not supported" })
XATTR /proc/self/status: posix=Err(Os { code: 95, kind: Unsupported, message: "Operation not supported" }) nfs4=Err(Os { code: 95, kind: Unsupported, message: "Operation not supported" })
mode 000 read -> Err(PermissionDenied)
exclusive row sync#1 [fsync f.sqlite-journal] syncs=4 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
exclusive row sync#2 [fsync t002] syncs=6 commit=ok autocommit=true journal_left=no :: receipts=2 v1=ERR no such table: receipts_v1 views=0
exclusive row sync#3 [fsync f.sqlite-journal] syncs=5 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
exclusive row sync#4 [fsync f.sqlite] syncs=7 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
exclusive row sync#5 [fsync f.sqlite-journal] syncs=6 commit=ERR disk I/O error autocommit=true journal_left=yes :: receipts=2 v1=ERR no such table: receipts_v1 views=0
exclusive row sync#6 [fsync f.sqlite-journal] syncs=6 commit=ok autocommit=true journal_left=yes :: receipts=2 v1=ERR no such table: receipts_v1 views=0
exclusive row sync#7 [none] syncs=6 commit=ok autocommit=true journal_left=no :: receipts=2 v1=ERR no such table: receipts_v1 views=0
exclusive ddl sync#1 [fsync f.sqlite-journal] syncs=4 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
exclusive ddl sync#2 [fsync t002] syncs=6 commit=ok autocommit=true journal_left=no :: receipts=1 v1=1 views=2
exclusive ddl sync#3 [fsync f.sqlite-journal] syncs=5 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
exclusive ddl sync#4 [fsync f.sqlite] syncs=7 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
exclusive ddl sync#5 [fsync f.sqlite-journal] syncs=6 commit=ERR disk I/O error autocommit=true journal_left=yes :: receipts=1 v1=1 views=2
exclusive ddl sync#6 [fsync f.sqlite-journal] syncs=6 commit=ok autocommit=true journal_left=yes :: receipts=1 v1=1 views=2
exclusive ddl sync#7 [none] syncs=6 commit=ok autocommit=true journal_left=no :: receipts=1 v1=1 views=2
normal row sync#1 [fsync f.sqlite-journal] syncs=1 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
normal row sync#2 [fsync t002] syncs=4 commit=ok autocommit=true journal_left=no :: receipts=2 v1=ERR no such table: receipts_v1 views=0
normal row sync#3 [fsync f.sqlite-journal] syncs=3 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
normal row sync#4 [fsync f.sqlite] syncs=5 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
normal row sync#5 [none] syncs=4 commit=ok autocommit=true journal_left=no :: receipts=2 v1=ERR no such table: receipts_v1 views=0
normal row sync#6 [none] syncs=4 commit=ok autocommit=true journal_left=no :: receipts=2 v1=ERR no such table: receipts_v1 views=0
normal row sync#7 [none] syncs=4 commit=ok autocommit=true journal_left=no :: receipts=2 v1=ERR no such table: receipts_v1 views=0
normal ddl sync#1 [fsync f.sqlite-journal] syncs=1 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
normal ddl sync#2 [fsync t002] syncs=4 commit=ok autocommit=true journal_left=no :: receipts=1 v1=1 views=2
normal ddl sync#3 [fsync f.sqlite-journal] syncs=3 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
normal ddl sync#4 [fsync f.sqlite] syncs=5 commit=ERR disk I/O error autocommit=true journal_left=no :: receipts=1 v1=ERR no such table: receipts_v1 views=0
normal ddl sync#5 [none] syncs=4 commit=ok autocommit=true journal_left=no :: receipts=1 v1=1 views=2
normal ddl sync#6 [none] syncs=4 commit=ok autocommit=true journal_left=no :: receipts=1 v1=1 views=2
normal ddl sync#7 [none] syncs=4 commit=ok autocommit=true journal_left=no :: receipts=1 v1=1 views=2
```

### Output of the earlier programs

Both were built from their own lock files, offline, and run on copies of a v2-shaped ledger made from the `v1_sum` fixture.

```text
$ 04f08b8 audit --ledger l.sqlite
error: audit integrity check failed: sqlite error: no such column: seq in SELECT seq, prev_receipt_hash, receipt_hash, chain_ids_json, actor_key,
                action, resource_kind, resource_id, timestamp, verdict, deny_reason
         FROM receipts
         ORDER BY seq ASC at offset 7
exit 1
changed bytes [] writer version 3054001 -> 3054001
$ 04f08b8 check --ledger l.sqlite --chain m.json --actor-key <actor> --action pay.transfer --resource-kind account --resource-id ops-main --now 2026-06-01T00:00:00Z
error: failed to open ledger 'l.sqlite': sqlite error: views may not be indexed
exit 1
changed bytes [18, 19, 27, 95, 98, 99] writer version 3054001 -> 3046000
rows and schema identical
$ 77b81c18d audit --ledger l.sqlite
error: audit integrity check failed: ledger integrity error: unexpected table 'receipts_v1' in ledger schema
exit 1
changed bytes [] writer version 3054001 -> 3054001
$ 77b81c18d check --ledger l.sqlite --chain m.json --actor-key <actor> --action pay.transfer --resource-kind account --resource-id ops-main --now 2026-06-01T00:00:00Z --require-existing-ledger
{"code":"invalid_ledger","error":"ledger_open_failed","message":"failed to open ledger 'l.sqlite': ledger integrity error: unexpected table 'receipts_v1' in ledger schema"}
exit 1
changed bytes [] writer version 3054001 -> 3054001
rows and schema identical
```

### Not observed

- No power loss was simulated. S3 and S4 cover reported sync errors, and S2 and S8 cover killed processes.
- Only ext4 and tmpfs on Linux were used.
- SC-009 is not proven by this, since it needs the real v2 layout.

## Probe sources

First program, `src/main.rs`:

```rust
use rusqlite::{config::DbConfig, Connection, OpenFlags};
use std::{fs, io::{Read, Write}, path::{Path, PathBuf}, process::{Command, Stdio}, time::Duration};

const V1: &str = "CREATE TABLE receipts (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_receipt_hash TEXT, receipt_hash TEXT NOT NULL UNIQUE, chain_ids_json TEXT NOT NULL, actor_key TEXT NOT NULL, action TEXT NOT NULL, resource_kind TEXT NOT NULL, resource_id TEXT NOT NULL, timestamp INTEGER NOT NULL, verdict TEXT NOT NULL, deny_reason TEXT);
CREATE INDEX idx_receipts_actor_key ON receipts(actor_key);
CREATE TABLE quota_calls (mandate_id TEXT PRIMARY KEY, calls INTEGER NOT NULL CHECK (calls >= 0));
CREATE TABLE quota_sums (mandate_id TEXT NOT NULL, unit TEXT NOT NULL, field TEXT NOT NULL, total TEXT NOT NULL, PRIMARY KEY (mandate_id, unit, field));
CREATE TABLE revocations (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_entry_hash TEXT, entry_hash TEXT NOT NULL UNIQUE, revocation_id TEXT NOT NULL UNIQUE, words TEXT NOT NULL);";
const REBUILD: &str = "CREATE TABLE receipts_v1 (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_receipt_hash TEXT, receipt_hash TEXT NOT NULL UNIQUE, chain_ids_json TEXT NOT NULL, actor_key TEXT NOT NULL, action TEXT NOT NULL, resource_kind TEXT NOT NULL, resource_id TEXT NOT NULL, timestamp INTEGER NOT NULL, verdict TEXT NOT NULL, deny_reason TEXT);
CREATE TABLE receipts_v2 (seq INTEGER PRIMARY KEY AUTOINCREMENT, frame BLOB NOT NULL, detail TEXT, entry_hash TEXT NOT NULL);
CREATE TABLE revocation_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_entry_hash TEXT, entry_hash TEXT NOT NULL UNIQUE, revocation_id TEXT NOT NULL UNIQUE, words TEXT NOT NULL);
INSERT INTO receipts_v1 SELECT * FROM receipts ORDER BY seq;
INSERT INTO revocation_log SELECT * FROM revocations ORDER BY seq;
DROP INDEX idx_receipts_actor_key;
DROP TABLE receipts;
DROP TABLE revocations;
CREATE VIEW receipts AS SELECT 'handfest-ledger-v2' AS ledger_format;
CREATE VIEW revocations AS SELECT 'handfest-ledger-v2' AS ledger_format;";
const OLD_SCHEMA: &str = "CREATE TABLE IF NOT EXISTS receipts (seq INTEGER PRIMARY KEY AUTOINCREMENT, receipt_hash TEXT NOT NULL UNIQUE, actor_key TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_receipts_actor_key ON receipts(actor_key);
CREATE TABLE IF NOT EXISTS quota_calls (mandate_id TEXT PRIMARY KEY, calls INTEGER NOT NULL CHECK (calls >= 0));";
const OLD_INSERT: &str = "INSERT INTO receipts (prev_receipt_hash, receipt_hash, chain_ids_json, actor_key, action, resource_kind, resource_id, timestamp, verdict, deny_reason) VALUES (NULL,'x','[]','a','a','k','i',1,'permit',NULL)";

fn insert(c: &Connection, tag: &str) -> rusqlite::Result<usize> {
    c.execute("INSERT INTO receipts (prev_receipt_hash, receipt_hash, chain_ids_json, actor_key, action, resource_kind, resource_id, timestamp, verdict, deny_reason) VALUES (NULL,?1,'[]','a','a','k','i',1,'permit',NULL)", [tag])
}
fn make(p: &Path, n: usize) {
    for s in ["", "-journal", "-wal", "-shm"] { let mut o = p.as_os_str().to_owned(); o.push(s); let _ = fs::remove_file(o); }
    let c = Connection::open(p).unwrap();
    c.execute_batch(V1).unwrap();
    for i in 0..n { insert(&c, &format!("h{i}")).unwrap(); }
}
fn short(p: &Path) -> Connection { let c = Connection::open(p).unwrap(); c.busy_timeout(Duration::from_millis(50)).unwrap(); c }
fn count(c: &Connection, t: &str) -> String { c.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| r.get::<_, i64>(0)).map_or_else(|e| format!("ERR {e}"), |n| n.to_string()) }
fn mode(c: &Connection, m: &str) -> String { c.query_row(m, [], |r| r.get::<_, String>(0)).map_or_else(|e| format!("ERR {e}"), |v| v) }
fn bytes(p: &Path) -> Vec<u8> { fs::read(p).unwrap() }
fn side(p: &Path, s: &str) -> PathBuf { let mut o = p.as_os_str().to_owned(); o.push(s); o.into() }
fn ro(p: &Path) -> Connection { let c = Connection::open_with_flags(p, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap(); c.busy_timeout(Duration::from_millis(50)).unwrap(); c }
fn child(args: &[&str]) {
    let mut k = Command::new(std::env::current_exe().unwrap()).args(args).stdout(Stdio::piped()).spawn().unwrap();
    let mut b = [0u8; 1]; k.stdout.as_mut().unwrap().read_exact(&mut b).unwrap(); k.kill().unwrap(); k.wait().unwrap();
}
fn park() -> ! { std::io::stdout().write_all(b"r").unwrap(); std::io::stdout().flush().unwrap(); loop { std::thread::sleep(Duration::from_secs(9)) } }
fn schema(c: &Connection) -> Vec<(String, String, Option<String>)> {
    c.prepare("SELECT type,name,sql FROM sqlite_master ORDER BY name").unwrap().query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap().map(Result::unwrap).collect()
}
fn killed_wal(p: &Path, s: &str) { make(p, 1); child(&["wal", s]); }

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let p = PathBuf::from(&a[2]); let s = a[2].as_str();
    match a[1].as_str() {
        "wal" => { let c = Connection::open(&p).unwrap(); assert_eq!(mode(&c, "PRAGMA journal_mode=WAL"), "wal"); insert(&c, "wal-row").unwrap(); park() }
        "killexcl" => { let c = Connection::open(&p).unwrap(); c.execute_batch("BEGIN EXCLUSIVE").unwrap(); insert(&c, "excl").unwrap(); mode(&c, "PRAGMA locking_mode=EXCLUSIVE"); c.execute_batch("COMMIT").unwrap(); park() }
        "killtx" => { let c = Connection::open(&p).unwrap(); c.execute_batch("PRAGMA cache_size=2; BEGIN EXCLUSIVE").unwrap(); c.execute_batch(REBUILD).unwrap(); for i in 0..3000 { c.execute("INSERT INTO receipts_v2(frame,entry_hash) VALUES (?1,'e')", [format!("{i:0200}")]).unwrap(); } park() }
        "commit" => {
            let c = Connection::open(&p).unwrap(); mode(&c, "PRAGMA journal_mode=DELETE"); c.execute_batch("PRAGMA synchronous=FULL; BEGIN EXCLUSIVE").unwrap();
            if a[4] == "row" { insert(&c, "new").unwrap(); } else { c.execute_batch(REBUILD).unwrap(); }
            if a[3] == "exclusive" { mode(&c, "PRAGMA locking_mode=EXCLUSIVE"); }
            let r = c.execute_batch("COMMIT"); println!("commit={} autocommit={}", r.map_or_else(|e| format!("ERR {e}"), |()| "ok".into()), c.is_autocommit());
        }
        "read" => { let c = short(&p); println!("receipts={} v1={} views={}", count(&c, "receipts"), count(&c, "receipts_v1"), count(&c, "sqlite_master WHERE type='view'")); }
        "make" => make(&p, 1),
        "all" => all(&p, s),
        x => panic!("{x}"),
    }
}
fn all(p: &Path, s: &str) {
    println!("sqlite {}", rusqlite::version());
    // S1
    make(p, 1); let c = short(p); c.execute_batch("BEGIN EXCLUSIVE").unwrap(); insert(&c, "n").unwrap();
    println!("S1 set exclusive -> {}", mode(&c, "PRAGMA locking_mode=EXCLUSIVE")); c.execute_batch("COMMIT").unwrap();
    println!("S1 after COMMIT: rw={} ro={}", count(&short(p), "receipts"), count(&ro(p), "receipts"));
    println!("S1 set normal -> {}; before read rw={}", mode(&c, "PRAGMA locking_mode=NORMAL"), count(&short(p), "receipts"));
    let _ = count(&c, "sqlite_master"); println!("S1 after one read: rw={} ro={}", count(&short(p), "receipts"), count(&ro(p), "receipts"));
    c.execute_batch("BEGIN EXCLUSIVE").unwrap(); insert(&c, "n2").unwrap(); mode(&c, "PRAGMA locking_mode=EXCLUSIVE"); c.execute_batch("COMMIT").unwrap(); drop(c);
    println!("S1 after close: rw={}", count(&short(p), "receipts"));
    let idle = short(p); let _ = count(&idle, "receipts"); let w = short(p); println!("S1 idle normal holds no lock: {:?}", w.execute_batch("BEGIN EXCLUSIVE; ROLLBACK")); drop((idle, w));
    let m = Connection::open_in_memory().unwrap(); m.execute_batch(V1).unwrap(); m.execute_batch("BEGIN EXCLUSIVE").unwrap(); insert(&m, "a").unwrap(); let e = mode(&m, "PRAGMA locking_mode=EXCLUSIVE"); m.execute_batch("COMMIT").unwrap(); let n = mode(&m, "PRAGMA locking_mode=NORMAL"); let _ = count(&m, "sqlite_master"); m.execute_batch("BEGIN EXCLUSIVE").unwrap(); insert(&m, "b").unwrap(); m.execute_batch("COMMIT").unwrap(); println!("S1 memory: {e} then {n}, rows={}", count(&m, "receipts"));
    // S2
    make(p, 1); child(&["killexcl", s]); let j = side(p, "-journal"); let jb = fs::read(&j).ok(); println!("S2 journal after kill: exists={} len={:?} first 28 bytes zero={:?}", j.exists(), jb.as_ref().map(Vec::len), jb.as_ref().map(|b| b.iter().take(28).all(|x| *x == 0))); println!("S2 read-only rows={}", count(&ro(p), "receipts"));
    // S5
    killed_wal(p, s); let (m0, w0) = (bytes(p), bytes(&side(p, "-wal"))); println!("S5 wal len={}", w0.len());
    { let c = short(p); println!("S5 set={:?} get={:?}", c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true), c.db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE)); println!("S5 rows={}", count(&c, "receipts")); }
    println!("S5 main same={} wal same={}", bytes(p) == m0, bytes(&side(p, "-wal")) == w0);
    { let c = short(p); let _ = count(&c, "receipts"); } println!("S5 control without the option: main same={}", bytes(p) == m0);
    // S6
    make(p, 1); { let c = short(p); mode(&c, "PRAGMA journal_mode=WAL"); } let m0 = bytes(p); { let c = short(p); c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true).unwrap(); println!("S6 objects={}", schema(&c).len()); } println!("S6 empty log main same={}", bytes(p) == m0);
    { let h = short(p); let _ = count(&h, "receipts"); let c = short(p); let _ = count(&c, "receipts"); println!("S6 DELETE beside another connection: {}", mode(&c, "PRAGMA journal_mode=DELETE")); }
    // S7
    make(p, 2); { let c = short(p); c.execute_batch("BEGIN EXCLUSIVE").unwrap(); c.execute_batch(REBUILD).unwrap(); c.execute_batch("COMMIT").unwrap(); }
    let (m0, s0) = (bytes(p), schema(&short(p)));
    { let c = short(p); mode(&c, "PRAGMA journal_mode=DELETE"); println!("S7 rollback: insert={:?} select={:?} rev={:?} index={:?}", c.execute(OLD_INSERT, []).map_err(|e| e.to_string()), c.prepare("SELECT seq FROM receipts").map(|_| ()).map_err(|e| e.to_string()), c.execute("INSERT INTO revocations (entry_hash) VALUES ('x')", []).map_err(|e| e.to_string()), c.execute_batch("CREATE INDEX IF NOT EXISTS idx_receipts_actor_key ON receipts(actor_key)").map_err(|e| e.to_string())); }
    println!("S7 rollback same={}", bytes(p) == m0);
    { let c = short(p); c.execute_batch("PRAGMA busy_timeout=50").ok(); println!("S7 04f08b8 mode={} schema={:?}", mode(&c, "PRAGMA journal_mode=WAL"), c.execute_batch(OLD_SCHEMA).map_err(|e| e.to_string())); }
    let m1 = bytes(p); let d: Vec<usize> = (0..m0.len().max(m1.len())).filter(|i| m0.get(*i) != m1.get(*i)).collect(); println!("S7 changed bytes={d:?} len same={} schema same={} rows={}", m0.len() == m1.len(), schema(&short(p)) == s0, count(&short(p), "receipts_v1"));
    { let c = short(p); println!("S7 next rollback open={}", mode(&c, "PRAGMA journal_mode=DELETE")); } let m2 = bytes(p); println!("S7 header bytes {:?} schema same={}", &m2[18..20], schema(&short(p)) == s0);
    // S8
    make(p, 3); let m0 = bytes(p); child(&["killtx", s]); println!("S8 file changed by spill={} journal={}", bytes(p) != m0, side(p, "-journal").exists()); { let c = short(p); println!("S8 rows={} objects={}", count(&c, "receipts"), schema(&c).len()); } println!("S8 recovered same={}", bytes(p) == m0);
    // S9
    for n in [3usize, 0] { make(p, n); { let c = short(p); c.execute_batch("BEGIN EXCLUSIVE").unwrap(); c.execute_batch(REBUILD).unwrap(); c.execute_batch("COMMIT").unwrap(); let q: Vec<(String, i64)> = c.prepare("SELECT name, seq FROM sqlite_sequence ORDER BY name").unwrap().query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect(); println!("S9 n={n} sequence={q:?}"); println!("S9 objects={:?}", schema(&c).iter().map(|o| format!("{} {}", o.0, o.1)).collect::<Vec<_>>()); println!("S9 view sql={:?} table sql verbatim={}", schema(&c).iter().find(|o| o.1 == "receipts").unwrap().2, schema(&c).iter().any(|o| o.2.as_deref() == REBUILD.lines().nth(1).map(|l| l.trim_end_matches(';')))); c.execute("INSERT INTO receipts_v1 (receipt_hash, chain_ids_json, actor_key, action, resource_kind, resource_id, timestamp, verdict) VALUES ('nx','[]','a','a','k','i',1,'permit')", []).unwrap(); println!("S9 next rowid={}", c.last_insert_rowid()); } }
    make(p, 3); let m0 = bytes(p); { let c = short(p); c.execute_batch("PRAGMA cache_size=2; BEGIN EXCLUSIVE").unwrap(); c.execute_batch(REBUILD).unwrap(); for i in 0..3000 { c.execute("INSERT INTO receipts_v2(frame,entry_hash) VALUES (?1,'e')", [format!("{i:0200}")]).unwrap(); } println!("S9 spilled={}", bytes(p) != m0); c.execute_batch("ROLLBACK").unwrap(); } println!("S9 rollback same={}", bytes(p) == m0);
    // S10
    killed_wal(p, s); let m0 = bytes(p); { let c = short(p); c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true).unwrap(); c.execute_batch("BEGIN EXCLUSIVE").unwrap(); println!("S10 wal rows={} second={:?}", count(&c, "receipts"), short(p).execute_batch("BEGIN EXCLUSIVE").map_err(|e| e.to_string())); c.execute_batch("ROLLBACK").unwrap(); } println!("S10 wal main same={}", bytes(p) == m0);
    make(p, 2); let m0 = bytes(p); { let c = short(p); c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true).unwrap(); c.execute_batch("BEGIN EXCLUSIVE").unwrap(); println!("S10 rollback rows={} second={:?}", count(&c, "receipts"), short(p).execute_batch("BEGIN EXCLUSIVE").map_err(|e| e.to_string())); c.execute_batch("ROLLBACK").unwrap(); } println!("S10 rollback main same={}", bytes(p) == m0);
    // S11
    killed_wal(p, s); { let c = short(p); c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true).unwrap(); let _ = count(&c, "receipts"); println!("S11 mode={} rows={}", mode(&c, "PRAGMA journal_mode=DELETE"), count(&c, "receipts")); } println!("S11 header={:?} wal exists={} reopened rows={}", &bytes(p)[18..20], side(p, "-wal").exists(), count(&short(p), "receipts"));
    // std and rustix
    let dir = p.parent().unwrap(); let long = dir.join("n".repeat(256)); let e = fs::File::create(&long).unwrap_err(); println!("IO 256-byte name: {:?} {:?}", e.kind(), e.raw_os_error()); let e = fs::symlink_metadata(&long).unwrap_err(); println!("IO lstat 256-byte name: {:?}", e.kind());
    let e = fs::File::create(dir.join("d/".repeat(3000))).unwrap_err(); println!("IO over-long path: {:?}", e.kind()); let ok = dir.join("n".repeat(255)); println!("IO 255-byte name: {:?}", fs::File::create(&ok).map(|_| ())); fs::remove_file(ok).unwrap();
    let x = |f: &Path, n: &str| { let f = fs::File::open(f).unwrap(); let mut b = [0u8; 256]; rustix::fs::fgetxattr(&f, n, &mut b).map(|n| n).map_err(|e| format!("{e:?}")) };
    let (plain, listed) = (dir.join("plain"), dir.join("listed")); fs::write(&plain, "").unwrap(); fs::write(&listed, "").unwrap(); println!("XATTR setfacl {:?}", Command::new("setfacl").args(["-m", "u:12345:r"]).arg(&listed).status());
    for f in [&plain, &listed, &PathBuf::from("/proc/self/status")] { println!("XATTR {} posix={:?} nfs4={:?}", f.file_name().unwrap().to_string_lossy(), x(f, "system.posix_acl_access"), x(f, "system.nfs4_acl")); }
}
```

Second program, `src/main.rs`:

```rust
use handfest_ledger::SqliteLedger;
use rusqlite::Connection;
use std::{fs, io::{Read, Write}, path::{Path, PathBuf}, process::{Command, Stdio}};
const NEW: &str = "BEGIN EXCLUSIVE;
CREATE TABLE receipts_v1 (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_receipt_hash TEXT, receipt_hash TEXT NOT NULL UNIQUE, chain_ids_json TEXT NOT NULL, actor_key TEXT NOT NULL, action TEXT NOT NULL, resource_kind TEXT NOT NULL, resource_id TEXT NOT NULL, timestamp INTEGER NOT NULL, verdict TEXT NOT NULL, deny_reason TEXT);
CREATE TABLE receipts_v2 (seq INTEGER PRIMARY KEY AUTOINCREMENT, frame BLOB NOT NULL, detail TEXT, entry_hash TEXT NOT NULL);
CREATE TABLE coverage_boundary (id INTEGER PRIMARY KEY CHECK (id = 1), v1_count INTEGER NOT NULL CHECK (v1_count >= 0), v1_tip_hash TEXT, boundary_hash TEXT NOT NULL);
CREATE TABLE carried_calls (mandate_id TEXT PRIMARY KEY, calls INTEGER NOT NULL CHECK (calls >= 0));
CREATE TABLE carried_sums (mandate_id TEXT NOT NULL, unit TEXT NOT NULL, field TEXT NOT NULL, total TEXT NOT NULL, PRIMARY KEY (mandate_id, unit, field));
CREATE TABLE revocation_log (seq INTEGER PRIMARY KEY AUTOINCREMENT, prev_entry_hash TEXT, entry_hash TEXT NOT NULL UNIQUE, revocation_id TEXT NOT NULL UNIQUE, canonical_words TEXT NOT NULL, anchor_id TEXT NOT NULL, assurance TEXT NOT NULL, actor_kind TEXT NOT NULL, signer_key TEXT NOT NULL, valid_from INTEGER NOT NULL, valid_until INTEGER NOT NULL, signature_hex TEXT NOT NULL);
INSERT INTO receipts_v1 SELECT * FROM receipts; INSERT INTO revocation_log SELECT * FROM revocations;
DROP INDEX idx_receipts_actor_key; DROP TABLE receipts; DROP TABLE revocations;
CREATE VIEW receipts AS SELECT 'handfest-ledger-v2' AS ledger_format; CREATE VIEW revocations AS SELECT 'handfest-ledger-v2' AS ledger_format; COMMIT;";
fn diff(a: &[u8], b: &[u8]) -> Vec<usize> { (0..a.len().max(b.len())).filter(|i| a.get(*i) != b.get(*i)).collect() }
fn dump(p: &Path) -> String { let c = Connection::open(p).unwrap(); let mut o = String::new(); let names: Vec<(String, Option<String>)> = c.prepare("SELECT name, sql FROM sqlite_master ORDER BY name").unwrap().query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(Result::unwrap).collect(); for (n, s) in names { o += &format!("{n}:{s:?}\n"); if !n.starts_with("sqlite_auto") { let mut st = c.prepare(&format!("SELECT * FROM {n}")).unwrap(); let k = st.column_count(); let mut r = st.query([]).unwrap(); while let Some(x) = r.next().unwrap() { for i in 0..k { o += &format!("{:?}|", x.get_ref(i).unwrap()); } o += "\n"; } } } o }
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (dir, fx) = (PathBuf::from(&a[2]), PathBuf::from(&a[3]));
    let db = dir.join("s2.sqlite");
    if a[1] == "hold" { let c = Connection::open(&db).unwrap(); c.execute_batch("BEGIN EXCLUSIVE; UPDATE quota_calls SET calls = calls + 1; UPDATE quota_calls SET calls = calls - 1;").unwrap(); c.query_row("PRAGMA locking_mode=EXCLUSIVE", [], |_| Ok(())).unwrap(); c.execute_batch("COMMIT").unwrap(); std::io::stdout().write_all(b"r").unwrap(); std::io::stdout().flush().unwrap(); loop { std::thread::park() } }
    println!("sqlite {}", rusqlite::version());
    fs::copy(fx.join("v1_sum.sqlite"), &db).unwrap();
    let mut k = Command::new(std::env::current_exe().unwrap()).args(["hold", &a[2], &a[3]]).stdout(Stdio::piped()).spawn().unwrap(); let mut b = [0u8]; k.stdout.as_mut().unwrap().read_exact(&mut b).unwrap();
    k.kill().unwrap(); k.wait().unwrap();
    let jb = fs::read(dir.join("s2.sqlite-journal")).unwrap_or_default(); println!("S2 journal bytes={} header zero={}", jb.len(), jb.iter().take(28).all(|x| *x == 0)); println!("S2 journal left={} base open_read_only+audit={:?}", dir.join("s2.sqlite-journal").exists(), SqliteLedger::open_read_only(&db).and_then(|l| l.verify_integrity()));
    let v2 = dir.join("v2.sqlite"); fs::copy(fx.join("v1_sum.sqlite"), &v2).unwrap(); { let c = Connection::open(&v2).unwrap(); c.execute_batch(NEW).unwrap(); }
    let (m0, d0) = (fs::read(&v2).unwrap(), dump(&v2)); fs::copy(&v2, dir.join("v2-for-old.sqlite")).unwrap();
    { let c = Connection::open(&v2).unwrap(); for s in ["SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1", "SELECT canonical_words FROM revocations WHERE revocation_id = 'x'", "INSERT INTO receipts (receipt_hash) VALUES ('x')", "INSERT INTO revocations (entry_hash) VALUES ('x')"] { println!("S7 {s} -> {:?}", c.execute_batch(s).map_err(|e| e.to_string())); } }
    println!("S7 rollback statements: changed bytes {:?}", diff(&m0, &fs::read(&v2).unwrap()));
    { let c = Connection::open(&v2).unwrap(); c.query_row("PRAGMA journal_mode=WAL", [], |_| Ok(())).unwrap(); c.execute_batch("PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON").unwrap(); println!("S7 04f08b8 schema -> {:?}", c.execute_batch(include_str!("old_schema.sql")).map_err(|e| e.to_string())); }
    let m1 = fs::read(&v2).unwrap(); println!("S7 04f08b8 statements: changed bytes {:?}, 18-19 {:?} -> {:?}, 24-27 {:?} -> {:?}, 92-95 {:?} -> {:?}", diff(&m0, &m1), &m0[18..20], &m1[18..20], &m0[24..28], &m1[24..28], &m0[92..96], &m1[92..96]);
    { let c = Connection::open(&v2).unwrap(); c.query_row("PRAGMA journal_mode=DELETE", [], |_| Ok(())).unwrap(); } let m2 = fs::read(&v2).unwrap(); println!("S7 next rollback open: 18-19 {:?}, still changed {:?}; rows and schema same={}", &m2[18..20], diff(&m0, &m2), dump(&v2) == d0);
    let (plain, listed) = (dir.join("plain"), dir.join("listed")); fs::write(&plain, "").unwrap(); fs::write(&listed, "").unwrap(); println!("setfacl {:?}", Command::new("setfacl").args(["-m", "g:1000:r"]).arg(&listed).status().unwrap().code());
    fs::create_dir(dir.join("d")).unwrap(); println!("setfacl -d {:?}", Command::new("setfacl").args(["-d", "-m", "g:1000:r"]).arg(dir.join("d")).status().unwrap().code()); fs::write(dir.join("d/new"), "").unwrap();
    for f in [plain, listed, dir.join("d/new"), "/proc/self/status".into()] { let h = fs::File::open(&f).unwrap(); let mut b = [0u8; 256]; let p = rustix::fs::fgetxattr(&h, "system.posix_acl_access", &mut b); let n = rustix::fs::fgetxattr(&h, "system.nfs4_acl", &mut b); println!("XATTR {}: posix={p:?} nfs4={n:?}", f.display()); }
    use std::os::unix::fs::PermissionsExt; let z = dir.join("z"); fs::write(&z, "x").unwrap(); fs::set_permissions(&z, fs::Permissions::from_mode(0)).unwrap(); println!("mode 000 read -> {:?}", fs::read(&z).map_err(|e| e.kind()));
}
```

Its `old_schema.sql`, the schema statements of `04f08b8`:

```sql
CREATE TABLE IF NOT EXISTS receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    prev_receipt_hash TEXT,
    receipt_hash TEXT NOT NULL UNIQUE,
    chain_ids_json TEXT NOT NULL,
    actor_key TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_kind TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    verdict TEXT NOT NULL,
    deny_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_receipts_actor_key ON receipts(actor_key);

CREATE TABLE IF NOT EXISTS quota_calls (
    mandate_id TEXT PRIMARY KEY,
    calls INTEGER NOT NULL CHECK (calls >= 0)
);

CREATE TABLE IF NOT EXISTS quota_sums (
    mandate_id TEXT NOT NULL,
    unit TEXT NOT NULL,
    field TEXT NOT NULL,
    total TEXT NOT NULL,
    PRIMARY KEY (mandate_id, unit, field)
);
```

SQLite 3.46.1 comparison:

```python
import sqlite3,sys,shutil,os
d=sys.argv[1]; print('python sqlite',sqlite3.sqlite_version)
import subprocess
def diff(a,b): return [i for i in range(max(len(a),len(b))) if a[i:i+1]!=b[i:i+1]]
def old(p):
    c=sqlite3.connect(p,isolation_level=None)
    for s in ('PRAGMA busy_timeout=5000','PRAGMA journal_mode=WAL','PRAGMA synchronous=FULL','PRAGMA foreign_keys=ON'): c.execute(s)
    for s in ("CREATE TABLE IF NOT EXISTS receipts (seq INTEGER PRIMARY KEY AUTOINCREMENT)","CREATE INDEX IF NOT EXISTS idx_receipts_actor_key ON receipts(actor_key)"):
        try: c.execute(s)
        except Exception as e: print('  ',e)
    c.close()
f=d+'/v2.sqlite'; c=sqlite3.connect(f,isolation_level=None); c.executescript("CREATE TABLE receipts_v1(seq INTEGER PRIMARY KEY AUTOINCREMENT,x);INSERT INTO receipts_v1(x) VALUES(1);CREATE VIEW receipts AS SELECT 'handfest-ledger-v2' AS ledger_format;"); c.close()
a=open(f,'rb').read(); old(f); b=open(f,'rb').read()
print('changed bytes',diff(a,b),'18-19',a[18:20].hex(),b[18:20].hex(),'counter 24-27',a[24:28].hex(),b[24:28].hex(),'valid-for 92-95',a[92:96].hex(),b[92:96].hex(),'writer version 96-99',a[96:100].hex(),b[96:100].hex())
c=sqlite3.connect(f,isolation_level=None); c.execute('PRAGMA journal_mode=DELETE'); c.close(); e=open(f,'rb').read(); print('after next rollback open',diff(a,e))
```

## Combination with HF-910

This section covers the merge of 23 December 2026 that brought HF-910 at `d3ac410` and `704a2f0`, with main `89f3662` (HF-902, HF-903), into this branch. What was decided is in the [plan](../../specs/072-hf-110/plan.md#recheck-of-hf-910). The sections below record earlier revisions and stay as they were written. Linux, `rustc 1.98.0`, bundled SQLite 3.54.1.

### Gates with HF-910

CI ran on a clean tree at `64f3839c97b8ba299434e5e94e5e547ff091abe7`. Later commits change records only.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, also with `--all-features` | Clean |
| `cargo test --workspace --locked`, memory (tmpfs) | 1622 passed, 0 failed, 0 ignored |
| The same with `--all-features`, memory | 1644 passed, 0 failed, 0 ignored |
| The ledger crate with `--all-features`, disk (ext4) | 499 passed, 0 failed |
| Core without default features: check, `thumbv7em-none-eabihf` check, clippy, tests | Clean, 288 passed |
| Agent hook tests | Exit 0 |
| `scripts/test-packaging.sh` with umask 022 | Exit 0. All 14 checks passed |

### Races with HF-910

SC-002 of this story was observed again with the merged ledger crate, on 8 processors of a shared, loaded host:

| Case | Memory (tmpfs) | Disk (ext4) |
| --- | --- | --- |
| `four_writer_races` | 48 trials, 96 permits, 96 denials, no storage refusal | The same |
| `transition_writer_races` | 24 trials, 24 transitions, 24 old writes and no current write | The same |

`scripts/check-hf110-prior-program.py` also passed again with the four earlier programs of the [quickstart](../../specs/072-hf-110/quickstart.md). Each was refused and changed no decision, revocation or counter.

After these observations only tests changed: `read_gate_v2_tests.rs`, and HF-910's test and comment from `704a2f0`.

### Combination with HF-201 and landing review

The operator merged main `896b7b2`, which contains HF-201, at `3b62f18`. In product code only imports, command lists and dispatch conflicted. HF-201's tests now read version 2 records. Their expected version 2 hashes were captured from `96cd317`, which lacks HF-201, so an unprofiled grant is shown to keep its receipts. The version 1 hashes stay bound through the version 1 evaluator. Formatting, Clippy, the core checks, the hook suite and all tests passed with default and all features. At the revision that follows, 1,791 and 1,814 tests pass. The raw sum of the result lines is 2 higher, because two tests run their own program again.

The independent landing review of `96cd317` left two low findings and five notes. The upgrade authenticates revocations before it reads the checkpoint log, but no test bound that order. `the_upgrade_authenticates_every_row_before_it_reads_the_log` does, and fails when the two steps are swapped. An unused empty fixture was removed and the documents were corrected. A second independent review, of the combination with HF-201 only, found no fault in product code and no weaker assertion. Its two low findings and five notes concern documents and test comments and are answered.
### Due on this revision

- **HF-910's campaign: SC-002, SC-003 and the FR-004 measurement.** It passed at `5cdf263`, and `crates/handfest-ledger` has changed since. Those figures do not stand for this branch. The operator repeated the campaign at `3b62f18`, which also contains HF-201, with no candidate failure in 3,440 runs. The [HF-910 specification](../../specs/133-hf-910/spec.md#combination-with-hf-110) has the figures.
- The whole test suite with its temporary files on disk was not repeated, only the ledger crate. The gate keeps them in memory.

### Observed with HF-910

- A witnessed write holds the exclusive lock past its commit, and SQLite zeroes the journal then. A writer killed there leaves a journal of zeros. A read-only audit takes it as clean and reads the committed write, whose checkpoint record is still missing from the log.
- A writer killed before its commit can leave a journal that SQLite reads past. A read-only audit refuses it. The next recorded write clears it. `repair-checkpoint` and a writable opening do not. Both stories behaved so before the merge.
- The transition of a ledger in write-ahead-log mode that another connection has open is refused in about a millisecond with `database is locked`. SQLite does not call the busy handler there. The ledger stays unchanged.

### Mutations with HF-910

Each was applied alone to the merged source. The ledger, enforcement, command-line, MCP, HTTP and command-host tests then ran with all features. Unchanged source: 1,014 passed, 0 failed. Counts include child processes.

| Change | Failed tests | One of them |
| --- | --- | --- |
| Readers of an open read-only handle start their own transaction, past the gate | 28 | `readers_beside_a_repair_wait_and_then_read` |
| A read-only opening does not pass the gate | 10 | `journal_of_a_writer_killed_before_its_commit_requires_recovery` |
| Attaching a verifier drops the gate | 7 | `a_failed_commit_is_read_back_under_the_registry_and_the_lock` |
| The full audit starts its own transaction | 6 | `readers_wait_for_the_publication_of_a_witnessed_commit` |
| The revocation reads start their own transaction | 4 | `journal_of_a_writer_killed_before_its_commit_requires_recovery` |
| The read snapshot starts its own transaction | 2 | `every_read_operation_of_a_read_only_handle_checks_the_journal` |
| SQLite's own busy timeout replaces HF-910's wait | 1 | `blocked_handles_take_the_lock_soon_after_it_is_free` |
| Writable handles do not wait | 13, and two tests hung until they were stopped | `upgrade_repair_and_reopen_wait_for_a_lock_up_to_the_bound` |
| The wait lasts 9 s | 2 | `upgrade_repair_and_reopen_wait_for_a_lock_up_to_the_bound` |
| Attaching a verifier drops the registration of the handle | 3 | `attaching_an_authenticator_keeps_the_handle_counted_and_the_writers_lock` |
| A close drops the registration | 2 | `every_writer_of_a_v2_ledger_stays_counted_and_keeps_its_lock` |
| The handle that reads a failed commit back is not registered | 2 | `every_writer_of_a_v2_ledger_stays_counted_and_keeps_its_lock` |
| The transition runs on a handle that is not registered | 1 | `every_writer_of_a_v2_ledger_stays_counted_and_keeps_its_lock` |
| The repair runs on a handle that is not registered | 1 | `every_writer_of_a_v2_ledger_stays_counted_and_keeps_its_lock` |
| A v2 decision reads stored revocations without authenticating them | 31 | `v2_writes_refuse_a_bad_row_on_new_and_upgraded_ledgers` |
| An early v2 denial does so | 22 | `v2_writes_refuse_a_bad_row_on_new_and_upgraded_ledgers` |
| `load_revocations` does so | 24 | `the_upgrade_authenticates_every_row_and_refuses_without_a_change` |
| The transition does so | 4 | `the_upgrade_authenticates_every_row_and_refuses_without_a_change` |
| A bound trust policy is ignored | 26 | `hf108_each_requirement_refuses_both_permits_uncharged` |
| A writable opening accepts v1 | 12 | `a_refused_writer_and_repair_keep_the_bytes_of_a_v1_ledger` |
| A write transaction does not check the format again | 2 | `a_v1_ledger_is_refused_for_its_format_before_any_row_is_authenticated` |

The changes to the registration were made at `704a2f0`, the others at `d3ac410` before one of the new tests was made firmer: under the changed decision above, `readers_beside_an_upgrade_wait_and_see_one_whole_format` failed on a loaded host for its own reason, because its reader could start its clock late. The reader now reports its start before the hold begins. That failure is in the count of 31.

## Delivery with HF-108

This section was the current record before the merge of HF-910. It covers the run of 23 December 2026 that proves HF-110 together with HF-108 and marks the tasks. The sections after it record the earlier delivery on `d02429f`, whose evidence revision was `e71ccd8`, and stay as they were written.

**Evidence revision: `ef40b0820e05ea21e29ae202374a70e7125e1d50`**, the last commit that changes anything under `crates`, the manifests, the lock file or `scripts`. It differs there from `65d1e29ea7f966fb368411a5f3f1c38cc18cb41a`, the revision that the review read, in five test files. The results below ran at `65d1e29`. What ran again is under [After the review](#after-the-review-at-900ed10). Linux, `rustc 1.98.0`, rusqlite 0.41.1 with its bundled SQLite 3.54.1. HF-108 comes from its commit `6264feccfb6b4ed03dce19e90afb80116ada3665`, not from main. Merging this delivery brings HF-108 to main with it.

### Base (T001)

- `git merge-base --is-ancestor` succeeds against HEAD for `6264fec`, main `096e087`, the merges `7edd6c8` and `01288f3`, the fixes `3aa7900`, `c0db8d4` and `7ddce78`, and `238033ed6`.
- At the start (`81ba59c`), `git diff --stat 7ddce78 HEAD` listed only files of `specs/072-hf-110`.
- No commit subject since `6264fec` names HF-910, HF-201, HF-902, HF-903, HF-904, HF-907 or HF-911, so no recheck table applies.
- The digest lists of the fixture folder and of the C5 folder pass. No fixture was written.
- An untouched clone of `81ba59c` passed before any change:

| Run | Temporary files | Passed | Failed |
| --- | --- | --- | --- |
| Default features | Memory (tmpfs) | 1416 | 0 |
| Default features | Disk (ext4) | 1416 | 0 |
| All features | Memory (tmpfs) | 1435 | 0 |

### SQLite assumptions (T002)

Every row S1 to S11 and both file system calls keep the result recorded [below](#t002-assumptions-on-sqlite-3541). Nothing was measured again: no row's wording changed since `e71ccd8`, and the lock file still has rusqlite 0.41.1, libsqlite3-sys 0.39.1 and rustix 1.1.6. S4 found no persisted failed commit in the normal locking mode, so T062, T063 and T064 add no type, host text or test.

### What was added or corrected in this run

No product source file changed. The reading of the code against the tasks found it as they describe it.

- Tests: `two_policies_give_one_receipt_and_two_reasons`, `changed_policy_reason_fails_audit`, `policy_bound_call_gets_the_unpinned_refusal`, `layout_refusals_are_one_line_in_every_command`, `trust_choice_comes_before_the_layout_refusal`, `documentation_states_open_limits`, and starts on both old layouts with every trust choice in the three `transition_required_tests`.
- `write::tests::commit_error_without_persist_leaves_prior_state`. The quickstart names it and no test had that name. Two other cases covered the behavior in part.
- `scripts/hf108-compat-capture.py` refuses a program that records version 2. `scripts/check-hf110-prior-program.py` gives `6264fec` its trust choice and keeps one of its policy refusals across the transition.
- The HF-108 records, the reference pages, the security model and the brief.

### Layout refusals (T084)

| Command | Where it reports the refusal | What it prints |
| --- | --- | --- |
| `check` | `check.rs:230`, `check.rs:339` | `open_message`, the library message alone |
| `revoke` | `revoke.rs:170` | The same |
| `init` | `init.rs:416` | The same |
| `handfest-exec`, `handfest-http`, `handfest-mcp` | `main.rs:248`, `main.rs:243`, `main.rs:285` | The same, in `ledger_open` |
| `transition-ledger`, `repair-checkpoint` | `transition.rs`, `repair.rs` | The library message alone |
| `audit` | `witness.rs`, after the opening | `audit integrity check failed:` and the library message |
| `audit --verify-witness` | `witness.rs`, after the opening | `audit witness checkpoint verification failed:` and the library message, in JSON |
| `verify --ledger` | `main.rs:429` | `failed to load ledger revocations:` and the library message |

The read-only opening of `audit` and `verify` checks no layout, so its own message, which prints the path as given, never carries one of these refusals. No command was changed.

### Gates

All ran on a clean clone at `65d1e29`, the review packet check on the working tree.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, also with `--all-features` | Clean |
| Core without default features: check, `thumbv7em-none-eabihf` check, clippy, tests | Clean, 282 passed |
| `cargo test --workspace --locked`, memory (tmpfs) | Exit 0. 1423 passed, 0 failed, 0 ignored |
| The same with `--all-features`, memory | Exit 0. 1442 passed, 0 failed, 0 ignored |
| `cargo test --workspace --locked`, disk (ext4) | Exit 0. 1423 passed, 0 failed, 0 ignored |
| The same with `--all-features`, disk | Exit 0. 1442 passed, 0 failed, 0 ignored |
| The named suites, filters and races of the quickstart's setup block | Exit 0. 250 passed. Every counted filter matched at least one test |
| `plugins/tests/test-hooks.sh`, which runs the hook trust script | Exit 0. All 40 passed |
| `scripts/test-packaging.sh` with umask 022 | Exit 0. All 14 checks passed |
| `scripts/check-hf110-prior-program.py`, four earlier programs | Exit 0 |
| `scripts/check-review-packet.py` | Exit 1, as expected. See [below](#review-packet-of-hf-106) |

The passed counts of the four workspace suites are numbers of tests. Two tests start their own test binary again and print one more result each, which these counts leave out, so the sum of the printed `test result` lines is 2 higher: 1425 and 1444. The gate keeps temporary test files in memory, so its passing runs say nothing about slow disks, which HF-910 owns.

### Failure seen on the way

A disk run of the whole suite at `427be33`, on a host with a load average above 70 on 8 processors, failed one test and stopped there:

```text
thread 'mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons' panicked at crates/handfest-mcp/tests/denial_receipt_tests.rs:595:5:
assertion `left == right` failed
  left: 4
 right: 5
```

It is the failure that the untouched `d02429f` gave once on disk, [recorded below](#resumed-run-on-main-d02429f). The client got four of five responses. It is reported here apart from ledger outcomes. **Owner: HF-103.** The operator's working brief for that story, which is not in this repository, takes this test and its scripted client into scope: there a final reply held back past the 500 ms shutdown window lost the same fifth response. Neither failure here was instrumented, so that cause is likely and not shown. The record below, which names no owner, was written before that brief was read. A later run of the whole suite on disk at the same revision, and both disk runs at `65d1e29`, passed. The test was not changed.

### Races

| Case | Memory | Disk (ext4) |
| --- | --- | --- |
| `four_writer_races` | 48 trials, 96 permits, 96 denials, no storage refusal | The same |
| `transition_writer_races` | 24 trials, 24 transitions, 24 old writes before them | The same |

In an earlier run at `427be33` current writers also won: 12 current and 13 old writes in memory, 4 and 19 on disk.

### Earlier programs

`6264fec`, `a5c4eb9` and `77b81c18d` were refused on a transitioned and on a new ledger with every file digest unchanged, and so was a proxy of each that had started before the transition. The policy refusal that `6264fec` recorded kept its version 1 row over the transition and the audit passed. Six races each against the transition: 2 of 24 old writers of `6264fec` were accepted and none of the other two, and every accepted one was in the audited totals. `04f08b8` was refused with every row and schema object unchanged. It left the journal header at `0202`, and a plain `check` of the next program restored `0101`.

### Policy refusal (SC-026)

| Clause | Where it is asserted |
| --- | --- |
| One version 2 record with code 29 and no charge, its reason equal to the returned one | `assert_recorded` of the shared cases, which the engine, `check`, exec, HTTP and MCP suites run; `policy_refusal_round_trips_as_a_v2_record` for the ledger, witnessed and not |
| Counters unchanged, audit passes | The shared cases audit after each decision, and that audit requires each counter to equal the permits; `assert_one_uncharged_receipt` for the ledger |
| Evidence digest of the unpinned permit | `assert_policy_denial_of` in core; `policy_refusal_round_trips_as_a_v2_record` |
| No checkpoint | `hf108_witnessed_refusal`, `hf108_check_witnessed_refusal` |
| Two policies and two tenants: one receipt, two reasons | `two_policies_give_one_receipt_and_two_reasons` |
| A changed reason fails audit; with every local hash recomputed only a retained checkpoint refuses it | `changed_policy_reason_fails_audit` |
| An admitted request gives the unpinned receipt and counters | `hf108_policy_never_widens_unpinned_operation`, `hf108_both_modes_reproduce_the_parent_capture` |
| The unpinned refusals on both old layouts, beside an unpublished and a lost record, every file unchanged | `policy_bound_call_gets_the_unpinned_refusal`, for an admitting and a refusing policy |

### HF-108 capture (SC-027)

- With this tree's program the script exits 1, prints no step and says `this program records v2 receipts; the capture holds the parent's v1 hashes and must not be replaced`.
- With a program built from `6264fec` it exits 0, and its twelve steps are, byte for byte, the twelve lines in `trust_compat_tests.rs`.
- Controls: one changed hash and one changed reason each fail `hf108_both_modes_reproduce_the_parent_capture`. With the refusal removed the script exits 0 and prints twelve steps.
- The script's own text, the test's text and the HF-108 quickstart, the one page that shows how to run it for HF-108, carry the refusal. HF-108's plan and tasks only name the file.
- The difference of `specs/070-hf-108` from `6264fec` was read line by line. It holds the statements that the plan's table lists and no other requirement, ruling, finding or task mark.

### Mutations with HF-108

Each was applied to a disposable copy, its test was run and had to fail, and the copy was restored. These 43 are new, and all failed a named test:

```text
KILLED | raw path in witnessed audit | ran 1 | layout_refusals_are_one_line_in_every_command
KILLED | open_message keeps the raw path | ran 1 | layout_refusals_are_one_line_in_every_command
KILLED | raw path in init | ran 1 | init_refuses_a_v1_ledger_and_writes_no_profile
KILLED | proxies: open_message raw (exec) | ran 1 | v1_ledger_stops_the_command_before_its_credential
KILLED | raw path in plain audit | ran 1 | layout_refusals_are_one_line_in_every_command
KILLED | proxies: open_message raw (mcp) | ran 1 | v1_ledger_stops_the_proxy_before_its_upstream
KILLED | raw path in verify | ran 1 | layout_refusals_are_one_line_in_every_command
KILLED | proxies: open_message raw (http) | ran 1 | v1_ledger_stops_the_proxy_before_it_listens
KILLED | policy refusal with another code | ran 1 | policy_refusal_round_trips_as_a_v2_record
KILLED | policy text in a request field | ran 1 | two_policies_give_one_receipt_and_two_reasons
KILLED | policy rules before the gate | ran 36 | hf108_existing_denial_unchanged
KILLED | reason left out of the entry hash | ran 1 | changed_policy_reason_fails_audit
KILLED | policy refusal with a charge | ran 18 | hf108_disabled_witness_refusal, changed_policy_reason_fails_audit, hf108_refusal_uncharged_atomic, hf108_witnessed_refusal, policy_refusal_round_trips_as_a_v2_record, two_policies_give_one_receipt_and_two_reasons, hf108_concurrent_mixed_chains_charge_one_permit
KILLED | staged check skipped with a binding | ran 1 | policy_bound_call_gets_the_unpinned_refusal
KILLED | retained check skipped with a binding | ran 1 | policy_bound_call_gets_the_unpinned_refusal
KILLED | one recorded reason changed | ran 4 | hf108_both_modes_reproduce_the_parent_capture, hf108_each_requirement_refuses_both_permits_uncharged
KILLED | descriptor error removed | ran 1 | documentation_states_open_limits
KILLED | path sentence removed | ran 1 | documentation_states_open_limits
KILLED | descriptor limit removed | ran 1 | documentation_states_open_limits
KILLED | one captured hash changed | ran 4 | hf108_both_modes_reproduce_the_parent_capture
KILLED | layout check skipped with a binding | ran 1 | policy_bound_call_gets_the_unpinned_refusal
KILLED | receipts tombstone omitted | ran 28 | carried_committed_and_stored_amounts_after_the_transition, nothing_is_inferred_for_a_v1_record, old_statements_fail_on_a_transitioned_ledger, revocations_go_on_after_the_transition, a_log_without_a_directory_part_is_checked_where_it_is, a_taken_copying_name_refuses_the_transition, transition_accepts_trailing_denials, transition_batch_every_accepts_within_threshold
KILLED | old revocation table kept | ran 28 | nothing_is_inferred_for_a_v1_record, carried_committed_and_stored_amounts_after_the_transition, old_statements_fail_on_a_transitioned_ledger, a_taken_copying_name_refuses_the_transition, a_missing_v1_sum_row_is_not_a_zero, a_refused_writer_and_repair_keep_the_bytes_of_a_v1_ledger, a_log_without_a_directory_part_is_checked_where_it_is, transition_batch_every_accepts_within_threshold
KILLED | audit marks the staged file | ran 20 | a_staged_record_that_breaks_the_checkpoint_rules_is_unreadable, audit_reports_every_unpublished_state, a_staged_path_that_holds_no_one_line_file_is_unreadable, opening_audit_and_next_write_do_not_recover
KILLED | audit publishes the record | ran 20 | a_staged_record_that_breaks_the_checkpoint_rules_is_unreadable, opening_audit_and_next_write_do_not_recover, a_staged_path_that_holds_no_one_line_file_is_unreadable, audit_reports_every_unpublished_state
KILLED | pre-check publishes the staged record | ran 20 | batch_every_interrupted_write_refuses_all_writes_then_resumes, opening_audit_and_next_write_do_not_recover, repair_offers_no_choice_for_a_restored_batched_revocation, repair_refuses_older_ledger_after_unpublished_permit, repair_refuses_older_ledger_after_unpublished_revocation, witnessed_writes_refused_until_repair
KILLED | reason from another snapshot | ran 22 | authorize_v2_with_reason_agrees_with_v1_for_every_reachable_class_and_permits
KILLED | reason from another snapshot (ledger) | ran 10 | four_writer_races, story_amounts_reconcile_in_another_process, mixed_history_reconciles_and_denials_charge_nothing
KILLED | repair truncates the log | ran 20 | repair_publishes_below_later_unwitnessed_records, repair_publishes_revocation_recorded_again, repair_twice_changes_nothing, witnessed_writes_refused_until_repair
KILLED | a write appends the line from the copy | ran 20 | damaged_copy_refuses, a_copy_under_its_own_hash_that_is_no_record_is_malformed, batched_permit_record_that_first_covers_a_revocation_is_kept, lost_published_revocation_refuses_writes_and_witnessed_audit, a_log_directory_without_access_refuses, current_ledger_with_a_removed_line_refuses, missing_or_empty_log_refuses, appending_the_copy_restores_the_record
KILLED | warning below the step in README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in plugins/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in plugins/codex/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in docs/guides/quickstart.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in docs/guides/folder.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in plugins/dsh/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step on the package page | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in packaging/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | v1 evidence filled in | ran 27 | nothing_is_inferred_for_a_v1_record
KILLED | copying file of a failed transition left | ran 4 | transition::tests::refused_transition_leaves_no_copy
KILLED | ledger opened before the choice | ran 1 | trust_choice_comes_before_the_layout_refusal
KILLED | absent write reported as persisted | ran 2 | write::tests::commit_error_without_persist_leaves_prior_state
KILLED | staged file kept after a commit that persisted nothing | ran 2 | write::tests::commit_error_without_persist_leaves_prior_state
```

The 140 mutations of the earlier delivery, [listed below](#mutations), were applied again at `427be33`, whose production code is that of `65d1e29` and of the evidence revision. 139 failed their test. "Covered position counts as own" survived `checkpoint_repair_tests` again, for the reason given there, and its unit case fails under it. Removing the capture script's refusal is under [HF-108 capture](#hf-108-capture-sc-027).

### Acceptance criteria and changed paths

The [mapping to the acceptance criteria](#acceptance-criteria-of-the-brief) and to [SC-001 to SC-025](#criteria) holds, and every test that it names passed at `65d1e29` and in the later runs. SC-026 to SC-028 are above, SC-028 with the layout refusals: `layout_refusals_are_one_line_in_every_command`, `trust_choice_comes_before_the_layout_refusal`, the three `transition_required_tests` and `documentation_states_open_limits`.

Every path that this run changed is in `repos.yaml`. Against `6264fec` one path is not: `crates/handfest-ledger/src/sqlite_eval.rs`, which HF-108 had added and the merge `01288f3` removed when it joined the two evaluation transactions in `write.rs`. That removal was in the starting commit.

### Restated expectations against `6264fec`

A comparison of every `#[test]` name with `6264fec` finds five that are gone. Each was renamed or restated and none was dropped. No test or timeout was relaxed, ignored, serialized or retried. One assertion was relaxed at `427be33` and is exact again: the three `transition_required_tests` accepted either layout refusal for either fixture, see [After the review](#after-the-review-at-900ed10). The [earlier list](#restated-expectations) holds for the rest.

- `trust_compat_tests`: the programs record version 2, so each captured hash is compared with the version 1 receipt rebuilt from the recorded decision. The captured lines did not change. Both modes must also record identical version 2 receipts.
- `trust_gate_tests`, `trust_engine_tests`, the shared trust cases and `trust_ledger_tests`: receipts are version 2, a policy refusal has code 29, and the reason is read from the ledger's record.
- `all_write_transactions_reject_rogue_trigger_and_dropped_index_before_dml` and `record_denial_with_revocations_rejects_dropped_index_before_inserting_row` now say `dropped_view`: version 2 has no such index, and the view is what keeps earlier programs out.
- `commit_tx_or_rollback_guard_drops_guard_while_exclusive_lock_is_still_held` and `integrity_check_catches_index_btree_desync_while_receipts_table_stays_intact` were renamed as the earlier list says.
- `compute_quota_updates_covers_all_guard_and_dedup_paths` is now `compute_quota_updates_adds_frame_charges_and_guards_every_bound`. The earlier list left it out. The function takes the receipt's charges and no longer the facts and the chain, so a missing, ill-typed or negative fact, a repeated mandate and a list of another length cannot be given to it. The evaluator rules on facts before there is a charge (`receipt_v2_refusal_tests`, `receipt_v2_gate_tests`). The overflow and negative-prior cases stay and now require the exact message.

### Published pages (T082, T083, T092)

- The document check with this revision prints `matrix: brief and README pass, 19 controls` and exits 0. The section check exits 0. On a copy without the HF-911 note under Open limits it exits 1 with `docs/product-brief.md: ## Open limits: no HF-911 note`.
- `crates`, the manifests, the lock file and `scripts` are equal at the evidence revision and HEAD. The same comparison against `6264fec` exits 1.
- All 44 distinct line links of the brief were printed and read. The 132 line links of the P-256 record each show the item they name. The 73 of the HF-901 record each show the line that its tested tree has at the cited number, after one was repointed (`main.rs#L85` to `#L89`).
- Every decision command on a page that this change edits has a policy or `--unpinned`.
- The six helper cases, each with its own line. They ran on the tree of `65d1e29` and passed again at the evidence revision:

```text
test signer_resolution_fails_closed_on_bad_credentials_and_unsupported_hosts ... ok
test daemon_fails_closed_when_the_biometric_bridge_refuses_or_skips_verification ... ok
test daemon_signs_with_the_biometric_bridge_only_after_operator_approval ... ok
test cli_touch_id_bridge_fails_closed_off_macos_before_running_any_helper ... ok
test cli_refuses_touch_only_assertions_replays_and_helper_failures ... ok
test cli_webauthn_p256_end_to_end_sign_delegate_check_revoke_and_audit ... ok
```

- **Unverified:** the inventory half of the document check, since this checkout does not hold the seven recorded index editions.

### Review packet of HF-106

Both scripts ran unchanged. `check-review-packet.py` gives `passed=9 failed=1 not_verified=5`. The failed block is `reviewed-files`, for exactly the five files that HF-108 and HF-110 changed: `lib.rs`, `gate.rs` and `gate/evaluation.rs` of the core, `Cargo.toml` and `Cargo.lock`. `test-review-packet.py` gives 48 failures in 37 tests. The analysis counted the same 48 at `6264fec` and 5 at `096e087` on a host without Cargo, so the failure comes with HF-108. The packet is not reissued here.

### Coverage with HF-108

Lines come from `cargo llvm-cov --workspace --all-features --locked` on 1.98.0 and branches from `cargo llvm-cov --branch` on `nightly-2026-12-13` for the core, ledger, CLI, PEP, exec, HTTP and MCP crates, all features. Both ran at `65d1e29`, whose production files are those of the evidence revision, and exited 0. The table lists every production file that differs from `6264fec`. A script compared the reasons with both reports: every uncovered line and every line with an uncovered branch has exactly one entry. "Older" means that `git blame` gives the line to `6264fec`.

| File | Lines | Branches |
| --- | --- | --- |
| `handfest-cli/src/check.rs` | 98.74% (157 of 159) | 100.00% (2 of 2) |
| `handfest-cli/src/init.rs` | 82.86% (377 of 455) | 75.00% (48 of 64) |
| `handfest-cli/src/main.rs` | 92.05% (243 of 264) | 76.92% (20 of 26) |
| `handfest-cli/src/repair.rs` | 100.00% (91 of 91) | 100.00% (4 of 4) |
| `handfest-cli/src/revoke.rs` | 92.63% (402 of 434) | 75.81% (47 of 62) |
| `handfest-cli/src/transition.rs` | 100.00% (115 of 115) | 100.00% (4 of 4) |
| `handfest-cli/src/witness.rs` | 99.27% (271 of 273) | 100.00% (22 of 22) |
| `handfest-core/src/gate.rs` | 100.00% (331 of 331) | 100.00% (4 of 4) |
| `handfest-core/src/gate/evaluation.rs` | 98.47% (322 of 327) | 100.00% (72 of 72) |
| `handfest-core/src/receipt/mod.rs` | 100.00% (354 of 354) | 100.00% (12 of 12) |
| `handfest-core/src/trust.rs` | 100.00% (215 of 215) | 100.00% (42 of 42) |
| `handfest-exec/src/executor.rs` | 78.87% (153 of 194) | 50.00% (4 of 8) |
| `handfest-exec/src/main.rs` | 94.55% (260 of 275) | 100.00% (4 of 4) |
| `handfest-http/src/main.rs` | 96.62% (314 of 325) | 75.00% (6 of 8) |
| `handfest-http/src/proxy.rs` | 81.55% (327 of 401) | 95.45% (42 of 44) |
| `handfest-ledger/src/anchored.rs` | 98.39% (366 of 372) | 95.24% (40 of 42) |
| `handfest-ledger/src/anchored_trust.rs` | 100.00% (21 of 21) | 100.00% (2 of 2) |
| `handfest-ledger/src/audit.rs` | 100.00% (145 of 145) | 100.00% (6 of 6) |
| `handfest-ledger/src/checkpoint_store.rs` | 88.63% (304 of 343) | 95.16% (59 of 62) |
| `handfest-ledger/src/history.rs` | 99.10% (331 of 334) | 94.44% (17 of 18) |
| `handfest-ledger/src/lib.rs` | 100.00% (178 of 178) | no branches |
| `handfest-ledger/src/log_files.rs` | 97.50% (273 of 280) | 88.46% (23 of 26) |
| `handfest-ledger/src/quotas.rs` | 99.45% (180 of 181) | 100.00% (8 of 8) |
| `handfest-ledger/src/reconcile.rs` | 99.79% (466 of 467) | 98.28% (57 of 58) |
| `handfest-ledger/src/repair.rs` | 99.64% (278 of 279) | 100.00% (52 of 52) |
| `handfest-ledger/src/retained.rs` | 97.65% (83 of 85) | 95.00% (19 of 20) |
| `handfest-ledger/src/revocations.rs` | 100.00% (293 of 293) | 100.00% (18 of 18) |
| `handfest-ledger/src/schema.rs` | 95.54% (407 of 426) | 96.67% (58 of 60) |
| `handfest-ledger/src/sqlite.rs` | 98.36% (419 of 426) | 100.00% (14 of 14) |
| `handfest-ledger/src/sqlite_trust.rs` | 97.30% (36 of 37) | no branches |
| `handfest-ledger/src/staged.rs` | 99.44% (176 of 177) | 97.06% (33 of 34) |
| `handfest-ledger/src/transition.rs` | 100.00% (191 of 191) | 100.00% (20 of 20) |
| `handfest-ledger/src/witness.rs` | 92.91% (262 of 282) | 85.19% (46 of 54) |
| `handfest-ledger/src/witness_audit.rs` | 98.37% (301 of 306) | 94.23% (49 of 52) |
| `handfest-ledger/src/write.rs` | 99.64% (278 of 279) | 100.00% (6 of 6) |
| `handfest-mcp/src/main.rs` | 94.51% (224 of 237) | 100.00% (6 of 6) |
| `handfest-mcp/src/proxy.rs` | 91.35% (412 of 451) | 98.21% (55 of 56) |
| `handfest-pep/src/engine.rs` | 95.16% (177 of 186) | 100.00% (4 of 4) |

| File | Lines | Branches at | Reason |
| --- | --- | --- | --- |
| `handfest-cli/src/check.rs` | 101, 140 | none | `clap` requires `--policy-map` and `--tool-name` together, so the refusal of one alone and its return cannot run. |
| `handfest-cli/src/init.rs` | 154-158, 165-169, 177-180 | 153, 164, 176 | Older. No case gives a key path that is the profile, or one key for both roles. |
| `handfest-cli/src/init.rs` | 284-286, 291-294, 303, 666 | 281, 302, 665 | Older. No case gives a relative path, one with `.` or `..`, two spellings of one path or a signer name that starts with `-`. |
| `handfest-cli/src/init.rs` | 328, 330, 332, 334, 373, 375, 377, 418, 420, 422, 424, 426, 428, 430, 432, 434, 439, 441, 443, 445, 447, 449, 452-455, 491-494, 543-548, 553, 555, 557, 568-569, 614-615, 618-619, 637-642, 646-649 | 323, 437, 483, 543, 567, 613, 617, 637 | Older. Failures of the operating system while a path is examined or a file written, and an occupied temporary name. |
| `handfest-cli/src/main.rs` | 305-306 | none | Older. No case signs with `--gpg-key`. |
| `handfest-cli/src/main.rs` | 460-463 | 458 | Older. No case gives a timestamp in Unix seconds outside the range. |
| `handfest-cli/src/main.rs` | 476 | 475 | Older. No case writes a key to a path without a directory. |
| `handfest-cli/src/main.rs` | 490-491, 495-496, 514-519, 523-526 | 489, 494, 514 | Older. Failures of the operating system while a key file is written. |
| `handfest-cli/src/revoke.rs` | 94-96 | 93 | Older. No case gives an empty validity window. |
| `handfest-cli/src/revoke.rs` | 190-191, 193, 195, 197 | none | Older. No case gives `--mandate` a file with broken JSON or a wrong signature. |
| `handfest-cli/src/revoke.rs` | 204-205, 207 | 202, 204 | Older. No case revokes a mandate as its receiver or as neither party. |
| `handfest-cli/src/revoke.rs` | 492-495, 508 | none | Older. `clap` requires exactly one target and one signer. |
| `handfest-cli/src/revoke.rs` | 543, 562-564, 566 | 542, 559, 563 | Older. No case gives `--out` through a relative link or a path that ends without a directory. |
| `handfest-cli/src/revoke.rs` | 557-558 | none | Older. The link was examined just before it is read. |
| `handfest-cli/src/revoke.rs` | 591 | 590 | Older. The path without its last part resolved is in the list already. |
| `handfest-cli/src/revoke.rs` | 593 | 551, 589 | Older. No case gives a path whose directory cannot be resolved. |
| `handfest-cli/src/revoke.rs` | 636 | 635 | The log path is made from the canonical ledger path, which always has a directory. |
| `handfest-cli/src/revoke.rs` | 738, 746-749 | 729, 745 | Older. No case gives `--out` an unwritable path or one that is no regular file. |
| `handfest-cli/src/revoke.rs` | 756 | 754 | Older. An open file always has an identity on Unix. |
| `handfest-cli/src/witness.rs` | 209, 257 | none | The setup of the witness fails only if the ledger file vanishes after it was opened. Without `witness-ots` both commands refuse earlier. |
| `handfest-core/src/gate/evaluation.rs` | 94-98 | none | Older. A verified mandate always has an identifier. |
| `handfest-exec/src/executor.rs` | 66-67, 156, 160, 166-172, 174, 200-209 | none | Older. Error text, error sources and `Debug` output that no case formats. |
| `handfest-exec/src/executor.rs` | 117, 121-123, 125 | 115, 121 | Older. No case runs a program that a signal ends. |
| `handfest-exec/src/executor.rs` | 178-182, 184 | none | Older. No case has the ledger or a credential fail during a call. |
| `handfest-exec/src/executor.rs` | 229-231, 241-243 | none | Older. Accessors that no case calls. |
| `handfest-exec/src/executor.rs` | 339, 341 | none | Older. No case passes a variable that is missing or not Unicode. |
| `handfest-exec/src/executor.rs` | none | 88 | Older. No case gives an absolute program path with `..`. |
| `handfest-exec/src/main.rs` | 218-219, 224-225, 228-229, 234-235, 237-238, 241-245 | none | Older. Start-up refusals for a bad chain, revocation, actor key, policy map or time that no case triggers in this program. |
| `handfest-http/src/main.rs` | 163, 179-181, 260 | none | Older. Runs only in a server that the tests stop from outside, which writes no profile. |
| `handfest-http/src/main.rs` | 263-264, 266-267, 269-270 | none | Older. The policy map and the chain were checked before the proxy is built. |
| `handfest-http/src/main.rs` | none | 507, 525 | Older. The failing side of test assertions. |
| `handfest-http/src/proxy.rs` | 40-47, 49-50, 52, 56-63, 65, 113-121 | none | Older. Error text, error sources and `Debug` output that no case formats. |
| `handfest-http/src/proxy.rs` | 75-77, 93-95, 363-366 | none | Older. No case has the policy or the socket fail in this way. |
| `handfest-http/src/proxy.rs` | 167-178, 181-189, 199-201, 205-207 | none | Older. Settings and accessors that no case uses. |
| `handfest-http/src/proxy.rs` | 305, 307-310, 312, 314 | 303 | Older. The endless accept loop, which no in-process case runs. |
| `handfest-http/src/proxy.rs` | 512 | 511 | Older. No case sends two `Content-Type` headers. |
| `handfest-ledger/src/anchored.rs` | 185 | 183 | Older. An empty log returns before this line. |
| `handfest-ledger/src/anchored.rs` | 521 | none | A handle without a witness policy writes past the anchor. |
| `handfest-ledger/src/anchored.rs` | 527-530 | none | The check before the write refuses a log that is ahead of the ledger first. |
| `handfest-ledger/src/anchored.rs` | none | 425 | Writes reach only version 2 ledgers. |
| `handfest-ledger/src/checkpoint_store.rs` | 112-121 | 110 | Older. For platforms without `O_NOFOLLOW`. |
| `handfest-ledger/src/checkpoint_store.rs` | 133-136 | 132 | Older. No case puts something that cannot even be opened, such as a socket, at the path of the log. |
| `handfest-ledger/src/checkpoint_store.rs` | 147-151 | none | Older. A failure of the operating system on an open file. |
| `handfest-ledger/src/checkpoint_store.rs` | 180-184, 296-300 | none | Failures of the operating system on an open file. The sync failure is injected one line earlier. |
| `handfest-ledger/src/checkpoint_store.rs` | 260-265 | none | Older. No case has a complete line of the log that is not JSON. |
| `handfest-ledger/src/checkpoint_store.rs` | 279 | 278 | The log was read just before, so its examination does not fail. |
| `handfest-ledger/src/checkpoint_store.rs` | 319, 321-322 | none | Only version 2 ledgers are written, and they have a hash at their last position. |
| `handfest-ledger/src/history.rs` | 153, 169 | none | An insert into a table of the same transaction fails only with SQLite itself. |
| `handfest-ledger/src/history.rs` | 330 | 327 | Hash, order and link are refused earlier, each with its own text. |
| `handfest-ledger/src/log_files.rs` | 85 | none | For platforms other than Unix. |
| `handfest-ledger/src/log_files.rs` | 181-182 | 180 | Needs a log that another account owns. |
| `handfest-ledger/src/log_files.rs` | 359-361, 375 | none | Runs only in a child that aborts and so writes no profile. |
| `handfest-ledger/src/log_files.rs` | none | 461, 462 | The failing side of a test assertion. |
| `handfest-ledger/src/quotas.rs` | 234 | none | The failing side of a test. |
| `handfest-ledger/src/reconcile.rs` | 618 | 568 | The failing side of a test, and a test helper whose cases all stop one line earlier. |
| `handfest-ledger/src/repair.rs` | 456 | none | The caller has already refused a record with a ledger hash on a version 1 ledger. |
| `handfest-ledger/src/retained.rs` | 56 | 55 | The list of lost records is never empty. |
| `handfest-ledger/src/retained.rs` | 144 | none | A copy would have to vanish between listing and examination. |
| `handfest-ledger/src/schema.rs` | 117-119, 121-123, 125-137 | none | Evaluated by the compiler. |
| `handfest-ledger/src/schema.rs` | none | 733, 736 | The failing side of test assertions. |
| `handfest-ledger/src/sqlite.rs` | 116-120 | none | The ledger would have to vanish right after it was opened. |
| `handfest-ledger/src/sqlite.rs` | 318, 334 | none | A write without a witness never calls this hook. |
| `handfest-ledger/src/sqlite_trust.rs` | 23 | none | A write without a witness never calls this hook. |
| `handfest-ledger/src/staged.rs` | 238 | 237 | The staged file in the same directory was examined just before. |
| `handfest-ledger/src/witness.rs` | 204, 206-208, 211-212, 226-227, 237-238, 270-275 | none | Older. Error text and `Debug` output that no case formats. |
| `handfest-ledger/src/witness.rs` | 217-218 | 216 | Older. The text of a build without `witness-ots`. Coverage was measured with it. |
| `handfest-ledger/src/witness.rs` | 464-465 | none | Older. No case has a proof with an ill-formed kind. |
| `handfest-ledger/src/witness.rs` | none | 405, 412, 413 | Older. No case uses an overlong kind or one that starts with or contains each kind of character. |
| `handfest-ledger/src/witness_audit.rs` | 326, 375-377 | 319, 374 | A log that was read as records has at least one. |
| `handfest-ledger/src/witness_audit.rs` | 415 | none | No case counts the records of an existing log through a handle whose policy is `Disabled`. Such a handle requires no coverage. |
| `handfest-ledger/src/witness_audit.rs` | none | 161 | A record that breaks the checkpoint rules is refused when it is read. |
| `handfest-ledger/src/write.rs` | 225 | none | A write without a witness never calls this hook. |
| `handfest-mcp/src/main.rs` | 168 | none | Older. Waiting for the upstream does not fail. |
| `handfest-mcp/src/main.rs` | 224-225, 227-228 | none | Older. A child that was started with pipes has them. |
| `handfest-mcp/src/main.rs` | 296-297, 304, 308-311, 313 | none | Older. No case has the policy map or an envelope fail at this point. |
| `handfest-mcp/src/proxy.rs` | 53-61 | none | Older. `Debug` output that no case formats. |
| `handfest-mcp/src/proxy.rs` | 283-286, 288-291, 293, 360-363, 365-368, 370, 411, 414, 437-440, 442-445, 447 | none | Older. No case has the ledger of a running proxy fail at this point. |
| `handfest-mcp/src/proxy.rs` | 462 | 461 | Older. No case asks whether an unmapped tool is permitted. |
| `handfest-pep/src/engine.rs` | 58-63 | none | Older. `Debug` output that no case formats. |
| `handfest-pep/src/engine.rs` | 177-179 | none | Older. An accessor that no case calls. |

### Still not covered

What the [earlier list](#not-covered) names stays unverified: a change of a file's owner between accounts, a real failure to set a file's mode, access lists on macOS, NFSv4 and other network or stacked file systems, mandatory access control labels, behavior across power loss, a real OpenTimestamps confirmation and Windows.

### After the review at `900ed10`

The review found one medium, one low and four notes. No product file changed for them.

| Finding | Answer |
| --- | --- |
| Medium: the exec, HTTP and MCP `transition_required_tests` accepted `TransitionRequired` or `PreRevocation` for either fixture | Correct, and the sentence here that no assertion was relaxed was false. `v1_calls.sqlite` must give `TransitionRequired` and its command, `calls.sqlite` must give `PreRevocation` |
| Low: no test needed the kept checkpoint of a policy-bound permit in memory | `in_memory_checkpoint_of_an_admitted_permit_is_kept` |
| Note: pages called a branch commit a revision of main | The pages name the revision alone. The brief says that a merge commit makes it a main revision. A squash or rebase would move it |
| Note: the disk failure had no owner | HF-103, [above](#failure-seen-on-the-way) |
| Note: no policy-admitted permit under a log name that is too long | A case in `one_byte_longer_refuses_before_commit` |
| Note: a path with U+2028 or U+202E is printed as it is inside its quotes | Not changed. It is older than this run and the message stays one line |

Mutations, each on a disposable copy whose unchanged exec and ledger suites passed first:

| Mutation | Result |
| --- | --- |
| A v1 ledger is refused as `PreRevocation` | All three `transition_required_tests` fail. With their text from `900ed10` all three pass |
| A pre-revocation ledger is refused as `TransitionRequired` | All three fail |
| `self.keep(kept)` in `anchored_trust.rs` becomes `let _ = kept` | `in_memory_checkpoint_of_an_admitted_permit_is_kept` fails, the other 18 of the suite pass |
| A policy-bound permit commits when its record cannot be staged | `one_byte_longer_refuses_before_commit` fails, the other 7 of the suite pass |

Gates on a clean clone at the evidence revision:

| Check | Result |
| --- | --- |
| Format, clippy with default and all features | Clean |
| Core without default features: check, `thumbv7em-none-eabihf` check, clippy, tests | Clean, 282 passed |
| `cargo test --workspace --locked`, memory (tmpfs) and disk (ext4) | Exit 0 twice. 1424 passed, 0 failed, 0 ignored in each |
| The same with `--all-features` | Exit 0 twice. 1443 passed, 0 failed, 0 ignored in each |
| `plugins/tests/test-hooks.sh`, `scripts/test-packaging.sh` with umask 022 | Exit 0. 40 and 14 passed |

The one more passed test than at `900ed10` is the new one; every other test name is the same. The races ran as part of the four suites, and their counts were not taken again. The HF-108 capture block gave the same refusal and the same twelve parent steps. The document and section checks of the brief exit 0 with this revision, no file behind a line link of the brief, the P-256 record or the HF-901 record changed since `900ed10`, and the six helper cases each have a named pass. The earlier programs were not run again, since no program or script changed. Coverage was not measured again: no production line changed, and the test edits only add calls. The review packet check gave the same `passed=9 failed=1 not_verified=5`.

### After the failed verification at `b78e3d2`

`cargo test --workspace --locked` failed in the delivery checkout with 27 of the 28 tests of `p256_conformance`: `required fixture manifest.json: No such file or directory`. The fixture is committed and was there. The cause was the way the gates above were run, not the code. The clean clone used the `target` folder of the checkout and was then deleted. Cargo took its test programs as current for the checkout, and `p256_conformance` reads its fixtures through `CARGO_MANIFEST_DIR`, which is fixed at compile time. The test program held the path of the deleted clone.

The results above stand: the clone was still there and its fresh files had been built when they ran. `cargo clean` removed the shared folder, and every gate ran again in the checkout itself at `b78e3d2`, with its own new `target`. No tracked file under `crates`, the manifests, the lock file or `scripts` changed, so the evidence revision stays.

| Check | Result |
| --- | --- |
| Format, clippy with default and all features | Clean |
| Core without default features: check, `thumbv7em-none-eabihf` check, clippy, tests | Clean, 282 passed |
| `cargo test --workspace --locked`, memory (tmpfs) and disk (ext4) | Exit 0 twice. 1424 passed, 0 failed, 0 ignored in each, `p256_conformance` 28 of 28 |
| The same with `--all-features` | Exit 0 twice. 1443 passed, 0 failed, 0 ignored in each |
| `plugins/tests/test-hooks.sh`, `scripts/test-packaging.sh` with umask 022 | Exit 0. 40 and 14 passed |

The test names of all four suites equal those of the clone. The six helper cases each passed again by name. A clone or copy needs a `target` folder of its own.

## Delivery on `d02429f`

What follows was run in the resumed delivery. The evidence revision is `e71ccd8a218590170d9af405cf1b049ff318011f`: the last commit that changes anything under `crates`, the manifests, the lock file or `scripts`. `rustc 1.98.0`, Linux, rusqlite 0.41.1 with SQLite 3.54.1.

### Gates

All of these ran at the evidence revision with a clean tree.

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | Clean |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`, also with `--all-features` | Clean |
| `cargo test --workspace --locked`, files in memory (tmpfs) | Exit 0. 1298 passed, 0 failed, 0 ignored |
| The same with `--all-features`, files in memory | Exit 0. 1313 passed, 0 failed, 0 ignored |
| `cargo test --workspace --locked`, files on disk (ext4) | Exit 0. 1298 passed, 0 failed, 0 ignored |
| The same with `--all-features`, files on disk | Exit 0. 1313 passed, 0 failed, 0 ignored |
| `plugins/tests/test-hooks.sh` | Exit 0. All 34 passed |
| `scripts/test-packaging.sh` with umask 022 | Exit 0. All 14 checks passed |
| `scripts/check-hf110-prior-program.py` with the three revisions of the quickstart | Exit 0 |

Passed counts include the results that child processes print. The gate keeps temporary test files in memory, so its passing runs say nothing about slow disks, which HF-910 owns.

These filters each ran at least one test and passed: the lost-record suite (20) and its named test (1), the log-file suite (8), `log_files::tests::` (7), the ledger-tip case (1), the compiled ledger-error example (1), `commit_error` (4), `write::tests::` (26), `transition::tests::` (3), `repair::tests::` (12), `checkpoint_repair_tests` (20), the two documentation tests (1 each), `repair_cli_tests` without features (9) and with `witness-ots` (12), the CLI's `repair::tests::` with `witness-ots` (8) and `transition_required_tests` of exec, HTTP and MCP (1 each). Row S4 found no commit error that hides a persisted write outside the exclusive mode, so there is no case without a checkpoint to run.

**The packaging script and the umask.** An earlier run of this delivery recorded that the script exits 2 after its eighth PASS, on this tree and on `d02429f`. The cause is the umask 0077 of the delivery sandbox. `scripts/test-repo-builders.sh` makes a `DEBIAN` directory with it, and `dpkg-deb` stops with "control directory has bad permissions 700 (must be >=0755 and <=0775)". The script is unchanged and passes with umask 022. That it depends on the umask belongs to packaging (HF-111).

### Failures seen on the way

- An all-features run at `fd5cdcc` failed 12 in-crate cases of this story with `deferred raw-open fd cap (64) reached while ledger handles are active`. The limit is older than this story and process-wide: `preflight.rs` keeps up to 64 descriptors while any handle is open. The new cases open many ledgers at once in one test program. Each now runs in a process of its own; none is serialized or retried, and no assertion changed. A host that keeps many ledgers open in one process can meet the same limit, which stays as it was.
- A disk run of `audit_snapshot_stays_consistent_under_concurrent_writes` in `ledger_tests` failed once with `Storage("database is locked")` on ext4 and passed 8 of 8 times alone. Owner: HF-910.
- An all-features run in memory at `c89f2a2` failed `tmux_internal_popup_binary_rejects_nul_and_missing_display` once: `write stdin: Os { code: 32, kind: BrokenPipe }` at `tmux_and_auto_prompt_tests.rs:461`. The test writes to a program that has already refused and ended. It is one of the base's two approver failures. Its suite passed five of five times alone and in all later full runs. The approver is unchanged. Owner: HF-103.
- The branch coverage run at `7b7ebf8` failed `at_max_cancelled_in_flight_1024_tools_list_is_not_evicted` once with `UpstreamEof` at `session_transport_tests.rs:173`, where the test closes the client and the upstream together. The suite passed five of five times alone under the same build and in all later runs. This is client session shutdown timing and no ledger outcome. The session code and the test are unchanged. Owner: HF-103.
- A disk run at `d09db61` was cut off with 48 failures, at least 13 of them because the scratch folder made a socket path longer than `SUN_LEN`. The complete disk runs above use a short path.
- The base's own disk failure, `mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons`, is recorded under T001. Client session timing is reported apart from ledger outcomes; its cause is not established.
- Printed repair and transition commands had two spaces before the path. The new command-line cases found it and it was corrected.

### Races

| Case | Memory | Disk (ext4) |
| --- | --- | --- |
| `four_writer_races` | 48 trials, 96 permits, 96 denials, no storage refusal | The same |
| `transition_writer_races` | 24 trials, one transition in each | The same |

### Earlier programs

`scripts/check-hf110-prior-program.py` built `a5c4eb9`, `77b81c18d` and `04f08b8` from `git archive` copies with their own lock and toolchain files.

- `a5c4eb9` and `77b81c18d`, on a transitioned and on a new ledger: `check --require-existing-ledger`, `check`, `revoke`, `audit` and the start of `handfest-mcp` were refused, and every file digest stayed the same.
- A `handfest-mcp` of each that had started and permitted a call before the transition gave no result for the next call, forwarded nothing to its upstream and changed no file.
- Six trials for each raced four old `check` processes against the transition. The transition was done in all 12. In the run at the evidence revision none of the 48 racing old writers was accepted. Runs earlier in this delivery accepted between 1 and 13 of 48, and each accepted one was in the audited totals.
- `04f08b8`: `check` and `audit` were refused with every row and schema object unchanged. The journal header went from `0101` to `0202`. Each rollback-journal program was then refused on the same file with rows and schema unchanged; `check --require-existing-ledger` left `0202` and a plain `check` restored `0101`.
- After each of these a current writer recorded the next decision and the audit gave the exact call total.

### Integration commit `238033ed6` (T045)

Its parents are `4e64623` (main) and `795e2bf` (HF-109). `git show --remerge-diff` shows one conflicted file, `crates/handfest-core/src/revocation.rs`. The merge takes the observed evaluator of HF-109 and drops main's two unobserved hop helpers. In that evaluator it replaces `now < valid_from` with `now < eligibility_cutoff(rev)`, main's rule. Against the first parent the file changes 178 lines in and 56 out; against the second 56 in and 8 out. No other line of either parent is resolved by hand. The oracle pairs of `revocation_evidence_tests` pass on the delivered revision, and passing no observer to the mandate check in a disposable copy fails `pairs_of_one_revocation_decide_by_the_winning_envelope`. The delivery panel has to confirm this reading.

### Mutations

Each mutation was applied to a disposable copy, its test was run and had to fail, and the copy was restored. All of the first table were applied again at `c89f2a2`, whose production code is that of the evidence revision, with the same result. Every row of the quickstart's mutation table failed a named test. "Not a separate mutation" marks what one shared function decides for several entry points.

```text
KILLED | observation removed | ran 2 | pairs_of_one_revocation_decide_by_the_winning_envelope
KILLED | one charge dropped | ran 10 | large_sum_after_a_carried_fraction, mixed_history_reconciles_and_denials_charge_nothing, every_alteration_is_refused, story_amounts_reconcile_in_another_process, track_record_counts_equal_those_of_v1, four_writer_races, totals_child, totals_child
KILLED | tip-less checkpoint accepted | ran 12 | ledger_tip_is_required_after_the_boundary_and_refused_before_it
KILLED | tombstone view omitted | ran 27 | old_statements_fail_on_a_transitioned_ledger, carried_committed_and_stored_amounts_after_the_transition, nothing_is_inferred_for_a_v1_record, a_log_without_a_directory_part_is_checked_where_it_is, revocations_go_on_after_the_transition, a_missing_v1_sum_row_is_not_a_zero, transition_accepts_trailing_denials, a_refused_writer_and_repair_keep_the_bytes_of_a_v1_ledger
KILLED | no revocation authentication | ran 26 | a_failing_source_is_refused_unchanged, refused_transition_leaves_no_copy
KILLED | journal mode before classify | ran 26 | pre_revocation_ledgers_keep_their_bytes
KILLED | no witness verification | ran 26 | a_failing_source_is_refused_unchanged
KILLED | no NO_CKPT_ON_CLOSE | ran 26 | a_refused_writer_and_repair_keep_the_bytes_of_a_v1_ledger, pre_revocation_ledgers_keep_their_bytes
KILLED | entry hash not compared | ran 34 | every_alteration_is_refused
KILLED | boundary hash not compared | ran 46 | every_alteration_is_refused
KILLED | pre-check discards staged | ran 17 | batch_every_interrupted_write_refuses_all_writes_then_resumes, repair_offers_no_choice_for_a_restored_batched_revocation, opening_audit_and_next_write_do_not_recover, repair_refuses_older_ledger_after_unpublished_revocation, repair_refuses_older_ledger_after_unpublished_permit, witnessed_writes_refused_until_repair
KILLED | no mode restore | ran 26 | transition_keeps_every_cell_and_hash
KILLED | choice for every unmarked | ran 17 | repair_offers_no_choice_beside_a_v1_copy, repair_offers_no_choice_when_more_than_the_own_entry_is_lacking, repair_offers_no_choice_for_a_restored_batched_revocation
KILLED | every lacking record set aside with option | ran 17 | repair_offers_no_choice_beside_a_v1_copy, repair_offers_no_choice_when_more_than_the_own_entry_is_lacking, repair_offers_no_choice_for_a_restored_batched_revocation, repair_publishes_revocation_recorded_again, repair_refuses_partly_appended_record_missing_from_ledger, repair_refuses_older_ledger_after_unpublished_permit, repair_refuses_older_ledger_after_unpublished_revocation
KILLED | append before COMMIT | ran 23 | write::tests::abort_before_staged_removal_publishes_once, write::tests::failed_lock_release_closes_the_handle, write::tests::abort_after_mark_before_append, write::tests::abort_after_commit_before_mark, write::tests::abort_after_staging_needs_explicit_set_aside, write::tests::failed_mark_and_retention_is_not_plain_success, write::tests::failed_removal_after_publication_keeps_the_success, write::tests::commit_error_unreadable_keeps_record
KILLED | lock released before publish | ran 23 | write::tests::reader_never_observes_commit_without_record
KILLED | entries before ignored | ran 17 | repair_offers_no_choice_when_more_than_the_own_entry_is_lacking
SURVIVED | covered position counts as own | ran 17 | 
KILLED | choice refused for first cover | ran 17 | set_aside_is_offered_only_for_the_own_entry
KILLED | no v1 condition | ran 17 | repair_offers_no_choice_beside_a_v1_copy
KILLED | mark skipped | ran 142 | repair::tests::unpublished_write_is_repaired_from_its_own_files, write::tests::abort_after_commit_before_mark, write::tests::abort_after_mark_before_append, write::tests::failed_mark_and_append_returns_unmarked, write::tests::failed_publication_returns_checkpoint_unpublished, write::tests::failed_mark_and_retention_is_not_plain_success, write::tests::retry_after_unpublished_revocation, write::tests::failure_before_commit_leaves_the_prior_state
KILLED | transition reads canonical log | ran 44 | revocation_published_before_transition_is_held, transition_checks_the_named_log
KILLED | set aside without option | ran 17 | set_aside_is_offered_only_for_the_own_entry
KILLED | record required at tip | ran 17 | repair_publishes_below_later_unwitnessed_records
KILLED | repair without log sync | ran 11 | repair::tests::sync_failure_keeps_the_staged_record, repair::tests::killed_repair_ends_like_an_uninterrupted_one, repair::tests::fault_child
KILLED | staged removed on commit error | ran 23 | write::tests::commit_error_unreadable_keeps_record, write::tests::commit_error_after_persist_keeps_record, write::tests::staged_file_replaced_after_a_failed_commit_is_left_alone
KILLED | published record unlinked | ran 17 | repair_publishes_revocation_recorded_again
KILLED | audit removes record | ran 17 | opening_audit_and_next_write_do_not_recover, repair_refuses_older_ledger_after_unpublished_revocation, repair_refuses_older_ledger_after_unpublished_permit, audit_reports_every_unpublished_state, witnessed_writes_refused_until_repair
KILLED | repair without directory sync | ran 11 | repair::tests::sync_failure_keeps_the_staged_record, repair::tests::killed_repair_ends_like_an_uninterrupted_one, repair::tests::fault_child
KILLED | retained check removed | ran 18 | lost_record_comes_before_unpublished_record, appending_the_copy_restores_the_record, damaged_copy_refuses, current_ledger_with_a_removed_line_refuses, lost_published_revocation_refuses_writes_and_witnessed_audit, missing_or_empty_log_refuses, batched_permit_record_that_first_covers_a_revocation_is_kept, repair_never_restores_a_lost_line
KILLED | no check in the writers | ran 18 | damaged_copy_refuses, current_ledger_with_a_removed_line_refuses, lost_record_comes_before_unpublished_record, batched_permit_record_that_first_covers_a_revocation_is_kept, lost_published_revocation_refuses_writes_and_witnessed_audit, missing_or_empty_log_refuses, appending_the_copy_restores_the_record, older_log_with_older_ledger_refuses
KILLED | no check in checkpoint_count | ran 18 | damaged_copy_refuses, lost_record_comes_before_unpublished_record, current_ledger_with_a_removed_line_refuses, batched_permit_record_that_first_covers_a_revocation_is_kept, lost_published_revocation_refuses_writes_and_witnessed_audit, missing_or_empty_log_refuses, appending_the_copy_restores_the_record, older_log_with_older_ledger_refuses
KILLED | no check in the verifiers | ran 18 | damaged_copy_refuses, current_ledger_with_a_removed_line_refuses, lost_record_comes_before_unpublished_record, batched_permit_record_that_first_covers_a_revocation_is_kept, lost_published_revocation_refuses_writes_and_witnessed_audit, appending_the_copy_restores_the_record, missing_or_empty_log_refuses, revocation_published_before_transition_is_held
KILLED | no new revoke for unmarked | ran 6 | repair::tests::revoke_says_when_a_new_revoke_is_needed
KILLED | literal leading hyphen | ran 7 | json_names_that_are_not_utf8_are_marked
KILLED | nl variable in JSON | ran 7 | json_names_that_are_not_utf8_are_marked
KILLED | staged revocation record removed | ran 18 | current_ledger_with_a_removed_line_refuses, appending_the_copy_restores_the_record, damaged_copy_refuses, log_moved_with_its_copies_leaves_no_refusal, lost_record_comes_before_unpublished_record, missing_or_empty_log_refuses, batched_permit_record_that_first_covers_a_revocation_is_kept, moving_the_copy_gives_the_record_up_on_v1
KILLED | no copy in the transition | ran 18 | revocation_published_before_transition_is_held
KILLED | retained for revocation writers only | ran 18 | batched_permit_record_that_first_covers_a_revocation_is_kept
KILLED | published record under set-aside name | ran 18 | current_ledger_with_a_removed_line_refuses, log_moved_with_its_copies_leaves_no_refusal, appending_the_copy_restores_the_record, damaged_copy_refuses, lost_record_comes_before_unpublished_record, batched_permit_record_that_first_covers_a_revocation_is_kept, missing_or_empty_log_refuses, moving_the_copy_gives_the_record_up_on_v1
KILLED | JSON name lossy | ran 7 | json_names_that_are_not_utf8_are_marked
KILLED | transition refusal path unquoted | ran 8 | every_writer_refuses_a_v1_ledger_with_a_command_that_runs
KILLED | set-aside required in log | ran 18 | set_aside_record_is_not_required
KILLED | non-regular copy skipped | ran 18 | damaged_copy_refuses
KILLED | repair appends from the copy | ran 18 | lost_record_comes_before_unpublished_record, repair_never_restores_a_lost_line
KILLED | unreadable copy skipped | ran 18 | damaged_copy_refuses
KILLED | missing log compares nothing | ran 18 | missing_or_empty_log_refuses
KILLED | copies checked after the log policy | ran 18 | lost_record_comes_before_unpublished_record, appending_the_copy_restores_the_record, missing_or_empty_log_refuses, many_copies_are_all_checked
KILLED | ledger verifier accepts a staged file | ran 17 | audit_reports_every_unpublished_state
KILLED | witnessed audit accepts a staged file | ran 17 | audit_reports_every_unpublished_state, repair_offers_no_choice_for_a_restored_batched_revocation, repair_refuses_older_ledger_after_unpublished_permit, repair_refuses_older_ledger_after_unpublished_revocation
KILLED | anchored verifier accepts a staged file | ran 17 | audit_reports_every_unpublished_state
KILLED | record published without a match | ran 17 | repair_offers_no_choice_beside_a_v1_copy, repair_offers_no_choice_when_more_than_the_own_entry_is_lacking, repair_publishes_revocation_recorded_again, repair_offers_no_choice_for_a_restored_batched_revocation, repair_refuses_partly_appended_record_missing_from_ledger, repair_refuses_older_ledger_after_unpublished_permit, repair_refuses_older_ledger_after_unpublished_revocation, set_aside_is_offered_only_for_the_own_entry
KILLED | missing denial reason accepted | ran 8 | every_alteration_is_refused
KILLED | permit reason accepted | ran 8 | every_alteration_is_refused
KILLED | staged files allowed as --out | ran 2 | revoke_out_refuses_staged_checkpoint
KILLED | JSON encoding left out | ran 7 | json_names_that_are_not_utf8_are_marked
KILLED | sums without the carried amount | ran 8 | every_altered_record_is_refused, every_alteration_is_refused, track_record_counts_equal_those_of_v1, large_sum_after_a_carried_fraction
KILLED | set-aside prefix allowed as --out | ran 2 | revoke_out_refuses_staged_checkpoint
KILLED | transition refusal command unquoted | ran 8 | every_writer_refuses_a_v1_ledger_with_a_command_that_runs
KILLED | copying file allowed as --out | ran 2 | revoke_out_refuses_staged_checkpoint
KILLED | published prefix allowed as --out | ran 2 | revoke_out_refuses_staged_checkpoint
KILLED | listing error ignored | ran 2 | revoke_out_refuses_a_log_directory_that_cannot_be_listed
KILLED | no strict tail in the transition | ran 26 | refused_transition_leaves_no_copy, transition_batch_every_refuses_beyond_threshold, transition_refuses_empty_log, transition_refuses_uncovered_revocation, transition_refuses_uncovered_permit, transition_checks_the_named_log, transition_refuses_unverifying_policy
KILLED | coverage on a mismatch refusal | ran 12 | audit_refuses_log_ahead_without_coverage, restored_older_copy_is_refused, ledger_tip_is_required_after_the_boundary_and_refused_before_it, retained_checkpoint_refuses_every_rehashed_alteration
KILLED | coverage on an unpublished refusal | ran 17 | audit_reports_every_unpublished_state
KILLED | no name check before commit | ran 8 | one_byte_longer_refuses_before_commit
KILLED | name probe as long as .committed | ran 8 | transition_and_repair_refuse_unavailable_names, one_byte_longer_refuses_before_commit
KILLED | new files always 0600 | ran 8 | beside_files_take_the_logs_mode
KILLED | access list skipped | ran 8 | access_list_keeps_new_files_owner_only
KILLED | Disabled accepted | ran 26 | transition_refuses_unverifying_policy
KILLED | tip left out of a revocation record | ran 12 | every_staged_record_carries_the_ledger_tip, boundary_is_covered_only_by_a_checkpoint_after_the_transition
KILLED | policy not validated | ran 26 | transition_refuses_unverifying_policy
KILLED | unreadable heading removed | ran 1 | documentation_describes_lost_checkpoint
KILLED | unreadable permission step removed | ran 1 | documentation_describes_lost_checkpoint
KILLED | lost heading removed | ran 1 | documentation_describes_lost_checkpoint
KILLED | name limit removed | ran 1 | documentation_describes_lost_checkpoint
KILLED | empty log path accepted | ran 43 | empty_log_path_is_refused, transition_with_an_empty_log_path_is_refused
KILLED | transition step removed | ran 1 | documentation_describes_lost_checkpoint
KILLED | warning removed from README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning removed from plugins/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | unprotected statement removed | ran 1 | documentation_describes_lost_checkpoint
KILLED | warning removed from plugins/codex/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning removed from packaging/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning removed from the package page | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning removed from docs/guides/folder.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | permission step removed | ran 1 | documentation_describes_lost_checkpoint
KILLED | warning removed from plugins/dsh/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning removed from docs/guides/quickstart.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | signer loaded first | ran 8 | revoke_refuses_before_loading_signer
KILLED | copy written at its retained name | ran 3 | transition::tests::refused_transition_leaves_no_copy, transition::tests::killed_transition_is_wholly_absent_and_completes
KILLED | plain success after both failures | ran 23 | write::tests::failed_mark_and_retention_is_not_plain_success
KILLED | covered position counts as own (unit) | ran 1 | repair::tests::a_covered_position_is_never_the_writes_own
KILLED | group bits kept across groups | ran 7 | log_files::tests::mode_follows_the_log_only_where_it_means_the_same
KILLED | NFSv4 value ruled out | ran 7 | log_files::tests::only_two_absent_answers_rule_a_list_out
KILLED | file kept after a failed mode | ran 7 | log_files::tests::mode_that_cannot_be_set_removes_the_new_file
KILLED | wider staged file moved | ran 1 | repair::tests::failed_mode_change_moves_only_a_narrow_file
KILLED | copies of a failed transition left | ran 3 | transition::tests::refused_transition_leaves_no_copy
KILLED | unexaminable path is absent | ran 7 | log_files::tests::unexaminable_staged_path_is_a_storage_error
KILLED | ENOTSUP rules POSIX out | ran 7 | log_files::tests::only_two_absent_answers_rule_a_list_out
KILLED | set-aside record deleted | ran 23 | write::tests::abort_after_staging_needs_explicit_set_aside, write::tests::failed_cleanup_leaves_the_staged_file_for_repair
```

The cases added last and the halves of table rows that name two changes:

```text
KILLED | missing boundary row accepted | ran 1 | damaged_boundary_links_and_frames_are_refused
KILLED | boundary tip not compared | ran 1 | damaged_boundary_links_and_frames_are_refused
KILLED | empty v1 permit chain not named | ran 1 | damaged_boundary_links_and_frames_are_refused
KILLED | v1 link not compared | ran 1 | damaged_boundary_links_and_frames_are_refused
KILLED | tip before the boundary accepted | ran 1 | ledger_tip_before_the_last_v1_record_is_refused
KILLED | reason in the debug text | ran 1 | debug_text_of_a_decision_withholds_its_reason
KILLED | frame type error reported as storage | ran 1 | damaged_boundary_links_and_frames_are_refused
KILLED | copy content not parsed | ran 1 | a_copy_under_its_own_hash_that_is_no_record_is_malformed
KILLED | required missing log accepted | ran 1 | a_required_log_that_is_missing_is_not_found
KILLED | unlistable directory has no copies | ran 1 | a_log_directory_without_access_refuses
KILLED | line break inside a record accepted | ran 1 | a_staged_path_that_holds_no_one_line_file_is_unreadable
KILLED | copying name left in place | ran 1 | a_taken_copying_name_refuses_the_transition
KILLED | pipe read as a file | ran 1 | a_staged_path_that_holds_no_one_line_file_is_unreadable
KILLED | link taken for the kept file | ran 1 | a_link_at_the_set_aside_name_is_not_taken_for_the_kept_file
KILLED | torn log ignored for a partial file | ran 1 | a_staged_path_that_holds_no_one_line_file_is_unreadable
KILLED | proof and checkpoint shape unchecked | ran 1 | a_staged_record_that_breaks_the_checkpoint_rules_is_unreadable
KILLED | tip-less record held after the boundary | ran 1 | repair::tests::a_record_without_a_ledger_tip_is_held_only_up_to_the_boundary
KILLED | unknown outcome is a success | ran 2 | write::tests::a_commit_error_without_files_follows_what_the_ledger_shows, write::tests::a_commit_error_without_files_follows_what_the_ledger_shows
KILLED | kept copy does not count | ran 2 | write::tests::a_kept_copy_makes_up_for_a_failed_mark, write::tests::a_kept_copy_makes_up_for_a_failed_mark
KILLED | absent write kept in memory | ran 2 | write::tests::a_commit_error_without_files_follows_what_the_ledger_shows, write::tests::a_commit_error_without_files_follows_what_the_ledger_shows
KILLED | code of a non-regular copy | ran 1 | tests::checkpoint_refusals_have_exact_texts_codes_and_sources
KILLED | tip-less record never held | ran 1 | repair::tests::a_record_without_a_ledger_tip_is_held_only_up_to_the_boundary
KILLED | text of an unknown commit | ran 1 | tests::checkpoint_refusals_have_exact_texts_codes_and_sources
KILLED | overflowing sum wraps to zero | ran 1 | reconcile::tests::a_sum_of_charges_that_no_decimal_holds_is_refused
KILLED | source of an unavailable name | ran 1 | tests::checkpoint_refusals_have_exact_texts_codes_and_sources
KILLED | unreadable ledger path waits for the signer | ran 1 | revoke_refuses_before_loading_signer
KILLED | open code of a pre-revocation ledger | ran 1 | repair::tests::ledger_refusals_have_their_report_codes
KILLED | unrepresentable amount reported exact | ran 1 | repair::tests::an_amount_that_no_decimal_holds_is_reported_as_such
KILLED | audit code of a staged file | ran 1 | repair::tests::ledger_refusals_have_their_report_codes
KILLED | known head of a missing log ignored | ran 1 | a_required_log_that_is_missing_is_not_found
KILLED | unreachable log reported as invalid | ran 1 | a_log_directory_without_access_refuses
KILLED | missing log required of an empty ledger | ran 1 | a_required_log_that_is_missing_is_not_found
KILLED | unreachable log is absent | ran 1 | a_log_directory_without_access_refuses
KILLED | receipts tombstone omitted | ran 28 | carried_committed_and_stored_amounts_after_the_transition, old_statements_fail_on_a_transitioned_ledger, nothing_is_inferred_for_a_v1_record, a_refused_writer_and_repair_keep_the_bytes_of_a_v1_ledger, a_missing_v1_sum_row_is_not_a_zero, a_log_without_a_directory_part_is_checked_where_it_is, revocations_go_on_after_the_transition, a_taken_copying_name_refuses_the_transition
KILLED | audit marks the staged file | ran 20 | a_staged_record_that_breaks_the_checkpoint_rules_is_unreadable, audit_reports_every_unpublished_state, a_staged_path_that_holds_no_one_line_file_is_unreadable, batch_every_interrupted_write_refuses_all_writes_then_resumes, opening_audit_and_next_write_do_not_recover, repair_offers_no_choice_for_a_restored_batched_revocation, witnessed_writes_refused_until_repair
KILLED | audit publishes the record | ran 20 | batch_every_interrupted_write_refuses_all_writes_then_resumes, opening_audit_and_next_write_do_not_recover, repair_offers_no_choice_for_a_restored_batched_revocation, repair_refuses_older_ledger_after_unpublished_permit, repair_refuses_older_ledger_after_unpublished_revocation, witnessed_writes_refused_until_repair
KILLED | a write appends the line from the copy | ran 20 | current_ledger_with_a_removed_line_refuses, batched_permit_record_that_first_covers_a_revocation_is_kept, lost_published_revocation_refuses_writes_and_witnessed_audit, a_copy_under_its_own_hash_that_is_no_record_is_malformed, appending_the_copy_restores_the_record, lost_record_comes_before_unpublished_record, missing_or_empty_log_refuses, older_log_with_older_ledger_refuses
KILLED | repair truncates the log | ran 20 | repair_publishes_below_later_unwitnessed_records, repair_publishes_revocation_recorded_again, repair_twice_changes_nothing, witnessed_writes_refused_until_repair
KILLED | reason from another snapshot | ran 32 | authorize_v2_with_reason_agrees_with_v1_for_every_reachable_class_and_permits, story_amounts_reconcile_in_another_process, four_writer_races, mixed_history_reconciles_and_denials_charge_nothing
KILLED | warning below the step in README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in plugins/dsh/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | copying file of a failed transition left | ran 4 | transition::tests::refused_transition_leaves_no_copy, transition::tests::refused_transition_leaves_no_copy
KILLED | warning below the step in packaging/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in docs/guides/folder.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in docs/guides/quickstart.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in plugins/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step on the package page | ran 1 | upgrade_warning_precedes_install_step
KILLED | warning below the step in plugins/codex/README.md | ran 1 | upgrade_warning_precedes_install_step
KILLED | old revocation table kept | ran 28 | old_statements_fail_on_a_transitioned_ledger, carried_committed_and_stored_amounts_after_the_transition, nothing_is_inferred_for_a_v1_record, a_log_without_a_directory_part_is_checked_where_it_is, a_missing_v1_sum_row_is_not_a_zero, a_taken_copying_name_refuses_the_transition, revocations_go_on_after_the_transition, a_refused_writer_and_repair_keep_the_bytes_of_a_v1_ledger
KILLED | strict tail without a log accepted | ran 1 | a_required_log_that_is_missing_is_not_found
```

Notes on the table:

- The three witnessed verifiers read the copies through one function, `LogReading`, so skipping that check was one mutation, not a separate mutation for each.
- "Covered position counts as own" survived `checkpoint_repair_tests`: repair verifies the log against the ledger first, so no file state reaches that rule. The unit case `a_covered_position_is_never_the_writes_own` was added for it and fails under the mutation.
- "Fill v1 evidence or charges in the ledger reader": the reader hands out the core's `VerifiedReceipt`, whose two accessors are the one place where version 1 values could be filled, so the row was applied there. `evidence()` giving `NotEvaluated` for version 1 fails `nothing_is_inferred_for_a_v1_record` at its evidence assertion. `charges()` giving an empty list fails 15 cases of the suite, because the transition then refuses its source. With that check held as it is, the same change fails only `nothing_is_inferred_for_a_v1_record`, at its charge assertion.
- "Evaluate the reason separately": taking the reason from a second evaluation with an empty quota snapshot in `gate.rs` fails the named cases above in both suites.

### Acceptance criteria of the brief

| Criterion | Evidence |
| --- | --- |
| Exact totals after restart | `story_amounts_reconcile_in_another_process`, which reads the totals in a second process |
| Exact totals under concurrency | `four_writer_races` and `transition_writer_races`, in memory and on ext4 |
| Exact totals after rollback | `failure_before_commit_leaves_the_prior_state`, `counter_overflow_leaves_the_prior_state` and the killed-child cases of `write::tests` |
| Changed totals against committed deltas | `every_alteration_is_refused`, `every_altered_record_is_refused` and `damaged_boundary_links_and_frames_are_refused` |
| Zero denial charges | `mixed_history_reconciles_and_denials_charge_nothing` |
| Mixed versions | `transition_boundary_tests`, `receipt_version_compatibility_tests` and the prior-program script |
| Witness coverage | `coverage_witness_tests`, `checkpoint_repair_tests` and `lost_checkpoint_tests` |
| Historical amounts that cannot be reconstructed | `carried_committed_and_stored_amounts_after_the_transition`, `nothing_is_inferred_for_a_v1_record` and `an_amount_that_no_decimal_holds_is_reported_as_such` |

### Criteria

| Criterion | Evidence |
| --- | --- |
| SC-001 to SC-006 | `reconciliation_tests`, `write::tests`, `receipt_v2_gate_tests`, `transition_required_tests` of exec, HTTP and MCP |
| SC-007 to SC-009 | `transition_boundary_tests`, `transition::tests`, `transition_cli_tests`, the prior-program script |
| SC-010, SC-011 | `revocation_evidence_tests`, `revocation_pair_cli_tests`, the reading of `238033ed6` |
| SC-012, SC-013 | `coverage_witness_tests`, `witness_cli_tests` |
| SC-014 | `upgrade_warning_precedes_install_step` |
| SC-015 to SC-021 | `write::tests`, `repair::tests`, `checkpoint_repair_tests`, `repair_cli_tests`, `revocation_cli_tests` |
| SC-022, SC-023 | `lost_checkpoint_tests`, `documentation_describes_lost_checkpoint` |
| SC-024, SC-025 | `log_file_tests`, `log_files::tests` |

### Restated expectations

No test, assertion or timeout was removed, relaxed, ignored, serialized or retried. Every path changed since `d02429f`, apart from the change's own artifacts, is in the manifest of `repos.yaml`. These expectations changed because the format did:

- **Ledger unit tests.** The `list_receipts` cases read recorded decisions. The dropped-index cases drop a view, since version 2 has no `idx_receipts_actor_key`. The commit-guard case became `failed_commit_settles_guard_while_exclusive_lock_is_held_and_rolls_back`. The HF-107 count fault aims at `sqlite_autoindex_revocation_log_2`.
- **`ledger_tests`.** The tampered verdict is a removed reason, the broken link reads "receipt predecessor mismatch", and step 8 of `verify_integrity_catches_quota_sums_structural_tampering` is refused, since sums are reconciled.
- **`hardening_and_denial_tests`.** `integrity_check_catches_index_btree_desync_while_quota_table_stays_intact` was renamed and aims at the quota index. A malformed actor key and an empty permit chain are named by position. A pre-gate denial has the `PreGate` code.
- **`revocation_tests`.** Tables are `revocation_log`. The pinned statements load into an empty v1 copy, are read, and are then transitioned.
- **`receipt_version_compatibility_tests`.** The two `t017_current_v1` emission cases use the core's v1 producers and seeded copies.
- **Witness suites.** Checkpoints carry `ledger_tip_hash`. Cases that remove a record that first covered a revocation expect `PublishedRecordLost`: `tampered_prev_record_hash…`, `detects_revocation_tip_hash_mismatch…`, `sync_strict_tail_truncation…`, `batch_every_policy_enforces_tail…` and `batch_every_sync_revocations_only…`.
- **PEP, exec, HTTP, MCP and CLI.** Hash checks are decode round trips, and reasons and exact codes come from the recorded decision.

### Published pages (T083)

- The brief's document check with this revision prints `matrix: brief and README pass, 19 controls` and exits 0. Its section check exits 0, and exits 1 on a copy of the walkthrough without its prompt notes.
- `git diff --exit-code` between the evidence revision and HEAD is empty for `crates`, the manifests, the lock file and `scripts`, and is not empty against `d02429f`.
- No page header names an older revision. Every line link of the brief was printed and read after the edit.
- The six helper cases, each with its own line:

```text
test signer_resolution_fails_closed_on_bad_credentials_and_unsupported_hosts ... ok
test daemon_fails_closed_when_the_biometric_bridge_refuses_or_skips_verification ... ok
test daemon_signs_with_the_biometric_bridge_only_after_operator_approval ... ok
test cli_touch_id_bridge_fails_closed_off_macos_before_running_any_helper ... ok
test cli_refuses_touch_only_assertions_replays_and_helper_failures ... ok
test cli_webauthn_p256_end_to_end_sign_delegate_check_revoke_and_audit ... ok
```

- **Unverified:** the inventory half of the document check, since this checkout does not hold the seven recorded index editions.

### Coverage

Lines come from `cargo llvm-cov --workspace --all-features --locked` on 1.98.0 and branches from `cargo llvm-cov --branch` on `nightly-2026-12-13` for the core, ledger, CLI, PEP, exec, HTTP and MCP crates, all features. Both ran at the evidence revision and both exited 0. A child that aborts writes no profile. Every changed production file is listed; files that hold only tests are not.

| File | Lines | Branches |
| --- | --- | --- |
| `handfest-cli/src/check.rs` | 98.60% (141 of 143) | 100.00% (2 of 2) |
| `handfest-cli/src/main.rs` | 92.05% (243 of 264) | 76.92% (20 of 26) |
| `handfest-cli/src/repair.rs` | 100.00% (91 of 91) | 100.00% (4 of 4) |
| `handfest-cli/src/revoke.rs` | 92.63% (402 of 434) | 75.81% (47 of 62) |
| `handfest-cli/src/transition.rs` | 100.00% (115 of 115) | 100.00% (4 of 4) |
| `handfest-cli/src/witness.rs` | 99.24% (261 of 263) | 100.00% (22 of 22) |
| `handfest-core/src/gate.rs` | 100.00% (314 of 314) | 100.00% (4 of 4) |
| `handfest-core/src/gate/evaluation.rs` | 98.47% (322 of 327) | 100.00% (72 of 72) |
| `handfest-exec/src/executor.rs` | 78.87% (153 of 194) | 50.00% (4 of 8) |
| `handfest-exec/src/main.rs` | 94.14% (241 of 256) | 100.00% (4 of 4) |
| `handfest-http/src/proxy.rs` | 81.01% (320 of 395) | 93.18% (41 of 44) |
| `handfest-ledger/src/anchored.rs` | 98.34% (356 of 362) | 95.24% (40 of 42) |
| `handfest-ledger/src/audit.rs` | 100.00% (145 of 145) | 100.00% (6 of 6) |
| `handfest-ledger/src/checkpoint_store.rs` | 88.63% (304 of 343) | 95.16% (59 of 62) |
| `handfest-ledger/src/history.rs` | 99.10% (331 of 334) | 94.44% (17 of 18) |
| `handfest-ledger/src/lib.rs` | 100.00% (160 of 160) | no branches |
| `handfest-ledger/src/log_files.rs` | 97.50% (273 of 280) | 88.46% (23 of 26) |
| `handfest-ledger/src/quotas.rs` | 99.45% (180 of 181) | 100.00% (8 of 8) |
| `handfest-ledger/src/reconcile.rs` | 99.79% (466 of 467) | 98.28% (57 of 58) |
| `handfest-ledger/src/repair.rs` | 99.64% (278 of 279) | 100.00% (52 of 52) |
| `handfest-ledger/src/retained.rs` | 97.65% (83 of 85) | 95.00% (19 of 20) |
| `handfest-ledger/src/revocations.rs` | 100.00% (293 of 293) | 100.00% (18 of 18) |
| `handfest-ledger/src/schema.rs` | 95.54% (407 of 426) | 96.67% (58 of 60) |
| `handfest-ledger/src/sqlite.rs` | 98.36% (419 of 426) | 100.00% (14 of 14) |
| `handfest-ledger/src/staged.rs` | 99.44% (176 of 177) | 97.06% (33 of 34) |
| `handfest-ledger/src/transition.rs` | 100.00% (191 of 191) | 100.00% (20 of 20) |
| `handfest-ledger/src/witness.rs` | 92.91% (262 of 282) | 85.19% (46 of 54) |
| `handfest-ledger/src/witness_audit.rs` | 98.37% (301 of 306) | 94.23% (49 of 52) |
| `handfest-ledger/src/write.rs` | 99.58% (238 of 239) | 100.00% (6 of 6) |
| `handfest-mcp/src/proxy.rs` | 91.12% (400 of 439) | 98.15% (53 of 54) |
| `handfest-pep/src/engine.rs` | 93.62% (132 of 141) | 100.00% (4 of 4) |

Each uncovered line and branch with its reason. A script compared this table with both reports: every uncovered line and every line with an uncovered branch has exactly the entry below, and nothing else is listed. "Older" means that `git blame` gives the line to main and not to this story. The older ones are left to the owners of those files, since this story does not change what they do.

| File | Lines | Branches at | Reason |
| --- | --- | --- | --- |
| `handfest-cli/src/check.rs` | 89, 123 | none | `clap` requires `--policy-map` and `--tool-name` together, so the refusal of one alone and its return cannot run. |
| `handfest-cli/src/main.rs` | 305-306 | none | Older. No case signs with `--gpg-key`. |
| `handfest-cli/src/main.rs` | 460-463 | 458 | Older. No case gives a timestamp in Unix seconds outside the range. |
| `handfest-cli/src/main.rs` | 476 | 475 | Older. No case writes a key to a path without a directory. |
| `handfest-cli/src/main.rs` | 490-491, 495-496, 514-519, 523-526 | 489, 494, 514 | Older. Failures of the operating system while a key file is written. |
| `handfest-cli/src/revoke.rs` | 95-97 | 94 | Older. No case gives an empty validity window. |
| `handfest-cli/src/revoke.rs` | 191-192, 194, 196, 198 | none | Older. No case gives `--mandate` a file with broken JSON or a wrong signature. |
| `handfest-cli/src/revoke.rs` | 205-206, 208 | 203, 205 | Older. No case revokes a mandate as its receiver or as neither party. |
| `handfest-cli/src/revoke.rs` | 493-496, 509 | none | Older. `clap` requires exactly one target and one signer. |
| `handfest-cli/src/revoke.rs` | 544, 563-565, 567 | 543, 560, 564 | Older. No case gives `--out` through a relative link or a path that ends without a directory. |
| `handfest-cli/src/revoke.rs` | 558-559 | none | Older. The link was examined just before it is read. |
| `handfest-cli/src/revoke.rs` | 592 | 591 | Older. The path without its last part resolved is in the list already. |
| `handfest-cli/src/revoke.rs` | 594 | 552, 590 | Older. No case gives a path whose directory cannot be resolved. |
| `handfest-cli/src/revoke.rs` | 637 | 636 | The log path is made from the canonical ledger path, which always has a directory. |
| `handfest-cli/src/revoke.rs` | 739, 747-750 | 730, 746 | Older. No case gives `--out` an unwritable path or one that is no regular file. |
| `handfest-cli/src/revoke.rs` | 757 | 755 | Older. An open file always has an identity on Unix. |
| `handfest-cli/src/witness.rs` | 208, 271 | none | The setup of the witness fails only if the ledger file vanishes after it was opened. Without `witness-ots` both commands refuse earlier. |
| `handfest-core/src/gate/evaluation.rs` | 94-98 | none | Older. A verified mandate always has an identifier. |
| `handfest-exec/src/executor.rs` | 66-67, 156, 160, 166-172, 174, 200-209 | none | Older. Error text, error sources and `Debug` output that no case formats. |
| `handfest-exec/src/executor.rs` | 117, 121-123, 125 | 115, 121 | Older. No case runs a program that a signal ends. |
| `handfest-exec/src/executor.rs` | 178-182, 184 | none | Older. No case has the ledger or a credential fail during a call. |
| `handfest-exec/src/executor.rs` | 229-231, 241-243 | none | Older. Accessors that no case calls. |
| `handfest-exec/src/executor.rs` | 339, 341 | none | Older. No case passes a variable that is missing or not Unicode. |
| `handfest-exec/src/executor.rs` | none | 88 | Older. No case gives an absolute program path with `..`. |
| `handfest-exec/src/main.rs` | 186-187, 192-193, 196-197, 202-203, 205-206, 209-213 | none | Older. Start-up refusals for a bad chain, revocation, actor key, policy map or time that no case triggers in this program. |
| `handfest-http/src/proxy.rs` | 39-46, 48-49, 51, 55-62, 64, 112-120 | none | Older. Error text, error sources and `Debug` output that no case formats. |
| `handfest-http/src/proxy.rs` | 74-76, 92-94, 349-352 | none | Older. No case has the policy or the socket fail in this way. |
| `handfest-http/src/proxy.rs` | 153-164, 167-175, 185-187, 191-193 | none | Older. Settings and accessors that no case uses. |
| `handfest-http/src/proxy.rs` | 251 | 245 | Older. No case uses a route without a JSON body. |
| `handfest-http/src/proxy.rs` | 291, 293-296, 298, 300 | 289 | Older. The endless accept loop, which no in-process case runs. |
| `handfest-http/src/proxy.rs` | 498 | 497 | Older. No case sends two `Content-Type` headers. |
| `handfest-ledger/src/anchored.rs` | 182 | 180 | Older. An empty log returns before this line. |
| `handfest-ledger/src/anchored.rs` | 505 | none | A handle without a witness policy writes past the anchor. |
| `handfest-ledger/src/anchored.rs` | 511-514 | none | The check before the write refuses a log that is ahead of the ledger first. |
| `handfest-ledger/src/anchored.rs` | none | 409 | Writes reach only version 2 ledgers. |
| `handfest-ledger/src/checkpoint_store.rs` | 112-121 | 110 | Older. For platforms without `O_NOFOLLOW`. |
| `handfest-ledger/src/checkpoint_store.rs` | 133-136 | 132 | Older. No case puts something that cannot even be opened, such as a socket, at the path of the log. |
| `handfest-ledger/src/checkpoint_store.rs` | 147-151 | none | Older. A failure of the operating system on an open file. |
| `handfest-ledger/src/checkpoint_store.rs` | 180-184, 296-300 | none | Failures of the operating system on an open file. The sync failure is injected one line earlier. |
| `handfest-ledger/src/checkpoint_store.rs` | 260-265 | none | Older. No case has a complete line of the log that is not JSON. |
| `handfest-ledger/src/checkpoint_store.rs` | 279 | 278 | The log was read just before, so its examination does not fail. |
| `handfest-ledger/src/checkpoint_store.rs` | 319, 321-322 | none | Only version 2 ledgers are written, and they have a hash at their last position. |
| `handfest-ledger/src/history.rs` | 153, 169 | none | An insert into a table of the same transaction fails only with SQLite itself. |
| `handfest-ledger/src/history.rs` | 330 | 327 | Hash, order and link are refused earlier, each with its own text. |
| `handfest-ledger/src/log_files.rs` | 85 | none | For platforms other than Unix. |
| `handfest-ledger/src/log_files.rs` | 181-182 | 180 | Needs a log that another account owns. |
| `handfest-ledger/src/log_files.rs` | 359-361, 375 | none | Runs only in a child that aborts and so writes no profile. |
| `handfest-ledger/src/log_files.rs` | none | 461, 462 | The failing side of a test assertion. |
| `handfest-ledger/src/quotas.rs` | 234 | none | The failing side of a test. |
| `handfest-ledger/src/reconcile.rs` | 618 | 568 | The failing side of a test, and a test helper whose cases all stop one line earlier. |
| `handfest-ledger/src/repair.rs` | 456 | none | The caller has already refused a record with a ledger hash on a version 1 ledger. |
| `handfest-ledger/src/retained.rs` | 56 | 55 | The list of lost records is never empty. |
| `handfest-ledger/src/retained.rs` | 144 | none | A copy would have to vanish between listing and examination. |
| `handfest-ledger/src/schema.rs` | 117-119, 121-123, 125-137 | none | Evaluated by the compiler. |
| `handfest-ledger/src/schema.rs` | none | 733, 736 | The failing side of test assertions. |
| `handfest-ledger/src/sqlite.rs` | 116-120 | none | The ledger would have to vanish right after it was opened. |
| `handfest-ledger/src/sqlite.rs` | 314, 330 | none | A write without a witness never calls this hook. |
| `handfest-ledger/src/staged.rs` | 238 | 237 | The staged file in the same directory was examined just before. |
| `handfest-ledger/src/witness.rs` | 204, 206-208, 211-212, 226-227, 237-238, 270-275 | none | Older. Error text and `Debug` output that no case formats. |
| `handfest-ledger/src/witness.rs` | 217-218 | 216 | Older. The text of a build without `witness-ots`. Coverage was measured with it. |
| `handfest-ledger/src/witness.rs` | 464-465 | none | Older. No case has a proof with an ill-formed kind. |
| `handfest-ledger/src/witness.rs` | none | 405, 412, 413 | Older. No case uses an overlong kind or one that starts with or contains each kind of character. |
| `handfest-ledger/src/witness_audit.rs` | 326, 375-377 | 319, 374 | A log that was read as records has at least one. |
| `handfest-ledger/src/witness_audit.rs` | 415 | none | No case counts the records of an existing log through a handle whose policy is `Disabled`. Such a handle requires no coverage. |
| `handfest-ledger/src/witness_audit.rs` | none | 161 | A record that breaks the checkpoint rules is refused when it is read. |
| `handfest-ledger/src/write.rs` | 194 | none | A write without a witness never calls this hook. |
| `handfest-mcp/src/proxy.rs` | 52-60 | none | Older. `Debug` output that no case formats. |
| `handfest-mcp/src/proxy.rs` | 262-265, 267-270, 272, 339-342, 344-347, 349, 390, 393, 416-419, 421-424, 426 | none | Older. No case has the ledger of a running proxy fail at this point. |
| `handfest-mcp/src/proxy.rs` | 441 | 440 | Older. No case asks whether an unmapped tool is permitted. |
| `handfest-pep/src/engine.rs` | 48-53 | none | Older. `Debug` output that no case formats. |
| `handfest-pep/src/engine.rs` | 129-131 | none | Older. An accessor that no case calls. |

### Not covered

A change of a file's owner between accounts, a real failure to set a file's mode, access lists on macOS, NFSv4 and other network or stacked filesystems, mandatory access control labels, behavior across power loss, a real OpenTimestamps confirmation, and Windows. The gate classes `InvalidMandate`, `InvalidSumLimit` and `PreGate` cannot be reached through the evaluator, and `CallCounterOverflow`, `NegativePriorSum` and `InvalidTime` were not reached through the ledger. Carried amounts are not shown to be correct by anything here.

### Last cases

`counter_overflow_leaves_the_prior_state` (T030), `refusal_messages_are_exact` and `audit_names_every_staged_state` (T057) and `witnessed_check_and_revoke_name_a_lost_record` (T071) were added with eleven mutations: a wrapping counter conversion, one changed word in each of the six repair messages, three swapped staged-state codes and one changed word in the lost-record line. Each failed its test.

After them, the uncovered lines were read one by one. Refusals and reports of this story that a caller can reach got a test, 17 new cases and one extended (`revoke_refuses_before_loading_signer`). No production code changed since `9adb0e1`. The rest are listed under [coverage](#coverage) with their reasons.

## Base test names

Default features, one line for each test binary with tests. Outside the disk run above, every test passed.

- `Running unittests src/lib.rs [handfest_anchors]` (49): `evidence::tests::hf107_authenticator_flag_helpers_propagate_checked_view_refusal`, `openpgp::tests::parse_packet_rejects_empty_slice`, `openpgp::tests::sha1_matches_rfc3174_vectors`, `p256::tests::affine_x_greater_than_n_reduces_modulo_n`, `p256::tests::normalize_low_s_maps_both_twins_to_the_lower_and_refuses_non_scalars`, `p256::tests::public_key_validation_rejects_length_prefix_range_and_off_curve`, `p256::tests::rfc6979_a25_sample_and_test_vectors_verify_both_low_and_high_s`, `p256::tests::scalar_bounds_infinity_and_edge_cases_are_strictly_enforced`, `piv::tests::piv_signer_debug_and_temp_helpers_cover_error_paths`, `ssh_sk_p256::tests::adversarial_sshsig_mpint_flags_domain_replay_and_assurance_fail_closed`, `ssh_sk_p256::tests::adversarial_wrong_curve_domain_replay_assurance_and_signer_mismatch_fail_closed`, `ssh_sk_p256::tests::hf107_ssh_sk_p256::hf107_ssh_sk_p256_human_org_attributed_flags_binding_and_namespaces`, `ssh_sk_p256::tests::hf107_ssh_sk_p256::hf107_ssh_sk_p256_refuses_runner_output_and_malformed_envelopes`, `ssh_sk_p256::tests::p256_conformance_ssh_sk`, `ssh_sk_p256::tests::pub_parsing_hardening_and_dotfile_support`, `ssh_sk_p256::tests::remaining_error_branches_and_any_signer_dispatch_coverage`, `ssh_sk_p256::tests::signer_fails_closed_on_unknown_prefix_and_mismatched_application`, `ssh_sk_p256::tests::ssh_p256_checks_revocation_fields_before_verification`, `ssh_sk_p256::tests::ssh_p256_signer_checks_software_runner_results`, `ssh_sk_p256::tests::ssh_sk_p256_end_to_end_mandate_chain_authorize_and_revocation`, `ssh_sk_p256::tests::ssh_sk_p256_presigned_revocation_emits_envelope`, `ssh_sk_p256::tests::ssh_sk_p256_revocation_with_uv_flag_and_revocation_namespace`, `ssh_sk_p256::tests::unified_ssh_sk_any_dispatches_both_ed25519_and_p256_and_rejects_other_types`, `webauthn_p256::tests::client_data_json_is_parsed_strictly_and_bound_member_by_member`, `webauthn_p256::tests::client_data_mismatch_diagnostics_escape_and_cap_the_untrusted_value`, `webauthn_p256::tests::client_data_parse_diagnostics_escape_and_cap_untrusted_text`, `webauthn_p256::tests::der_encoding_is_minimal_and_malformed_der_is_refused_through_the_verifier`, `webauthn_p256::tests::der_signatures_are_parsed_strictly`, `webauthn_p256::tests::envelope_round_trips_and_refuses_truncated_or_out_of_range_fields`, `webauthn_p256::tests::hf107_webauthn_p256::hf107_webauthn_decoded_size`, `webauthn_p256::tests::hf107_webauthn_p256::hf107_webauthn_human_org_attributed_pinned_custom_origin_and_flags`, `webauthn_p256::tests::p256_conformance_webauthn`, `webauthn_p256::tests::pinned_verifier_accepts_only_its_relying_party_and_configured_origin`, `webauthn_p256::tests::refuses_assertions_missing_user_verification_or_user_presence`, `webauthn_p256::tests::refuses_foreign_key_tampered_auth_data_and_high_s_signatures`, `webauthn_p256::tests::refuses_off_curve_compressed_and_non_canonical_public_keys`, `webauthn_p256::tests::refuses_wrong_relying_party_and_wrong_origin`, `webauthn_p256::tests::refuses_wrong_scheme_assurance_and_malformed_signature_hex`, `webauthn_p256::tests::revocations_verify_under_their_own_challenge_domain_only`, `webauthn_p256::tests::rp_id_diagnostics_escape_bidi_overrides`, `webauthn_p256::tests::verifies_up_uv_assertion_and_refuses_replay_onto_any_other_envelope`, `webauthn_p256_signer::tests::bridges_fail_closed_on_hosts_that_cannot_run_them`, `webauthn_p256_signer::tests::credential_files_are_validated_without_touching_any_authenticator`, `webauthn_p256_signer::tests::helper_failures_surface_as_typed_refusals`, `webauthn_p256_signer::tests::high_s_helper_signatures_are_normalized_before_release`, `webauthn_p256_signer::tests::nothing_a_helper_returns_is_trusted`, `webauthn_p256_signer::tests::refuses_payloads_outside_the_handfest_signing_domains`, `webauthn_p256_signer::tests::signs_delegates_authorizes_and_revokes_end_to_end`, `webauthn_p256_signer::tests::windows_hello_bridge_runs_its_helper_script_through_powershell`
- `Running tests/anchors_tests.rs [anchors_tests]` (17): `ed25519_identity_mismatch_diagnostics_label_mandate_and_envelope`, `envelope_metadata_tampering_invalidates_signature_and_equal_window_is_signable`, `hf107_anchor_error_display_and_source`, `hf107_bulk_revocations_refuse_entry_the_snapshot_rejects`, `hf107_checked_empty_binding_preserves_error_and_source`, `hf107_direct_revocation_verifiers_refuse_foreign_scheme`, `hf107_revocation_adapters_refuse_header_text_and_packet`, `hf107_revocation_each_window_bound_must_match`, `keypair_generation_hex_roundtrip_and_strict_validation`, `multi_hop_verify_chain_and_wire_helpers`, `refuses_non_canonical_input_on_sign_and_verify`, `registry_tests::anchor_registry_dispatches_registered_schemes_and_fails_closed`, `registry_tests::anchor_registry_enforces_identity_and_assurance_postconditions`, `registry_tests::anchor_registry_enforces_window_and_ast_postconditions`, `registry_tests::ed25519_verifier_and_default_registry_agree_on_equal_validity_bounds`, `sign_and_verify_roundtrip_produces_valid_verified_mandate`, `tamper_detection_on_canonical_text_signature_signer_and_envelope`
- `Running tests/fido2_tests.rs [fido2_tests]` (12): `discover_fido2_device_handles_all_outputs_and_failures`, `fido2_credential_file_and_signer_constructor_validation`, `fido2_signer_auto_discovery_raw_auth_data_and_large_extensions`, `fido2_signer_cbor_stdout_end_to_end_verify_chain_and_authorize`, `fido2_signer_propagates_command_and_discovery_errors`, `fido2_signer_rejects_bad_auth_data_signature_and_command_errors`, `fido2_signer_rejects_malformed_fido2_assert_stdout_and_errors`, `fido2_verifier_rejects_envelope_and_mandate_tampering`, `fido2_verifier_rejects_missing_up_flag`, `fido2_verifier_rejects_rpid_hash_mismatch_and_invalid_rpid`, `fido2_verifier_rejects_truncated_oversized_and_trailing_envelope_bytes`, `hf107_fido2::hf107_fido2_flag_bit_patterns_unrelated_bits_and_revocation`
- `Running tests/openpgp_tests.rs [openpgp_tests]` (15): `adversarial_envelope_tampering_assurance_and_scheme_fail_closed`, `adversarial_mpi_encoding_fail_closed`, `adversarial_packet_headers_and_hex_fail_closed`, `adversarial_signature_packets_and_envelope_tampering_fail_closed`, `adversarial_truncated_signature_and_pubkey_bodies_fail_closed`, `heterogeneous_openpgp_root_to_ed25519_leaf_chain_authorizes_end_to_end`, `hf107_openpgp::hf107_openpgp_human_and_org_both_acts_unattached_and_all_requirements_absent`, `openpgp_revocation_signs_and_verifies_via_registry`, `public_key_extraction_handles_single_key_mixed_subkeys_and_rejects_malformed_exports`, `public_key_extraction_rejects_matched_non_ed25519_invalid_point_and_oversized_packet`, `real_gpg_2_4_8_export_and_detached_signature_verify_end_to_end`, `signer_passes_exact_gpg_args_and_handles_runner_failures`, `signer_propagates_sign_io_error_and_validates_from_gpg_export`, `signer_validates_gpg_args_fingerprints_keys_and_command_errors`, `verifies_sha256_sha512_all_packet_header_formats_and_short_mpis`
- `Running tests/p256_conformance.rs [p256_conformance]` (28): `fixture_validation_attributes_malformed_manifest_suite`, `fixture_validation_binds_source_digests`, `fixture_validation_preserves_nist_source_location_and_reason`, `fixture_validation_preserves_wycheproof_context`, `fixture_validation_rejects_duplicate_case_id`, `fixture_validation_rejects_duplicate_manifest_keys`, `fixture_validation_rejects_duplicate_raw_disposition`, `fixture_validation_rejects_empty_selection`, `fixture_validation_rejects_inconsistent_counts`, `fixture_validation_rejects_ineligible_wycheproof_exclusion`, `fixture_validation_rejects_invalid_expected_outcome`, `fixture_validation_rejects_invalid_suite_evidence`, `fixture_validation_rejects_label_status_mismatch`, `fixture_validation_rejects_malformed_manifest_structure`, `fixture_validation_rejects_malformed_nist_fields`, `fixture_validation_rejects_malformed_wycheproof_fields`, `fixture_validation_rejects_mismatched_source_file_identity`, `fixture_validation_rejects_missing_conditional_rationale`, `fixture_validation_rejects_missing_decision`, `fixture_validation_rejects_reordered_inventory`, `fixture_validation_rejects_trailing_json`, `fixture_validation_rejects_unknown_verdict_label`, `fixture_validation_rejects_unmatched_decision`, `fixture_validation_rejects_wycheproof_source_metadata`, `nist_explicit_digest_passes_verbatim`, `p256_conformance_fixture_integrity`, `p256_conformance_nist_sigver`, `p256_conformance_wycheproof_p1363`
- `Running tests/piv_tests.rs [piv_tests]` (8): `hf107_piv_human_and_org_both_acts_unattached_and_all_requirements_absent`, `piv_signer_config_validation_fails_closed`, `piv_signer_fails_closed_on_pkcs11_errors_and_bad_signatures`, `piv_signer_interactive_and_env_pin_invokes_pkcs11_tool_with_private_temp_files_and_verifies`, `piv_verifier_adversarial_tamper_and_downgrade_checks`, `piv_verifier_enforces_cross_scheme_and_signer_isolation`, `spki_der_and_pem_parser_accepts_valid_rfc8410_and_rejects_malformed_inputs`, `spki_pem_parser_rejects_malformed_inputs`
- `Running tests/revocation_tests.rs [revocation_tests]` (7): `cross_domain_replay_between_mandate_and_revocation_fails_closed`, `ed25519_revocation_round_trip_and_serde_deny_unknown_fields`, `ed25519_verifiers_refuse_weak_and_non_canonical_signer_keys_by_type`, `pluggable_hardware_anchors_sign_and_verify_revocations`, `registry_enforces_liskov_postconditions_on_revocation_verifiers`, `revocation_envelope_tampering_and_signing_guards_fail_closed`, `revocation_signing_refuses_bad_input_before_the_signer_and_keeps_its_error`
- `Running tests/signer_and_chain_tests.rs [signer_and_chain_tests]` (8): `command_runner_fake_enables_deterministic_offline_signer_tests`, `sign_mandate_with_custom_passkey_signer_and_boxed_trait_object`, `sign_mandate_with_fails_closed_before_and_after_signing`, `system_command_runner_handles_missing_binary_and_error_display`, `system_command_runner_handles_stdio_binary_large_pipes_nonzero_and_signals`, `verify_chain_and_verify_chain_with_dispatch_registry_and_fail_closed`, `verify_chain_with_enforces_liskov_postconditions_on_direct_non_registry_verifier`, `verify_chain_with_verifies_heterogeneous_chain_and_rejects_tampered_envelopes`
- `Running tests/ssh_sk_tests.rs [ssh_sk_tests]` (14): `hf107_ssh_sk_ed25519::hf107_ssh_sk_ed25519_human_org_attributed_flags_binding_and_namespaces`, `parse_openssh_pub_derives_key_id_and_handles_comments_and_apps`, `parse_openssh_pub_rejects_malformed_inputs_and_trailing_bytes`, `ssh_sk_ed25519_loads_public_file_with_opaque_comment`, `ssh_sk_mandate_propagates_strict_verification_errors`, `ssh_sk_review_remediation_guards_cr_smuggling_weak_keys_dotfiles_and_up_uv`, `ssh_sk_review_remediation_up_uv_flags_and_inner_sig_blob_truncation`, `ssh_sk_signer_fails_closed_on_command_error_bad_pem_or_mismatched_output`, `ssh_sk_signer_invokes_exact_ssh_keygen_args_and_verifies_heterogeneous_chain_end_to_end`, `ssh_sk_signer_rejects_non_utf8_key_path`, `ssh_sk_signer_signs_and_verifies_revocation_via_registry`, `ssh_sk_signer_uses_original_handle_for_signing`, `verifier_rejects_missing_up_bit_wrong_namespace_reserved_hash_magic_version_and_trailing_bytes`, `verifier_rejects_tampered_envelope_wrong_assurance_hex_encoding_and_truncation`
- `Running tests/verified_evidence_tests.rs [verified_evidence_tests]` (50): `assertions::hf107_assertion_binding_direct_registry_matched_and_stale`, `assertions::hf107_assertion_binding_fido2_and_unregistered_custom`, `assertions::hf107_assertion_binding_outer_chain_and_revocation_paths`, `assertions::hf107_attachment_postconditions_callback_and_syntax_errors`, `assertions::hf107_attachment_postconditions_exact_syntax_and_competing_faults`, `assertions::hf107_attachment_postconditions_legacy_precedence_and_pre_reseal`, `assertions::hf107_attachment_postconditions_malformed_hex_stages`, `assertions::hf107_attachment_postconditions_revocation_by_source`, `assertions::hf107_attachment_postconditions_shape_vs_words_and_bounds`, `assertions::hf107_attachment_postconditions_words_and_wrong_envelope`, `assertions::hf107_authenticate_evidence_malformed_signature_vectors`, `assertions::hf107_bulk_and_snapshot_distinct_and_same_id_orders`, `assertions::hf107_bulk_and_snapshot_same_id_replacement_and_merge`, `assertions::hf107_concurrent_results_early_failure_and_stuck_child_deadline`, `assertions::hf107_concurrent_results_grants`, `assertions::hf107_concurrent_results_revocations`, `compatibility::hf107_downstream_examples`, `compatibility::hf107_downstream_examples_ignore_stale_pairs_when_current_build_present`, `compatibility::hf107_downstream_examples_mixed_layout_uses_active_build_unit`, `compatibility::hf107_downstream_resolver_rejects_each_unusable_candidate`, `compatibility::hf107_v1_envelopes_48_literal_codec_controls`, `compatibility::hf107_v1_envelopes_canonical_assurances_and_actor_kinds`, `compatibility::hf107_v1_envelopes_delayed_key_proof_18_comparisons`, `compatibility::hf107_v1_envelopes_fido2_max_size_excess_and_rp_hash`, `compatibility::hf107_v1_envelopes_historical_authorization_36_matrix`, `compatibility::hf107_v1_envelopes_historical_authorization_nonempty_36`, `compatibility::hf107_v1_envelopes_historical_raw_vectors_and_serde_guards`, `compatibility::hf107_v1_envelopes_inclusive_limits_and_invalid_shapes`, `compatibility::hf107_v1_envelopes_key_revocation_90_and_delayed_18_comparisons`, `compatibility::hf107_v1_envelopes_noncanonical_labels_postconditions_and_canonical_kinds`, `compatibility::hf107_v1_envelopes_org_and_attributed_fido2_and_ed25519_matrix`, `compatibility::hf107_v1_envelopes_org_and_attributed_fido2_matrix`, `compatibility::hf107_v1_envelopes_positional_and_48_literal_codec_controls`, `compatibility::hf107_v1_envelopes_serde_unknown_and_duplicate_assurance`, `compatibility::hf107_v1_envelopes_structural_equality_and_bidirectional_inequality`, `properties::hf107_requirement_matrix_decoded_subject_and_property_mismatch`, `properties::hf107_requirement_matrix_decoded_subject_mismatch`, `properties::hf107_requirement_matrix_dual_claims_and_swapped_issuer_statements`, `properties::hf107_requirement_matrix_dual_claims_and_swapped_issuer_statements_revocation`, `properties::hf107_requirement_matrix_non_signature_does_not_satisfy_signature`, `properties::hf107_requirement_matrix_qes_label_still_refused_on_ed25519`, `properties::hf107_requirement_matrix_revocation_seal_authority`, `properties::hf107_requirement_matrix_revocation_sig_authority`, `properties::hf107_requirement_matrix_wallet_and_qes_isolation`, `properties::hf107_subject_components_human_and_org_peers`, `properties::hf107_subject_components_org_competing_and_agent_service`, `properties::hf107_subject_components_org_peer_mismatch`, `properties::hf107_subject_components_registry_qualified_order`, `properties::hf107_subject_components_sig_seal_union_32_cases`, `properties::hf107_subject_components_wrong_kind_and_origin_precedence`
- `Running tests/webauthn_p256_tests.rs [webauthn_p256_tests]` (2): `touch_id_bridge_refusals_are_typed_and_never_yield_a_mandate`, `touch_id_bridge_signature_verifies_through_every_public_verifier`
- `Running unittests src/lib.rs [handfest_approver]` (37): `client::tests::connect_with_deadline_bounds_blocking_connect_and_handles_edge_cases`, `client::tests::request_signature_carries_pre_connect_deadline_into_write_and_read`, `client::tests::request_signature_rejects_accepted_timeout_when_monotonic_clock_overflows`, `client::tests::request_signature_rejects_timeouts_exceeding_max_timeout`, `client::tests::request_signature_shares_single_deadline_across_slow_write_and_read_deterministically`, `daemon::tests::handle_stream_fails_closed_when_accepted_timeout_overflows_monotonic_clock`, `daemon::tests::serve_until_restores_listener_blocking_mode_after_normal_stop_and_serve_error`, `prompt::tests::tty_prompt_accepts_exact_yes_and_rejects_other_replies`, `socket::tests::ancestor_ownership_allows_root_or_parent_owner_and_rejects_third_party`, `socket::tests::bind_cleans_up_socket_on_first_post_bind_metadata_error_but_preserves_foreign_file`, `socket::tests::bind_post_chmod_detects_device_change_and_preserves_real_replacement_entries`, `socket::tests::bind_preserves_live_replacement_listener_on_first_post_bind_metadata_error`, `socket::tests::bind_refuses_post_bind_non_socket_or_symlink_and_cleans_up_on_chmod_error`, `socket::tests::bind_rejects_resolved_relative_path_with_invalid_utf8_or_control_chars`, `socket::tests::bind_rejects_trailing_slash_dot_parent_components_root_and_bad_cwd`, `socket::tests::bind_rejects_untrusted_ancestor_and_parent_owners_before_creating_socket`, `socket::tests::bind_resolves_relative_socket_path_once_and_drops_resolved_absolute_path`, `socket::tests::current_euid_parsers_and_host_lookup_work_and_fail_closed`, `socket::tests::deadline_stream_writer_and_reader_share_single_overall_budget`, `socket::tests::near_max_instant_reaches_upper_bound_from_low_uptime_instants`, `socket::tests::resolve_euid_covers_malformed_proc_and_id_fallback_outcomes`, `socket::tests::resolve_euid_handles_non_utf8_proc_status_and_fails_closed_on_errors_and_id_fallback`, `socket::tests::run_trusted_id_command_clears_env_and_passes_dash_u`, `socket::tests::stale_socket_recheck_rejects_replaced_inode`, `socket::tests::untrusted_ancestor_diagnostic_is_accurate_for_root_parent_and_non_root_daemon`, `tmux::tests::has_desktop_display_with_covers_display_wayland_empty_unset_and_macos`, `tmux::tests::parse_tmux_client_list_filters_control_readonly_rejects_cr_and_picks_most_recent`, `tmux::tests::popup_prompt_approves_unambiguous_single_yes_on_eof_or_quiet_tty`, `tmux::tests::popup_prompt_fails_closed_with_io_error_when_stdin_reader_panics_after_yes`, `tmux::tests::popup_prompt_rejects_split_read_multiline_paste_and_never_writes_approved`, `tmux::tests::popup_prompt_times_out_when_remaining_below_trailing_input_window`, `tmux::tests::read_display_bounded_stops_at_max_bytes_plus_one`, `tmux::tests::read_display_file_fails_closed_on_missing_directory_empty_oversized_and_invalid_utf8`, `tmux::tests::system_bounded_runner_kills_and_reaps_timed_out_subprocess`, `tmux::tests::system_bounded_runner_times_out_when_descendant_holds_pipes_open`, `tmux::tests::timeout_ms_floor_clamps_strictly_within_remaining_and_max_timeout`, `tmux::tests::tmux_popup_timeout_issues_dash_c_dismissal_and_ignores_dismiss_errors`
- `Running unittests src/main.rs [handfest_approver]` (4): `tests::cli_parses_gpg_piv_and_rejects_invalid_combinations`, `tests::cli_parses_local_ssh_and_fido2_signers`, `tests::cli_parses_webauthn_p256_and_its_biometric_key_alias`, `tests::internal_popup_invocation_parses_and_rejects_invalid_timeout_or_missing_display`
- `Running tests/daemon_tests.rs [daemon_tests]` (14): `canonical_expansion_past_max_response_frame_rejected_before_prompt_or_sign`, `daemon_rejects_timeouts_exceeding_max_timeout_and_accepts_max_timeout`, `daemon_serializes_concurrent_requests_one_at_a_time`, `happy_path_canonicalizes_non_canonical_draft_prompts_and_returns_verified_mandate`, `invalid_requests_are_rejected_before_prompting_or_signing`, `oversized_denial_and_prompt_error_messages_are_truncated_to_bounded_utf8`, `oversized_signed_response_falls_back_to_internal_error_instead_of_dropping_connection`, `prompt_error_signing_error_and_timeout_fail_closed`, `serve_forever_handles_two_sequential_requests_end_to_end`, `serve_until_restores_listener_blocking_mode_for_subsequent_serve_one`, `slow_drip_client_exceeds_overall_deadline_and_timeout_is_forwarded_to_prompt`, `stalled_client_triggers_socket_read_timeout_without_prompting`, `tty_deny_eof_empty_and_wrong_input_never_invoke_signer_over_socket`, `unicode_wysiwys_spoofing_in_request_is_rejected_over_socket_before_prompting`
- `Running tests/prompt_and_signer_tests.rs [prompt_and_signer_tests]` (12): `desktop_prompt_enforces_default_cancel_timeouts_and_exact_osascript_match`, `desktop_prompt_osascript_passes_text_via_argv_and_fails_closed`, `desktop_prompt_zenity_handles_approve_deny_timeout_and_errors`, `prompt_view_and_osascript_error_branches_fail_closed`, `signer_config_defaults_and_boxed_signer_delegate_cleanly`, `tty_prompt_approves_only_exact_yes_and_fails_closed_otherwise`, `tty_prompt_drains_truncated_oversized_multiline_tail_so_subsequent_prompt_never_approves`, `tty_prompt_fails_closed_on_eof_without_newline_and_multi_line_buffered_input`, `tty_prompt_maps_interrupt_to_deny_and_other_io_to_error`, `tty_prompt_rejects_pretyped_multi_line_buffers`, `wysiwys_prompt_view_rejects_ansi_newlines_bidi_inverted_window_and_mismatched_id`, `wysiwys_prompt_view_rejects_mismatched_signer_key_and_valid_canonical_bidi_display_name`
- `Running tests/protocol_tests.rs [protocol_tests]` (11): `frame_reader_poisons_on_mid_line_eof_and_oversized_eof_blocking_file_append_smuggling`, `frame_reader_poisons_on_partial_line_io_error_and_blocks_tail_smuggling`, `frame_reader_poisons_when_oversized_line_exceeds_drain_limit`, `protocol_covers_remaining_error_variants_and_display_messages`, `protocol_enforces_request_response_size_headroom`, `protocol_rejects_oversized_truncated_utf8_and_control_byte_frames`, `protocol_rejects_unicode_wysiwys_spoofing_in_mandate_and_anchor_id`, `protocol_rejects_unknown_fields_duplicate_keys_and_invalid_request_semantics`, `protocol_roundtrips_requests_and_all_response_variants`, `read_frame_line_drains_oversized_tail_so_json_tail_is_never_smuggled`, `sign_response_validate_rejects_malformed_approved_denied_and_error_fields`
- `Running tests/socket_and_client_tests.rs [socket_and_client_tests]` (20): `bound_socket_enforces_permissions_symlink_safety_and_stale_cleanup`, `bound_socket_rejects_bad_paths_and_daemon_new_rejects_bad_config`, `bound_socket_rejects_symlinked_and_non_sticky_world_writable_ancestors`, `client_enforces_deadline_when_listener_backlog_is_full`, `client_enforces_overall_request_deadline_against_slow_drip_peer`, `client_enforces_verify_verifier_postconditions_against_buggy_verifier`, `client_rejects_mismatched_mandate_window_bad_draft_and_missing_socket`, `client_rejects_overflowing_timeout_without_hanging`, `client_rejects_tampered_mismatched_and_empty_responses_from_rogue_socket`, `client_shared_deadline_bounds_silent_peer_write_plus_read`, `hf107_approver::hf107_approver_evidence_bounded_peer_cancel_and_stuck_child`, `hf107_approver::hf107_approver_evidence_each_window_bound_must_match`, `hf107_approver::hf107_approver_evidence_issuer_and_subject_controls`, `hf107_approver::hf107_approver_evidence_matched_and_swapped_both_origins`, `hf107_approver::hf107_approver_evidence_signed_subject_controls_both_directions`, `hf107_approver::hf107_approver_evidence_verifier_refusal_keeps_typed_cause`, `hf107_approver::hf107_client_error_display_and_source`, `hf107_downstream_client_error_example`, `hf107_downstream_client_error_ignores_stale_metadata`, `hf107_downstream_client_error_mixed_layout_uses_active_build_unit`
- `Running tests/tmux_and_auto_prompt_tests.rs [tmux_and_auto_prompt_tests]` (11): `auto_prompt_covers_all_three_branches_and_re_evaluates_per_request`, `tmux_internal_popup_binary_enforces_timeout`, `tmux_internal_popup_binary_rejects_nul_and_missing_display`, `tmux_internal_popup_binary_rejects_two_separate_stdin_writes_yes_then_no`, `tmux_internal_popup_binary_times_out_when_yes_arrives_with_less_than_25ms_remaining`, `tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup`, `tmux_prompt_fails_closed_on_missing_empty_denied_yes_and_nonzero_exit`, `tmux_prompt_fails_closed_on_tmux_stderr_oversized_and_non_file_result`, `tmux_prompt_fails_closed_when_no_attached_client_or_invalid_client`, `tmux_prompt_passes_millisecond_timeout_never_exceeding_remaining_budget`, `tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent`
- `Running tests/webauthn_p256_tests.rs [webauthn_p256_tests]` (3): `daemon_fails_closed_when_the_biometric_bridge_refuses_or_skips_verification`, `daemon_signs_with_the_biometric_bridge_only_after_operator_approval`, `signer_resolution_fails_closed_on_bad_credentials_and_unsupported_hosts`
- `Running unittests src/main.rs [handfest]` (45): `facts::tests::plain_decimals_with_redundant_trailing_zeros_match_scientific_spelling`, `facts::tests::rejects_duplicate_keys_everywhere_including_objects_inside_arrays`, `facts::tests::rejects_negative_zero_and_leading_zero_integers_and_decimals_consistently`, `facts::tests::zero_significand_with_huge_exponent_parses_as_exact_zero`, `init::tests::init_rejects_corrupt_ledger_non_file_paths_and_invalid_names`, `init::tests::profile_schema_rejects_unknown_fields`, `init::tests::reject_git_worktree_catches_git_dir_and_file`, `init::tests::resolve_init_dir_precedence_and_empty_rejection`, `init::tests::shell_quote_handles_safe_and_special_strings`, `keyid::tests::principal_key_args_into_source_and_signer_kind_flags`, `keyid::tests::resolve_principal_key_rejects_malformed_inputs_fail_closed`, `keyid::tests::resolve_principal_key_succeeds_for_all_five_interfaces`, `keyid::tests::resolve_principal_key_supports_ssh_sk_p256`, `keyid::tests::resolve_principal_key_supports_webauthn_p256_and_rejects_malformed_credentials`, `policy_check::tests::classify_errors_maps_every_mapping_error_variant`, `sign::tests::resolve_signer_loads_ed25519_and_rejects_bad_inputs`, `sign::tests::resolve_signer_loads_fido2_cred_and_rejects_bad_inputs`, `sign::tests::sign_canonical_with_signer_accepts_non_ed25519_boxed_signer`, `tests::audit_snapshot_with_witness_reports_storage_error_on_sidecar_path_permission_loss`, `tests::classify_existing_ledger_open_error_maps_all_variants`, `tests::classify_witness_audit_error_maps_all_variants`, `tests::cli_sign_flags_enforce_mutual_exclusion_and_default_anchor_id`, `tests::cli_sign_flags_reject_conflict_or_missing_and_parse_keyid`, `tests::cmd_audit_with_registry_rejects_malformed_expected_checkpoint_and_real_signed_revocation_substitution`, `tests::cmd_audit_with_registry_verifies_witness_and_detects_rollback`, `tests::execute_audit_with_registry_reports_forged_revocation_sig_as_structured_error`, `tests::execute_audit_with_registry_reports_stationary_duplicate_checkpoint_as_structured_error`, `tests::hf107_checked_empty_revocation_source_fails_before_verification`, `tests::hf107_cli_unit::hf107_cli_cutoffs_production_snapshot_identical_proofs`, `tests::hf107_cli_unit::hf107_cli_cutoffs_production_snapshot_unequal_ends_and_identical_proofs`, `tests::hf107_cli_unit::hf107_cli_cutoffs_self_renunciation_all_sources`, `tests::hf107_cli_unit::hf107_cli_error_propagation`, `tests::hf107_cli_unit::hf107_file_refusals_and_ledger_classifiers`, `tests::hf107_cli_unit::hf107_ledger_classifiers`, `tests::hf107_cli_unit::hf107_stored_signature_refusal`, `tests::hf107_cli_unit::hf107_verify_refuses_unusable_system_clock`, `tests::hf107_downstream_ledger_error_example`, `tests::hf107_downstream_ledger_error_ignores_stale_metadata`, `tests::hf107_downstream_ledger_error_mixed_layout_uses_active_build_unit`, `tests::resolve_signer_loads_ed25519_and_rejects_bad_inputs`, `tests::resolve_signer_loads_ssh_sk_pub_and_companion_pub`, `tests::resolve_signer_supports_ssh_sk_p256_pub_and_companion_handle`, `tests::run_sign_rejects_missing_or_both_key_sources_defensively`, `tests::sign_canonical_with_signer_accepts_non_ed25519_boxed_signer`, `tests::ssh_sk_read_observer::ssh_sk_companion_lookup_observes_reads_at_both_entry_points`
- `Running tests/cli_tests.rs [cli_tests]` (15): `audit_missing_ledger_does_not_create_file_and_reads_readonly_dir`, `check_missing_policy_map_file_emits_invalid_policy_map`, `check_policy_map_mode_shares_mcp_codec_and_emits_typed_mapping_errors`, `check_policy_map_rejects_invalid_utf8_stdin_before_opening_ledger`, `check_rejects_conflicting_policy_map_and_facts_flags`, `check_require_existing_ledger_accepts_initialized_ledger_and_prevents_quota_reset`, `check_require_existing_ledger_maps_symlink_cycle_and_0000_ledger_to_storage_error`, `check_require_existing_ledger_rejects_missing_zero_byte_and_empty_schema`, `check_require_existing_ledger_rejects_readonly_0444_ledger_with_storage_error`, `cli_keyid_and_sign_ssh_key_fail_closed_on_bad_inputs`, `end_to_end_keygen_fmt_sign_verify_check_and_audit`, `exact_decimal_facts_and_fifo_path_support`, `keygen_overwriting_world_readable_file_enforces_0600`, `ssh_sk_end_to_end_keyid_sign_verify_check_and_audit`, `verify_rejects_widened_child_and_audit_without_actor_key_succeeds`
- `Running tests/fido2_cli_tests.rs [fido2_cli_tests]` (4): `cli_fido2_explicit_device_and_mixed_delegation_chain`, `cli_fido2_sign_verify_check_and_audit_end_to_end`, `cli_sign_fido2_flag_conflicts_and_bad_credential_json`, `cli_sign_fido2_rejects_mismatched_mandate_signer`
- `Running tests/keyid_init_cli_tests.rs [keyid_init_cli_tests]` (5): `cli_init_bootstrap_permissions_and_public_only_profile`, `cli_init_rerun_is_idempotent_and_preserves_agent_key_and_consumed_quotas`, `cli_init_supports_openpgp_default_home_and_enforces_git_worktree_guard`, `cli_init_supports_ssh_sk_fido2_piv_and_reuses_explicit_agent_key`, `cli_keyid_supports_all_five_interfaces_and_rejects_conflicts`
- `Running tests/piv_cli_tests.rs [piv_cli_tests]` (3): `cli_piv_fails_closed_on_empty_pin_env_tool_exit_and_flag_conflicts`, `cli_piv_sign_verify_check_and_audit_end_to_end`, `cli_piv_supports_custom_flags_and_env_pin_without_leaking_secret_on_argv`
- `Running tests/request_cli_tests.rs [request_cli_tests]` (3): `handfest_request_exits_nonzero_on_denial_and_never_writes_out_file`, `handfest_request_prints_json_to_stdout_when_out_omitted_and_rejects_zero_timeout`, `handfest_request_writes_verified_signed_mandate_on_approval`
- `Running tests/revocation_cli_tests.rs [revocation_cli_tests]` (18): `cli_revoke_refuses_absent_ledger_and_sidecar_out_paths_before_any_write`, `cli_revoke_target_key_effective_now_stdout`, `cli_revoke_verify_check_and_audit_end_to_end`, `cli_verify_effective_time_third_party_dos_and_target_key_stdout`, `duplicate_cutoffs::restarting_does_not_promote_the_transient_file`, `duplicate_cutoffs::same_id_does_not_skip_signature_binding_or_window_validation`, `duplicate_cutoffs::valid_file_cannot_hide_corrupt_history_or_unauthenticated_stored_signature`, `duplicate_cutoffs::verify_and_check_agree_for_each_target_file_order_and_storage_assignment`, `hf107_check_refuses_bad_facts_and_missing_chain`, `hf107_cli_int::hf107_authenticated_writes_fido2_and_claims_only`, `hf107_cli_int::hf107_cli_cutoffs_companion`, `hf107_cli_int::hf107_cli_cutoffs_identical_proofs`, `hf107_cli_int::hf107_cli_cutoffs_orig_and_empty`, `hf107_cli_int::hf107_cli_cutoffs_unequal_ends`, `hf107_prepare_reads_candidate`, `hf107_verify_judges_revocations_by_system_clock_without_now`, `hf107_verify_refuses_parented_root_missing_input_and_bad_now`, `hf107_write_and_read_row`
- `Running tests/ssh_sk_p256_cli_tests.rs [ssh_sk_p256_cli_tests]` (2): `cli_keyid_and_init_support_ssh_sk_p256_via_pub_and_companion_handle`, `cli_ssh_sk_p256_end_to_end_sign_verify_check_revoke_and_audit`
- `Running tests/webauthn_p256_cli_tests.rs [webauthn_p256_cli_tests]` (4): `cli_keyid_and_init_support_webauthn_p256_and_the_biometric_key_alias`, `cli_refuses_touch_only_assertions_replays_and_helper_failures`, `cli_touch_id_bridge_fails_closed_off_macos_before_running_any_helper`, `cli_webauthn_p256_end_to_end_sign_delegate_check_revoke_and_audit`
- `Running tests/witness_cli_tests.rs [witness_cli_tests]` (9): `audit_verify_witness_accepts_deny_only_ledger_without_sidecar`, `audit_verify_witness_emits_structured_json_for_missing_truncated_and_invalid_actor_key`, `audit_verify_witness_malformed_expected_checkpoint_emits_structured_json_error`, `audit_verify_witness_maps_permission_denied_ledger_to_storage_error_json`, `default_witness_none_creates_no_sidecar_and_verify_witness_fails_closed_when_missing`, `ots_witness_flags_fail_closed_when_feature_not_compiled`, `revoke_out_rejects_hardlink_and_two_hop_symlinks`, `revoke_out_rejects_ledger_and_all_sidecar_paths_without_clobbering`, `revoke_out_rejects_symlink_cycle_and_standalone_nofollow_symlink`
- `Running unittests src/lib.rs [handfest_core]` (52): `ast::decimal::discrete_count_contract::adjacent_and_skipped_bands`, `ast::decimal::discrete_count_contract::inclusive_partial_lengths_and_checked_sum`, `ast::decimal::discrete_count_contract::scale_precedes_order_and_equivalent_encodings_count_once`, `ast::hex_tests::lower_hex_roundtrip_and_rejection`, `base64::tests::decode_rejects_malformed_and_non_canonical_inputs`, `base64::tests::rfc4648_vectors_and_all_byte_values_round_trip`, `envelope::tests::hf107_hex_length_boundaries_exact_and_bounded`, `envelope::tests::hf107_hex_length_boundaries_framing_and_error_display`, `envelope::tests::hf107_payload_capacity_allocation_limit`, `evidence::tests::hf107_checked_empty_required_header_keeps_the_missing_line_and_cursor`, `evidence::tests::hf107_opaque_debug`, `evidence::tests::hf107_sealing_and_binding_error_display_and_sources`, `exact_json::tests::enforces_max_depth_on_empty_containers_at_entry`, `exact_json::tests::json_number_validates_tokens_and_serializes_single_line`, `exact_json::tests::parses_and_serializes_full_rfc8259_values_and_escapes`, `exact_json::tests::reject_unknown_keys_returns_typed_unknown_key_error`, `exact_json::tests::rejects_duplicate_keys_at_all_nesting_levels_including_arrays`, `exact_json::tests::rejects_string_escape_and_surrogate_errors`, `exact_json::tests::rejects_syntax_and_depth_errors`, `json_num::tests::canonical_int_and_decimal_helpers_reject_negative_zero_and_leading_zeros`, `json_num::tests::decimal_min_max_and_overflow_boundaries_are_exact`, `json_num::tests::malformed_integer_fraction_exponent_and_scanner_branches_fail_closed`, `lattice::domain::interval_probe_counts::decimal_adjacent_pair`, `lattice::domain::interval_probe_counts::decimal_interior_gap`, `lattice::domain::interval_probe_counts::decimal_nonadjacent`, `lattice::domain::interval_probe_counts::decimal_undersized`, `lattice::domain::interval_probe_counts::decimal_width`, `lattice::domain::interval_probe_counts::defensive_reversed_bounds_refuse_before_lookup`, `lattice::domain::interval_probe_counts::incomplete_and_string_bounds_do_not_prove_membership`, `lattice::domain::interval_probe_counts::integer_billion`, `lattice::domain::interval_probe_counts::integer_coverage_and_gap`, `lattice::domain::interval_probe_counts::integer_full_width`, `lattice::domain::interval_probe_counts::integer_one_over_capacity`, `lattice::domain::interval_probe_counts::refuses_empty_parent_before_lookup`, `policy::tests::compile_rejects_deserialized_invalid_policy_map`, `policy::tests::denial_resource_id_preserves_supplied_strings_and_uses_empty_when_missing`, `policy::tests::mapping_error_display_formats_every_variant`, `policy::tests::parse_text_scalar_handles_all_fact_types_and_rejects_invalid_inputs`, `policy::tests::public_policy_decode_and_json_fact_scalar_helpers_work_losslessly`, `policy::tests::rejects_wrong_types_missing_facts_and_invalid_policy_configs`, `policy::tests::serde_deserialize_rejects_duplicate_map_keys`, `policy::tests::single_pass_exact_json_decoder_accepts_aliases_and_null_optionals`, `policy::tests::single_pass_exact_json_decoder_rejects_malformed_shapes`, `policy::tests::typed_scalar_parses_decimal_and_timestamp_at_boundary_and_roundtrips_json`, `receipt::codec::tests::collection_reservation_traces`, `receipt::codec::tests::destination_layout_boundaries_and_actual_decode_injection`, `receipt::codec::tests::private_accumulator_and_sealing_match_oracle_across_scales_and_orders`, `receipt::codec::tests::private_accumulator_unequal_length_keys_and_group_orders`, `receipt::codec::tests::protected_refusal_variants_retain_their_wire_codes`, `receipt::codec::tests::utf8_reader_capacity_and_copy_traces`, `receipt::codec::tests::wire_count_conversion_and_recovery`, `tests::assurance_levels_order_monotonically`
- `Running tests/core_tests.rs [core_tests]` (9): `ast_equality_is_canonical_and_order_independent`, `ast_rejects_injection_control_chars_and_invalid_invariants`, `canonical_round_trip_and_idempotence`, `cnl_escapes_timestamps_and_error_rejections`, `decimal_and_timestamp_boundary_round_trips`, `decimal_ordering_and_arithmetic`, `glob_matching_and_subsumption_laws`, `parse_canonical_rejects_non_canonical_order_whitespace_and_pluralization`, `parse_mandate_requires_terminal_lf_after_every_final_clause`
- `Running tests/evidence_tests.rs [evidence_tests]` (24): `hf107_checked_empty_claims_distinguish_presence_alone`, `hf107_cnl_actor_clause_refusals`, `hf107_cnl_delegation_action_and_resource_clause_refusals`, `hf107_cnl_required_lines`, `hf107_cnl_spaces_end_key_and_action_tokens`, `hf107_sealing_and_binding_act_signer_and_proof_fields`, `hf107_sealing_and_binding_direct_target_mandate`, `hf107_sealing_and_binding_direct_target_revocation`, `hf107_sealing_and_binding_first_attachment_and_empty_tokens`, `hf107_sealing_and_binding_individual_proof_mismatches`, `hf107_sealing_and_binding_org_seal_and_ordinary_sig_claim`, `hf107_sealing_and_binding_proof_shape_and_already_attached`, `hf107_sealing_and_binding_remaining_subject_and_sig_claim_branches`, `hf107_sealing_and_binding_simultaneous_shape_and_already_attached`, `hf107_sealing_and_binding_subject_order_and_wrong_kind`, `hf107_sealing_and_binding_view_free_projection_mandate`, `hf107_sealing_and_binding_view_free_projection_mandate_satisfies`, `hf107_sealing_and_binding_view_free_projection_revocation`, `hf107_sealing_and_binding_view_free_projection_revocation_satisfies`, `hf107_sealing_and_binding_view_hex_and_inclusive_bounds`, `hf107_sealing_and_binding_within_origin_claimed_subject_order`, `hf107_sealing_and_binding_within_origin_subject_order`, `hf107_sealing_and_binding_wrong_kind_origin_precedence`, `hf107_typed_spellings`
- `Running tests/gate_tests.rs [gate_tests]` (28): `build_denial_receipt_enforces_rfc3339_timestamp_bounds`, `build_denial_receipt_matches_authorize_hash_and_escapes_fields`, `equal_proof_window_matches_base_denial_and_golden_receipt_hash`, `evaluate_predicate_if_known_covers_context_time_known_and_unknown_facts`, `expired_proof_precedence_pins_independent_golden_chain_ids_and_receipt_hash`, `gate_canonical_determinism_and_byte_for_byte_receipt_replay`, `gate_chain_call_anti_splitting`, `gate_chain_denials`, `gate_chain_permit_and_deterministic_receipt_chaining`, `gate_decimal_predicate_denial_replays_identically_across_scales`, `gate_denies_leaf_proof_signer_mismatch_and_broken_attenuation`, `gate_fails_closed_on_out_of_range_fact_timestamps`, `gate_fails_closed_on_out_of_range_now_timestamps`, `gate_permits_bounded_discrete_interval_attenuated_from_parent_in_set`, `gate_permits_exact_representable_boundary_sum_quota`, `gate_rejects_action_control_characters_and_escapes_receipts`, `gate_rejects_actor_kind_reclassification_on_handoff`, `gate_rejects_negative_prior_quota_snapshot_sums`, `gate_rejects_resource_control_characters_and_escapes_receipts`, `gate_sum_quota_anti_splitting_and_fail_closed`, `gate_wide_integer_interval_attenuation`, `validate_proof_shape_checks_anchor_id_timestamps_and_ordering`, `verify_chain_runtime_checks_basic_chain_timestamp_and_identity_guards`, `verify_chain_runtime_rejects_bad_anchor_id_and_validity_windows`, `verify_chain_runtime_rejects_out_of_range_proof_window_bounds`, `verify_chain_runtime_rejects_single_hop_root_with_parent`, `verify_chain_structure_and_multi_hop_runtime_typed_errors`, `verify_proofs_checks_signer_and_actor_kind_before_proof_shape_bounds`
- `Running tests/lattice_tests.rs [lattice_tests]` (14): `lattice_bounded_decimal_interval_implies_in_set`, `lattice_bounded_decimal_transitions_and_interior_gap`, `lattice_bounded_int_and_timestamp_interval_implies_in_set`, `lattice_bounded_integer_cardinality_and_contradiction`, `lattice_enforces_actor_kind_preservation_on_handoff`, `lattice_enforces_rfc3339_timestamp_domain_bounds`, `lattice_prefix_lower_contradictions_and_prefix_bound_implication`, `lattice_prefix_with_lower_bound_implies_shared_upper_prefix`, `lattice_rejects_handoff_hop_action_and_resource_widenings`, `lattice_rejects_predicate_widenings_and_contradictions`, `lattice_rejects_quota_widenings`, `lattice_rejects_unsatisfiable_scalar_boundary_predicates`, `lattice_string_interval_implies_prefix`, `lattice_valid_narrowing_all_five_laws`
- `Running tests/receipt_v2_codec_tests.rs [receipt_v2_codec_tests]` (24): `legacy_denial_reason_is_available_only_through_typed_receipt_fields`, `legacy_public_error_projections_keep_their_typed_ast_causes`, `raw_inputs_have_value_independent_debug_output`, `rehashed_corrupt_domain_is_rejected_before_receipt_version_parsing`, `t005_frozen_one_sum_and_two_sum_vectors_and_inverse_order_refusal`, `t005_t006_repeated_chain_ids_and_max_scale_zero_mantissa`, `t005_t006_unequal_length_keys_and_five_noncanonical_permutations`, `t006_all_five_display_contracts`, `t006_complete_wire_code_table_0_through_255`, `t006_decoder_timestamp_matrix_and_request_sum_key_grammar`, `t006_domain_shape_matrix_and_synthetic_v2_cursor_links`, `t006_exhaustive_raw_and_freshly_hashed_prefix_truncation_sweeps`, `t006_framing_and_receipt_error_display_contracts`, `t006_redacted_actor_charge_key_and_decimal_diagnostics_and_v2_views`, `t006_redacted_decimal_diagnostic_and_v2_views`, `t006_request_and_sum_key_grammar_and_second_actor_scheme`, `t006_signed_and_noncanonical_decimals_and_empty_permit_chain`, `t006_single_charge_and_verdict_mutations_against_original_hash`, `t006_single_field_mutations_against_original_hash_all_fail`, `t006_surplus_body_byte_trailing_bytes_before_hash_check`, `t006_synthetic_v2_cursor_links_and_tip_matrix`, `t006_unterminated_prefixes_and_option_verdict_flags`, `t006_version_header_short_domain_and_flag_matrix`, `v1_inputs_keep_rendered_text_and_refuse_empty_permits_and_downgrades`
- `Running tests/receipt_v2_evidence_tests.rs [receipt_v2_evidence_tests]` (17): `t015_consulted_value_and_identity_mutation_changes_digest`, `t015_final_genesis_max_decimal_and_boolean_vectors`, `t015_five_final_genesis_evidence_and_frame_vectors`, `t015_isolated_scope_18_and_scope_20_absence_vs_explicit_zero`, `t015_isolated_scope_20_sum_absence_vs_explicit_zero`, `t015_multi_item_permit_denial_empty_pregate_and_consulted_sensitivity`, `t015_t016_all_four_root_proof_actor_kinds_and_human_restore`, `t015_t016_distinct_prior_substitution_and_unused_input_invariance`, `t015_t016_per_hop_call_priors_and_all_four_proof_actor_kinds`, `t015_wrong_type_tag_isolation_int_ts_and_bool`, `t016_competing_authoritative_revocations_parity_and_short_circuit`, `t016_confidential_markers_absent_from_encoded_bytes_and_diagnostics`, `t016_empty_and_disjoint_revocations_and_pre_revocation_actor_refusal`, `t016_expired_revocation_proof_parity_and_unread_expiry`, `t016_pre_revocation_actor_refusal_omits_scope_12_for_all_snapshots`, `t016_revocation_non_authoritative_and_competing_authoritative_parity`, `t016_unused_facts_priors_assurance_and_disjoint_revocations_invariance`
- `Running tests/receipt_v2_gate_tests.rs [receipt_v2_gate_tests]` (20): `hf109_mixed_reference_frames`, `marked_request_fields_survive_the_wire_but_never_appear_in_diagnostics`, `string_prefix_is_evaluated_after_the_fact_type_check`, `t013_asymmetric_two_hop_and_distinct_same_key_priors`, `t013_max_positive_i128_decimal_scale_zero_permit`, `t013_mixed_quotas_28_place_delta_zero_vs_absent_and_scale_invariance`, `t013_raw_evaluated_request_fields_on_permit`, `t013_t014_max_decimal_and_repeated_call_bounds`, `t013_t014_repeated_sum_bounds_three_sum_priors_and_raw_evaluated_requests`, `t013_three_sum_priors_in_one_mandate_permit`, `t014_constructor_and_revocation_clock_boundaries`, `t014_empty_chain_clock_cases_on_real_gate`, `t014_facts_from_gt_predicate_and_zero_width_revocation_proof`, `t014_linked_evaluated_denial_after_two_sum_genesis_and_recovery`, `t014_linked_evaluated_denial_and_two_hop_root_vs_child_failures`, `t014_linked_pregate_rejected_text_inclusive_timestamps_and_empty_chain_clocks`, `t014_pregate_exact_rejected_request_text_six_trials`, `t014_pregate_inclusive_timestamps_and_exact_rejected_text`, `t014_raw_evaluated_request_fields_on_three_reached_denials`, `t014_three_sum_priors_isolated_limit_crossings_and_restore`
- `Running tests/receipt_v2_refusal_tests.rs [receipt_v2_refusal_tests]` (20): `t014_attenuation_structural_and_hop_overflow_refusals`, `t014_call_and_sum_quota_first_refusals_codes_20_21_and_23_through_28`, `t014_child_action_selector_refusal_and_merge_permit`, `t014_child_resource_and_action_selector_refusals`, `t014_predicate_contradictions_at_attenuation`, `t014_predicate_first_refusals_codes_16_through_19`, `t014_proof_metadata_and_validity_all_ten_subbranches`, `t014_request_shape_and_selector_precedence`, `t014_runtime_structure_clock_and_actor_refusals`, `t014_selector_precedence_five_rows`, `t014_selector_precedence_four_refusals`, `t016_call_counter_reaches_u64_max_then_refuses_overflow`, `t016_competing_key_revocations_root_and_leaf`, `t016_competing_mandate_and_key_subjects_priority`, `t016_cyclic_key_authority_change`, `t016_shared_key_visits_permit_sets`, `t016_skipped_candidates_before_later_denial`, `t016_skipped_mandate_revocations_role_0_series`, `t016_three_hop_matched_child_mandate`, `t016_three_hop_middle_issuer_revoking_leaf_key`
- `Running tests/revocation_tests.rs [revocation_tests]` (14): `canonical_round_trip_mandate_and_key_with_and_without_reason`, `child_revocation_self_renunciation_and_third_party_dos_defense`, `competing_applicable_distinct_ids_pin_hop_target_and_id_precedence`, `earliest_cutoff_mandate_and_key_targets_all_us1_times_orders_and_rewind`, `key_kill_switch_authority_cascade_and_cycle_defense`, `key_kill_switch_defends_against_cyclic_delegation`, `mandate_revocation_authority_cascade_and_effective_time`, `revocation_grammar_and_canonicality_reject_invalid_inputs`, `revocation_reason_canonicality_and_id_validation`, `revocation_snapshot_validates_proof_bindings_and_rejects_mismatches`, `same_id_admission_validates_before_lookup_and_preserves_snapshot`, `tied_cutoffs_retain_incumbent_and_match_single_statement_controls`, `unauthorized_third_party_and_downstream_mandate_revocations_are_ignored`, `unrelated_unauthorized_and_separate_applicable_ids`
- `Running unittests src/lib.rs [handfest_exec]` (1): `argv::tests::resolve_resource_id_rejects_unconfigured_policy_instead_of_fabricating_empty`
- `Running unittests src/main.rs [handfest_exec]` (3): `tests::cli_error_variants_map_proxy_error_and_runtime_clock_cover_all_paths`, `tests::denied_json_and_cli_errors_are_valid_single_line_json`, `tests::exit_code_conversion_is_fail_closed_for_out_of_range_codes`
- `Running tests/exec_proxy_and_cli_tests.rs [exec_proxy_and_cli_tests]` (9): `decimal_sum_quota_and_revocation_precedence_enforced`, `deny_and_pre_gate_refusals_never_load_secrets_never_exec_and_preserve_quota`, `env_credential_source_through_exec_proxy_injects_and_fails_closed_when_missing`, `handfest_exec_binary_e2e_permit_env_isolation_and_quota_deny`, `handfest_exec_binary_e2e_revocation_and_cli_error_surfaces`, `handfest_exec_binary_e2e_system_clock_denies_expired_mandate`, `os_command_executor_enforces_absolute_path_and_env_clear`, `permit_injects_secrets_prepends_fixed_args_and_redacts_debug`, `permit_with_unreadable_or_insecure_secret_fails_closed_without_executing`
- `Running tests/policy_and_argv_tests.rs [policy_and_argv_tests]` (13): `argv_parsing_maps_all_scalar_types_bool_switches_and_static_fact_precedence`, `argv_parsing_rejects_all_adversarial_and_malformed_inputs`, `argv_parsing_rejects_invalid_scalar_types`, `argv_parsing_rejects_missing_values_control_chars_and_invalid_scalars`, `denial_resource_id_extracts_honestly_without_trusting_duplicates_or_smuggled_args`, `denial_resource_id_validates_numeric_space_and_inline_values`, `fixed_args_rejects_double_dash_separator_and_denial_id_handles_value_flags`, `policy_json_round_trip_compilation_and_file_loading`, `policy_rejects_bad_pass_env_env_secrets_and_static_facts`, `policy_rejects_bad_resource_id_flags_and_env_secrets`, `policy_rejects_duplicate_keys_and_unknown_fields`, `policy_rejects_invalid_security_invariants`, `security_remediation_regressions_fail_closed`
- `Running unittests src/main.rs [handfest_http]` (5): `tests::build_proxy_rejects_invalid_cli_args_policy_and_ledger_paths`, `tests::build_proxy_rejects_missing_corrupt_and_bad_signature_chains_and_revocations`, `tests::build_proxy_succeeds_and_run_reports_bind_failure_on_occupied_port`, `tests::parse_loopback_bind_accepts_loopback_and_rejects_wildcard`, `tests::startup_error_emits_distinct_codes_and_valid_escaped_json`
- `Running tests/curl_transport_tests.rs [curl_transport_tests]` (11): `both_transports_enforce_upstream_request_url_target_and_host_consistency`, `curl_transport_cleans_up_temp_file_on_command_failure_and_enforces_response_caps`, `curl_transport_empty_body_creates_no_temp_file_and_parses_http2_status`, `curl_transport_enforces_tls12_stdin_config_zero_argv_secrets_and_0600_temp_body_cleanup`, `curl_transport_rejects_http_scheme_without_invoking_runner`, `round2_transports_reject_101_excessive_1xx_and_bodyless_payloads`, `round2_transports_reject_forbidden_outbound_headers_fragments_and_htab`, `round3_curl_rejects_bodyless_framing_headers_and_target_fragment_with_clean_url`, `round4_curl_enforces_response_framing_and_content_length_invariants`, `round5_curl_rejects_trailing_header_file_bytes_and_http2_transfer_encoding`, `round6_curl_rejects_one_trailing_byte_past_exact_max_header_bytes_boundary`
- `Running tests/policy_and_http1_tests.rs [policy_and_http1_tests]` (19): `http1_wire_chunked_sanitization_and_roundtrip_work`, `http1_wire_parser_rejects_smuggling_and_enforces_limits`, `path_normalization_and_query_parser_reject_traversal_and_collisions`, `percent_decode_path_segment_handles_utf8_invalid_utf8_c1_controls_and_policy_ctrl_is_invalid_policy`, `policy_map_parses_single_pass_roundtrips_and_extracts_lossless_facts`, `policy_map_rejects_ambiguous_overlapping_and_malformed_routes`, `policy_map_rejects_duplicate_json_keys_unknown_fields_bad_urls_and_ambiguous_routes`, `read_bounded_to_eof_propagates_connection_reset_as_io_error`, `read_http_response_reads_eof_delimited_body_and_enforces_max_size`, `resource_id_and_denial_resource_id_cover_body_field_and_oversized_body`, `resource_id_and_denial_resource_id_cover_static_and_query_sources`, `round2_http1_rejects_101_suppresses_bodyless_payloads_and_blocks_outbound_smuggling`, `round3_body_denial_resource_id_case_collision_and_json_body_refusals`, `round3_http1_wire_enforces_cumulative_1xx_caps_and_outbound_header_validation`, `round3_http1_wire_rejects_bodyless_framing_and_reads_sequential_bodyless_responses`, `round4_forbids_content_type_and_encoding_auth_headers_and_hardens_query_denial_id`, `route_specificity_is_order_independent_and_body_rejects_dup_and_case_colliding_keys`, `single_case_mismatched_query_and_body_keys_trigger_configured_collision_guards`, `upstream_auth_file_source_rejects_relative_and_parent_traversal_paths`
- `Running tests/proxy_e2e_tests.rs [proxy_e2e_tests]` (18): `cli_binary_rejects_non_loopback_and_serves_loopback_requests`, `cli_binary_reports_structured_startup_errors_and_help`, `content_type_charset_enforces_strict_utf8_only_and_rejects_utf7_and_malformed_params`, `custom_header_auth_expired_chain_precedence_and_transport_scheme_guards`, `deny_returns_403_with_receipt_hash_never_hits_upstream_and_never_loads_secret`, `handle_request_validates_headers_and_injected_secret_before_transport`, `permit_injects_bearer_header_strips_client_auth_and_hop_headers_and_records_receipt`, `quota_exhaustion_and_revocation_block_upstream_calls`, `round3_proxy_blocks_connection_content_type_and_encoding_stripping`, `round3_proxy_rejects_invalid_upstream_statuses`, `round4_proxy_maps_upstream_response_postcondition_failure_to_502`, `round4_proxy_rejects_invalid_upstream_response_postconditions`, `round5_proxy_does_not_parse_rejected_json_body_into_denial_resource_id`, `round5_proxy_validates_upstream_reason_and_response_framing_postconditions`, `security_remediations_polyglot_query_interim_and_dup_serde`, `serve_connection_enforces_wire_smuggling_and_relays_loopback_http`, `serve_connection_handles_credential_and_fatal_ledger_errors`, `serve_connection_handles_empty_stream_and_transport_error`
- `Running unittests src/lib.rs [handfest_ledger]` (74): `audit::tests::audit_rejects_missing_tables_and_unexpected_schema_objects`, `audit::tests::quota_calls_and_column_type_helpers_fail_closed`, `audit::tests::record_expected_permit_calls_detects_overflow`, `audit::tests::sqlite_sequence_hwm_covers_missing_table_missing_row_and_null_seq`, `codec::tests::format_resource_escapes_backslashes_quotes_and_control_chars`, `codec::tests::parse_chain_ids_json_rejects_malformed_json_and_bad_mandate_id`, `codec::tests::parse_optional_mandate_id_handles_none_valid_and_invalid`, `codec::tests::parse_verdict_rejects_inconsistent_and_unknown_values`, `lock_probe_test_util::cross_process_lock_probe_helper`, `lock_probe_test_util::cross_process_lock_probe_rejects_missing_or_invalid_env_and_silent_early_return`, `lock_probe_test_util::cross_process_lock_probe_supports_non_utf8_paths`, `preflight::tests::active_handle_guard_refcounts_by_inode_across_hard_links_and_clears_on_drop`, `preflight::tests::cached_rollback_journal_fd_rewinds_to_start_on_repeated_clean_probes`, `preflight::tests::cached_rollback_journal_probe_succeeds_at_deferred_fd_ceiling`, `preflight::tests::deferred_fds_deduplicate_by_inode_read_live_contents_and_clear_only_when_all_drop`, `preflight::tests::file_identity_and_post_open_check_tolerate_in_place_file_growth`, `preflight::tests::inode_change_before_open_cannot_exceed_deferred_fd_cap`, `preflight::tests::inode_swap_at_deferred_fd_cap_retains_fd_and_preserves_posix_lock`, `preflight::tests::inode_swap_to_deferred_fds_only_inode_retains_fd_and_preserves_posix_lock`, `preflight::tests::map_read_only_stat_error_distinguishes_permission_denied_from_other_errors`, `preflight::tests::open_no_follow_read_only_rejects_symlinks_atomically`, `preflight::tests::open_read_only_guarded_rejects_concurrent_path_replacement_and_drops_conn`, `preflight::tests::open_writable_guarded_error_and_deferred_fd_cap_fail_closed`, `preflight::tests::post_open_non_file_guards_and_nonblock_fifo_reject_without_blocking`, `preflight::tests::probe_rollback_journal_once_and_header_inspect_reject_symlinks_via_o_nofollow`, `preflight::tests::read_only_header_and_sidecar_helpers_fail_closed_on_invalid_inputs`, `preflight::tests::reader_only_deferred_fds_retain_until_final_reader_drop`, `preflight::tests::saturated_deferred_fds_after_writer_drop_allows_uncounted_and_caps_tracked_probes`, `preflight::tests::saturated_deferred_fds_after_writer_drop_classifies_symlink_and_fifo_journal_as_integrity`, `preflight::tests::stat_read_only_regular_file_maps_permission_denied_at_symlink_metadata_to_storage`, `preflight::tests::transient_rollback_journal_retry_succeeds_when_journal_clears_and_fails_when_stuck`, `preflight::tests::unix_open_flags_combination_and_symlink_fallback_guard`, `quotas::tests::compute_quota_updates_covers_all_guard_and_dedup_paths`, `quotas::tests::load_quota_snapshot_rejects_negative_calls_and_corrupt_sum`, `schema::tests::canonical_schema_initializes_and_validates_cleanly`, `schema::tests::integrity_check_result_and_error_mapping_fail_closed`, `schema::tests::schema_initialization_is_atomic_on_partial_failure_and_invisible_mid_transaction`, `schema::tests::schema_validation_rejects_missing_duplicate_rebound_and_tampered_objects`, `schema::tests::verify_existing_schema_rejects_empty_db_without_initializing_and_accepts_initialized_db`, `sqlite::tests::active_handle_tracker_refcounts_both_open_and_open_read_only_and_cleans_up_on_drop`, `sqlite::tests::all_write_transactions_reject_rogue_trigger_and_dropped_index_before_dml`, `sqlite::tests::all_write_transactions_verify_schema_integrity_inside_begin_immediate`, `sqlite::tests::audit_snapshot_isolates_concurrent_writer_between_verify_and_track_record`, `sqlite::tests::audit_snapshot_shared_lock_survives_unrelated_writer_drop_with_deferred_fd`, `sqlite::tests::commit_tx_or_rollback_guard_drops_guard_while_exclusive_lock_is_still_held`, `sqlite::tests::concurrent_open_read_only_handles_preserve_posix_shared_lock_and_snapshot_isolation`, `sqlite::tests::duplicate_deferred_fd_on_same_inode_preserves_writer_lock`, `sqlite::tests::duplicate_deferred_fd_preserves_writer_lock_child_helper`, `sqlite::tests::existing_ledger_open_flags_forbid_create_and_fail_on_missing_path`, `sqlite::tests::hardlink_limit_one_child_helper`, `sqlite::tests::hardlink_open_read_only_preserves_writer_lock_and_limit_one_across_processes`, `sqlite::tests::hf107_revocation_count_fault_refuses_insert`, `sqlite::tests::init_rejects_unexpected_journal_mode_and_corrupt_latest_hash`, `sqlite::tests::list_receipts_returns_ordered_verified_receipts_and_fails_closed_on_tamper`, `sqlite::tests::open_configures_delete_journal_full_sync_and_read_only_rejects_writes`, `sqlite::tests::open_existing_and_open_reject_read_only_0444_file_at_open_time`, `sqlite::tests::open_existing_classifies_directory_cannot_open_as_storage_and_missing_as_not_found`, `sqlite::tests::open_existing_maps_permission_denied_parent_dir_to_storage_not_not_found`, `sqlite::tests::open_existing_maps_symlink_cycle_and_0000_ledger_to_storage_not_not_found`, `sqlite::tests::open_read_only_maps_permission_denied_parent_dir_and_file_to_storage`, `sqlite::tests::open_read_only_rejects_wal_via_pragma_even_if_writer_guard_is_active`, `sqlite::tests::reader_only_deferred_fd_child_helper`, `sqlite::tests::reader_only_deferred_fd_retains_and_preserves_shared_lock_with_zero_writers`, `sqlite::tests::record_denial_with_revocations_is_atomic_against_concurrent_revocation_commit`, `sqlite::tests::record_denial_with_revocations_rejects_dropped_index_before_inserting_row`, `sqlite::tests::repeated_audits_dedup_child_helper`, `sqlite::tests::repeated_audits_on_ledger_b_while_writer_a_open_deduplicate_deferred_fd`, `sqlite::tests::schema_verification_precedes_receipt_read_on_non_empty_ledger`, `sqlite::tests::tracked_open_existing_conn_preserves_lock_across_journal_sidecars`, `sqlite::tests::tracked_open_existing_conn_preserves_lock_across_rename`, `sqlite::tests::tracked_open_existing_rename_child_helper`, `sqlite::tests::tracked_open_existing_sidecar_child_helper`, `tests::rusqlite_corrupt_and_notadb_errors_map_to_integrity_while_others_map_to_storage`, `tests::track_record_deserialization_rejects_unknown_fields`
- `Running tests/hardening_and_denial_tests.rs [hardening_and_denial_tests]` (32): `collate_nocase_ddl_tampering_on_quota_sums_is_rejected_on_open_and_audit`, `concurrent_multi_thread_open_on_fresh_database_initializes_schema_cleanly`, `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors`, `corrupt_database_page_header_and_page_size_bytes_map_to_integrity_error`, `dropping_writer_while_reader_holds_shared_lock_preserves_reader_posix_lock`, `dropping_writer_while_reader_remains_preserves_renamed_db_lock_helper`, `dropping_writer_while_reader_remains_preserves_renamed_db_posix_lock`, `integrity_check_catches_index_btree_desync_while_receipts_table_stays_intact`, `lock_probe_test_util::cross_process_lock_probe_helper`, `lock_probe_test_util::cross_process_lock_probe_rejects_missing_or_invalid_env_and_silent_early_return`, `lock_probe_test_util::cross_process_lock_probe_supports_non_utf8_paths`, `open_existing_accepts_valid_initialized_ledger_and_persists_receipts`, `open_existing_preserves_active_sqlite_transaction_locks`, `open_existing_rejects_missing_truncated_non_sqlite_and_empty_schema`, `open_read_only_on_renamed_ledger_preserves_writer_posix_lock`, `open_read_only_rejects_symlink_and_hardlink_sidecars_and_preserves_writer_posix_lock`, `open_read_only_rejects_truncated_non_sqlite_and_live_locked_wal`, `open_read_only_rejects_wal_and_truncated_files_with_zero_sidecars`, `open_read_only_sequential_70_ledgers_helper`, `open_read_only_sequential_audits_prune_deferred_fds_while_reader_open`, `open_rejects_ephemeral_or_uri_paths_and_transitions_existing_wal_db_to_delete`, `record_denial_chains_with_evaluate_and_record_preserves_quotas_and_updates_track_record`, `record_denial_preserves_existing_quota_sums_totals`, `rogue_trigger_is_refused_on_open_before_record_denial_can_fire_it`, `saturated_deferred_fds_after_writer_drop_allows_fresh_audit_helper`, `saturated_deferred_fds_after_writer_drop_allows_fresh_read_only_audit`, `second_reader_on_renamed_db_after_writer_drop_preserves_lock_helper`, `second_reader_on_renamed_db_after_writer_drop_preserves_posix_lock`, `track_record_fails_closed_on_tampered_deny_row`, `verify_integrity_rejects_blob_quota_total_and_empty_permit_chain`, `verify_integrity_rejects_malformed_stored_actor_key`, `verify_integrity_rejects_rogue_triggers_duplicate_quota_keys_blob_and_empty_permit_chain`
- `Running tests/ledger_tests.rs [ledger_tests]` (24): `anti_splitting_calls_across_distinct_child_mandates_in_sqlite`, `audit_snapshot_stays_consistent_under_concurrent_writes`, `child_sum_quota_enforced_directly_below_root_limit`, `concurrent_connections_enforce_delete_journal_and_atomic_quota_without_race`, `cross_process_audit_helper`, `cross_process_read_only_audit_while_parent_holds_open_writer`, `denied_control_char_request_preserves_receipt_integrity_and_negative_quota_rolls_back`, `lock_probe_test_util::cross_process_lock_probe_helper`, `lock_probe_test_util::cross_process_lock_probe_rejects_missing_or_invalid_env_and_silent_early_return`, `lock_probe_test_util::cross_process_lock_probe_supports_non_utf8_paths`, `open_read_only_accepts_committed_persist_mode_zeroed_journal`, `open_read_only_handles_readonly_dir_with_empty_sidecars_and_non_utf8_path`, `open_read_only_never_creates_missing_file_and_audit_snapshot_works`, `open_read_only_on_0444_file_creates_no_sidecars_and_writer_can_append`, `open_read_only_preserves_in_process_posix_locks_on_same_inode`, `open_read_only_rejects_uncheckpointed_wal_through_symlink_and_hot_rollback_journal`, `receipt_ledger_trait_polymorphic_dyn_and_generic`, `root_child_permit_and_deny_persistence_and_reopen`, `sum_quota_atomic_accumulation_across_parent_and_children`, `undeclared_descendant_sum_keys_not_charged_on_unconstrained_root`, `verify_integrity_catches_quota_sums_structural_tampering`, `verify_integrity_catches_sql_tampering_and_missing_rows`, `verify_integrity_catches_tail_deletion_seq_gaps_and_quota_tampering`, `verify_integrity_rejects_duplicate_sqlite_sequence_rows`
- `Running tests/receipt_version_compatibility_tests.rs [receipt_version_compatibility_tests]` (11): `t017_current_v1_emission_matches_prepared_revision_checkpoints`, `t017_current_v1_pregate_emission_matches_prepared_checkpoint`, `t017_downgrade_precedence_hash_before_version_before_link_and_recovery`, `t017_every_v2_reference_row_decodes_to_its_literal_fields`, `t017_frozen_v1_empty_id_pregate_denial_and_empty_permit_refusal`, `t017_frozen_v1_prefix_mixed_cursor_regression_recovery_and_empty_id_denial`, `t017_frozen_v1_prefix_two_v2_successors_and_repeated_version_regression`, `t017_public_v2_evaluated_denial_extends_frozen_v1_prefix`, `t017_public_v2_pregate_denial_extends_frozen_v1_prefix`, `t017_public_v2_producers_extend_frozen_v1_prefix_without_mutating_sqlite`, `t017_v2_reference_fixture_loader_rejects_malformed_missing_extra_and_duplicate_rows`
- `Running tests/revocation_tests.rs [revocation_tests]` (16): `deleting_or_tampering_revocations_fails_audit_and_subsequent_authorization`, `duplicate_cutoffs::both_decisions_share_the_earliest_cutoff_in_either_order_and_source`, `duplicate_cutoffs::corrupt_history_rejects_both_decisions_before_any_write`, `duplicate_cutoffs::denial_only_audit_rejects_call_row_without_permit`, `duplicate_cutoffs::denial_only_audit_rejects_sum_row_without_permit`, `duplicate_cutoffs::each_denial_adds_one_attributed_receipt_and_preserves_every_hops_usage`, `duplicate_cutoffs::reopening_preserves_the_original_envelope_without_promoting_transient_data`, `extra_revocations_merge_with_persisted_revocations`, `hf107_ledger_compat::hf107_row_compatibility_20_pairs_and_corrupt_precedence`, `hf107_ledger_compat::hf107_row_compatibility_pinned_sql_duplicate_conflict_and_corrupt`, `hf107_ledger_compat::hf107_row_record_refuses_damaged_ledger_state`, `persisted_revocation_enforces_atomically_without_consuming_quota`, `record_denial_with_revocations_derives_chain_ids_and_validates_explicit_actor_key`, `record_denial_with_revocations_enforces_precedence_and_tamper`, `rehashed_revocation_row_with_invalid_proof_binding_is_refused_not_dropped`, `updating_or_deleting_revocation_rows_fails_audit`
- `Running tests/witness_rollback_tests.rs [witness_rollback_tests]` (14): `anchored_record_denial_paths_fail_closed_on_rolled_back_db_and_truncated_sidecar`, `atomic_write_acquires_begin_exclusive_before_running_before_commit_hook`, `batch_every_10_pre_insert_rejects_single_row_rollback_and_identical_10th_replay`, `batch_every_policy_enforces_tail_coverage_and_sidecar_presence_on_reads_and_writes`, `batch_every_receipt_threshold_only_fails_closed_for_missing_and_empty_sidecar`, `batch_every_sync_revocations_only_fails_closed_for_missing_and_empty_sidecar`, `checkpoint_count_detects_revocation_only_rollback_with_intact_receipts`, `empty_zero_byte_sidecar_on_deny_only_ledger_allows_first_witnessed_permit`, `healthy_batch_every_below_threshold_allows_missing_and_zero_byte_sidecar`, `record_revocation_pre_insert_rejects_single_row_rollback_and_identical_replay`, `rejects_empty_zero_zero_and_stationary_duplicate_checkpoints`, `shared_read_lock_synchronizes_sidecar_read_with_concurrent_exclusive_writer`, `sidecar_rolls_back_cleanly_when_tx_commit_fails_leaving_no_orphan_record`, `verify_ledger_witness_checkpoints_accepts_anchored_and_read_only_snapshot_ledgers`
- `Running tests/witness_tests.rs [witness_tests]` (19): `batch_every_policy_batches_permits_handles_revocations_and_persists_across_reopen`, `batch_every_rejects_db_rollback_or_truncation_on_every_write_without_writing_row`, `canonical_checkpoint_sidecar_path_classifies_missing_permission_and_symlink_loop_errors`, `checkpoint_digest_is_canonical_domain_separated_and_sensitive_to_every_field`, `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit`, `deny_only_ledger_accepts_absent_or_empty_sidecar_unless_pinned`, `detects_revocation_tip_hash_mismatch_duplicate_seq_and_invalid_record_hash`, `detects_sidecar_tampering_and_missing_sidecar`, `detects_sqlite_truncation_rewrite_and_revocation_rollback`, `disabled_policy_does_not_invoke_witness_kind_and_empty_ledger_verifies_zero`, `disabled_policy_performs_zero_witness_calls_and_creates_no_sidecar`, `idempotent_revocation_replay_performs_zero_redundant_witness_calls`, `symlinked_ledger_resolves_canonical_sidecar_and_rejects_symlink_or_fifo_sidecars`, `sync_strict_anchors_permits_and_revocations_and_fails_closed_on_witness_errors`, `sync_strict_and_batch_roll_back_sqlite_receipt_quota_and_revocation_on_witness_failure`, `sync_strict_tail_truncation_and_expected_checkpoint_head`, `tampered_prev_record_hash_record_hash_non_monotonic_and_zero_receipt_hash_fail_closed`, `witness_kind_and_proof_validation_rejects_malformed_inputs`, `zero_private_receipt_or_revocation_fields_leak_to_witness_or_sidecar`
- `Running unittests src/lib.rs [handfest_mcp]` (44): `adapters::tests::proxy_error_preserves_typed_chain_structure_error`, `adapters::tests::verify_mandate_chain_rejects_empty_signed_chain`, `exact_json::tests::canonical_json_number_compares_losslessly`, `exact_json::tests::parse_canonical_json_int_enforces_strict_grammar_and_rejects_negative_zero`, `exact_json::tests::serializer_preserves_numbers_escapes_control_chars_and_supports_deep_nesting`, `framing::tests::client_envelope_rejects_malformed_versions_methods_and_ids`, `framing::tests::client_envelope_rejects_response_fields_and_primitive_params`, `framing::tests::closed_envelope_keys_reject_case_colliding_and_unknown_top_level_fields`, `framing::tests::error_object_guard_requires_closed_keys_integer_code_and_string_message`, `framing::tests::fail_upstream_line_read_handles_all_error_variants`, `framing::tests::jsonrpc_id_restricts_numbers_to_plain_ieee754_safe_integers`, `framing::tests::jsonrpc_id_spelling_and_exact_json_roundtrip`, `framing::tests::read_bounded_line_accepts_exact_limit_payload_with_lf_and_crlf_across_chunk_splits`, `framing::tests::read_bounded_line_rejects_bare_cr_and_accepts_clean_crlf`, `framing::tests::read_bounded_line_rejects_invalid_utf8_with_newline_and_at_eof`, `framing::tests::read_bounded_line_retries_eintr_mid_frame`, `framing::tests::upstream_frame_rejects_malformed_versions_methods_params_and_ids`, `framing::tests::upstream_response_id_matches_exact_safe_integers_and_rejects_negative_zero_or_fractional`, `framing::tests::upstream_response_id_scales_positive_exponents_and_checks_safe_range`, `framing::tests::validate_optional_meta_checks_object_shape_and_nested_keys`, `framing::tests::write_raw_line_refuses_embedded_cr_or_lf`, `framing::tests::write_raw_line_retries_eintr_on_write_and_flush`, `reloader::tests::content_digest_fingerprint_detects_same_size_same_mtime_replacement`, `reloader::tests::nonblocking_open_never_blocks_on_fifo_and_rejects_via_fstat_and_pre_stat`, `reloader::tests::post_read_fd_to_path_identity_check_rejects_mid_read_symlink_swap`, `reloader::tests::read_regular_open_file_rejects_pipe_fd_before_reading`, `session::tests::client_eof_arms_shutdown_deadline_and_exits_on_timeout_in_run`, `session::tests::duplicate_active_and_queued_request_ids_rejected_at_admission`, `session::tests::non_object_frames_on_both_sides_and_unsolicited_idle_response_refuse_cleanly`, `session::tests::post_eof_armed_deadline_timeout_returns_ok_when_writer_has_no_error`, `session::tests::post_eof_armed_deadline_timeout_surfaces_broken_pipe`, `session::tests::post_eof_drain_timeout_in_run_loop_surfaces_broken_pipe`, `session::tests::queued_client_frame_cap_returns_invalid_request_and_protocol_error`, `session::tests::with_max_line_bytes_rejects_zero_and_accepts_positive`, `transport::tests::finish_writer_drops_full_event_channel_without_deadlock_and_preserves_raw_os_error`, `transport::tests::live_writer_failure_preserves_raw_os_error_via_event_and_take_writer_error`, `transport::tests::poll_upstream_eof_bounds_buffered_events_to_event_channel_bound`, `transport::tests::poll_upstream_eof_detects_bare_cr_in_o1_even_when_buffered_events_and_event_rx_are_full`, `transport::tests::poll_upstream_eof_detects_eof_in_o1_even_when_buffered_events_and_event_rx_are_full`, `transport::tests::poll_upstream_eof_detects_upstream_read_error_as_terminal_and_extracts_it`, `transport::tests::poll_upstream_eof_detects_write_failure_behind_buffered_notification_in_fifo_order`, `transport::tests::recv_event_enforces_expired_deadline_before_popping_buffered_or_queued_events`, `transport::tests::send_upstream_fails_closed_when_pending_overflow_reaches_cap`, `transport::tests::send_upstream_never_blocks_when_writer_queue_is_full_and_wakes_on_drain`
- `Running unittests src/main.rs [handfest_mcp]` (2): `tests::parse_upstream_command_rejects_empty_slice_and_empty_cmd`, `tests::startup_error_emits_distinct_codes_and_valid_escaped_json`
- `Running tests/case_collision_tests.rs [case_collision_tests]` (10): `case_a_client_envelope_rejects_case_colliding_top_level_keys_with_32600`, `case_b_tools_call_rejects_smuggled_params_and_case_colliding_arguments`, `case_c_upstream_tools_list_rejects_smuggled_result_alongside_error`, `maps_all_five_fact_types_losslessly_with_static_resource_and_override`, `round6_notifications_cancelled_rejects_smuggled_and_unknown_params_keys`, `round6_policy_map_validate_rejects_case_colliding_and_non_ascii_arg_keys`, `round6_tools_list_accepts_valid_next_cursor_and_meta`, `round6_tools_list_rejects_smuggled_result_and_tool_keys_with_32603`, `round6_unicode_simplefold_argument_keys_denied_with_zero_upstream_calls`, `tools_call_allows_standard_meta_param_and_reports_typed_mapping_collisions`
- `Running tests/denial_receipt_tests.rs [denial_receipt_tests]` (7): `denial_receipt_preserves_control_char_resource_id_and_uses_empty_for_non_string_resource_id`, `mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons`, `mapping_failure_never_masks_expired_not_yet_valid_or_unbound_chain`, `merge_pr_missing_repo_records_exact_receipt_in_custom_ledger_without_upstream`, `merge_pr_missing_repo_records_exact_receipt_in_sqlite_and_custom_ledger_without_upstream`, `record_denial_ledger_failure_returns_32603_and_typed_ledger_error_without_upstream`, `tools_list_hides_tools_when_clock_is_outside_rfc3339_range_even_if_proof_window_covers_it`
- `Running tests/hot_reload_tests.rs [hot_reload_tests]` (12): `from_chain_files_fails_immediately_on_tampered_empty_directory_or_mismatched_actor`, `handfest_mcp_binary_wires_hot_reload_end_to_end`, `hot_reload_cancelled_and_in_flight_tools_list_return_empty_after_tamper`, `hot_reload_denies_0000_mode_regular_file_and_recovers_on_0600`, `hot_reload_expired_initial_chain_overwritten_with_tampered_records_empty_chain_ids_and_reload_reason`, `hot_reload_fails_closed_records_audited_denials_and_recovers`, `hot_reload_fast_path_skips_reverification_when_file_metadata_is_unchanged`, `hot_reload_fifo_at_startup_and_live_replacement_fail_promptly_without_hanging`, `hot_reload_honours_replaced_mandate_with_bumped_quota_and_extended_window`, `hot_reload_rejects_mid_verify_symlink_swap_without_poisoning_fingerprint`, `hot_reload_tools_call_samples_clock_after_reload_completes`, `hot_reload_tools_list_evaluates_newly_active_reloaded_chain_at_response_time`
- `Running tests/mcp_tests.rs [mcp_tests]` (19): `bare_cr_smuggling_rejected_on_client_and_upstream_and_crlf_normalized`, `client_envelope_rejects_response_fields_and_primitive_params_without_forwarding`, `custom_receipt_ledger_and_anchor_verifier_work_without_sqlite_or_ed25519`, `fact_spoofing_defense_static_facts_and_clock_always_win`, `idle_upstream_notifications_and_bidirectional_backpressure_never_deadlock`, `mapping_failure_receipt_records_mapped_action_and_invalid_empty_object_returns_32600`, `notification_tools_call_dropped_unknown_methods_denied_and_oversized_frame_fails_closed`, `pending_request_observes_cancellation_and_client_eof_on_silent_upstream`, `subprocess_binary_smoke_test`, `subprocess_kills_blocked_upstream_without_hanging_on_client_eof_and_error`, `subprocess_startup_fail_fast_rejects_widened_chain_before_spawning_upstream`, `tools_call_deny_without_forwarding_lossless_decimal_and_quotas`, `tools_call_permit_forwards_verbatim_relays_response_and_persists_receipt`, `tools_list_filters_to_conjunctive_chain_intersection_and_mapped_tools_only`, `tools_list_hides_tools_for_expired_not_yet_valid_and_unbound_proof_chains`, `tools_list_lossless_serialization_and_deep_nesting`, `tools_list_rejects_error_null_and_dual_result_error_and_relays_valid_error`, `unicode_whitespace_and_blank_frames_rejected_on_client_and_upstream`, `upstream_server_requests_and_numeric_id_equivalence_correlate_strictly`
- `Running tests/p256_revocation_conformance.rs [p256_revocation_conformance]` (1): `ssh_sk_p256_revocation_reaches_mcp_snapshot`
- `Running tests/revocation_mcp_tests.rs [revocation_mcp_tests]` (5): `duplicate_cutoffs::discovery_honors_either_earlier_proof_without_writing_receipts_or_charges`, `duplicate_cutoffs::mapped_and_unmapped_denials_reference_their_receipts_and_never_reach_upstream`, `mcp_binary_enforces_static_revocation_flag_and_fails_closed_on_tampered_file`, `mcp_binary_fails_closed_at_startup_on_tampered_revocation_file`, `mcp_proxy_enforces_live_ledger_revocation_and_hides_tools`
- `Running tests/round10_tests.rs [round10_tests]` (4): `round10_denies_negative_zero_and_leading_zero_decimal_facts_and_never_forwards_upstream`, `round10_post_eof_drain_surfaces_broken_pipe_from_upstream_writer`, `round10_tools_list_filters_static_resource_id_mismatch_and_expired_chain_once`, `round10_tools_list_rejects_malformed_names_and_nested_key_collisions_with_32603`
- `Running tests/round11_tests.rs [round11_tests]` (15): `hf107_mcp::hf107_forwarded_evidence_issuer_statement_variants`, `hf107_mcp::hf107_forwarded_evidence_matched_and_legacy_only_grant_and_revocation`, `hf107_mcp::hf107_forwarded_evidence_refusals_and_issuer_variants`, `hf107_mcp::hf107_forwarded_evidence_signed_subject_controls_both_directions`, `round11_malformed_cancel_preserves_interleaved_budget`, `round11_malformed_cancel_reason_and_meta_preserve_active_request_and_do_not_forward`, `round11_tools_call_rejects_malformed_meta_without_consuming_quota_or_forwarding`, `round11_tools_list_and_call_use_precompiled_static_decimal_and_timestamp_facts`, `round11_tools_list_filters_dynamic_resource_kind_and_decidable_where_clauses`, `round11_tools_list_validates_next_cursor_and_meta`, `round11_valid_cancel_reason_and_meta_cancels_and_forwards`, `round11_verify_mandate_chain_with_enforces_postconditions_on_custom_verifier`, `round11_wire_refusal_malformed_tools_call_params`, `round11_wire_refusal_malformed_tools_list_payloads`, `round11_wire_refusal_oversized_upstream_and_invalid_utf8_frames`
- `Running tests/round12_tests.rs [round12_tests]` (8): `compiled_policy_map_borrows_mcp_tool_policy_map_and_supports_map_call_exact`, `handfest_mcp_emits_chain_invalid_for_broken_attenuation`, `handfest_mcp_emits_chain_invalid_for_tampered_signature`, `handfest_mcp_emits_structured_json_for_chain_and_policy_errors`, `handfest_mcp_emits_structured_json_for_cli_args_errors`, `handfest_mcp_emits_structured_json_for_ledger_spawn_and_runtime_errors`, `load_policy_map_file_loads_valid_rejects_invalid_policy_and_reports_io_error`, `map_call_json_does_not_clone_full_policy_map`
- `Running tests/round7_tests.rs [round7_tests]` (12): `round7_notifications_cancelled_drops_fractional_and_unsafe_request_ids`, `round7_rejects_fractional_and_unsafe_integer_client_ids_before_upstream`, `round7_upstream_bare_cr_before_queued_tools_call_aborts_without_burning_quota`, `round7_upstream_error_object_rejects_unknown_and_case_colliding_keys`, `round7_writer_error_while_event_channel_saturated_aborts_tools_call_without_burning_quota`, `round8_eof_behind_64_notifications_aborts_tools_call_in_o1_without_burning_quota`, `round8_notifications_cancelled_drops_exponent_and_decimal_request_ids`, `round8_rejects_exponent_and_decimal_integer_spellings_before_upstream`, `round8_writer_error_with_unsaturated_channel_preserves_io_error_over_upstream_eof`, `round9_denies_negative_zero_int_argument_fact_with_receipt`, `round9_emits_client_integer_id_for_tools_list_result_and_error`, `round9_rejects_negative_zero_ids_and_matches_upstream_float_int`
- `Running tests/session_transport_tests.rs [session_transport_tests]` (19): `at_max_cancelled_in_flight_1024_tools_list_is_not_evicted`, `cancellations_for_locally_denied_unknown_or_missing_request_id_are_not_forwarded`, `exceeding_max_cancelled_in_flight_at_1025_fails_closed_without_leaking_tools`, `full_waiting_queue_with_interleaved_upstream_notifications_does_not_reparse_quadratically`, `full_writer_queue_does_not_block_upstream_eof`, `full_writer_queue_does_not_block_upstream_response_or_shutdown_timeout`, `pipelined_cancellation_for_queued_request_never_reorders_ahead_of_request`, `queued_cancellation_never_overtakes_earlier_queued_notification`, `queued_cancellation_trapped_behind_intervening_request_delivers_when_target_activates`, `queued_cancellation_trapped_behind_request_under_backpressure_delivers_when_writer_clears`, `queued_tools_call_drains_pending_upstream_eof_before_consuming_sqlite_quota`, `round6_poll_upstream_eof_detects_eof_behind_buffered_notification_without_burning_quota`, `round6_stalled_writer_with_no_queued_ids_and_upstream_eof_aborts_immediately`, `round6_stalled_writer_with_queued_invalid_frame_and_upstream_eof_aborts_with_frame_id`, `round6_write_failure_before_queued_tools_call_aborts_without_burning_quota`, `shutdown_deadline_fires_even_while_chatty_upstream_continuously_emits_notifications`, `shutdown_timeout_duration_max_does_not_panic_on_client_eof`, `upstream_eof_before_tools_call_returns_32603_without_consuming_quota`, `upstream_eof_with_pending_upstream_and_no_active_request_aborts_queued_request_without_deadlock`
- `Running unittests src/lib.rs [handfest_pep]` (4): `clock::tests::fixed_and_system_clocks_return_timestamps`, `clock::tests::unix_seconds_preserves_post_and_pre_1970_subsecond_and_saturation_bounds`, `secret::unix_open_tests::nonblocking_no_follow_open_rejects_symlinks_and_never_blocks_on_fifo`, `secret::unix_open_tests::post_open_fstat_verification_rejects_mode_widening_inode_swap_and_fifo`
- `Running tests/pep_tests.rs [pep_tests]` (18): `authorize_at_mismatched_actor_propagates_ledger_integrity_error`, `credential_source_file_and_env_enforce_security_invariants`, `credential_source_file_load_hardening_rejects_symlink_ancestors_0700_non_regular_oversized_and_non_utf8`, `credential_source_validate_and_env_var_validator_enforce_fail_closed_rules`, `empty_chain_and_error_display_contracts`, `gate_engine_authorize_at_rejects_mismatched_request_actor_key_on_valid_chain_without_consuming_quota`, `gate_engine_authorize_at_rejects_mismatched_request_actor_key_without_consuming_quota`, `gate_engine_authorize_rejects_mismatched_request_actor_key_on_valid_chain_without_consuming_quota`, `gate_engine_authorize_rejects_mismatched_request_actor_key_without_consuming_quota`, `gate_engine_authorizes_enforces_quotas_and_records_pre_gate_denial`, `gate_engine_enforces_revocations_and_precedence`, `gate_engine_record_chain_unavailable_denial_uses_empty_chain_ids_and_exact_reason`, `gate_engine_record_pre_gate_denial_enforces_engine_actor_key_over_request_actor_key`, `gate_engine_replace_verified_chain_updates_active_chain_and_rejects_empty`, `hf107_pep_tests::hf107_replacement_preserves_attached_evidence_and_recovers_on_empty_chain`, `load_signed_mandates_and_revocations_files_handle_valid_io_and_json_errors`, `record_pre_gate_denial_detects_tampered_revocations_even_when_chain_is_expired`, `shared_validate_absolute_clean_path_and_decode_credential_source_helpers_work`
- `Doc-tests handfest_core` (4): `crates/handfest-core/src/evidence.rs - evidence::attach_mandate (line 340)`, `crates/handfest-core/src/evidence.rs - evidence::attach_mandate (line 374)`, `crates/handfest-core/src/evidence.rs - evidence::attach_revocation (line 444)`, `crates/handfest-core/src/evidence.rs - evidence::attach_revocation (line 479)`

With all features, `ots_witness_flags_fail_closed_when_feature_not_compiled` is absent and these are added:

- `anchored_sqlite_ledger_with_ots_witness_and_default_registry`
- `ots_witness_fails_closed_on_all_error_and_adversarial_paths`
- `ots_witness_stamps_only_32_byte_digest_verifies_and_cleans_up_temp_files`
- `ots_witness_verify_failure_modes_fail_closed`
- `system_command_runner_and_error_display_behave_cleanly`
- `audit_verify_witness_detects_sidecar_tail_truncation_after_two_ots_permits`
- `audit_verify_witness_expected_checkpoint_defeats_joint_rollback_and_reports_proof_failure_json`
- `audit_verify_witness_rejects_forged_revocation_signature_as_json`
- `audit_verify_witness_rejects_stationary_duplicate_checkpoint_as_json`
- `ots_cli_end_to_end_anchor_verify_and_detect_sqlite_rollback`
- `ots_cli_hardens_tmpdir_dash_v_rejects_bad_magic_and_resolves_symlinked_ledger`
- `ots_witness_anchor_rejects_truncated_31_byte_magic_only_proof`
- `ots::tests::temp_ots_dir_canonicalizes_dash_prefixed_relative_base_dir`
