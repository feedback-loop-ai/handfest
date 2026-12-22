# HF-110 interface contract

## Interface

### Transition command

```
handfest transition-ledger --ledger <PATH>
```

It takes no other option. It judges the checkpoint log by the SyncStrict tail rule. It never creates a ledger or a checkpoint log. A v1 ledger left in write-ahead-log mode is first returned to rollback mode, even if a later check then refuses it; no row changes. The running binary supplies the revocation signature check and the compiled-in witness verifiers, so a log with OpenTimestamps proofs needs a `witness-ots` build.

Success exits 0 and prints `{"status":"transitioned","coverage":{...}}`. Failure exits 1, changes nothing (the one [exception](#commit-errors-without-a-checkpoint) is `commit_unconfirmed`) and prints `{"error":"ledger_transition_failed","code":"...","message":"..."}` on stderr.

| Code | Cause |
| --- | --- |
| `missing_ledger` | No file at the path |
| `already_transitioned` | The layout is v2, including a new ledger |
| `pre_revocation_ledger` | No revocation history |
| `invalid_ledger` | Unknown layout, failed audit or checkpoint mismatch |
| `uncovered_checkpoint_tail` | The checkpoint log verifies but a permit or revocation is later than its last record, or it is empty while one exists. The message gives the covered and local positions and says that a host which batches must use its library call and keep its log |
| `unpublished_checkpoint` | A staged file is beside the ledger. The message gives the `repair-checkpoint` command, quoted as above; repair accepts a v1 ledger and applies its own refusals |
| `revocation_rejected` | A stored signature fails |
| `witness_error` | Unsupported kind, pending or invalid proof or unavailable verifier |
| `storage_error` | Lock, permission or I/O failure, including a journal mode that cannot be restored while another program holds the file open |
| `commit_unconfirmed` | Only if T002 requires it: the commit reported an error and the ledger is in the new format, or could not be read |

### Refusal on writable opening

`SqliteLedger::open`, `open_existing` and every write transaction return `LedgerError::TransitionRequired(path)` for a v1 ledger. The message is

```
ledger '<path>' uses the v1 format and must be transitioned before any write; run: handfest transition-ledger --ledger '<canonical path>'
```

The refusal writes nothing to the ledger in either journal mode. The command it names applies the transition's checks and can refuse. The path is absolute. On Unix one quoting function writes it for every printed command, in POSIX shell only:

- normally single-quoted, with each embedded quote written as `'\''`;
- with control characters or bytes that are not UTF-8, as `"$(printf '...')"`. Printable ASCII stands for itself except `%` (written `%%`), `\` (`\134`) and `'` (`\047`), and every other byte is a backslash and three octal digits.

Command substitution drops trailing newlines, and a literal newline would break the message over several lines. For a path that ends in newlines the word therefore omits them and appends `${nl%_}` once for each, and the printed command is preceded by `nl=$(printf '\012_'); `, for example

```
nl=$(printf '\012_'); handfest repair-checkpoint --ledger "$(printf '...')${nl%_}"
```

Every form stays on one line and gives the same bytes under `dash` and `bash`. On Windows the path is double-quoted. `LedgerError::PreRevocation(path)` says that the ledger has no revocation history, that it cannot be transitioned and that a new ledger starts quota usage at zero.

| Entry point | Report |
| --- | --- |
| `handfest check` | Exit 1. With `--require-existing-ledger`, code `ledger_transition_required` or `pre_revocation_ledger`. |
| `handfest revoke --ledger` | Exit 1 with the message before the signing key or device is touched. No `--out` file, nothing stored. |
| `handfest init` on an existing ledger | Exit 1 with the message, ledger unchanged, no profile written. It is not a decision path and keeps its order, so directories and the agent key may already have been created or read. |
| `handfest-exec`, `handfest-http`, `handfest-mcp` | Startup error `ledger_open` with the message. No tool, listener, upstream or credential. |
| `handfest audit`, `handfest verify --ledger` | Work read-only on v1 and v2. |

A revocation that arrives before the transition can still be signed: run `revoke --out` without `--ledger`. `verify --revocation` accepts the file, and nothing is permitted from the untransitioned ledger meanwhile. No command imports a signed file into a ledger. After the transition, run `revoke --ledger` with the same target, `--effective` time and signer.

`revoke --ledger` opens an existing ledger before signing ([order](../data-model.md#opening-order)). Any open error, including a busy or unreadable file, therefore now stops it before `--out` is written.

### Output path of `revoke`

With `--ledger`, `--out` keeps refusing the ledger, `<log>` and the SQLite sidecars, and also refuses `<log>.pending`, `<log>.committed` and every name that starts with `<log>.set-aside-`, with the present message. Direct, symlinked and hard-linked forms are refused before anything is signed or written. To find a hard link to a set-aside file the check lists the log's directory, and a listing error refuses.

### Audit output

The present fields stay. `handfest audit` adds:

```json
{
  "coverage": {
    "format": "v2",
    "history": "partial",
    "boundary": {"last_v1_seq": 2, "last_v1_receipt_hash": "sha256:..."},
    "calls": [{"mandate_id": "sha256:...", "carried": 1, "committed": 2, "stored": 3}],
    "sums": [{"mandate_id": "sha256:...", "unit": "USD", "field": "resource.amount",
              "history": "carried_not_reconstructed",
              "carried": "2.0", "committed": "3.0", "committed_status": "exact", "stored": "5.0"}]
  },
  "external_coverage": {"verified": false, "through_seq": 0, "through_revocation_seq": 0,
                        "includes_boundary": false},
  "unpublished_checkpoint": null
}
```

- `history` is `partial` if any v1 permit exists, otherwise `complete`. Only `complete` means full reconciliation. `status: "ok"` means the checks passed, not that history is whole.
- A sum key is `complete` only if its mandate has no v1 permit. Otherwise `carried` is an amount that was not reconstructed, or `null` if no row existed at the boundary. `null` is not zero.
- Call totals are always reconstructed from receipts.
- `committed` is the exact decimal of stored minus carried. `committed_status` is `exact`, `not_recorded` on a v1 ledger or `not_representable`, and `committed` is `null` for the last two.
- On a v1 ledger `boundary` is `null`, each sum has `carried: null` and `committed: null`, and the history is `carried_not_reconstructed` wherever the mandate has a permit.
- A transitioned ledger with no v1 records, the boundary at position 0, reports a `null` boundary and complete history.
- `through_seq` and `through_revocation_seq` are the positions of the last verified checkpoint, or 0. `verified` is true only if at least one checkpoint verified. `includes_boundary` is true only if a verified checkpoint carries the ledger tip. All are false or zero without `--verify-witness`.
- Trailing denials do not fail a witnessed audit. `through_seq` is then smaller than `verified_receipts`.
- `unpublished_checkpoint` is `null`, or for example `{"staged": "committed", "in_ledger": false}`. `staged` is `pending`, `committed`, `partial`, `both` or `unreadable`. `in_ledger` is `true`, `false` or `null` where audit cannot tell ([types](../data-model.md#transient-types)). Plain `audit` reports it and exits 0 when the ledger checks pass. `audit --verify-witness` then exits 1 with the new code `unpublished_checkpoint`, or with the present code and the same object when something else fails first. Audit changes no file.

### Witnessed audit refusal

`handfest audit --verify-witness` keeps its exit status, `error`, `code` values and messages, including `tail-truncation` for a later permit or revocation whether it was removed from the log or never witnessed. The [coverage rules](../data-model.md#witness-coverage-rules) list each case. Where they allow it, the stderr object also carries the covered position:

```json
{"error": "witness_verification_failed", "code": "integrity_or_rollback_mismatch", "message": "...",
 "external_coverage": {"verified": true, "through_seq": 1, "through_revocation_seq": 0,
                       "includes_boundary": false}}
```

A partly witnessed ledger is therefore reported with its exact position and still fails. A log that is ahead of its ledger, a mismatch or a bad proof carries no `external_coverage`.

### Witnessed writes

The checkpoint of a permit or revocation is staged beside the log before commit and appended to the log after it, under the same write lock ([files and steps](../data-model.md#checkpoint-publication)). A write that is interrupted or fails between those two points leaves the staged file, and every later witnessed write is refused until the repair command has run. There is no automatic recovery. Hosts that do not witness are not affected.

A witnessed `handfest check` or `handfest revoke` refused for that reason records nothing, prints nothing on stdout, exits 1 and prints exactly this line on stderr, with the canonical ledger path written both times by the [quoting](#refusal-on-writable-opening) function:

```
error: ledger '<path>' has an unpublished checkpoint; witnessed writes are refused until it is repaired; run: handfest repair-checkpoint --ledger '<path>'
```

The layout check comes first. A v1 copy restored beside a staged file is refused with the transition message, and the transition's `unpublished_checkpoint` refusal then names the repair command.

With `--out`, `revoke` has signed and written the file by then, and it can be enforced at once with `check --revocation`. Without `--out` nothing is written or printed, so the operator signs again after the repair. Recording it with `revoke --ledger` without `--witness` also enforces it, but leaves an uncovered revocation, after which strict witnessed writes are refused by their present rule. Run the repair first where possible.

The write that fails after its commit exits 1 with one of these lines, followed by `; run: handfest repair-checkpoint --ledger '<path>'`. For the typed states see the [data model](../data-model.md#unpublished-states).

| State | `check` | `revoke` |
| --- | --- | --- |
| `Committed` | `error: the write is recorded and charged but its checkpoint was not published; nothing ran` | `error: revocation <id> is stored and applies from <time>; it needs no new revoke unless the ledger is restored from an older copy; its checkpoint was not published` |
| `CommittedWithError` | `error: the commit reported an error but the write is in the ledger; durability is not confirmed; nothing ran` | `error: the commit reported an error but revocation <id> is in the ledger; durability is not confirmed; check with handfest audit after repair` |
| `CommittedUnmarked` | `error: the write is in the ledger but its checkpoint could not be marked or published; nothing ran` | `error: revocation <id> is in the ledger but its checkpoint could not be marked or published; after any restore of the ledger revoke it again` |
| `Unknown` | `error: the commit reported an error and the ledger could not be read; the write may or may not be recorded; nothing ran` | `error: the commit reported an error and the ledger could not be read; revocation <id> may or may not be stored; check with handfest audit after repair, and revoke it again if it is absent or after any restore of the ledger` |

The `<time>` is the later of the effective and valid-from times. The command line selects these lines, and the refusal line, from the typed error variant before any message formatting, never from message text. Only the `Committed` line says that no new revoke is needed. Retrying a `check` after repair is a new decision with a new charge. Only an identical revocation envelope is stored once. A retry with `--effective now` in a later second is a different statement with a new ID and is stored as another entry. The same statement with other signature or proof bytes, as a randomized signature scheme produces, is refused as conflicting envelope metadata.

### Commit errors without a checkpoint

These outcomes exist only if T002 shows that the bundled SQLite can report a commit error for a persisted write in the normal locking mode ([rule](../data-model.md#a-commit-error-where-no-checkpoint-is-anchored)). They apply to writes that anchor no checkpoint and to the transition. The library returns `LedgerError::CommitUnconfirmed` with these messages:

```
the commit reported an error but the write is in the ledger; durability is not confirmed; check with handfest audit
the commit reported an error and the ledger could not be read; the write may or may not be recorded; check with handfest audit
```

Several hosts put a failure prefix before a ledger error, which would claim that nothing was recorded. Each selects the typed variant first. No message names a checkpoint or the repair command.

| Host | Report |
| --- | --- |
| `handfest check` | Exit 1, nothing on stdout, `error: <message>; nothing ran`. Not prefixed with `ledger evaluation failed` |
| `handfest revoke` | Exit 1, one of the two lines below. Not prefixed with `failed to record revocation in ledger` |
| `handfest-mcp` | The JSON-RPC internal error whose message is the library message alone, then the present session end. Not prefixed with `evaluation failed` or `denial recording failed` |
| `handfest-http` | The present 500 `ledger_error` with the message |
| `handfest-exec` | The present `runtime_error` with `ledger error: <message>`. No command runs |
| `handfest transition-ledger` | Exit 1, code `commit_unconfirmed`: `the commit reported an error but the ledger is in the v2 format; durability is not confirmed; check with handfest audit`, or `the commit reported an error and the ledger could not be read; it may or may not be transitioned; check with handfest audit` |
| Startup or `init` creating a ledger | The present open or initialize failure carrying the library message. The next open finds the layout |

```
error: the commit reported an error but revocation <id> is in the ledger; durability is not confirmed; check with handfest audit
error: the commit reported an error and the ledger could not be read; revocation <id> may or may not be stored; check with handfest audit, and revoke it again if it is absent
```

### Repair command

```
handfest repair-checkpoint --ledger <PATH> [--set-aside-unconfirmed]
```

It takes no other option and needs no witness build, network or signing key. It uses the canonical log, never creates or changes a ledger, and only ever appends to the log, creating it just to publish a first record. The checks and the action for each state are in the [repair table](../data-model.md#repair).

Success exits 0 and prints

```json
{"status": "published", "record_hash": "sha256:...", "set_aside_file": null,
 "through_seq": 3, "through_revocation_seq": 1, "uncovered_tail": false}
```

| Field | Meaning |
| --- | --- |
| `status` | `published`, `already_published`, `set_aside` or `nothing_to_repair` |
| `record_hash` | The staged record's hash; `null` with nothing to repair or a partly written file |
| `set_aside_file` | The retained file for `published`, `already_published` and `set_aside`; `null` for `nothing_to_repair`. Repair deletes no record |
| `through_seq`, `through_revocation_seq` | Positions of the last record in the log, 0 with none |
| `uncovered_tail` | A permit or revocation is later than that record, so strict witnessed writes stay refused |

`published` and `already_published` are reported only after the log, and on Unix its directory, have been synced by this run ([order](../data-model.md#repair)). A failed sync is `storage_error` and the staged file keeps its path.

A failure exits 1 and prints `{"error":"checkpoint_repair_failed","code":"...","message":"..."}` on stderr. A refusal, which is every code but `storage_error`, changes no file. A storage error can strike during publication or setting aside and leave what an interrupted run leaves, such as a longer partial line, which the next run completes. Usage errors exit 2, as for other subcommands.

| Code | Cause |
| --- | --- |
| `missing_ledger` | No file at the path |
| `invalid_ledger` | Unknown or pre-revocation layout, or a failed ledger audit |
| `invalid_log` | A broken log chain, a record the ledger does not match, or bytes that the staged record does not explain |
| `invalid_staged_record` | Two staged files, one that is complete or marked but not well formed or not a regular file, or a set-aside name that holds other bytes |
| `committed_record_not_in_ledger` | The ledger lacks a write known to have committed. No option overrides it |
| `unconfirmed_record_not_in_ledger` | The ledger lacks a write whose commit is not known, and the option is absent |
| `storage_error` | Lock, permission or I/O failure |

The messages of the two ledger refusals are exact.

```
ledger '<path>' does not hold a write that its unpublished checkpoint records as committed; it may have been restored from an older copy; nothing was changed
ledger '<path>' does not hold the write of its unpublished checkpoint; either the write never committed or the ledger was restored from an older copy; nothing was changed; only after establishing that it was not restored, run: handfest repair-checkpoint --ledger '<path>' --set-aside-unconfirmed
```

After `committed_record_not_in_ledger`, the way out is a ledger copy that holds the write; restore it and run the repair. A checkpoint holds hashes, so it cannot rebuild the write. On a v2 ledger, record a lost revocation again at once with `revoke --ledger` without `--witness`; until then hosts that do not witness do not see it. A restored v1 copy refuses that write, and its transition refuses the staged file. Where only that revocation is missing and the same deterministic signer repeats the same target, effective time, validity, reason and names, the entry is the one the staged record commits to, and repair then publishes it. Otherwise witnessed writes stay refused, as they are today for a log ahead of its ledger, and no command here removes the files.

### Library

| Surface | Change |
| --- | --- |
| `gate::authorize_v2_with_reason` (new) | Same inputs as `authorize_v2_with_revocations`, returns `(Verdict, ReceiptV2)`. |
| `repair_checkpoint` (new) | Takes the ledger path, the log path and the set-aside choice, and returns `RepairOutcome`. A host with its own log path uses it. |
| `audit_snapshot_with_checkpoint_path` (new) | Takes the ledger, the optional actor and the log path and returns the `AuditSnapshot` with `Option<UnpublishedCheckpoint>`, read inside the audit's own read transaction. Plain `handfest audit` uses it with the canonical log. |
| Core receipt timestamp check (new) | The one source of the pre-gate invalid-timestamp error, used by core and ledger. |
| `ReceiptLedger`, `TransactionalLedger`, `SqliteLedger` | `DecisionReceipt` becomes `ReceiptV2` in results. Arguments are unchanged. The pre-commit hook also receives the new entry hash. |
| `SqliteLedger::list_receipts` | Returns `Vec<RecordedDecision>`. |
| `SqliteLedger::transition` (new) | Takes the path, a witness registry, a revocation authentication function and the host's tail policy, `SyncStrict` or `BatchEvery`. |
| `AuditSnapshot` | Adds `coverage`. |
| `verify_audit_snapshot_with_witness` | Returns `(AuditSnapshot, WitnessCoverage)` or `WitnessAuditFailure`, which keeps the present `LedgerError` and adds coverage. |
| `verify_ledger_witness_checkpoints`, `AnchoredLedger::verify_witness_checkpoints` | Unchanged signatures. Both now also refuse with `RepairRequired` while a staged file exists, including where the log is missing or empty and they would otherwise return 0. `checkpoint_count` counts records and verifies no proof; it is unchanged. |
| `TransactionalLedger` atomic permit and revocation methods | Take one more hook, run after `COMMIT` and before the write lock is released. An implementation must not let a reader or writer observe a successful commit before the hook returns. A failed `COMMIT` is reported to the hook as persisted, absent or unknown, from a new reading under a new exclusive lock. |
| `checkpoint_staged_paths` (new) | Takes the log path and returns the two staged paths and the set-aside prefix. |
| `LedgerCheckpoint` | Adds `ledger_tip_hash: Option<[u8; 32]>`. |
| `LedgerError` | Adds `TransitionRequired`, `PreRevocation`, `RepairRequired`, `CheckpointUnpublished` (with its state), `RepairRefused` and `TransitionRefused` (already transitioned, revocation rejected, uncovered checkpoint tail, unpublished checkpoint). Adds `CommitUnconfirmed` only if T002 requires it. |
| `GateDecision`, `PreGateDenial`, `ExecOutcome` | Carry `ReceiptV2`. |

Each caller still receives the same verdict and reason text. `receipt_hash` fields in CLI, HTTP, MCP and command output keep their names and form; their values are v2 hashes.

### The failed-sync exception

A sync that succeeds after a failed one does not prove that the earlier bytes reached the disk. Repair keeps a copy of every record it moves, and no program reads that copy. `docs/security-model.md` and the repair section of `docs/reference/cli.md` each carry this sentence, which a test requires:

```
After a failed sync of the checkpoint log, `handfest repair-checkpoint` may report a record as published that the log later loses; if an older ledger is also restored, a revocation reported as stored can go unenforced while witnessed audit passes.
```

The documentation adds that it takes a failed sync, a loss of cached data and, for the last consequence, a restore together, and that storage which reports a flush it did not make has the same effect.

### Trust boundaries

Writing the ledger file and its directory is the authority to transition and to repair. It is also enough to delete a staged file or a log, which the ledger cannot detect. The ledger trusts proof metadata already verified by the host. Stored frames are untrusted input and pass the bounded core decoder. Local hashes detect partial changes only. A checkpoint retained elsewhere detects a rewrite up to its position. Nothing proves carried amounts were right, and a restored older copy restores spent budget.

## Compatibility

| From | To | Behavior |
| --- | --- | --- |
| v1 ledger | New programs | Read-only audit and verify work. Every write is refused until transition. |
| v1 ledger | Transition | Rows, hashes, links, sequence numbers, revocations and counters are preserved. |
| v2 ledger in rollback mode | Earlier rollback-journal programs | Refused on read and write, file unchanged. |
| v2 ledger | Build `04f08b8` | Refused with no receipt, revocation, counter, row or schema change; the journal mode is rewritten. Read-only audit refuses until a current writer has opened the file. |
| v2 ledger left by `04f08b8` | Earlier rollback-journal programs, before any current writer | Refused with no receipt, revocation, counter, row or schema change. Their `open` first restores rollback mode, which FR-011 allows. `open_existing`, where present, reads the layout first. Later refusals leave the file unchanged. |
| v2 ledger held open by `04f08b8` | New programs | Writers get a storage error until that program closes. |
| v1 ledger in write-ahead-log mode | New programs | Writers refuse unchanged; transition restores the mode and proceeds; read-only audit refuses as at the planning revision. |
| Pre-revocation ledger | New programs | Refused by writers, audit and transition, bytes unchanged. A hot rollback journal is recovered first by SQLite. |
| Old checkpoint logs, including revocation-only | New programs | Verify unchanged. Only new records are appended. |
| v1 log with an uncovered permit or revocation | Transition under SyncStrict, which the command applies | Refused and unchanged, as that program's witnessed audit refuses it. |
| v1 log within a `BatchEvery` host's policy | Library transition with that policy | Accepted. The log is kept. |
| v1 log ahead of its ledger, as an earlier program's killed write leaves it | Transition under either policy | Refused and unchanged. |
| Witnessed writes | Hosts | The log's directory must be writable to stage, mark and set aside a record. The canonical log shares the ledger's directory, which already has to be. |
| A witnessed write that fails or is killed after commit | Hosts | A change from today, where a returned error trims the log and later writes go on: witnessed writes now stop until the repair command runs. |
| New checkpoint records | Earlier programs | Refused as an unknown field. |
| v1 receipts and v2 frames | Core | Unchanged bytes, hashes and refusal codes. |

There is no downgrade and no automatic transition. Upgrading stops every agent that uses a v1 ledger until the operator runs the command. Eight pages give a build or install step, and each carries the sentence below above the first one. A test reads all eight. In the seven Markdown pages it requires the sentence before the first line containing `cargo build`, `cargo install` or `README.md#install`. In the HTML page it requires the same sentence, with the command in a `code` element in place of the backticks, before the heading `<h2>Debian / Ubuntu (APT)</h2>`, which opens the first install recipe. The packaging test reads both recipes of that page by heading, so their headings and blocks stay unchanged.

| Page | First such line at the planning revision |
| --- | --- |
| `README.md` | 43, `cargo build` in the install section |
| `docs/guides/quickstart.md` | 13, `cargo install` |
| `docs/guides/folder.md` | 7, the `README.md#install` link |
| `plugins/README.md` | 7, `cargo build` in the prerequisites block |
| `plugins/codex/README.md` | 17, `cargo build` |
| `plugins/dsh/README.md` | 13, `cargo build` |
| `packaging/README.md` | 20, the release build's `cargo build`, ahead of the user install commands |
| `packaging/pages/index.html` | 60, the heading of the APT recipe, ahead of the DNF recipe |

```
Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`.
```

The documentation gives, together with it: back up the file, expect the transition to refuse a ledger that fails audit, record any revocation received meanwhile before resuming work, and note that nothing external covers the boundary until a later witnessed permit or revocation is retained. There is no checkpoint-only command, and neither the transition nor the repair anchors one. Under SyncStrict a ledger holding a permit or revocation that its log does not cover cannot gain a later checkpoint, because witnessed writes refuse it today and still do.

The command refuses a ledger whose log is present but leaves a permit or revocation uncovered, and this is a cost: it stays unwritable until the operator acts. The documentation states the step. After establishing why the log is short, move the log aside, keep it and run the transition again, which then claims no coverage. Put back at its canonical path, the kept log still verifies against the preserved records, and a witnessed audit reports the position it covers in its refusal. A log that is ahead of its ledger or disagrees with it is evidence of rollback or of an earlier program's killed write; no procedure here removes it automatically.

That step is for strictly witnessed ledgers only. A host that batches under `BatchEvery` has healthy logs that leave permits uncovered, and uncovered revocations where it does not anchor them. It runs `SqliteLedger::transition` with its own policy and keeps the log, and its writers go on gaining checkpoints. Its operator must not move the log aside after the command refuses: once the latest permit's position reaches N, a batched writer refuses a missing log. After an interrupted anchoring write every write by that host is refused, including permits that would not anchor, until the repair, which applies no policy, has run. The Rust API change is breaking within the unreleased workspace; all in-tree callers move in the same delivery.
