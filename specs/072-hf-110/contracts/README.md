# HF-110 interface contract

## Interface

### Transition command

```
handfest transition-ledger --ledger <PATH>
```

It takes no other option. It never creates a ledger or a checkpoint log. A v1 ledger left in write-ahead-log mode is first returned to rollback mode, even if a later check then refuses it; no row changes. The running binary supplies the revocation signature check and the compiled-in witness verifiers, so a log with OpenTimestamps proofs needs a `witness-ots` build.

Success exits 0 and prints `{"status":"transitioned","coverage":{...}}`. Failure exits 1, changes nothing and prints `{"error":"ledger_transition_failed","code":"...","message":"..."}` on stderr.

| Code | Cause |
| --- | --- |
| `missing_ledger` | No file at the path |
| `already_transitioned` | The layout is v2, including a new ledger |
| `pre_revocation_ledger` | No revocation history |
| `invalid_ledger` | Unknown layout, failed audit or checkpoint mismatch |
| `uncovered_checkpoint_tail` | The checkpoint log verifies but a permit or revocation is later than its last record, or it is empty while one exists. The message gives the covered and local positions |
| `revocation_rejected` | A stored signature fails |
| `witness_error` | Unsupported kind, pending or invalid proof or unavailable verifier |
| `storage_error` | Lock, permission or I/O failure, including a journal mode that cannot be restored while another program holds the file open |

### Refusal on writable opening

`SqliteLedger::open`, `open_existing` and every write transaction return `LedgerError::TransitionRequired(path)` for a v1 ledger. The message is

```
ledger '<path>' uses the v1 format and must be transitioned before any write; run: handfest transition-ledger --ledger '<canonical path>'
```

The refusal writes nothing to the ledger in either journal mode. The path is absolute. On Unix it is single-quoted, with embedded quotes written as `'\''`; a path with control characters or bytes that are not UTF-8 uses `$'...'` with `\xNN` escapes. On Windows it is double-quoted. `LedgerError::PreRevocation(path)` says that the ledger has no revocation history, that it cannot be transitioned and that a new ledger starts quota usage at zero.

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

With `--ledger`, `--out` keeps refusing the ledger, `<log>` and the SQLite sidecars, and also refuses `<log>.pending`, with the present message. Direct, symlinked and hard-linked forms are refused before anything is signed or written.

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
              "carried": "2.0", "committed": "3.0", "stored": "5.0"}]
  },
  "external_coverage": {"verified": false, "through_seq": 0, "through_revocation_seq": 0,
                        "includes_boundary": false}
}
```

- `history` is `partial` if any v1 permit exists, otherwise `complete`. Only `complete` means full reconciliation. `status: "ok"` means the checks passed, not that history is whole.
- A sum key is `complete` only if its mandate has no v1 permit. Otherwise `carried` is an amount that was not reconstructed, or `null` if no row existed at the boundary. `null` is not zero.
- Call totals are always reconstructed from receipts.
- On a v1 ledger `boundary` is `null`, each sum has `carried: null` and `committed: null`, and the history is `carried_not_reconstructed` wherever the mandate has a permit.
- A transitioned ledger with no v1 records reports a `null` boundary and complete history.
- `through_seq` and `through_revocation_seq` are the positions of the last verified checkpoint, or 0. `verified` is true only if at least one checkpoint verified. `includes_boundary` is true only if a verified checkpoint carries the ledger tip. All are false or zero without `--verify-witness`.
- Trailing denials do not fail a witnessed audit. `through_seq` is then smaller than `verified_receipts`.

### Witnessed audit refusal

`handfest audit --verify-witness` keeps its exit status, `error`, `code` values and messages, including `tail-truncation` for a later permit or revocation whether it was removed from the log or never witnessed. The [coverage rules](../data-model.md#witness-coverage-rules) list each case. Where they allow it, the stderr object also carries the covered position:

```json
{"error": "witness_verification_failed", "code": "integrity_or_rollback_mismatch", "message": "...",
 "external_coverage": {"verified": true, "through_seq": 1, "through_revocation_seq": 0,
                       "includes_boundary": false}}
```

A partly witnessed ledger is therefore reported with its exact position and still fails. A log that is ahead of its ledger, a mismatch or a bad proof carries no `external_coverage`.

### Witnessed writes

The checkpoint of a permit or revocation is staged in `<log>.pending` before commit and appended to the log after it, under the same write lock ([states and recovery](../data-model.md#checkpoint-publication)). If the append fails, the write returns `LedgerError::CheckpointUnpublished`: the decision is recorded and charged, or the revocation stored, and nothing runs. `handfest check` and `handfest revoke` exit 1 with a message that says so. Any next witnessed write publishes the staged record in its pre-check, even if that write is then refused. Retrying a `check` is a new decision with a new charge.

A stored revocation needs no new `revoke`. It applies from `max(effective, valid-from)` like any other, and the message names its ID and says so. Only an identical envelope is stored once. A retry with `--effective now` in a later second is a different statement with a new ID and is stored as another entry. The same statement with different signature bytes or proof fields, as a randomized signature scheme produces, is refused as conflicting envelope metadata.

### Library

| Surface | Change |
| --- | --- |
| `gate::authorize_v2_with_reason` (new) | Same inputs as `authorize_v2_with_revocations`, returns `(Verdict, ReceiptV2)`. |
| Core receipt timestamp check (new) | The one source of the pre-gate invalid-timestamp error, used by core and ledger. |
| `ReceiptLedger`, `TransactionalLedger`, `SqliteLedger` | `DecisionReceipt` becomes `ReceiptV2` in results. Arguments are unchanged. The pre-commit hook also receives the new entry hash. |
| `SqliteLedger::list_receipts` | Returns `Vec<RecordedDecision>`. |
| `SqliteLedger::transition` (new) | Takes the path, a witness registry and a revocation authentication function. |
| `AuditSnapshot` | Adds `coverage`. |
| `verify_audit_snapshot_with_witness` | Returns `(AuditSnapshot, WitnessCoverage)` or `WitnessAuditFailure`, which keeps the present `LedgerError` and adds coverage. |
| `verify_ledger_witness_checkpoints` | Unchanged signature and rules. |
| `TransactionalLedger` atomic permit and revocation methods | Take one more hook, run after `COMMIT` and before the write lock is released. An implementation must not let a reader or writer observe the commit before the hook returns. |
| `checkpoint_staged_path` (new) | Takes the log path and returns the staged path. |
| `LedgerCheckpoint` | Adds `ledger_tip_hash: Option<[u8; 32]>`. |
| `LedgerError` | Adds `TransitionRequired`, `PreRevocation`, `CheckpointUnpublished` and `TransitionRefused` (already transitioned, revocation rejected, uncovered checkpoint tail). |
| `GateDecision`, `PreGateDenial`, `ExecOutcome` | Carry `ReceiptV2`. |

Each caller still receives the same verdict and reason text. `receipt_hash` fields in CLI, HTTP, MCP and command output keep their names and form; their values are v2 hashes.

### Trust boundaries

Writing the ledger file and its directory is the authority to transition. The ledger trusts proof metadata already verified by the host. Stored frames are untrusted input and pass the bounded core decoder. Local hashes detect partial changes only. A checkpoint retained elsewhere detects a rewrite up to its position. Nothing proves carried amounts were right, and a restored older copy restores spent budget.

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
| v1 log with an uncovered permit or revocation, or left ahead by an earlier program's killed write | Transition | Refused and unchanged, as that program's witnessed audit refuses it. |
| Witnessed writes | Hosts | The log's directory must be writable to stage a record. The canonical log shares the ledger's directory, which already has to be. |
| New checkpoint records | Earlier programs | Refused as an unknown field. |
| v1 receipts and v2 frames | Core | Unchanged bytes, hashes and refusal codes. |

There is no downgrade and no automatic transition. Upgrading stops every agent that uses a v1 ledger until the operator runs the command. The upgrade documentation states this before the install step, together with: back up the file, expect the transition to refuse a ledger that fails audit, record any revocation received meanwhile before resuming work, and note that nothing external covers the boundary until a later witnessed permit or revocation is retained. There is no checkpoint-only command, and the transition writes no checkpoint. A ledger holding a permit or revocation that its log does not cover cannot gain a later checkpoint, because witnessed writes refuse it today and still do.

The transition refuses a ledger whose log is present but leaves a permit or revocation uncovered, and this is a cost: it stays unwritable until the operator acts. The documentation states the step. After establishing why the log is short, move the log aside, keep it and run the transition again, which then claims no coverage. Put back at its canonical path, the kept log still verifies against the preserved records, and a witnessed audit reports the position it covers in its refusal. A log that is ahead of its ledger or disagrees with it is evidence of rollback or of an earlier program's killed write; no procedure here removes it automatically. The Rust API change is breaking within the unreleased workspace; all in-tree callers move in the same delivery.
