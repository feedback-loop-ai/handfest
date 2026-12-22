# HF-110 interface contract

## Interface

### Transition command

```
handfest transition-ledger --ledger <PATH>
```

It takes no other option. It never creates a file. A v1 ledger left in write-ahead-log mode is first returned to rollback mode, even if a later check then refuses it; no row changes. The running binary supplies the revocation signature check and the compiled-in witness verifiers, so a log with OpenTimestamps proofs needs a `witness-ots` build.

Success exits 0 and prints `{"status":"transitioned","coverage":{...}}`. Failure exits 1, changes nothing and prints `{"error":"ledger_transition_failed","code":"...","message":"..."}` on stderr.

| Code | Cause |
| --- | --- |
| `missing_ledger` | No file at the path |
| `already_transitioned` | The layout is v2, including a new ledger |
| `pre_revocation_ledger` | No revocation history |
| `invalid_ledger` | Unknown layout, failed audit or checkpoint mismatch |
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
| `handfest revoke --ledger` | Exit 1, nothing stored. A file already written by `--out` remains and can be supplied with `--revocations` or recorded after the transition. |
| `handfest init` on an existing ledger | Exit 1 with the message. |
| `handfest-exec`, `handfest-http`, `handfest-mcp` | Startup error `ledger_open` with the message. No tool, listener, upstream or credential. |
| `handfest audit`, `handfest verify --ledger` | Work read-only on v1 and v2. |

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
  "external_coverage": {"verified": false, "through_seq": 0, "includes_boundary": false}
}
```

- `history` is `partial` if any v1 permit exists, otherwise `complete`. Only `complete` means full reconciliation. `status: "ok"` means the checks passed, not that history is whole.
- A sum key is `complete` only if its mandate has no v1 permit. Otherwise `carried` is an amount that was not reconstructed, or `null` if no row existed at the boundary. `null` is not zero.
- Call totals are always reconstructed from receipts.
- On a v1 ledger `boundary` is `null`, each sum has `carried: null` and `committed: null`, and the history is `carried_not_reconstructed` wherever the mandate has a permit.
- A transitioned ledger with no v1 records reports a `null` boundary and complete history.
- `through_seq` is the receipt position of the last verified checkpoint, or 0. `includes_boundary` is true only if a verified checkpoint carries the ledger tip. Both are zero and false without `--verify-witness`.

### Library

| Surface | Change |
| --- | --- |
| `gate::authorize_v2_with_reason` (new) | Same inputs as `authorize_v2_with_revocations`, returns `(Verdict, ReceiptV2)`. |
| Core receipt timestamp check (new) | The one source of the pre-gate invalid-timestamp error, used by core and ledger. |
| `ReceiptLedger`, `TransactionalLedger`, `SqliteLedger` | `DecisionReceipt` becomes `ReceiptV2` in results. Arguments are unchanged. The pre-commit hook also receives the new entry hash. |
| `SqliteLedger::list_receipts` | Returns `Vec<RecordedDecision>`. |
| `SqliteLedger::transition` (new) | Takes the path, a witness registry and a revocation authentication function. |
| `AuditSnapshot` | Adds `coverage`. |
| `verify_audit_snapshot_with_witness` | Also returns the covered position and boundary inclusion. |
| `LedgerCheckpoint` | Adds `ledger_tip_hash: Option<[u8; 32]>`. |
| `LedgerError` | Adds `TransitionRequired`, `PreRevocation` and `TransitionRefused` (already transitioned, revocation rejected). |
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
| Old checkpoint logs, including revocation-only | New programs | Verify unchanged and are not rewritten. |
| New checkpoint records | Earlier programs | Refused as an unknown field. |
| v1 receipts and v2 frames | Core | Unchanged bytes, hashes and refusal codes. |

There is no downgrade and no automatic transition. Upgrading stops every agent that uses a v1 ledger until the operator runs the command. The upgrade documentation states this before the install step, together with: back up the file, expect the transition to refuse a ledger that fails audit, record any revocation received meanwhile before resuming work, and note that nothing external covers the boundary until a later witnessed permit or revocation is retained. There is no checkpoint-only command, and the transition writes no checkpoint. The Rust API change is breaking within the unreleased workspace; all in-tree callers move in the same delivery.
