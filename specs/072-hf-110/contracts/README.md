# HF-110 interface contract

## Interface

### Transition command

```
handfest transition-ledger --ledger <PATH>
```

It takes no other option. It works on the canonical log beside the ledger, the one the command line writes, and judges it by the SyncStrict tail rule. A host whose writers keep their log elsewhere uses the [library transition](#library) and names that log. It never creates a ledger or a checkpoint log. Before it commits it keeps a [retained copy](#lost-saved-record) of every record in that log that is the first to cover a revocation; a run that refuses leaves none. A v1 ledger left in write-ahead-log mode is first returned to rollback mode, even if a later check then refuses it; no row changes. The running binary supplies the revocation signature check and the compiled-in witness verifiers, so a log with OpenTimestamps proofs needs a `witness-ots` build.

Success exits 0 and prints `{"status":"transitioned","coverage":{...}}`. Failure exits 1, leaves every row and every byte of the checkpoint log as before, and can differ from the starting files in three ways only: a v1 ledger that was in write-ahead-log mode may stay in rollback mode; a retained copy of a line that the log holds, the unread `<log>.copying` or the empty file of the name check, may stay where removing it failed too; and with [`commit_unconfirmed`](#commit-errors-without-a-checkpoint) the ledger is, or may be, in the new format. It prints `{"error":"ledger_transition_failed","code":"...","message":"..."}` on stderr.

| Code | Cause |
| --- | --- |
| `missing_ledger` | No file at the path |
| `already_transitioned` | The layout is v2, including a new ledger |
| `pre_revocation_ledger` | No revocation history |
| `invalid_ledger` | Unknown layout, failed audit or checkpoint mismatch |
| `uncovered_checkpoint_tail` | The checkpoint log verifies but a permit or revocation is later than its last record, or it is empty while one exists. The message gives the covered and local positions and says that a host which batches must use its library call and keep its log |
| `published_record_lost` | A retained copy beside the canonical log fails its [check](#lost-saved-record), for example because an older copy of the ledger and its log were restored |
| `unpublished_checkpoint` | A staged file is beside the canonical log. The message gives the `repair-checkpoint` command, quoted as above; repair accepts a v1 ledger and applies its own refusals |
| `checkpoint_name_unavailable` | The log holds a record that needs a retained copy and that name [cannot be created](#checkpoint-file-names). A transition that needs no copy goes on |
| `revocation_rejected` | A stored revocation does not authenticate. The message names its id and `seq`, says that such a v1 ledger cannot be transitioned and that no command repairs it, and gives what is left: keep it unchanged as evidence and restore a copy that verifies, or start a new ledger, which resets every quota counter and loses every revocation not recorded again |
| `witness_error` | Unsupported kind, pending or invalid proof or unavailable verifier |
| `storage_error` | Lock, permission or I/O failure, including a journal mode that cannot be restored while another program holds the file open and a retained copy that cannot be made or made durable |
| `commit_unconfirmed` | Only if T002 requires it: the commit reported an error and the ledger is in the new format, or could not be read |

### Refusal on writable opening

`SqliteLedger::open`, `open_existing` and every write transaction return `LedgerError::TransitionRequired(path)` for a v1 ledger. The message is

```
ledger '<canonical path>' uses the v1 format and must be transitioned before any write; run: handfest transition-ledger --ledger '<canonical path>'
```

In this and every other message of this contract, `'<path>'`, `'<canonical path>'` and every other quoted path placeholder stand for the whole word that the quoting function below writes for that path, its own quotes included. This holds where a message names a file and where it puts the file in a command, so each such message is one line whatever the path.

The refusal writes nothing to the ledger in either journal mode. The command it names applies the transition's checks and can refuse. The path is absolute. On Unix one quoting function writes it, in every message and printed command, in POSIX shell only:

- normally single-quoted, with each embedded quote written as `'\''`;
- with control characters or bytes that are not UTF-8, as `"$(printf '...')"`. Printable ASCII stands for itself except `%` (written `%%`), `\` (`\134`) and `'` (`\047`), and every other byte is a backslash and three octal digits. A hyphen that would be the first byte of the format is written `\055`, since `dash` and `bash` take a format that starts with a hyphen as an option.

Command substitution drops trailing newlines, and a literal newline would break the message over several lines. For a path that ends in newlines the word therefore omits them and appends `${nl%_}` once for each, the same word wherever the path stands, and each printed command, but not a mere name of the file, is preceded by `nl=$(printf '\012_'); `, for example

```
nl=$(printf '\012_'); handfest repair-checkpoint --ledger "$(printf '...')${nl%_}"
```

Every form stays on one line and gives the same bytes under `dash` and `bash`. On Windows the path is double-quoted.

**Names in JSON fields.** The quoting function writes messages and commands. `retained_file` of a repair report and `copy` of a `lost_checkpoints` entry are data: a name that is valid UTF-8 is the exact name as an ordinary JSON string, with no quoting. A name that is not UTF-8 cannot be a JSON string. On Unix the field then holds the word that the quoting function writes for it, and the object that holds the field also has `"encoding": "shell"`. The word needs no `nl` variable, which a reader of JSON has not set: for a name that ends in newlines, each is appended to the word as a single-quoted literal newline, which JSON writes as `\n`. Every such word, one for a suffix that starts with a hyphen included, gives the name's bytes under `dash` and `bash`. On Windows a name that is not valid Unicode is written with replacement characters and `"encoding": "lossy"`. `encoding` is absent otherwise, so a name that merely looks quoted is not mistaken for one. Such a name never suppresses the report or changes its status or exit code.

`LedgerError::PreRevocation(path)` says that the ledger has no revocation history, that it cannot be transitioned and that a new ledger starts quota usage at zero.

| Entry point | Report |
| --- | --- |
| `handfest check` | Exit 1. With `--require-existing-ledger`, code `ledger_transition_required` or `pre_revocation_ledger`. |
| `handfest revoke --ledger` | Exit 1 with the message before the signing key or device is touched. No `--out` file, nothing stored. |
| `handfest init` on an existing ledger | Exit 1 with `error: ` and the message alone on one line, ledger unchanged, no profile written. It is not a decision path and keeps its order, so directories and the agent key may already have been created or read. |
| `handfest-exec`, `handfest-http`, `handfest-mcp` | Startup error `ledger_open` with the message. No tool, listener, upstream or credential. |
| `handfest audit`, `handfest verify --ledger` | Work read-only on v1 and v2, and wait for a writer, a transition or a repair as [HF-910](../../133-hf-910/contracts/README.md) sets out. A pre-revocation ledger is [refused on one line](#ledgers-that-do-not-open). |

A revocation that arrives before the transition can still be signed: run `revoke --out` without `--ledger`. `verify --revocation` accepts the file, and nothing is permitted from the untransitioned ledger meanwhile. No command imports a signed file into a ledger. After the transition, run `revoke --ledger` with the same target, `--effective` time and signer.

`revoke --ledger` opens an existing ledger before signing ([order](../data-model.md#opening-order)). Any open error, including a busy or unreadable file, therefore now stops it before `--out` is written.

### Decisions under a trust policy

The surfaces take HF-108's `--trust-policy <PATH> [--tenant <ID>]` or `--unpinned`, and the hook its variables. This change adds no option.

| Case | Outcome |
| --- | --- |
| Neither choice, both or an unusable policy | HF-108's `trust_config_failed` or startup code, before any ledger is opened. No ledger file and no file beside the log is created or changed, whatever the ledger's layout or pending records |
| Valid choice, untransitioned or pre-revocation ledger | The refusal of [writable opening](#refusal-on-writable-opening), the same with either choice |
| Valid choice, an unpublished record or a lost saved record on a witnessed ledger | `RepairRequired` or `PublishedRecordLost`, the same with either choice and whatever the policy would rule. Every file is unchanged |
| The gate denies | The gate's verdict, reason and receipt, the same with either choice |
| The policy refuses the gate's permit | Exit status, HTTP status and error code of a denial; the reason is the `TrustDenial` text; `receipt_hash` is that of a v2 denial with code 29. No charge, tool call, credential or checkpoint |
| The policy admits | As unpinned: the same receipt, charges and checkpoint behavior, `CheckpointNameUnavailable` and the commit outcomes included |

`repair-checkpoint`, `transition-ledger`, `revoke` and `audit` make no authorization decision and take no choice.

**What the receipt shows.** A code-29 receipt names the previous hash, mandate IDs, actor, action, resource and time, and says that a trust policy refused. It does not name the policy, tenant, cause, hop or requirement, so two policies or tenants refusing the same request on the same history give the same bytes. The reason is read through `SqliteLedger::list_receipts`; no command prints it. It is protected by the ledger's local hashes and by a checkpoint retained after the record, and a refusal writes none. A v2 reader without code 29 rejects the receipt. `docs/reference/decision-receipts.md` states all of this. `docs/reference/trust-policy.md` points to it and says that the reason is recorded beside the stored receipt and not in it, both where it lists the places of a reason and in its limit on what a denial carries.

### Ledgers that do not open

A layout refusal, `TransitionRequired` or `PreRevocation`, is one line with the path quoted in every command and proxy that opens a ledger. Where opening raises it, the line holds the library message and no unquoted path. `handfest audit` and `handfest verify --ledger` open read-only, which checks no layout. They meet `PreRevocation` when they read, and report the library message after `audit integrity check failed: `, `audit witness checkpoint verification failed: ` (in the JSON `message` of `--verify-witness`) or `failed to load ledger revocations: `. Their wording, fields and exit status do not change. Both read an untransitioned ledger.

Two limitations are documented and not changed:

| Limitation | Stated in | Behavior |
| --- | --- | --- |
| Any other failure to open a ledger | `docs/reference/cli.md`, with the sentence `Other failures to open a ledger print the path as given, so a path with a line break splits that message.` | `check`, `init`, `revoke`, `audit`, `verify`, `transition-ledger`, `repair-checkpoint` and the three proxies can print the path unquoted; a JSON string escapes the line break |
| A process that holds many ledgers open | `docs/security-model.md`, at the ledger boundaries | The preflight keeps at most 64 descriptors back while handles are open and returns the storage error `deferred raw-open fd cap (64) reached while ledger handles are active` |

### The HF-108 capture script

`scripts/hf108-compat-capture.py <handfest binary> [check arguments...]` keeps its arguments and output for a program that records v1. For one that records v2 it prints no step line, exits 1 and says on stderr that the capture holds the parent's v1 hashes and must not be replaced. It decides from the `receipts_v2` table of the disposable ledger that the first step wrote.

### Output path of `revoke`

With `--ledger`, `--out` keeps refusing the ledger, `<log>` and the SQLite sidecars, and also refuses `<log>.pending`, `<log>.committed`, `<log>.copying` and every name that starts with `<log>.published-` or `<log>.set-aside-`, with the present message. Direct, symlinked and hard-linked forms are refused before anything is signed or written. To find a hard link to a retained file the check lists the log's directory, and a listing error refuses.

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
  "unpublished_checkpoint": null,
  "lost_checkpoints": []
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
- `unpublished_checkpoint` is `null`, or for example `{"staged": "committed", "in_ledger": false}`. `staged` is `pending`, `committed`, `partial`, `both` or `unreadable`. `in_ledger` is `true`, `false` or `null` where audit cannot tell ([types](../data-model.md#transient-types)). Plain `audit` reports it and exits 0 when the ledger checks pass. `audit --verify-witness` then exits 1 with the new code `unpublished_checkpoint` where nothing else fails, or with the other failure's code and the same object. Which of these carries `external_coverage` follows the [one coverage rule](../data-model.md#witness-coverage-rules). Audit changes no file.
- `lost_checkpoints` lists every retained copy that fails its [check](#lost-saved-record), in name order, for example `{"copy": "3f9c...", "fault": "not_in_log"}`. `copy` is the part of the file name after `.published-`, written by the rule for [names in JSON fields](#refusal-on-writable-opening). The list is empty on a healthy ledger. It is `null` where audit cannot check: the log's directory cannot be listed, or copies exist and the log cannot be read. Plain `audit` still exits 0 when the ledger checks pass, in both cases; `audit --verify-witness` exits 1 with `published_record_lost`, and its stderr object carries the same array, or with `storage_error` or the log's present error where it cannot check.

### Witnessed audit refusal

`handfest audit --verify-witness` keeps its exit status, `error`, `code` values and messages, including `tail-truncation` for a later permit or revocation whether it was removed from the log or never witnessed. The [coverage rules](../data-model.md#witness-coverage-rules) list each case. Where they allow it, the stderr object also carries the covered position:

```json
{"error": "witness_verification_failed", "code": "integrity_or_rollback_mismatch", "message": "...",
 "external_coverage": {"verified": true, "through_seq": 1, "through_revocation_seq": 0,
                       "includes_boundary": false}}
```

A partly witnessed ledger is therefore reported with its exact position and still fails. A log that is ahead of its ledger, a mismatch, a bad proof or a lost saved record carries no `external_coverage`. A lost record is reported as `published_record_lost` ahead of every log error, including `missing_sidecar`; only the ledger's own checks come first.

### Witnessed writes

The checkpoint of a permit or revocation is staged beside the log before commit and appended to the log after it, under the same write lock ([files and steps](../data-model.md#checkpoint-publication)). A write that is interrupted or fails between those two points leaves the staged file, and every later witnessed write is refused until the repair command has run. There is no automatic recovery. Hosts that do not witness are not affected.

A witnessed `handfest check` or `handfest revoke` refused for that reason records nothing, prints nothing on stdout, exits 1 and prints exactly this line on stderr, with the canonical ledger path written both times by the [quoting](#refusal-on-writable-opening) function:

```
error: ledger '<path>' has an unpublished checkpoint; witnessed writes are refused until it is repaired; run: handfest repair-checkpoint --ledger '<path>'
```

The layout check comes first, then the [lost-record check](#lost-saved-record), then this one. A v1 copy restored beside a staged file is refused with the transition message, and the transition's `unpublished_checkpoint` refusal then names the repair command.

A witnessed write that would publish a record is also refused, before it anchors or commits, where a [name beside the log cannot be created](#checkpoint-file-names). It records nothing. The host's present failure prefix stands before the message, and it is true.

With `--out`, `revoke` has signed and written the file by then, and it can be enforced at once with `check --revocation`. Without `--out` nothing is written or printed, so the operator signs again after the repair. Recording it with `revoke --ledger` without `--witness` also enforces it, but leaves an uncovered revocation, after which strict witnessed writes are refused by their present rule. Run the repair first where possible. A record that first covers a revocation keeps a retained copy without any command, whether a `revoke` or, on a batching host, a permit anchored it; `check` and `revoke` output is otherwise unchanged.

The write that fails after its commit exits 1 with one of these lines, followed by `; run: handfest repair-checkpoint --ledger '<path>'`. For the typed states see the [data model](../data-model.md#unpublished-states).

| State | `check` | `revoke` |
| --- | --- | --- |
| `Committed` | `error: the write is recorded and charged but its checkpoint was not published; nothing ran` | `error: revocation <id> is stored and applies from <time>; it needs no new revoke unless the ledger is restored from an older copy; its checkpoint was not published` |
| `CommittedWithError` | `error: the commit reported an error but the write is in the ledger; durability is not confirmed; nothing ran` | `error: the commit reported an error but revocation <id> is in the ledger; durability is not confirmed; check with handfest audit after repair` |
| `CommittedUnmarked` | `error: the write is in the ledger but its checkpoint could not be marked or retained; nothing ran` | `error: revocation <id> is in the ledger but its checkpoint could not be marked or retained; after any restore of the ledger revoke it again` |
| `Unknown` | `error: the commit reported an error and the ledger could not be read; the write may or may not be recorded; nothing ran` | `error: the commit reported an error and the ledger could not be read; revocation <id> may or may not be stored; check with handfest audit after repair, and revoke it again if it is absent or after any restore of the ledger` |

The `<time>` is the later of the effective and valid-from times. The command line selects these lines, and the refusal line, from the typed error variant before any message formatting, never from message text. Only the `Committed` line says that no new revoke is needed. A `revoke` that anchors a checkpoint reports plain success only once its record is in the log and is marked or retained; a batching host that records a revocation without anchoring it reports success with no record to mark. Where the mark and the retention both fail it prints the `CommittedUnmarked` line although the log holds the record, and repair then finds it `already_published` or, where only the sync after the retention rename failed, finds nothing to repair. Retrying a `check` after repair is a new decision with a new charge. Only an identical revocation envelope is stored once. A retry with `--effective now` in a later second is a different statement with a new ID and is stored as another entry. The same statement with other signature or proof bytes, as a randomized signature scheme produces, is refused as conflicting envelope metadata.

### Lost saved record

A saved record is a published record that is the first to cover a revocation, whichever write anchored it, or one that repair published or found published. Its retained copy `<log>.published-<64 hex>` must be in the log ([rule and check](../data-model.md#saved-records-and-retained-copies)). Writers, repair and the transition create copies. When a copy fails, the library returns `LedgerError::PublishedRecordLost` with each faulty copy. The message is one line and names the first in name order, with the path written by the [quoting](#refusal-on-writable-opening) function:

```
checkpoint copy '<path>' fails its check (<fault>): a saved checkpoint record must be in its log; witnessed writes and witnessed audit are refused; keep every file and follow "Lost saved checkpoint record" in docs/reference/cli.md
```

`<fault>` is `not_in_log`, `unreadable`, `not_regular_file` or `malformed`. The message names no command: nothing clears this by being run.

| Entry point | Report |
| --- | --- |
| Witnessed `handfest check` and `revoke` | Exit 1, nothing on stdout, `error: <message>` on stderr, not prefixed with `ledger evaluation failed` or `failed to record revocation in ledger`. Nothing is recorded. `revoke --out` has written the signed file by then |
| `handfest audit --verify-witness` | Exit 1, `"code": "published_record_lost"`, the message after the present `audit witness checkpoint verification failed: ` prefix |
| `handfest audit` | Exit 0 when the ledger checks pass; the copy is listed in `lost_checkpoints` |
| `handfest repair-checkpoint` | Exit 1, code `published_record_lost`, nothing changed, also with nothing staged |
| `handfest transition-ledger` | Exit 1, code `published_record_lost`. No row, copy or log changes; a v1 ledger in write-ahead-log mode may already be back in rollback mode |
| Library: anchored write methods, `AnchoredLedger::checkpoint_count`, `AnchoredLedger::verify_witness_checkpoints`, `verify_ledger_witness_checkpoints`, `verify_audit_snapshot_with_witness`, `repair_checkpoint`, `SqliteLedger::transition` | `LedgerError::PublishedRecordLost` |

Not refused: every `SqliteLedger` write and every write by a host with `WitnessPolicy::Disabled`, including `handfest check` and `revoke` without `--witness ots` and the command, HTTP and MCP proxies as shipped; in-memory checkpoint storage; `handfest verify` and `init`. These read no checkpoint file. The count and the three verifiers ask about a log and therefore apply the check under any policy of the anchored ledger. A host without a witness can therefore permit on an older ledger while witnessed audit fails.

### Way out

There is no command for this. The documentation gives the steps under the heading `Lost saved checkpoint record`:

1. Stop every program that uses the ledger. Copy the ledger, the log and every `<log>.*` file to a safe place. Delete nothing. Then, before anything is moved, correct the mode and owner of any file that cannot be read for want of them, giving no wider access than the log's, and run `handfest audit` again. Only a file that still fails once it can be read takes the steps below.
2. Find out why the record is gone: a failed sync or lost disk cache, a restored older log or ledger, or an edit. `handfest audit` lists every faulty copy.
3. **Put the record back** where possible. Restore a ledger and a log that hold it. Or, where the ledger holds the write and the log's complete lines end with the record just before the lost one, append the copy's bytes to the log, or the rest of them where the log ends in part of that line, and sync the log. No existing byte changes and the copy stays, so the record stays required. Confirm with `audit --verify-witness`.
4. **Give the protection up** only where the record cannot be put back. Move the faulty copy, unchanged, into a new folder beside the ledger, such as `<log>.investigated/`, under any name that does not start with `<log>.published-`, with a note of the reason. A damaged copy of a record that the log still holds is moved the same way. Where the ledger that is kept is still in the v1 format, transition it now, with `handfest transition-ledger` or the library transition naming that log: nothing can be recorded in or permitted from that ledger while the transition refuses it. Then, before any caller resumes, record again every lost revocation with the same target, effective time and signer, with `revoke --ledger --witness ots`, or without `--witness` where the present rules refuse a witnessed write; the copy holds hashes, not the revocation, so keep the signed files.
5. Confirm with `audit --verify-witness`, then restart the callers.

After step 4 the present rules still apply. An older v2 ledger with its older log verifies and takes witnessed writes, and an older v1 one does so after its transition. A ledger that holds writes its log does not cover stays refused by the strict tail rule, as at the planning revision; only step 3 changes that.

### Unreadable unpublished checkpoint

A staged file that repair cannot read as one record, for example one torn or damaged although its line was ended, has no command that clears it. The documentation gives these steps under the heading `Unreadable unpublished checkpoint`:

1. Stop every program that uses the ledger. Copy the ledger, the log and every `<log>.*` file to a safe place. Delete nothing. Where the file cannot be read for want of permission or ownership, correct them first, giving no wider access than the log's, and run `repair-checkpoint` again. Go on only if it still refuses once the file can be read.
2. Confirm that this step applies: `repair-checkpoint` refuses with the first or second `invalid_staged_record` message below. It is never for a file that repair can read, which `handfest audit` reports as `pending` or `committed`, nor for a `partial` file beside a log that does not end in part of a line, which repair sets aside. Find out how the file was damaged.
3. Move the file, unchanged, into a new folder beside the ledger, such as `<log>.investigated/`, with a note of the reason. Where both staged files exist, move only one that repair cannot read; where both are readable records there is no documented step and both stay.
4. Run `repair-checkpoint` again. Before any caller resumes, record again every revocation the ledger lacks, as in step 4 of the [way out](#way-out).
5. Confirm with `audit --verify-witness`, then restart the callers.

The step ends the refusal that the file caused and nothing else. A revocation that only this file committed to is held again only once it is recorded again. The present rules for uncovered records still apply: where the file was the only record of a committed permit or revocation, strict witnessed writes stay refused by the tail rule, and no command here changes that.

### Checkpoint file names

A witnessed write, a repair or a transition that needs a name beside the log which cannot be created returns `LedgerError::CheckpointNameUnavailable` before it changes anything ([check](../data-model.md#names-and-the-name-check)). The message is one line, with the path written by the [quoting](#refusal-on-writable-opening) function and the filesystem's error as the reason:

```
checkpoint file '<path>' cannot be created (<reason>), so no witnessed record can be saved beside this log; nothing was changed; follow "Checkpoint file name limit" in docs/reference/cli.md
```

`docs/reference/cli.md` gains that heading. It states:

- the limits where a file name may have 255 bytes: 162 bytes for the file name of a witnessed ledger, 180 for the log file name of a host with its own path; a smaller filesystem limit lowers them, since 93 and 75 bytes are added, and the whole path has its own limit;
- that, where a file name may have 255 bytes, a ledger named with 163 to 237 bytes and a host's own log named with 181 to 255 bytes witnessed before this change and are now refused until renamed;
- the rename: stop every program that uses the ledger and copy its files; in the same directory rename the ledger file that `--ledger` resolves to, its `-journal`, `-wal` and `-shm` files where present, the log and every file and folder whose name starts with the log's name followed by a dot, each keeping what follows the old name; a host with its own log path renames that log and the same set beside it. Then point every caller at the new path, run `handfest audit --verify-witness` and restart. No unpublished record, retained copy or set-aside record may stay under the old name: an unpublished record left behind would no longer stop writes.

Writes without a witness policy are not refused for a long name.

### Access of the files beside the log

Every unpublished record, retained copy, set-aside record and copy in the making takes the log's mode and, where the writing account can set them, its owner and group ([rule](../data-model.md#access-of-the-files-beside-the-log)). Where an access list on the log or the new file is not [ruled out](../data-model.md#ruling-out-an-access-list), the new file has no group or other access, whatever mode the log has. None gets a permission bit the log lacks. No refusal and no repair widens access to get past a file that cannot be read. The one exception to access no wider than the log's is a list that applies apart from the mode bits, which the program does not remove.

`docs/reference/cli.md` states the account requirement: run witnessed writes, `repair-checkpoint` and `transition-ledger` as the account that owns the log, or as one that may set its owner and group. A file written by another account that may not do so keeps that account as owner, and loses the group bits where it cannot take the log's group, so the log's usual readers may be refused `unreadable` until the owner or mode is corrected. The first witnessed write of a ledger decides the log's owner.

It also states, under the same heading:

- where the new files are owner-only whatever the log's mode: a log or new file with an access list, a directory's default list included; macOS, both released builds; NFSv4 where the server keeps lists; and a filesystem that cannot say whether a file has one;
- that a reader of the log other than the owner of these files may then need access to them granted, again for each new one, and is refused `unreadable` until it is;
- the exception: a list that applies apart from the mode bits, such as an entry that a directory passes to new files on macOS or one that an NFSv4 server keeps, is not limited by owner-only mode bits and is not removed, so such a file can get access that the log does not give;
- what was not exercised: macOS, NFSv4, CIFS, FUSE, ZFS and other network or stacked filesystems, mandatory access control labels, and a filesystem that reports no list while it enforces one of its own, which is not detected.

### Commit errors without a checkpoint

These outcomes exist only if T002 shows that the bundled SQLite can report a commit error for a persisted write in the normal locking mode ([rule](../data-model.md#a-commit-error-where-no-checkpoint-is-anchored)). On the planning revision's SQLite 3.54.1 it [showed none](../research.md#observed-on-sqlite-3541), so this delivery adds none of them. They apply to writes that anchor no checkpoint and to the transition. The library returns `LedgerError::CommitUnconfirmed` with these messages:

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
{"status": "published", "record_hash": "sha256:...", "retained_file": "/path/l.sqlite.checkpoints.jsonl.published-...",
 "through_seq": 3, "through_revocation_seq": 1, "uncovered_tail": false}
```

| Field | Meaning |
| --- | --- |
| `status` | `published`, `already_published`, `set_aside` or `nothing_to_repair` |
| `record_hash` | The staged record's hash; `null` with nothing to repair or a partly written file |
| `retained_file` | The file that now holds the record: `<log>.published-...` for `published` and `already_published`, `<log>.set-aside-...` for `set_aside`; `null` for `nothing_to_repair`. Written by the rule for [names in JSON fields](#refusal-on-writable-opening). Repair deletes no record |
| `through_seq`, `through_revocation_seq` | Positions of the last record in the log, 0 with none |
| `uncovered_tail` | A permit or revocation is later than that record, so strict witnessed writes stay refused |

`published` and `already_published` are reported only after the log, and on Unix its directory, have been synced by this run ([order](../data-model.md#repair)). A failed sync is `storage_error` and the staged file keeps its path.

A failure exits 1 and prints `{"error":"checkpoint_repair_failed","code":"...","message":"..."}` on stderr. A refusal, which is every code but `storage_error`, changes no file, beyond SQLite's own recovery of a hot journal when the ledger is opened. A storage error can strike during publication or setting aside and leave what an interrupted run leaves, such as a longer partial line, which the next run completes. Usage errors exit 2, as for other subcommands.

| Code | Cause |
| --- | --- |
| `missing_ledger` | No file at the path |
| `invalid_ledger` | Unknown or pre-revocation layout, or a failed ledger audit |
| `invalid_log` | A broken log chain, a record the ledger does not match, or bytes that the staged record does not explain |
| `invalid_staged_record` | Two staged files, one that is complete or marked but not well formed or not a regular file, a partly written one beside a partly written log line it does not explain, or a set-aside name that holds other bytes |
| `published_record_lost` | A retained copy fails its [check](#lost-saved-record). Repair never writes the record back |
| `checkpoint_name_unavailable` | A staged file exists and a name it would take [cannot be created](#checkpoint-file-names), as after a rename to a longer name |
| `committed_record_not_in_ledger` | The ledger lacks a write known to have committed. No option overrides it |
| `ledger_restored_or_altered` | The commit is not known and the ledger lacks [more than that write's own entry](../data-model.md#repair): it was restored or altered. No option overrides it and the message offers none |
| `unconfirmed_record_not_in_ledger` | The commit is not known, the ledger lacks only that write's own entry, and the option is absent |
| `storage_error` | Lock, permission or I/O failure |

The messages of the three ledger refusals are exact. Each is one line, in the order of the codes above.

```
ledger '<path>' does not hold a write that its unpublished checkpoint records as committed; it may have been restored from an older copy; nothing was changed
ledger '<path>' lacks more than the write of its unpublished checkpoint; it was restored from an older copy or altered; nothing was changed
ledger '<path>' does not hold the write of its unpublished checkpoint; either the write never committed or the ledger was restored from an older copy; nothing was changed; only after establishing that it was not restored, run: handfest repair-checkpoint --ledger '<path>' --set-aside-unconfirmed
```

So are the messages of `invalid_staged_record`, for an unreadable file, for two staged files and for a set-aside name that holds other bytes:

```
unpublished checkpoint '<staged path>' cannot be read as one record; nothing was changed; keep every file and follow "Unreadable unpublished checkpoint" in docs/reference/cli.md
'<pending path>' and '<committed path>' both exist; nothing was changed; keep every file and follow "Unreadable unpublished checkpoint" in docs/reference/cli.md
'<set-aside path>' already holds other bytes than the record to be set aside; nothing was changed; move that file aside, keeping it, and run the repair again
```

After `committed_record_not_in_ledger` or `ledger_restored_or_altered`, the way out is a ledger copy that holds the write; restore it and run the repair. A checkpoint holds hashes, so it cannot rebuild the write. On a v2 ledger, record a lost revocation again at once with `revoke --ledger` without `--witness`; until then hosts that do not witness do not see it. A restored v1 copy refuses that write, and its transition refuses the staged file. Where only that revocation is missing and the same deterministic signer repeats the same target, effective time, validity, reason and names, the entry is the one the staged record commits to, and repair then publishes it. Otherwise witnessed writes stay refused, as they are today for a log ahead of its ledger, and no command here removes the files.

### Library

| Surface | Change |
| --- | --- |
| `gate::authorize_v2_with_reason` (new) | Same inputs as `authorize_v2_with_revocations`, returns `(Verdict, ReceiptV2)`. |
| `TrustBinding::authorize`, `TrustRuling` | HF-108's, with `receipt` now a `ReceiptV2`. |
| `TrustPolicyLedger`, `TransactionalTrustPolicyLedger` | HF-108's policy entry point of a ledger, and its form with the three hooks. `SqliteLedger` and `AnchoredLedger` rule through the one decision transaction. |
| `receipt::RefusalCode` | Gains `TrustPolicy`, wire value 29, the last of the closed table. |
| `repair_checkpoint` (new) | Takes the ledger path, the log path and the set-aside choice, and returns `RepairOutcome`. A host with its own log path uses it. It refuses an empty log path with a storage error, and applies the retained-copy check before anything changes. |
| `audit_snapshot_with_checkpoint_path` (new) | Takes the ledger, the optional actor and the log path and returns the `AuditSnapshot` with `Option<UnpublishedCheckpoint>` and the optional list of faulty retained copies, absent where it cannot check, both read inside the audit's own read transaction. It refuses an empty log path, and a staged path that cannot be examined, with a storage error. Plain `handfest audit` uses it with the canonical log. |
| Core receipt timestamp check (new) | The one source of the pre-gate invalid-timestamp error, used by core and ledger. |
| `ReceiptLedger`, `TransactionalLedger`, `SqliteLedger` | `DecisionReceipt` becomes `ReceiptV2` in results. Arguments are unchanged. The pre-commit hook also receives the new entry hash. |
| `SqliteLedger::list_receipts` | Returns `Vec<RecordedDecision>`. |
| `SqliteLedger::transition` (new) | Takes the ledger path, the checkpoint log path that the host's writers use, a witness registry, the host's `RevocationAuthenticator` (HF-903) and the host's tail policy, `SyncStrict` or `BatchEvery`. It checks the staged paths and retained copies beside that log, verifies it and keeps copies beside it, and reads no other log. A host with no log of its own passes the canonical path. It refuses `Disabled`, a `BatchEvery` threshold of 0 and an empty log path before it opens the ledger ([refusals](../data-model.md#transition)). |
| `AuditSnapshot` | Adds `coverage`. |
| `verify_audit_snapshot_with_witness` | Returns `(AuditSnapshot, WitnessCoverage)` or `WitnessAuditFailure`, which keeps the present `LedgerError` and adds coverage. It refuses with `PublishedRecordLost` and `RepairRequired` as the other two verifiers do. |
| `verify_ledger_witness_checkpoints`, `AnchoredLedger::verify_witness_checkpoints` | Unchanged signatures. Each now refuses with `PublishedRecordLost` for a faulty retained copy, ahead of every log error, and with `RepairRequired` while a staged file exists and nothing else fails, including where the log is missing or empty and it would otherwise return 0. |
| `AnchoredLedger::checkpoint_count` | Unchanged signature. It counts records and verifies no proof, and now also refuses with `PublishedRecordLost`. It does not look at staged files. |
| `TransactionalLedger` atomic permit and revocation methods | Take one more hook, run after `COMMIT` and before the write lock is released. An implementation must not let a reader or writer observe a successful commit before the hook returns. A failed `COMMIT` is reported to the hook as persisted, absent or unknown, from a new reading under a new exclusive lock. |
| `checkpoint_staged_paths` (new) | Takes the log path and returns the two staged paths, the two retained prefixes and the transition's copying path. |
| `LedgerCheckpoint` | Adds `ledger_tip_hash: Option<[u8; 32]>`. |
| `LedgerError` | Adds `TransitionRequired`, `PreRevocation`, `RepairRequired`, `CheckpointUnpublished` (with its state), `PublishedRecordLost` (with the faulty copies), `CheckpointNameUnavailable` (with the path and the I/O error), `RepairRefused` and `TransitionRefused` (already transitioned, uncovered checkpoint tail, unpublished checkpoint). A stored revocation that does not authenticate is HF-903's `RevocationAuthentication`, from the transition as from a decision, and the command prints it with the code `revocation_rejected`. Adds `CommitUnconfirmed` only if T002 requires it. An exhaustive match needs an arm for each; the compiled example in `docs/reference/verified-evidence.md` gains them ([below](#exhaustive-matches)). |
| `GateDecision`, `PreGateDenial`, `ExecOutcome` | Carry `ReceiptV2`. |

Each caller still receives the same verdict and reason text. `receipt_hash` fields in CLI, HTTP, MCP and command output keep their names and form; their values are v2 hashes.

### Exhaustive matches

The `ledger-error` example in `docs/reference/verified-evidence.md` matches `LedgerError` with no wildcard, and `hf107_downstream_ledger_error_example` in the CLI unit tests compiles it against the built library. Each new variant therefore gets an arm in that example, written with `{ .. }`: `transition_required`, `pre_revocation`, `repair_required`, `checkpoint_unpublished`, `published_record_lost`, `checkpoint_name_unavailable`, `repair_refused`, `transition_refused` and, only if T002 requires the variant, `commit_unconfirmed`. The test's control, which removes the evidence-binding arm, is unchanged. The same page says that existing `SqliteLedger::open` callers continue without database changes and that legacy `SqliteLedger` callers get v1 receipts; both sentences are corrected.

### Trust boundaries

Writing the ledger file and its directory is the authority to transition and to repair. It is also enough to delete a staged file, a retained copy or a log. Deleting a retained copy removes its protection, and the ledger cannot detect it. So does restoring the whole directory to an earlier state, or moving ledger and log elsewhere without their copies. A checkpoint record shows only the position of the entry before its own write's, so another entry written there after a restore satisfies it. Moving an unreadable unpublished file by its [step](#unreadable-unpublished-checkpoint) ends the refusal that file caused, so a revocation that only it committed to is held again only once it is recorded again. The ledger trusts proof metadata already verified by the host. Stored frames are untrusted input and pass the bounded core decoder. Local hashes detect partial changes only. A checkpoint retained elsewhere detects a rewrite up to its position. Nothing proves carried amounts were right, and a restored older copy restores spent budget.

## Compatibility

| From | To | Behavior |
| --- | --- | --- |
| v1 ledger | New programs | Read-only audit and verify work. Every write is refused until transition. |
| v1 ledger | Transition | Rows, hashes, links, sequence numbers, revocations and counters are preserved. |
| v2 ledger in rollback mode | Earlier rollback-journal programs | Refused on read and write, file unchanged. |
| v2 ledger | Build `04f08b8` | Refused with no receipt, revocation, counter, row or schema change. The file's database header changes: the journal versions, the change counter, the version-valid-for number and the writer version. Read-only audit refuses until a current writer has opened the file. |
| v2 ledger left by `04f08b8` | Earlier rollback-journal programs, before any current writer | Refused with no receipt, revocation, counter, row or schema change. Their `open` first restores rollback mode, which FR-011 allows; the other header fields need not return. `open_existing`, where present, reads the layout first. Later refusals leave the file unchanged. |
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
| Retained copies | Earlier programs | Not read. A restored v1 ledger that an earlier program runs on is not protected by them. |
| Existing logs, with no retained copy | New programs | No change on a ledger until a record is retained. A v1 ledger's transition retains the records of the log it is given that first cover a revocation. |
| A log that the transition is not given, such as one moved aside before it, or a host's own log when the command is run | Transition | Its records get no copy. |
| A ledger whose file name has 163 to 237 bytes, or a host's own log name of 181 to 255, where names may have 255 | Hosts that witness | Witnesses today; each write that would publish is refused until the ledger or log is [renamed with its files](#checkpoint-file-names). Writes without a witness are unchanged. |
| A log read by a group or by other accounts, on macOS, with an access list or on a filesystem that cannot rule one out | Hosts and auditors that witness | The log keeps its access, but new files beside it are [owner-only](#access-of-the-files-beside-the-log). A reader that is not their owner is refused `unreadable` from the first retained copy until access is granted. |
| Witnessed writes by several accounts on one log | Hosts | The [account requirement](#access-of-the-files-beside-the-log) applies, also to a log shared through an access list. |
| A filesystem that cannot set a file's mode | Hosts that witness | A witnessed write that would publish is refused with a storage error. |
| Library build on Linux | New library | The ledger crate gains the `rustix` crate, already in the lock file, to ask whether a file has an access list. |
| The log's directory cannot be listed | New programs | Witnessed operations and `revoke --out` refuse with a storage error. Writes without a witness policy, and plain audit, go on as today. |
| Rust code that matches `LedgerError` exhaustively | New library | Does not compile until it adds the [new arms](#exhaustive-matches). |
| Rust code that matches `RefusalCode` exhaustively, or a v2 reader without code 29 | New library and ledgers | The match needs an arm; the reader rejects a policy refusal's receipt. |
| HF-108's captured v1 hashes | New programs, which print v2 hashes | Verdicts, reasons and quota state are unchanged; the hashes are compared through rebuilt v1 receipts. The capture stays as recorded. |
| v1 ledger written under a trust policy by `6264fec` | Transition | Its policy denials are v1 rows and are kept like any other. |
| Restoring an older ledger or log on purpose | Hosts that witness | Refused while a retained copy is not in the log; the [way out](#way-out) is deliberate. |
| v1 receipts and v2 frames | Core | Unchanged bytes, hashes and refusal codes. |

There is no downgrade and no automatic transition. Upgrading stops every agent that uses a v1 ledger until the operator runs the command. Eight pages give a build or install step, and each carries the sentence below above the first one. A test reads all eight. In the seven Markdown pages it requires the sentence before the first line containing `cargo build`, `cargo install` or `README.md#install`. In the HTML page it requires the same sentence, with the command in a `code` element in place of the backticks, before the heading `<h2>Debian / Ubuntu (APT)</h2>`, which opens the first install recipe. The packaging test reads both recipes of that page by heading, so their headings and blocks stay unchanged.

| Page | First such line at the planning revision `6264fec` |
| --- | --- |
| `README.md` | 47, `cargo build` in the install section |
| `docs/guides/quickstart.md` | 13, `cargo install` |
| `docs/guides/folder.md` | 7, the `README.md#install` link |
| `plugins/README.md` | 7, `cargo build` in the prerequisites block |
| `plugins/codex/README.md` | 17, `cargo build` |
| `plugins/dsh/README.md` | 13, `cargo build` |
| `packaging/README.md` | 20, the release build's `cargo build`, ahead of the user install commands |
| `packaging/pages/index.html` | 59, the heading of the APT recipe, ahead of the DNF recipe |

```
Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`.
```

The documentation gives, together with it: back up the file, expect the transition to refuse a ledger that fails audit, record any revocation received meanwhile before resuming work, and note that nothing external covers the boundary until a later witnessed permit or revocation is retained. A host whose writers keep their log at another path must transition through the library and name that log, since the command then claims no coverage and keeps no copy. There is no checkpoint-only command, and neither the transition nor the repair anchors one. Under SyncStrict a ledger holding a permit or revocation that its log does not cover cannot gain a later checkpoint, because witnessed writes refuse it today and still do.

The command refuses a ledger whose log is present but leaves a permit or revocation uncovered, and this is a cost: it stays unwritable until the operator acts. The documentation states the step. After establishing why the log is short, move the log aside together with every `<log>.published-*` file, into one folder, keep them and run the transition again, which then claims no coverage. Put back at its canonical path with its copies, the kept log still verifies against the preserved records, and a witnessed audit reports the position it covers in its refusal. This step is never the answer to `published_record_lost`, which is refused before the tail rule and has its own [way out](#way-out). A log that is ahead of its ledger or disagrees with it is evidence of rollback or of an earlier program's killed write; no procedure here removes it automatically.

That step is for strictly witnessed ledgers only. A host that batches under `BatchEvery` has healthy logs that leave permits uncovered, and uncovered revocations where it does not anchor them. It runs `SqliteLedger::transition` with its own log path and policy and keeps the log, and its writers go on gaining checkpoints. Its operator must not move the log aside after the command refuses: once the latest permit's position reaches N, a batched writer refuses a missing log. After an interrupted anchoring write every write by that host is refused, including permits that would not anchor, until the repair, which applies no policy, has run. The Rust API change is breaking within the unreleased workspace; all in-tree callers move in the same delivery.
