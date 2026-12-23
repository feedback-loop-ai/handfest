# Contracts: HF-212

## Interface

### Capture flag

`--capture <DIR>` on `handfest check`, `handfest-exec`, `handfest-mcp` and `handfest-http`. Without it nothing changes. No option relaxes the failure rule.

Order at start: trust flags, then the directory, then everything the program did before, the ledger open included. A refused directory ends the start with exit 1, no ledger file, and on `stderr`:

```json
{"error":"capture_config_failed","code":"capture_dir_missing","message":"..."}
```

| Code | Refusal |
| --- | --- |
| `capture_dir_missing` | The path does not exist |
| `capture_dir_not_directory` | Not a directory, a link included |
| `capture_dir_open` | Group or others have access |
| `capture_dir_unreadable` | Its metadata cannot be read |
| `capture_dir_unwritable` | The [publication probe](../data-model.md#files) fails: read-only, or no hard links |
| `capture_unsupported_platform` | No owner and mode permissions |

`handfest-exec`, `handfest-mcp` and `handfest-http` print the same code and message in their own startup error form.

### Capture failure

| Code | Cause | Proxy exits after a withheld permit |
| --- | --- | --- |
| `capture_write_failed` | The record could not be made durable, or the directory no longer passes its check | Yes |
| `capture_inputs_unavailable` | A [capture guard](../data-model.md#guards-at-capture) failed. It would recur on every permit | Yes |
| `capture_record_too_large` | A [bound](../data-model.md#bounds) | No |

A permit is withheld: nothing runs, is forwarded or is printed as permitted. The ledger keeps the permit and its charges. The message M is `the decision is recorded and charged but not captured; nothing ran`.

| Program | Withheld permit | Failed record of a denial |
| --- | --- | --- |
| `check` | `stderr` `{"error":"capture_failed","code":C,"receipt_hash":H,"message":M}`, empty `stdout`, exit 1 | `stdout` and exit as without capture; `stderr` line `{"error":"capture_failed","code":C,"receipt_hash":H,"message":"the denial is recorded but not captured"}` |
| `handfest-exec` | `{"error":"exec_error","code":C,"message":M,"receipt_hash":H}`, exit 1 | The `capture_failed` line, then the usual denial line |
| `handfest-mcp` | JSON-RPC error `-32603` with message M and data `{"code":C,"receipt_hash":H}` | Usual denial response; `capture_failed` line on `stderr` |
| `handfest-http` | Status 500, body with `error` = C, `message` M and `receipt_hash` | Usual 403; `capture_failed` line on `stderr` |

A failed record of a denial stops no proxy.

### `handfest replay`

```
handfest replay --ledger <PATH> --records <DIR>
                [--accept-trust-policy <PATH>]... [--tenant <ID>]... [--accept-unpinned]
                [--receipt <HASH>]
```

`--receipt` takes a [hash](../data-model.md#value-forms) as reports print it, `sha256:` included; the `receipt_hash` of every report, failure line and error has that form. At least one `--accept-trust-policy` or `--accept-unpinned` is required, else a usage error. `--tenant` requires `--accept-trust-policy`. A multi-tenant policy is accepted under each named tenant and needs one; a single-tenant policy takes none; a `--tenant` with no multi-tenant policy is refused. A profiled record counts as unpinned.

| Input | Use |
| --- | --- |
| Ledger | Opened read-only, audited, never written |
| Records directory | Listed, then read by name, never written; no permission requirement |
| Trust files | Loaded once, before the ledger, under the size and file-kind limits of `--trust-policy` |

The names are listed before the ledger snapshot is taken and each record is opened after it, so a decision captured during the run has either no name in the list or an entry in the snapshot. With `--receipt` too, a record without an entry is one that the list holds: a name that appears after the listing is never called `record_without_entry`.

Output is one JSON document on `stdout`:

```json
{
  "result": "mismatch",
  "scope": "ledger",
  "checks": {"order": "verified", "charges": "not_verified", "totals": "not_verified", "checkpoint": "not_checked"},
  "entries": [
    {"position": 1, "receipt_hash": "sha256:...", "result": "reproduced", "cause": "reproduced", "trust": "unpinned"},
    {"position": 2, "receipt_hash": "sha256:...", "result": "mismatch", "cause": "receipt_differs"}
  ],
  "carried_unreconstructed_sums": 0,
  "other_files": 0
}
```

`scope` is `ledger` or `entry`. `position` is absent for a record without an entry. `trust` appears only on `reproduced` and is `unpinned` or the policy identity. Under a multi-tenant policy the entry also has `"tenant":"<ID>"`, the tenant the record states, which is one the auditor named; otherwise `tenant` is absent. No other policy content is shown. `order` is `verified` when the audit passed. `charges` and `totals` are `verified` only when every replayed entry is reproduced; `totals` is then `carried_unreconstructed` where some carried sums cannot be rebuilt. `carried_unreconstructed_sums` counts the stored sums, one for each mandate, unit and field, that receipts cannot reconstruct: in `ledger` scope those of every mandate in the ledger, in `entry` scope those of the mandates in that entry's chain. `totals` is `carried_unreconstructed` exactly when every replayed entry is reproduced and that count is above zero. In `entry` scope all three checks speak for that entry only, so carried sums of other mandates change neither value. A run with a run cause has empty `entries`, those three `not_verified`, a count of 0 and a `cause` member beside `result`.

| Result | Exit |
| --- | --- |
| `reproduced` | 0 |
| `mismatch` | 10 |
| `incomplete` | 11 |
| `insufficient_commitments` | 12 |
| `unsupported_version` | 13 |
| `unreadable` | 14 |
| Unusable arguments or trust files | 1 |
| Usage error | 2 |

The run takes the first of `mismatch`, `unreadable`, `unsupported_version`, `insufficient_commitments`, `incomplete`, `reproduced` that any entry or the run has. Exit 0 and `"result":"reproduced"` need at least one entry and every entry reproduced.

#### Trust refusals

A trust refusal ends the run with exit 1, empty `stdout` and one line on `stderr`, `{"error":"replay_config_failed","code":C,"path":P}`. `C` is a `TrustConfigError` code. `P` is the policy path as given, and the member is absent where no one file is at fault. The line has no message and no file content.

| Refusal | Code | `path` |
| --- | --- | --- |
| A `--tenant` value that is not a tenant name | `trust_tenant_invalid` | absent |
| A policy that cannot be read, or is not a regular file | `trust_policy_unreadable` | present |
| A policy over `MAX_TRUST_POLICY_BYTES` | `trust_policy_too_large` | present |
| A policy of another schema version | `trust_policy_version` | present |
| Any other invalid policy | `trust_policy_invalid` | present |
| A multi-tenant policy and no `--tenant` | `trust_tenant_required` | present |
| A `--tenant` and no multi-tenant policy among the accepted ones | `trust_tenant_forbidden` | absent |

Every `--tenant` value is checked first, then each policy in the order given, then the rule on unused tenants. The first refusal ends the run. A repeated policy or tenant counts once. A single-tenant policy named beside a multi-tenant one is bound without a tenant. A `--tenant` without `--accept-trust-policy`, and a `--receipt` that is not a hash, are usage errors with exit 2.

### Causes

Comparisons run in this order and the first failure names the cause. A record moved to another trust choice that the auditor accepts stays reproduced where that choice gives the same receipt and reason, as a permit that both admit does. A policy refusal moved to another choice gives `receipt_differs` where the other one does not refuse and `reason_differs` where it does, another tenant of the same policy included.

| Cause | Meaning |
| --- | --- |
| `name_differs` | The record names another receipt than its file |
| `signature_invalid` | A grant or revocation envelope does not verify |
| `trust_not_accepted` | The record's trust choice does not bind, or is not among the accepted ones |
| `profile_unresolved` | The definition does not have the pinned digest or the chain does not resolve |
| `predecessor_differs` | The previous hash is not the ledger's |
| `prior_usage_differs` | The usage is not what the history gives |
| `receipt_differs` | The rebuilt frame differs from the ledger's |
| `reason_differs` | The rebuilt reason differs from the stored one |

Other entry causes: `reproduced`, `version_1_receipt`, `record_names_v1_receipt`, `pre_gate_denial`, `record_names_pre_gate_denial`, `no_record`, `no_profiled_record`, `record_without_entry`, `not_a_regular_file`, `too_large`, `not_canonical`, `record_unreadable`, `unsupported_version`, `redacted_input`, `carried_sum_unproven`.

`not_canonical` is a record that parses into version 1 but is not byte for byte its encoding (unknown member, order, spacing, spelling, trailing white space). `record_unreadable` is a failed read, a syntax error (other trailing bytes included), a repeated or missing member, a wrong type or an invalid value. `not_a_regular_file` follows the [opening rule](../data-model.md#files), links included.

Run causes: `nothing_replayed` (incomplete), `ledger_audit_failed` (mismatch: an integrity or revocation failure found in the content of the ledger, a stored revocation that does not authenticate included), `ledger_unreadable` and `records_unreadable` (unreadable). The stage decides before the type: every error of opening the ledger or of starting its read transaction is `ledger_unreadable`, whatever its `LedgerError` variant, because no content was checked. That covers a missing or busy ledger, a rollback journal that needs recovery, a WAL sidecar or header, a file without the SQLite header and a path that is not a regular file; several of these are `LedgerError::Integrity`. Once the read transaction has started, the variant decides, in a match that names every variant: `Integrity`, `RevocationAuthentication`, `RevocationEvidenceBindingMismatch` and `QuotaAccounting` are `ledger_audit_failed`, and every other one is `ledger_unreadable`. So a database with no tables or another program's schema is `ledger_audit_failed`, as an altered schema is. A ledger from before revocation history (`LedgerError::PreRevocation`) is a layout that audit does not read: it is `ledger_unreadable`, because old data must not be called a mismatch. `handfest audit` classifies it with invalid ledgers; replay deliberately does not. No report or line carries the text of a ledger or parser error; `handfest audit` on the same copy gives the detail.

With `--receipt`, a hash that neither the ledger nor the directory holds is `incomplete` / `nothing_replayed`; a record without an entry is `mismatch` / `record_without_entry`; other entries do not count. The audit still covers the whole ledger.

### Record file

Compact UTF-8 JSON as `ExactJson::to_json_string` writes it: members in byte order of their names, its string escapes, no white space and no trailing newline. Integers have no sign but a needed minus, no exponent and no leading zero. The JSON form of each hash, number, amount and typed value is in the [value forms](../data-model.md#value-forms). Members and bounds are in [the data model](../data-model.md#record-version-1). `handfest.decision-record/v1` is read; `handfest.decision-record/v<n>` with another canonical positive `n` is `unsupported_version`; any other `schema` is `unreadable`. Of another version only the size, the JSON syntax and `schema` are checked.

### Library

All items of `handfest_pep` below are proposed.

| Item | Contract |
| --- | --- |
| `Capture`, `ChainEnvelopes`, `CaptureFailure`, `PepError::Capture` | Installed with `GateEngine::with_capture`, which needs a `DecisionReadsLedger`; a host with its own ledger backend implements it first. The reporter of failed denial records is required at construction |
| `profiled_record(...)` | Record bytes of one profiled decision from the signed envelopes, definition bytes, blinding bytes, `ProfiledInputs`, receipt and verifier; writes nothing |
| `RecordStore`, `DirectoryRecords` | Listing, reading and the owner-only publication |
| `DecisionRecord` with `RecordedInputs`, `GrantInputs`, `ProfiledRecordInputs`, `RecordedItem`, `RecordedObservation`, `RecordedState`, `RecordedTrust`, `Redactable`, `RecordError` and the `MAX_RECORD_*` bounds | The version 1 record as types. A host that keeps its own records needs them to read one, to remove an input before it passes the record on, and to know what fits. No shipped program uses them |
| `AcceptedTrust` | Whether unpinned is accepted, and the accepted `TrustBinding`s |
| `replay_receipt(record_bytes, receipt, verifier, accepted)` | `Result<ReproducedReceipt, ReplayFailure>` for one record against a held receipt. Its type says nothing of order, reason, totals or a ledger. A code 29 receipt commits no policy, tenant or cause, and this call compares no reason: success shows that the accepted choice the record states refuses with this receipt, not that it is the one that refused |
| `replay_ledger(...)` | The command's report; default registry only |
| `resolve_trust_inputs(flags)` | As `resolve_trust_mode`, also returning the bytes and tenant it bound |
| `load_accepted_trust(policies, tenants, unpinned)` | `AcceptedTrust` from the replay flags: each file read once, then bound as under [Trust refusals](#trust-refusals). A refusal carries the `TrustConfigError` and the path, if one file is at fault |

`handfest_ledger` gains:

| Item | Contract |
| --- | --- |
| `DecisionReads` | What one evaluation transaction read: prior usage, authenticated stored revocations, previous receipt hash |
| `DecisionReadsLedger: TrustPolicyLedger` | `evaluate_and_record_with_reads(eval, binding)` rules and records as `evaluate_and_record_with_revocations` does without a binding and as `evaluate_and_record_with_trust` does with one. It returns the ruling with the reads of that same transaction, or an error and neither |
| `TransactionalDecisionReadsLedger` | The same with the hooks of `evaluate_and_record_atomic`, through which `AnchoredLedger` keeps its witness checks |
| Replay snapshot | Read-only, on a ledger with a revocation authenticator |

Both traits are implemented for `SqliteLedger`, and `DecisionReadsLedger` also for `AnchoredLedger`. `McpProxy` and `HttpProxy` gain `with_capture`; `ExecProxy` takes an engine that has it.

## Compatibility

* With capture off, every verdict, reason, receipt, ledger row, output byte and exit status is as before, and no file is created.
* No ledger schema, receipt version, receipt field or refusal code changes. Old ledgers open as before; there is no migration. Entries from before capture are `incomplete`.
* Existing function signatures and public struct fields stay. The program argument structs that existing tests construct (`CheckArgs`, the `handfest-http` `Cli`) gain no field; the new value travels beside them.
* `PepError`, `ProxyError` and `HttpProxyError` carry the capture failure. A library host that matches `PepError` or `ProxyError` exhaustively must add an arm. This is the only source break; the delivery record states it.
* `handfest replay` is a new subcommand. Exit statuses 10 to 14 belong to it alone.
* A later record version is added beside version 1.
* Capture needs owner and mode permissions; on other platforms it is refused and everything else works.
