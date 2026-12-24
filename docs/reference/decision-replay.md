# Decision records and offline replay

With `--capture <DIR>`, a Handfest program keeps the inputs of each decision that it evaluates. `handfest replay` later repeats those decisions offline, against the ledger, and says for each one whether the same inputs give the same receipt. Nothing is kept unless capture is on.

## Who captures

| Program | Captures |
| --- | --- |
| `handfest check`, `handfest-exec`, `handfest-mcp`, `handfest-http` | Every evaluated decision, permit or denial, with `--capture` |
| The Claude Code hook | Nothing. It does not pass `--capture` to `handfest check` |
| A server that links `handfest-pep` | What it asks for, with `GateEngine::with_capture` or `profiled_record` |

- A pre-gate denial, such as an unmapped tool, and a denial for an unavailable chain are not captured. They were never evaluated.
- A library call made directly on a ledger, such as `evaluate_and_record`, passes capture by.
- **A choice among several chains is not captured.** `check` refuses `--capture` with `--candidate`, and `authorize_candidates` has no capture. Replay reports a permit of such a choice as `no_record`, and a denial because no chain permits as `pre_gate_denial`. A single candidate that is denied keeps its own reason, and replay reports it as `no_record`.
- An [identified call](operations.md) is not captured. Replay reports a permit, and a denial that was judged on a chain, as `no_record`. A denial because no chain permits, or because the request names another actor, is `pre_gate_denial`. A retry that gets the recorded decision adds no entry.
- A decision of the [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource) is not captured either, also when a [wait gate](../guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects) asks for it. The gate returns what it read, and Handfest makes no record of it. Replay reports it as `no_record` or `no_profiled_record`, and as `pre_gate_denial` where the gate refused before it judged the grants, for example a caller of another tenant or a resource that is unavailable. A host that wants to replay its gate decisions keeps the inputs itself: [version 1 of the record cannot hold all of them](decision-replay-delivery.md#rechecks-with-other-stories).
- A list or search through the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources) is not captured either. Replay reports a permit as `no_record`, and a denial by the grants, the trust policy, a revocation or a limit as `no_record` or `no_profiled_record`. It reports a list that the gate refused for another cause as `pre_gate_denial`, for example a caller of another tenant, a malformed request or a cursor that does not match, also where the grants were judged before that. The gate returns a `ListRecord` with what it read, for the operator alone.
- No command enforces a profiled grant. A host that decides on one builds its record with `profiled_record`, which returns bytes only if they rebuild that receipt, and stores them itself.

## Records

A record is one file, `<64 hex digits of the receipt hash>.json`, in canonical JSON with `"schema":"handfest.decision-record/v1"`. It holds the signed grants, the request, the facts, the evaluation time, the signed revocations that can apply, the prior usage that the decision read, with what still counted for each [limit over a period](windowed-limits.md), the previous receipt hash, and the trust choice with the exact policy bytes and tenant. A profiled record holds the definition, the observations and the blinding value instead of facts and policy.

A changed format gets a new version. A program that does not know a version reports `unsupported_version` and judges nothing.

**The directory must exist and be private.** It must be a directory, not a link, that only its owner can use (mode `0700`). Each program checks it, and tries to publish in it, before it opens the ledger. Every file is created with mode `0600`, whatever the creation mask is. Extended access lists on macOS are not examined. Capture is refused on systems without owner and mode permissions.

**One directory belongs to one ledger.** Handfest does not check this. A record of another ledger is reported as `record_without_entry`, although nothing was altered.

**Records are confidential.** They hold facts, resource names, policies and, for profiled decisions, the blinding value. They hold no signing key, credential or environment value, and no tool argument that the policy map does not name.

**Growth, retention and deletion are the operator's duties.** Handfest writes one file for each decision, removes none and sets no limit on the directory. A deleted record makes its decision `no_record`, not a mismatch.

## When a record cannot be written

The decision is first committed to the ledger and then recorded. So the ledger can hold a decision without a record. No record is written for a decision that was rolled back. Only a power failure just after the commit could lose the entry and keep its record.

- **A permit is withheld.** Nothing runs, is forwarded or is printed as permitted. The ledger keeps the permit, and **its charges stay spent**.
- **A denial stands.** Its answer is unchanged, and a `capture_failed` line goes to `stderr`.
- `handfest-mcp` and `handfest-http` then end after `capture_write_failed` and `capture_inputs_unavailable`, because every later permit would be withheld too. `capture_record_too_large` ends neither, and a denial ends neither.
- A crash between the commit and the record leaves an entry without a record. It can also leave a `.partial` file, which replay counts under `other_files` and never reads.

| Code | Meaning |
| --- | --- |
| `capture_dir_missing`, `capture_dir_not_directory`, `capture_dir_open`, `capture_dir_unreadable`, `capture_dir_unwritable`, `capture_unsupported_platform` | The directory is refused at the start. No ledger is opened |
| `capture_write_failed` | The record could not be made durable, or the directory no longer passes its check |
| `capture_inputs_unavailable` | The held grants, revocations or policy are not those of the decision |
| `capture_record_too_large` | A bound of the record format |

## `handfest replay`

```bash
handfest replay --ledger <PATH> --records <DIR> \
  [--accept-trust-policy <PATH>]... [--tenant <ID>]... [--accept-unpinned] [--receipt sha256:<HEX>]
```

It audits the whole ledger in one read transaction, then rebuilds each decision with the ordinary evaluator and compares it. It uses no network and no clock, and changes neither the ledger nor a record. Beside a running program, a decision that is committed but not yet recorded is `no_record`, so the run can be `incomplete`. Run it again.

**You state which trust choices you accept.** At least one `--accept-trust-policy` or `--accept-unpinned` is required. A multi-tenant policy is accepted under each `--tenant` and needs one. A single-tenant policy takes none. A record made under any other choice is `trust_not_accepted`, so a record cannot choose its own policy. A profiled record counts as unpinned, also when a host built it from a decision that the resource gate made under a trust policy.

A trust file that cannot be used ends the run with exit 1 and `{"error":"replay_config_failed","code":"...","path":"..."}` on `stderr`, with the codes of [`--trust-policy`](trust-policy.md). `path` is absent where no one file is at fault.

`--receipt` replays one decision. Other entries then do not count, but the audit still covers the whole ledger.

### Results

| Result | Exit | Meaning |
| --- | --- | --- |
| `reproduced` | 0 | Every entry gives the same receipt and reason, and there is at least one |
| `mismatch` | 10 | Something contradicts the ledger, or the ledger fails its audit |
| `incomplete` | 11 | A decision has no record, or a total cannot be proven |
| `insufficient_commitments` | 12 | An input was removed from a record |
| `unsupported_version` | 13 | A record of a later format |
| `unreadable` | 14 | A record, the directory or the ledger cannot be read |

A run takes the most severe result: `mismatch`, `unreadable`, `unsupported_version`, `insufficient_commitments`, `incomplete`, then `reproduced`. Unusable arguments or trust files exit 1, and usage errors exit 2.

| Cause of an entry | Result |
| --- | --- |
| `name_differs`, `signature_invalid`, `trust_not_accepted`, `profile_unresolved`, `predecessor_differs`, `prior_usage_differs`, `receipt_differs`, `reason_differs` | `mismatch`. The first one that fails, in this order, is named |
| `record_without_entry`, `record_names_v1_receipt`, `record_names_pre_gate_denial` | `mismatch` |
| `record_unreadable`, `not_canonical`, `too_large`, `not_a_regular_file` | `unreadable` |
| `redacted_input` | `insufficient_commitments` |
| `version_1_receipt`, `pre_gate_denial`, `no_record`, `no_profiled_record`, `carried_sum_unproven` | `incomplete` |

`record_without_entry` means that the ledger does not hold the decision of a record. Either the entry was removed or lost, or the directory also holds records of another ledger. Check the second before you suspect the first.

`record_unreadable` also stands for a record that could not be looked up, for example in a directory that you can list but not search. Such a failure is never taken for a missing record.

A run with no entry states its own cause: `nothing_replayed`, `ledger_audit_failed`, `ledger_unreadable` or `records_unreadable`. No report holds a fact, a reason, a policy or the text of an error. For the detail of a ledger that fails, run `handfest audit` on the same copy.

The report also states three checks and the trust choice of each reproduced entry, with its tenant. `checkpoint` is always `not_checked`: use `handfest audit --verify-witness`. **For a limit over a period** replay counts again, from the receipts before the decision and at its time, and the record must state the same. A grant with permits of version 1 has no such count, and the record must then state none. Each such decision reads all earlier receipts in memory, so replaying a whole ledger of them takes work that grows with the square of its length. `--receipt` replays one.

Sums carried over from a version 1 ledger cannot be rebuilt from receipts. `carried_unreconstructed_sums` counts them, and `totals` then says `carried_unreconstructed`.

## What a reproduced decision proves

It proves that these inputs, under a trust choice that you accept, give exactly the receipt in the ledger, in its place in the history and with the charges and prior usage that the history gives.

**What binds a record to an entry is the receipt hash.** It names the one entry, and it covers the receipt before it. Replay rebuilds the whole receipt from the record and requires the same bytes, then the same stored reason and prior usage. An input that no receipt commits is not bound.

**An editor of the records alone** cannot change a request, grant, fact, revocation or usage that the decision consulted without a mismatch. They can delete records, and change what no receipt commits, such as a fact that no rule read. They can also exchange the trust choice of a permit for another one that you accept and that gives the same permit.

**An editor of the ledger alone** can compute its hashes again, because they need no key, so the audit can pass. A captured decision that they changed or removed no longer fits its record, which is a mismatch while that record is there. **Replay does not notice** a stored revocation that they removed, or latest decisions without a record that they cut off.

**An editor of both** can remove the latest decisions with their records, or write a new history from grants that verify. Replay does not show that either. Only a checkpoint that the editor could not reach shows that history was replaced.

**No receipt commits a trust choice.** A permit that two accepted policies both admit is reproduced under either one, and the report names the one that the record states. A denial by the grants shows nothing about the policy. A refusal by the policy is told apart by its reason, which the ledger holds.

**The library function `replay_receipt` checks no ledger.** It compares one record with one receipt that you hold. It cannot tell two refusing policies or tenants apart.

Replay does not show that a fact was true, that a source was asked, that a clock was right or that a policy was the one in force.

## Removing an input

Replace the value of an envelope, a fact, the policy, the definition, an observation or the blinding value by `{"redacted":true}`. The decision is then `insufficient_commitments`: neither reproduced nor a mismatch. The receipt still commits to one digest over the evidence. **Anyone who holds the rest of the record can test guesses for a removed value** against the receipt, so a value with few possibilities is not hidden. For a profiled decision, removing the blinding value as well prevents that.
