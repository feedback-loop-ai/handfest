# Data model: HF-212

No ledger table, column or receipt field changes. The new state is one file for each captured decision, and values held while a program runs.

## State and constraints

### Record, version 1

`DecisionRecord` (`crates/handfest-pep/src/record/mod.rs`, proposed). Every member is required; a nullable one is written as `null`.

| Member | Type | Holds | Constraint |
| --- | --- | --- | --- |
| `schema` | string | `handfest.decision-record/v1` | See [contracts](contracts/README.md#record-file) |
| `receipt_hash` | [hash](#value-forms) | The ledger entry the record belongs to | Equals the file name and the rebuilt receipt |
| `decided_at` | integer | Decision time, whole UTC seconds | |
| `previous_receipt_hash` | hash or null | Predecessor the evaluation was given | Null only for the first entry |
| `chain` | envelopes | Signed mandates, root first | 1 to 64 |
| `request` | object | `actor_key`, `action`, `resource_kind`, `resource_id` | As decided |
| `revocations` | envelopes | Signed revocations that can apply to the chain | 0 to 1024; stored ones in ledger order, then supplied ones in file order |
| `usage` | rows | Prior calls and sums of chain mandates | At most 64 rows, ordered by mandate |
| `inputs` | object | `grant` or `profiled` inputs | See below |

An envelope is the eight members of `SignedMandate` or `SignedRevocation`: `canonical_words`, `anchor_id`, `assurance`, `actor_kind`, `signer_key`, `valid_from`, `valid_until`, `signature_hex`. A revocation can apply when its target is a mandate ID of the chain or the `from` or `to` key of one.

A usage row is `{mandate, calls, sums}`. It exists where the quota snapshot held a row for the mandate. `sums` holds `{unit, field, amount}` ordered by unit and field; an entry exists where a total existed, an explicit `"0.0"` included.

HF-206 added the optional member `window_usage`, present only if it has a row. A row is `{mandate, calls, sums}` with `calls` of `{seconds, calls}` ordered by seconds and `sums` of `{unit, field, seconds, amount}` ordered by unit, field and seconds. It states what still counted for each limit over a period. It has at most 64 rows, and each list has the bound of `sums`.

A typed value is `{type, value}` with `type` one of `str`, `timestamp`, `decimal`, `int`, `bool`. Its forms are under [Value forms](#value-forms).

`grant` inputs:

| Member | Holds |
| --- | --- |
| `kind` | `grant` |
| `facts` | `{field, value}` with a typed value, ordered by field, at most 4096 |
| `trust` | `{"kind":"unpinned"}` or `{"kind":"policy","policy":<the exact policy bytes as a string>,"tenant":<string or null>}` |

`profiled` inputs:

| Member | Holds |
| --- | --- |
| `kind` | `profiled` |
| `items` | Everything supplied, ordered by field and, within a field, as supplied; at most 4096 |
| `definition` | The definition bytes as a string |
| `blinding` | 64 lowercase hex digits, without a prefix |

An item is `{field, state}` with `state` one of `observed`, `unverified`, `unknown`. An `observed` item adds every member of `ProfileObservation`: `value` (typed), `unit` (string or null), `producer`, `resource_kind`, `resource_id`, `observed_at`, `max_age_seconds`, `profile` (digest). Rebuilding pushes every item through `ProfileFacts`' insert calls and ignores `DuplicateObservation`, because a duplicated item was supplied and is judged. The profile identifier and digest come from the chain mandates' `profile` reference. `profiled` inputs have no trust member, so a profiled record cannot state a policy.

A change to the evaluators that makes the same record rebuild another receipt or reason must raise the version.

### Value forms

Each kind of member has one JSON form. Another JSON type, or text that does not parse, is an invalid value.

| Kind | Members | JSON form |
| --- | --- | --- |
| Hash | `receipt_hash`, `previous_receipt_hash`, a usage row's `mandate`, an item's `profile` | String: `sha256:` and 64 lowercase hex digits |
| Key | `request.actor_key` | String: `<scheme>:<value>`, as `KeyId` writes it |
| Signed 64-bit number | `decided_at`, `valid_from`, `valid_until`, `observed_at` | Integer |
| Unsigned 64-bit number | `calls`, `max_age_seconds` | Integer; never null |
| Amount | A sum's `amount` | String: the canonical form of `Decimal`, such as `"0.0"` or `"1.25"` |
| Text | Every other string member | String, as supplied |

| Typed value `type` | JSON form of `value` |
| --- | --- |
| `str` | String |
| `timestamp` | Signed 64-bit integer: UTC seconds, not RFC 3339 text |
| `decimal` | String: the canonical form of `Decimal` |
| `int` | Signed 64-bit integer |
| `bool` | `true` or `false` |

A timestamp has one spelling as an integer, and every value the evaluator can hold has one, which RFC 3339 does not give.

Rows of `facts` (by field), `usage` (by mandate) and `sums` (by unit, then field) are in byte order without a repeat, and items are in byte order of their fields. A record that breaks this is `not_canonical`. Revocations, and the items of one field, keep the order they have.

### Redaction

`Redactable<T>` is a value or the marker `{"redacted":true}`. The marker is accepted only for a fact `value`, an observed item's `value`, `blinding`, a whole chain or revocation envelope, `policy` and `definition`. For a `value` it replaces the whole typed value, type included. Capture never writes it.

### Bounds

| Bound | Value |
| --- | --- |
| Record bytes | 8 MiB |
| Chain mandates | 64 |
| Revocations | 1024 |
| Facts or items | 4096 |
| Usage rows | 64 |
| Sums in one row | 256 |
| JSON depth | 6 |

A valid trust policy holds no raw control character but tab, line feed and carriage return, so its 1,048,576 bytes escape to at most 2 MiB; the chain, facts and definition fit beside it. The bounds apply to writing and reading alike; a decision over one is not captured (`capture_record_too_large`). A version 1 record past the depth bound reads as `too_large`. The `schema` of another version is read at the parser's default depth, so that a later, deeper format is `unsupported_version` and not unreadable. The reader takes at most one byte past the size limit. A test captures a policy of exactly `MAX_TRUST_POLICY_BYTES`.

### Capture state

| State | Holds | Rule |
| --- | --- | --- |
| `Capture` | Record directory, chain envelope handle, supplied revocation envelopes, optional policy bytes and tenant with the binding made from them, denial failure reporter | Building it fails if the bytes do not bind. Its `Debug` shows no content |
| `ChainEnvelopes` | Shared, replaceable list of signed mandates | Replaced together with the verified chain on reload |
| `AcceptedTrust` (replay) | Whether unpinned is accepted, and the accepted bindings | Made from the auditor's flags or by a library host, never from a record. A recorded policy choice is accepted only if its binding equals one of them |
| `DecisionReads` (ledger) | Usage snapshot, authenticated stored revocations, previous receipt hash | Returned with the ruling of the transaction that read them, and only when that call succeeds; the ledger keeps none. Its `Debug` shows no content |

### Guards at capture

A record is written only if all hold; otherwise `capture_inputs_unavailable`:

1. The envelopes are as many as the verified chain and each equals its mandate in canonical words, anchor, assurance, actor kind, signer key and window.
2. For each supplied revocation that can apply, the envelope that the selection rule (earliest cutoff, first on a tie) picks from the held envelopes equals it in the same members. A held envelope for an identifier that the evaluation did not have is not recorded.
3. The binding made from the capture's policy bytes and tenant equals the binding under which the decision was made (`TrustBinding` equality, which covers the digest of the bytes and the tenant). Both may be absent, and the record then states `unpinned`. Other bytes, another tenant or bytes on one side only fail the guard, so that a record never names a policy that did not rule.

`profiled_record` cannot read the blinding value out of `ProfiledInputs`, which has no accessor for it. The host passes the bytes, and the function returns the record only if it rebuilds the receipt that the host received.

### Files

| Item | Rule |
| --- | --- |
| Name of a record | The 64 hex digits of `receipt_hash`, without the prefix, and `.json` |
| Opening a record name | Looked at without following links: anything but a regular file, a link to one included, is `not_a_regular_file`. It is then opened without blocking and the opened file is checked again, as `load_policy_bytes` in `crates/handfest-pep/src/trust.rs` does, so that a FIFO cannot stall replay or capture. A link put there between the two steps is followed, which gives whoever can do that nothing they could not write into the file |
| Temporary name | `.<process id>-<counter>.partial`, created only if new; a taken name is skipped to the next counter, at most 1024 times |
| Directory | Exists, is a directory and not a link (looked at without a trailing separator), mode `& 0o077 == 0`; checked at start and before each write |
| Probe, at start only | A temporary file is created, synced, linked to a second temporary name and both are removed, so that a read-only directory or a filesystem without hard links refuses the start before any charge |
| File mode | `0600` from creation, also under a permissive mask |
| Publication | The temporary file is linked to the final name with no earlier look; the link itself finds a name that is taken |
| Existing final name | A regular file with identical bytes, opened by the rule above, is synced, with the directory, and counts as written; anything else, a link included, is a write failure |
| Deletion | Never by Handfest, except its own temporary file |

A process that dies between creation and link leaves a `.partial` file. It is counted, never read as a record, and the operator may delete it. A later process that gets the same process id, as in a container, skips the name and is not blocked.

### Replay entry

For each ledger entry the snapshot returns its position, the verified receipt, the stored reason, and the prior usage of the receipt's mandates built from the carried totals and earlier receipts. A call row is present where calls were carried or a permit preceded; a sum is present where it was carried or charged. A carried call count is present only above zero. A carried sum is present only where the mandate has a version 1 permit and coverage gives a carried amount: for a sum that no row carried under any other mandate, coverage reports a known zero, which is not a row. Beside the entries it returns the mandates with a version 1 permit and, for each mandate that has any, the number of its stored sums that receipts cannot reconstruct (`HistoryState::Partial` in the coverage of sums). The report adds them up over [its scope](contracts/README.md#handfest-replay).

The snapshot's error has two forms, each holding the `LedgerError`: *not read*, for a failure to start the read transaction, and *failed*, for everything after it. A failure to open the ledger is *not read* too. The [run causes](contracts/README.md#causes) follow from the form first and the variant second.

### Precedence

One entry has one result; the first that holds decides.

| Order | Condition | Result / cause |
| --- | --- | --- |
| 1 | Entry is a version 1 receipt or a pre-gate denial (refusal code 1) | no record: `incomplete` / `version_1_receipt`, `pre_gate_denial`; a record names it: `mismatch` / `record_names_v1_receipt`, `record_names_pre_gate_denial` |
| 2 | No record | `incomplete` / `no_record`, or `no_profiled_record` for codes 31 to 47 |
| 3 | Record cannot be read | `unreadable` |
| 4 | Unknown version | `unsupported_version` |
| 5 | Any redaction marker | `insufficient_commitments` |
| 6 | A comparison fails, in the order of [the contract](contracts/README.md#causes) | `mismatch` |
| 7 | A total it read is not proven | `incomplete` / `carried_sum_unproven` |

To find whether a carried total was read, replay rebuilds once more for each sum that a chain mandate with a version 1 permit declares, with the presence of that total toggled (absent becomes `"0.0"`, present is removed). A changed receipt hash means the total was read.
