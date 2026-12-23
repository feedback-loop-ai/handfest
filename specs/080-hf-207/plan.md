# HF-207 design plan

## Approach

A host names an intended action with an operation identity. One new ledger operation verifies the ledger, looks the identity up, chooses the chain with the HF-205 rule, appends the version 2 receipt, stores the identity with a keyed commitment to the request and applies the charges, all in one exclusive write transaction. A repeat returns the record and carries no authority. A second operation checks a recorded permit again and gives authority without recording anything. Everything that exists keeps its behavior. [Spec](spec.md) · [Decision and alternatives](research.md) · [Data](data-model.md) · [Interface](contracts/README.md) · [Proof](quickstart.md)

The change is `080-hf-207`. The planning base is `7853add27e31511707a8bcc7044b64c310ae45e0`. Statements about current behavior come from reading source at that base. No build or test ran, because this phase has no Rust toolchain.

The operator [ruled](spec.md#storage-decision) on 23 December 2026, and this design follows both decisions: the identities go into one new table that an opt-in `handfest upgrade-ledger` adds after 0.1 (C1), with no receipt field; and every identified call and fresh check verifies the whole ledger before it decides.

### What exists and what is new

Existing, at the base:

| Path | Symbols used |
| --- | --- |
| `crates/handfest-core/src/select.rs` | `CandidateSet`, `select`, `judge_chain`, `Selection`, `SelectionError`, `actor_mismatch_reason` |
| `crates/handfest-core/src/trust.rs` | `TrustBinding`, `TenantId`, `GateInputs`, `TrustDenial` |
| `crates/handfest-core/src/gate.rs` | `ActionRequest`, `VerifiedFacts`, `QuotaSnapshot` |
| `crates/handfest-core/src/receipt/codec.rs` | `write_u64`, `write_str`, `write_key` |
| `crates/handfest-core/src/receipt/evidence.rs` | `encode_scalar`, which writes a decimal with `codec::write_decimal` |
| `crates/handfest-pep/src/clock.rs` | `Clock` |
| `crates/handfest-ledger/src/write.rs` | `SqliteLedger::write`, `record_ruling`, `append_decision`, `PendingWrite`, `resolve_pre_gate_denial_reason` |
| `crates/handfest-ledger/src/write_select.rs` | `select_and_record_atomic`: the choice and the rewrite of a mismatch reason |
| `crates/handfest-ledger/src/schema.rs` | `LedgerLayout`, `classify_layout`, `verify_schema_integrity`, `require_writable` |
| `crates/handfest-ledger/src/history.rs` | `entry_hash`, `scan_history`, `scan_v2_frames`, `load_tip` |
| `crates/handfest-ledger/src/reconcile.rs` | `reconcile` |
| `crates/handfest-ledger/src/audit.rs` | `reconcile_in_tx` |
| `crates/handfest-ledger/src/sqlite_read.rs` | `begin_read`, the shape of the read by identity |
| `crates/handfest-ledger/src/quotas.rs` | `load_quota_snapshot`, `compute_quota_updates`, `apply_quota_updates` |
| `crates/handfest-ledger/src/revocations.rs` | `load_authenticated_revocations`, `authenticate_records` |
| `crates/handfest-ledger/src/anchored.rs` | `Anchor::check_before_write`, `anchor_decision`, `settle`, `keep` |
| `crates/handfest-ledger/src/log_files.rs` | The test-only `faults` module |
| `crates/handfest-pep/src/select.rs` | `authorize_candidates`, the shape of the new entry points |
| `crates/handfest-cli/src/transition.rs` | `execute_transition`, `coverage_json`, the shape of the upgrade command |

New files (none exists at the base):

| Path | Holds |
| --- | --- |
| `crates/handfest-core/src/operation.rs` | `OperationId`, `OperationIdError`, `CommitmentKey`, `Payload`, `CommitmentInputs`, `Commitment`, private HMAC-SHA-256 with its unit test |
| `crates/handfest-core/tests/operation_tests.rs` | Identity form, identity and commitment vectors, bound items, canaries |
| `crates/handfest-ledger/src/operations.rs` | `OperationCall`, `Authorization`, `OperationRecord`, `DispatchAuthority`, errors, the two traits, compile-failure examples |
| `crates/handfest-ledger/src/write_operation.rs` | The SQLite transactions of the identified call and the fresh check, a child module of `write.rs` |
| `crates/handfest-ledger/src/write_operation_tests.rs` | Lock probe, the clock cases of SC-018, injected faults, process death |
| `crates/handfest-ledger/src/anchored_operation.rs` | The witnessed forms, a child module of `anchored.rs` |
| `crates/handfest-ledger/src/operation_read.rs` | `SqliteLedger::find_operation`, a child module of `sqlite_read.rs` |
| `crates/handfest-ledger/src/upgrade.rs` | `SqliteLedger::upgrade`, `UpgradeError` |
| `crates/handfest-ledger/src/upgrade_tests.rs` | Faults at each upgrade step |
| `crates/handfest-ledger/src/schema_tests.rs` | The existing tests of `schema.rs`, moved verbatim |
| `crates/handfest-ledger/tests/operation_tests.rs` | Record, replay, conflict, scope, concurrency, parity, witness, retention |
| `crates/handfest-ledger/tests/fresh_authority_tests.rs` | The fresh check |
| `crates/handfest-ledger/tests/operation_audit_tests.rs` | Audit and reads of altered ledgers |
| `crates/handfest-ledger/tests/upgrade_tests.rs` | The upgrade and its refusals |
| `crates/handfest-ledger/examples/hf207_scan_cost.rs` | The measurement of FR-019 |
| `crates/handfest-pep/src/operation.rs` | `authorize_operation`, `check_fresh_authority` |
| `crates/handfest-pep/tests/operation_tests.rs` | Entry points, clock, trust policy, profiled chain |
| `crates/handfest-pep/tests/common/outbox.rs` | The local outbox fixture and fake provider |
| `crates/handfest-pep/tests/hf207_outbox_tests.rs` | Host death after each step |
| `crates/handfest-cli/src/upgrade.rs` | `upgrade-ledger` |
| `crates/handfest-cli/tests/upgrade_cli_tests.rs` | Command output and codes |
| `crates/handfest-cli/tests/hf207_compat_tests.rs` | Frozen values of the base |
| `crates/handfest-cli/tests/fixtures/hf207-base.json` | The values captured from the base |
| `scripts/check-hf207-prior-program.py` | Capture at the base, and the base program against an upgraded ledger |
| `scripts/check-hf207-documents.py` | The statements of FR-017 and FR-019 and the measurement record |
| `docs/reference/operations.md` | The one home of those statements |
| `docs/reference/operation-delivery.md` | Evidence for each criterion and the measured times |

Edits to shared files, each kept to what is named here. Comment changes are in the [sentence table](#sentences-and-comments-this-story-makes-false).

| Path | Edit |
| --- | --- |
| core `lib.rs` | `pub mod operation;` |
| core `trust.rs` | A `TrustBinding::tenant()` accessor, nothing else |
| core `receipt/codec.rs` | `write_u64`, `write_str` and `write_key` become `pub(crate)`; no other line |
| core `receipt/evidence.rs` | `encode_scalar` becomes `pub(crate)`; no other line |
| ledger `lib.rs` | `mod` and `pub use` lines, the `AuditSnapshot` field and its comment. The file has 767 lines of 800, so no definition goes into it |
| ledger `schema.rs` | The `operations` DDL, the `LedgerLayout::V2Operations` variant and its arms; its test module moves to `schema_tests.rs` (783 lines of 800) |
| ledger `history.rs` | `operation_entry_hash`; `scan_v2_frames` reads the joined row on the upgraded layout |
| ledger `reconcile.rs` | The new layout arm, the check of identity rows and their count |
| ledger `audit.rs` | `AuditSnapshot::identified_operations` |
| ledger `write.rs` | Declare `write_operation.rs`. Split `record_ruling` and `append_decision` so that a caller can give the entry hash; their signatures and the bytes they write stay |
| ledger `write_select.rs` | Move the choice and the mismatch rewrite into one `choose` function that takes the loaded usage and revocations, used by both |
| ledger `sqlite_read.rs` | Declare `operation_read.rs` |
| ledger `anchored.rs` | Declare `anchored_operation.rs` |
| ledger `transition.rs` | `require_v1` answers `already_transitioned` for the new layout |
| ledger `sqlite_trust.rs` | The module comment |
| ledger `sqlite.rs` | One comment on opening |
| ledger `log_files.rs` | Test-only steps `OperationVerified`, `OperationLookedUp` and `OperationInserted` |
| pep `lib.rs` | Declare and export the module and the ledger types; the list in the crate document |
| CLI `main.rs` | The `UpgradeLedger` command |
| CLI `witness.rs` | `identified_operations` in the audit output when it is not zero |

`engine.rs`, `gate.rs`, `gate/evaluation.rs`, `gate_errors.rs`, `repair.rs`, `check.rs`, the proxies and the approver are not edited. In the receipt module only the four visibilities above change, so no receipt, frame or digest changes. No `Cargo.toml` changes.

### The identified call

`authorize_operation` computes the identity digest and the commitment before it opens anything. It takes the host's clock as `&dyn Fn() -> i64` and does not call it there (FR-021). Then, inside the exclusive transaction of `SqliteLedger::write`:

1. On a witnessed ledger, `check_before_write`, also for a call that turns out to be a replay.
2. Require the upgraded layout, else `NotUpgraded`.
3. Load and authenticate the stored revocations and add the host's.
4. Verify the whole ledger with `reconcile_in_tx` (FR-018). A ledger that fails ends here.
5. A request that names another actor than the candidate set: `load_tip`, **read the clock**, then `choose`, record and hash it exactly as `select_and_record` does, and bind nothing. No identity is looked up.
6. Look up the row of `(actor key, identity digest)`.
7. Found with another commitment: `Conflict`. Found with the same: read the frame and reason of its entry, already verified in this transaction, and return `Replayed`. Nothing is written and the clock is not read.
8. Not found: `load_tip`, load usage, **read the clock**, then `choose`, append with the identified entry hash, apply the charges, insert the identity row, then the witness step for a permit, and commit.

Verification comes before the lookup, so "no record" is never read from a ledger that lost a row. It costs time in proportion to the history and holds the exclusive lock for that time. On a witnessed ledger steps 1 and 4 both verify; the existing witness step stays unchanged. A rewrite that also recomputes every later entry hash passes step 4; only a retained checkpoint shows it (FR-013, SC-009). A call without an identity gains no step.

### The one clock reading

The identified call and the fresh check take a clock, never a number (FR-021, ruled by the operator). A call that judges reads it once, in one place of its transaction, just before the choice or judgment. That one value goes to `choose` or `judge_chain` and so decides every proof window, every effective time of a stored or extra revocation and every `context.time` condition, and it dates the receipt, the no match and the denial for another actor. A replay, a conflict and every refusal before the judgment end without a reading. `handfest-pep` passes `&|| clock.now_unix()` and reads nothing itself. The host's clock therefore runs while the ledger is locked: it must return promptly and must not use the ledger.

The waits and checks before the reading (the lock, the witnessed checks, authentication, verification, lookup, usage) cannot make an expired grant permit. What follows it (the record, the witness anchoring, the commit, publication, the return and the host's work up to the provider call) is not covered, as for every decision today.

### Values read before the lock

Each value that the two calls use, checked for the same fault at the planning base.

| Value | Read | Why a wait for the lock cannot give a stale judgment, or what remains |
| --- | --- | --- |
| Clock | Under the lock, after verification and lookup | Closed (SC-018) |
| Request, facts, payload digest, identity, key | Host, before the call | None is a clock reading. A `context.time` condition is answered by the gate's time and never from a fact (core `predicate.rs`). Facts are as old as their observation, and the commitment binds them, so they cannot be observed later |
| Candidate chains and their proofs | `CandidateSet`, before the call | Envelope verification takes no current time. The gate judges every validity window at the late reading |
| Extra revocations | Host, before the call | Their effective times are judged at the late reading. One that the host learns of during the wait is not in the snapshot: record it in the ledger to have it read under the lock |
| Trust policy and tenant | Host, before the call | No time in it. A changed policy applies from the next call |
| Recorded permit (fresh check) | Host, before the call | Compared with the record read under the lock. A record never changes |
| Layout, stored revocations, record, previous hash, usage, retained copies, checkpoint log | Under the lock | Current |

The witnessed forms use the same one reading. `check_before_write`, which grows with the history, precedes it; anchoring a permit and publishing its record follow it, and the checkpoint takes the receipt's time. HF-203's profiled resource gate at `12d1066` reads its clock inside its transaction, after it has authenticated the stored revocations and read the previous entry, so its lock wait precedes the reading; its witnessed check runs after the judgment. That is HF-203's and is left to it. `decide_profiled` takes no ledger. The existing ledger calls read their clock before the lock and are not changed (FR-015): whether they should read it late is a separate story for the operator.

### The fresh check

`fresh_authority` runs steps 1 to 4 in one exclusive transaction and writes nothing. Then:

1. The request names another actor: `ActorMismatch`, without a lookup and without a record.
2. No record: `NoRecord`. Another commitment: `Conflict`. A recorded denial: `RecordedDenial`. The record's receipt hash differs from that of the `recorded` argument: `OtherRecord`.
3. Take the candidate whose mandate IDs equal the receipt's. The commitment binds the set, so its absence is an integrity error.
4. Load the usage of that chain and subtract the receipt's own charges. A counter smaller than its charge is a `QuotaAccounting` error.
5. Read the clock, once, then `judge_chain` with the trust policy, facts and revocations of this call. A permit gives `DispatchAuthority`; a denial gives `Refused` with its code, reason and trust cause. The receipt built here is dropped.

No refusal of steps 1 to 4 reads the clock. Subtracting the charge means that a call or sum limit cannot refuse the operation that already holds it, since the stored total is within each limit.

### The read by actor and identity

`find_operation` opens one read snapshot, requires the upgraded layout, verifies the whole ledger and only then looks the row up (FR-020). On a version 2 ledger that was not upgraded it answers `NotUpgraded`, not "no record", which would mislead a host that restored an old copy. It needs no key and no verifier, works on a read-only handle and gives no authority.

### Upgrade

`SqliteLedger::upgrade` opens without classifying, refuses a layout other than version 2, sets rollback mode, takes one exclusive transaction, classifies again, runs `reconcile_in_tx`, authenticates every stored revocation, creates the table, reconciles again and commits. It changes no existing row, so hashes, counters and checkpoints stay as they are. It does not read the checkpoint log, because it records nothing that a log covers; `repair-checkpoint` works on either layout. The command uses the default verifier registry, like `transition-ledger`. It has no way back. A version 1 ledger is transitioned first.

A ledger that lost the whole table is classified as version 2: identified calls answer `NotUpgraded`, and the upgrade refuses it, because its identified entry hashes do not recompute. The upgrade cannot launder a lost table.

### Measurement

`hf207_scan_cost` seeds a disposable ledger through the public calls, in memory-backed storage where the system has it, and at 1, 1,000, 10,000 and 50,000 entries reports the time of a plain decision, an identified call, a replay and a fresh check. For the waiting writer it starts a plain write after a probe connection has observed that the identified call holds the write lock, and reports how long that write took and whether it failed as busy. A size list can be given to go further. The delivery record states the machine, the filesystem, the table and the first size at which the writer ran out of its 5 second wait, or that none did up to the largest size measured. No time is a pass condition. Seeding is slow, because each existing write already checks the whole file.

### Trust boundaries

| Input or actor | Trust |
| --- | --- |
| Identity, actor key, facts, payload digest, key, candidates, revocations, policy, clock | The host's. A model or requesting actor supplies none of them. A host may forward a client's identity inside that client's own actor scope |
| Payload | Handfest sees only its digest. The host computes it from the bytes that it will send |
| Commitment key | Held by the host, passed on each call, never stored, printed or serialized. It is not wiped from memory: `handfest-core` forbids `unsafe` and takes no dependency for it |
| Ledger file | Writable by the operator. A writer of the file is limited as today: audit, the witnessed scan and retained checkpoints show changes |
| Other actors | Separate scopes. No result of one reads another's identities |
| Ledger backend | Trusted code that keeps the contract of `OperationLedger`, as every `ReceiptLedger` is |
| The outbox | The host's. Handfest cannot make it claim, compare or stop |

Every new path fails closed: any error is returned before a permit or authority value exists, and a failed or unknown commit is never a permit.

### Choices that embedders see

Each takes the safer answer; the other is in [research](research.md#alternatives). The operator ruled on the storage and the full verification. The others stand as the spec records them.

* All facts are bound, so a moved live value gives a conflict.
* A denial is final for its identity.
* The commitment is keyed for each identity, so an auditor cannot recompute it from the inputs and equal requests do not show as equal.
* The fresh check needs the recorded permit that the host holds, read from a replay or `find_operation`.
* The identified call and the fresh check take a clock and read it under the lock. The operator ruled for this; the early clock is not an option. The host's clock runs while the ledger is locked, and a receipt's time can be later than the time of the request.
* `DispatchAuthority` can be built only inside `handfest-ledger`. That is what keeps a replay from becoming authority (FR-009), and it means that a backend of another crate cannot implement `OperationLedger`. A new backend is added as a module of this crate.
* No command takes an identity.
* On a ledger that was not upgraded, `find_operation` answers `NotUpgraded` and not "no record".
* The audit prints `identified_operations` only when it is above zero, so its output is unchanged for every ledger without identified entries.

### Order of work

Capture and commit the values of the base before the first product edit. Then core; then the layout, hashes, audit and upgrade; then the identified call; then the fresh check and the witnessed forms; then the library entry points and the outbox; then the command, documents and measurement. Commit each finished group.

## House rules

| Rule | How this design meets it |
| --- | --- |
| Seams and one home | New traits beside `ReceiptLedger` and `SelectionLedger`; `handfest-pep` depends only on them. The commitment encoding lives only in core `operation.rs` and writes text, keys, counts and typed values with the writers of the receipt module; the choice is in one `choose`, the record step in `write.rs`, the entry hashes in `history.rs` |
| Configuration over code | The verifier registry, witness and trust policy are chosen as today. No new setting |
| Closed enums | `Authorization`, `Payload`, the errors and every `LedgerLayout` match list all variants without a wildcard |
| YAGNI | No command takes an identity; no expiry, claim state, cross-ledger identity or new receipt field |
| Limits | Functions at most 100 lines and 7 parameters (the inputs travel as `OperationCall`); production files at most 800 lines and test files 2,000; no `#[allow]` |
| Safety and determinism | `#![forbid(unsafe_code)]` stays. Core reads no clock; time comes from the host |
| Fail closed | Typed errors; no authority or permit value on any error path |
| Dependencies | None added. `Cargo.toml` and `Cargo.lock` do not change |
| Tests | Every criterion below has a case that fails when its guard is removed on a disposable copy. Coverage is 100% of added and changed lines and branches. No existing test, assertion or timeout is weakened |

Exceptions to record: core gets its own HMAC-SHA-256, because no dependency may be added. It is private and takes a 32-byte key, as both of its uses do, so it has no branch for a long key. A unit test beside it pins it to cases 1 to 5 of RFC 4231: their keys are at most 25 bytes and are padded with zeros to 32, which gives the same MAC, and case 5 compares the first 16 bytes. Cases 6 and 7 have keys longer than a block and do not apply. The tests of `schema.rs` move to a file of their own, unchanged, to keep the production file under its limit. `DispatchAuthority` is closed to other crates, which limits extension on purpose.

## Verification

Commands are in the [quickstart](quickstart.md). Files named below are new unless the path says otherwise.

### Requirements

| ID | Met by | Proof |
| --- | --- | --- |
| FR-001 | `OperationId::parse`, the only constructor; no default and no generator | SC-005 |
| FR-002 | The lookup key is `(set.actor_key(), digest)`; a mismatch returns before the lookup | SC-005 |
| FR-003 | `Commitment::compute` over `CommitmentInputs`; `Payload` has no default | SC-004 |
| FR-004 | HMAC under a key derived for the identity from `CommitmentKey`, which is redacted and not serializable; only the MAC is stored | SC-004, SC-005 |
| FR-005 | `OperationError::Conflict`, a variant without data, before any choice | SC-004, SC-005 |
| FR-006 | One `SqliteLedger::write`; lookup after authentication; the identity row in the same transaction and in the entry hash | SC-002, SC-003, SC-015 |
| FR-007 | The record is read from the verified history and returned; nothing is chosen or written | SC-001 |
| FR-008 | One row for each actor and identity, written for permits and denials only; refusals write no row | SC-001, SC-005 |
| FR-009 | `Authorization` separates `Permitted`, `Denied` and `Replayed`; `DispatchAuthority` has private fields, no `Clone` and no public constructor | SC-006 |
| FR-010 | `fresh_authority`, as above | SC-006, SC-018 |
| FR-011 | No provider code in any product crate; `find_operation` gives none, denied or permitted; the fixture shows the host steps | SC-007 |
| FR-012 | No statement deletes or updates `operations`; no operation that does | SC-008 |
| FR-013 | `operation_entry_hash`, the key and unique constraints, the checks of identity rows, `find_operation` | SC-009 |
| FR-014 | `upgrade`, `V2Operations`, `NotUpgraded` | SC-010 |
| FR-015 | Plain writes keep `entry_hash` and write no row; receipts are built by the same code; the receipt writers change visibility only | SC-011 |
| FR-016 | Ledger `OperationLedger` and pep `authorize_operation`, over a `CandidateSet`; witnessed through `AnchoredLedger` | SC-012 |
| FR-017 | `docs/reference/operations.md` and the changes in the sentence table | SC-013 |
| FR-018 | Step 4 of both transactions, before the actor check and the lookup | SC-015 |
| FR-019 | `hf207_scan_cost`, the delivery record and `operations.md` | SC-016 |
| FR-020 | `find_operation` verifies in its snapshot before the lookup | SC-017 |
| FR-021 | Both trait methods take `&dyn Fn() -> i64`; [one reading](#the-one-clock-reading) after verification and lookup; the witnessed checks precede it | SC-018 |

### Success criteria

| ID | Test | Guard removed on the copy; the case must fail |
| --- | --- | --- |
| SC-001 | ledger `operation_tests.rs`: permit, gate denial, trust denial, no match and last-quota permit, each reopened by a new process; every row compared | The return on a found record |
| SC-002 | Threads and processes released by a barrier; `write_operation_tests.rs` holds the call at `OperationLookedUp` and requires that a second connection with no busy wait cannot take the write lock | The lookup inside the exclusive transaction |
| SC-003 | `write_operation_tests.rs`: an error and a process abort at each step, at commit and after it, and at the witness stage and publish steps | The identity insert in the same transaction as entry and charges |
| SC-004 | core and ledger tests: one changed item for each bound row of the spec table, one for each unbound row, another key; frozen vectors | Each item of the encoding in turn; the comparison of commitments |
| SC-005 | Two actors, a mismatched actor, identities of 1, 128, 0 and 129 bytes and each other byte class; canaries in every `Debug`, `Display` and error | The actor in the lookup key; the byte check; a redaction |
| SC-006 | `fresh_authority_tests.rs` for each listed cause; compile-failure examples on `DispatchAuthority`, each beside one that compiles. The late clock is SC-018 | The revocation load, the charge subtraction, the witness check; a public constructor or field |
| SC-007 | `hf207_outbox_tests.rs`: a child process dies after each host step and restarts | The claim; the fresh check before it |
| SC-008 | A retry after later decisions, revocations and expiry; a test that no product source holds a statement that changes, replaces or removes a row of `operations` | An added delete |
| SC-009 | `operation_audit_tests.rs`: row removed, altered, added, copied and moved; recomputed hashes against a retained checkpoint. A second row for one actor and identity is refused by SQLite, and one forced in behind the schema fails the integrity check | Identity and commitment in the entry hash; the check for rows without an entry; the actor match; the unique constraint |
| SC-010 | `upgrade_tests.rs` in both places, `upgrade_cli_tests.rs`, and the prior-program script; also a dropped table | The audit before the change; authentication; the single transaction |
| SC-011 | CLI `tests/hf207_compat_tests.rs` with `hf207-base.json`: the case captured at the base, and a case that upgrades only through the command. The base compiles this file, so it uses only the base's library interface and runs commands. The equality of an identified receipt and the unidentified one at its position is `identified_receipt_has_the_bytes_of_an_unidentified_one` in ledger `tests/operation_tests.rs`, which the base never compiles; all existing suites | Any change of plain output, hash or counter; the identity changing a receipt |
| SC-012 | One and several chains, with and without policy and witness, against the existing paths; a profiled chain | The shared `choose` or record step replaced |
| SC-013 | `check-hf207-documents.py` and its `--self-test` | Each statement of FR-017 |
| SC-014 | Format, lint and test gates with default and all features, the embedded target check of core, branch coverage | Not a guard; the output is recorded |
| SC-015 | `operation_audit_tests.rs`: one identity row removed, entry and charge kept; identified calls with that identity, another and another actor, fresh checks for that and an intact operation, every row compared; a plain call still decides | The verification in the identified call; the one in the fresh check; its place before the actor check |
| SC-016 | `check-hf207-documents.py`: the measurement table with each size and the writer columns, and the statement of FR-019 | Each of the three on a copy |
| SC-017 | The same altered ledger read by `find_operation` for that and an intact operation | The verification before the lookup |
| SC-018 | [The clock cases](#clock-cases): `identified_call_reads_its_clock_after_the_lookup` and `no_judgment_reads_no_clock` in `write_operation_tests.rs`, `entry_points_leave_the_clock_to_the_ledger` in pep `tests/operation_tests.rs` | A reading before the transaction, before the verification or before the lookup; the witnessed check moved after the reading; a second reading; a reading on a replay; an entry point that reads first |

#### Clock cases

All are ordered by the lock and by visit steps of the test-only `faults` module. None sleeps or has a time limit.

* `identified_call_reads_its_clock_after_the_lookup`. The clock opens a second connection without a busy wait and fails the case if it can take the write lock. It counts its readings. It gives T1, before the expiry, until a visit at `OperationLookedUp` has run, and T2, past the expiry, from then on. A grant good at T1 gives the recorded denial for the expiry, dated T2, after one reading, with no authority and no charge. Variants: a stored and an extra revocation that takes effect between T1 and T2; one chain, and several chains that are all faulted, which give the no match of HF-205; plain and witnessed. The fresh check of a permit made before refuses with the same causes. For a request of another actor the clock changes at `OperationVerified`, and the recorded denial carries T2.
* `no_judgment_reads_no_clock`. With a clock that panics when read: a replay, a conflict, a ledger without the table, a ledger that fails verification, a stored revocation that does not authenticate, every refusal of the fresh check before its judgment, and, on a witnessed ledger with an unpublished checkpoint, an identified call with a new identity and a fresh check of a recorded permit. Those two fail when the witnessed check is moved after the reading.
* `entry_points_leave_the_clock_to_the_ledger`. Through `authorize_operation` and `check_fresh_authority`, a replay and a conflict with a panicking clock, and a permit with a counting clock that is read once. An entry point that reads the clock before the ledger call panics on the replay.

Measurable checks, recorded in the delivery record: a call that judges reads the clock once and a replay or conflict not at all; an identified decision adds exactly one row to `operations` and a replay none; the audit output of a ledger without identified entries is byte for byte unchanged; the times and writer effect of the [measurement](#measurement).

A failure of a test outside the story is recorded with its output and owner. `hf903_http_tests` is HF-103's.

## Sentences and comments this story makes false

Line numbers are those of the planning base. "Incomplete" marks a list or contract that stays true in what it says and no longer says all.

The table comes from searches of the tracked `.md` files outside the planning records, the plugin, packaging and script files, and the comments of `crates/*/src`, not from memory. The searched subjects were: the transaction (`transaction`, `exclusive`, `atomic`); generalizations (`every` or `each` with decision, ruling, permit, write or request); the witnessed path (`witnessed`, `checkpoint`); verification (`audit`, `verify`, `integrity`, `reconcil`, `authenticat`, `structural`); hashes and layouts (`entry hash`, `layout`, `schema`, `v2`, `upgrad`, `transition`); retries and copies (`retry`, `again`, `restor`, `new ledger`); time (`clock`, `decision time`, `now`); command and entry-point names; line links into edited files.

| Where | Today | Fault | Change |
| --- | --- | --- | --- |
| `docs/reference/cli.md:3` | The verification header names what was added since `ef40b08` | Incomplete | Add the `upgrade-ledger` entry of HF-207 |
| `docs/reference/cli.md:5` | The commands with structured JSON errors and with JSON on `stdout` | Incomplete | Add `upgrade-ledger` to both lists |
| `docs/reference/cli.md:14` | The list of `handfest` commands | Incomplete | Add `upgrade-ledger` |
| `docs/reference/cli.md:93` | "This applies to `check`, `init`, `revoke`, `audit`, `verify`, `transition-ledger` and `repair-checkpoint`" | Incomplete | Add `upgrade-ledger` |
| `docs/reference/cli.md:173-179` | The operations that authenticate stored revocations and refuse the ledger | Incomplete | Add `upgrade-ledger` |
| `docs/reference/cli.md:187-188` | A restored copy has older counters; a new ledger resets counters and loses revocations | Incomplete: both also forget identities | Add that and the host's duty |
| `docs/reference/cli.md:308` | What `audit` verifies | Incomplete | Add identity records |
| `docs/reference/cli.md:316` | "Beside a witnessed write, an upgrade or a repair" and "An audit that is open during an upgrade reads the version 2 ledger afterwards. A ledger in write-ahead-log mode cannot be audited before its upgrade." | "Upgrade" meant the transition; now there are two | Say "transition", then state both commands |
| `docs/reference/cli.md:327-334` | The audit fields | Incomplete | Add `identified_operations` |
| `docs/reference/cli.md:376,420` | After a failed or uncovered witnessed write, later "witnessed writes" are refused | Incomplete: a witnessed replay and fresh check are refused too | Add both |
| `docs/reference/cli.md:424` | With a lost saved record "every witnessed write and witnessed audit is refused" | Incomplete, as above | Add both |
| `docs/reference/decision-receipts.md:3` | "Handfest emits deterministic, hash-chained decision receipts for every authorization ruling." | False: a fresh check rules and emits no receipt | Say that it emits none and records nothing |
| `docs/reference/decision-receipts.md:105`, "Migration & Persistence Boundary" | Stories and what each persists | Incomplete | Add HF-207 |
| `docs/reference/decision-receipts.md:144` | Three calls decide over several chains; "There is no new receipt field, code or frame, so a reader and an auditor from before this choice verify the ledger." | Incomplete list; the second is false on an upgraded ledger, which an earlier auditor refuses | Add the identified call; say "on a ledger that was not upgraded" |
| `docs/reference/trust-policy.md:236` | "a program from before the version 2 ledger refuses it" | Incomplete: an earlier program also refuses an upgraded ledger | Add that case |
| `docs/reference/trust-policy.md:240,244`, "Library use" | The ledger methods that rule under a policy, and those without one | Incomplete | Add the identified call and the fresh check to both |
| `docs/reference/revocation-authentication.md:54` | The loader authenticates for "the decision, the early denial and `load_revocations`" | Incomplete | Add replay, fresh check and upgrade |
| `docs/reference/verified-evidence.md:63` | "A caller that decides, denies early or loads revocations on a ledger with stored revocations must also attach an authenticator with `with_revocation_authenticator`" | Incomplete: a replay, a check for fresh authority and the library upgrade need one too | Add the replay and the fresh check to the list, and say that `SqliteLedger::upgrade` takes the authenticator as its argument. No marked example changes |
| `docs/reference/revocation-authentication.md:56` | The structural operations | Incomplete | Add `find_operation` |
| `docs/reference/revocation-authentication.md:223-231` | The operations and what each does with stored revocations | Incomplete | Add identified call, replay, fresh check, `upgrade-ledger` and `find_operation` |
| `docs/reference/grant-selection-delivery.md:195` | "The lookup of an earlier result belongs in `write_select.rs` before the choice" | False: the lookup has its own transaction, which shares the choice | Say where it went |
| `specs/078-hf-205/plan.md:95` | "HF-207 puts its lookup in `write_select.rs`" | False, as above | Left: a planning record of HF-205 |
| `docs/security-model.md:3` | The header names what was added since `ef40b08` | Incomplete | Add identified operations of HF-207 |
| `docs/security-model.md:94` | "Every `Permit` increments `quota_calls`" for every mandate | Incomplete: a fresh check permits a dispatch and adds no charge | Say that it authorizes the permit already charged |
| `docs/security-model.md:95` | "every decision, early denial and `load_revocations` authenticates every stored row" | Incomplete | Add replay, fresh check and upgrade |
| `docs/security-model.md:113` | The tampering row and its defenses | Incomplete | Add identity records and their entry hash |
| `docs/security-model.md:125`, "Several candidate chains" | `check --candidate` and `authorize_candidates` take several chains; "**Every other enforcement point takes one chain.**" | False: the two new calls take a candidate set | Name them in the first sentence of the bullet. The sentences that `check-hf205-documents.py` holds stay word for word and are then true |
| `docs/security-model.md:135`, "Single-file ledger scope" | Quota soundness holds for one ledger file | Incomplete: identities have the same scope | Add identities |
| `docs/security-model.md:138` | "`list_stored_revocations`, `verify_integrity` and the library audits stay structural" | Incomplete | Add `find_operation` |
| `docs/security-model.md:140` | `transition-ledger` refuses a ledger with a record that does not authenticate | Incomplete | Add `upgrade-ledger` |
| `docs/security-model.md:155`, "What an audit proves" | Totals and the boundary | Incomplete | Add identities and what audit cannot show |
| `docs/security-model.md:157` | "Denials and the transition write none" | Incomplete: the upgrade writes no checkpoint either | Add the upgrade |
| `docs/security-model.md:159`, "Restored copies" | "Restoring an older copy of a ledger restores its spent budget and loses its later revocations." | Incomplete: it also forgets later identities | Add that and the host's duty |
| `docs/security-model.md:161` | An interrupted witnessed write stops "every later witnessed write" | Incomplete | Add witnessed replay and fresh check |
| `docs/security-model.md:163` | A lost saved record refuses "every witnessed write and witnessed audit" | Incomplete | Add the same two |
| `docs/status.md:3` | The header names what was added since `ef40b08` | Incomplete | Add HF-207 |
| `docs/status.md:15` | The command list | Incomplete | Add `upgrade-ledger` |
| `docs/status.md:60` | "Every decision ..., every early denial and `load_revocations` authenticates every stored row"; "library audits ... stay structural" | Incomplete | Add replay, fresh check, upgrade and `find_operation`; add an HF-207 row to the table |
| `docs/status.md:62` | "A decision, a verified revocation insert and each pre-gate denial commit in separate exclusive transactions." | Incomplete | Add the fresh check and the upgrade |
| `docs/status.md:63` | "An interrupted witnessed write stops later witnessed writes"; a lost record refuses "witnessed writes and audit" | Incomplete | Add witnessed replay and fresh check |
| `docs/status.md:71` | "denials and the transition write no checkpoint" | Incomplete | Add the upgrade |
| `ARCHITECTURE.md:3` | The header names what was added since `ef40b08` | Incomplete | Add identified operations |
| `ARCHITECTURE.md:56` | The `handfest-cli` command list | Incomplete | Add `upgrade-ledger` |
| `ARCHITECTURE.md:156` | "Each decision runs in one exclusive SQLite transaction. It loads persisted revocations and chain-wide quota usage, runs ... appends" | Incomplete: an identified call also verifies the ledger and looks up and stores an identity, and a replay appends nothing | Add the identified call |
| `ARCHITECTURE.md:157` | What the hardening checks verify and what the snapshot returns | Incomplete | Add identity records and their count |
| `ARCHITECTURE.md:160` | "A write interrupted in between stops later witnessed writes"; a log without a saved record "refuses witnessed writes and audit" | Incomplete | Add witnessed replay and fresh check |
| `ARCHITECTURE.md:165` section | The `handfest-pep` entry points | Incomplete | Add the two new ones |
| `specs/architecture.md:14` | "Every `Permit` or `Deny` ruling produces a hash-chained version 2 receipt"; what `audit` verifies | False for a fresh check; incomplete for identity records | Except the fresh check; add identity records |
| `specs/architecture.md:15` | "a separate exclusive transaction for each write: one for a decision ... one for a verified revocation insert and one for each pre-gate denial", with a line link into `write.rs` | Incomplete, and the link moves | Add identified decision and upgrade; fix the link |
| `plugins/README.md:8`, `packaging/README.md:6` | The `handfest` command lists | Incomplete | Add `upgrade-ledger` |
| ledger `lib.rs:1-2` | The crate's list of what it does | Incomplete | Add identified operations |
| ledger `lib.rs:118` | With an unpublished checkpoint "no witnessed write is accepted" | Incomplete | Add witnessed replay and fresh check |
| ledger `lib.rs:268` | `V2ChainHashes` commits "v2 records with their reasons and everything carried from v1" | Incomplete | Add identity and commitment |
| ledger `lib.rs:343-345` | `verify_integrity` and the audits verify chain continuity and quota reconciliation | Incomplete | Add identity records |
| ledger `lib.rs:443-453` | The contract of the `verify_integrity` trait method | Incomplete | Add identity records |
| `schema.rs:29` | "equal in both layouts but for the name" | Three layouts hold one | "in every layout" |
| `schema.rs:97` | "The tables that only the v2 layout has" | False: the upgraded layout has them too | Name both |
| `schema.rs:204` | "Accepts only the layout that a current writer may write." | False: two | Name both |
| `schema.rs:214` | "Accepts the two layouts that audit reads." | False: three | Say three |
| `history.rs:1-2` | "the two domain-separated ledger hashes" | False: three | Say three |
| `history.rs:106` | "The hash that commits a v2 record, its reason text and everything before it." | False for an identified record | "of a record without an identity" |
| `reconcile.rs:1-2` | "records, boundary, counters and revocations" | Incomplete | Add identity records |
| `write.rs:76` | "The one evaluation transaction" | Already one of two; now one of three | "The single-chain evaluation transaction" |
| `write.rs:234` | "one exclusive transaction of a v2 ledger" | Incomplete | "of a ledger that a current writer may write" |
| `write_select.rs:3-4` | "A step added there belongs here too." | Incomplete | Name `write_operation.rs` |
| `sqlite_trust.rs:1` | "in its one evaluation transaction" | False beside the identified call | "in the single-chain transaction" |
| `sqlite_read.rs:120`, `verify_integrity` | The list of what it verifies | Incomplete | Add identity records |
| `sqlite.rs:189` | Opening "checks or creates the v2 layout" | Incomplete: it also accepts the upgraded layout | Name both |
| `anchored.rs:67` | Anchoring leaves `receipts`, the counters and `revocations` unmodified | Incomplete | Add identity rows |
| `anchored.rs:376` | The check "Refuses a witnessed write" | Incomplete: it also guards a replay and a fresh check | Add both |
| pep `lib.rs:1-16` | The list of the crate | Incomplete | Add the two entry points |

Read and left, because they stay true or are dated records:

* "Upgrading stops every agent that uses a v1 ledger" (`README.md`, the plugin pages, `packaging/`, both guides, `cli.md:342`), and "The ledger is in the v2 format, as every new ledger is" (`cli.md:353`): an upgraded ledger is version 2 with one more table. The comments that say "v2 ledger" for the format (`revocations.rs:156`) hold for the same reason.
* "The candidate set is not recorded" and what an auditor cannot see from the ledger alone (`decision-receipts.md:152-155`, `security-model.md` §4): a keyed commitment cannot be read back.
* "The three proxies, `request`, `verify` and the approver take one chain" (`status.md`, `cli.md:303`).
* The exclusive transaction in the diagrams (`ARCHITECTURE.md:31`, `security-model.md` §1), which draw the proxies.
* Statements that the host or its clock supplies the decision time (`security-model.md` §4, `ARCHITECTURE.md` on `Clock`, `plugins/README.md:127`, the pep comments): the time still comes from the host's clock. The new calls only read it later.
* `verified-evidence.md:37`, `quickstart.md:426`, `trust-policy.md:163` and `:242`, and the comments on the authentication duty (`sqlite.rs:48-51`, `ReceiptLedger`): they speak of enforcing or of deciding in general, and stay true.
* The crate rows of `status.md` and `ARCHITECTURE.md`, which name no full list of entry points.
* The error texts "witnessed writes are refused ..." (ledger `lib.rs`, `retained.rs`, CLI `repair.rs`): a replay or fresh check can now print them, what they say stays true, and no existing output changes. `operations.md` says so.
* The HF-202 release note on the ledger format (`guides/domain-profiles.md:264`), the doc comment of `TransitionLedger` in CLI `main.rs`, messages about version 1 and pre-revocation ledgers, and the HF-903 cost table, which measures plain decisions.
* The manuscripts in `docs/paper*`, the dated catalog (`specs/README.md`, `specs/coverage.md`, `specs/assurance.md`), earlier delivery and research records, and the backlog.

New text: `docs/reference/cli.md` gains a section for `upgrade-ledger` with its stop-copy-install steps and the source change to `AuditSnapshot`; `docs/security-model.md` §4 a bullet for identified operations; `docs/reference/operations.md` the statements of FR-017 and FR-019.

## Stale documents, left for the release refresh

| File | Row or entry |
| --- | --- |
| `docs/product-brief.md:140` | The HF-207 roadmap row |
| `docs/product-brief.md:44,46` | The separate transactions and what an audit proves, without identified operations |
| `docs/product-brief.md:61,78,79` | What an unpublished or lost checkpoint record stops, without replay and fresh check |
| `docs/product-brief.md:274,275,280` | The `handfest-ledger`, `handfest-pep` and `handfest-cli` member rows |
| `docs/product-brief.md:44,327` | Line links into `write.rs` |
| `docs/product-brief.md:46,329,335` | Line links into CLI `witness.rs` |
| `docs/product-brief.md:280` | The line link into CLI `main.rs` |
| `docs/reference/p256-review-packet.md:171,217` | Digest and expected result of `crates/handfest-core/src/lib.rs` |

`trust.rs`, which gains an accessor, is not a row of the packet's digest list.

## Corrections after the analysis

| Finding | Corrected here | What the tasks carry |
| --- | --- | --- |
| The identified call judged at a time read before the lock | FR-021 and SC-018 in the spec; [the one reading](#the-one-clock-reading), [values read before the lock](#values-read-before-the-lock), both trait methods, the fault step `OperationVerified` and the [clock cases](#clock-cases) | The clock argument of both calls, the three named tests and their guard removals |
| The compatibility file could not compile at the base | The SC-011 row | `hf207_compat_tests.rs` keeps the captured case and the upgrade-by-command case; the receipt equality goes to ledger `tests/operation_tests.rs` |
| A sentence on the authenticator was missing | The `verified-evidence.md:63` row and [repos.yaml](repos.yaml) | The path on the document task |
| The commitment would copy the receipt writers | Visibility widened to the crate, two more paths, and the type bytes of [the encoding](data-model.md#encodings) are now those of the reused writer | The two files on the core tasks; the closing check allows exactly the visibility lines in the receipt module |

## Recheck list

Each row is checked on the tree that holds both changes, whichever merges first. HF-203 was read again at `12d1066` and HF-212 at `ee1a8c8`, which holds HF-203's commits too; no HF-206 or HF-911 ref existed. No code of theirs is copied.

| Story | Recheck |
| --- | --- |
| HF-203: record step | Its `append_and_charge` in `write.rs` and the split of `record_ruling` and `append_decision` here are one step: keep one function that takes the entry hash |
| HF-203: accessor and comments | It adds a `pub(crate)` `TrustBinding::tenant()` in `trust.rs`: keep one accessor, public, for the ledger. It already rewords `sqlite_trust.rs:1` and the comment at `write.rs:76`: keep its words and add the identified call to the latter's list of transactions |
| HF-203: gate and gate transactions | Its changes to `gate.rs`, `gate/evaluation.rs` and `trust.rs` apply to `judge_chain` in the identified call and the fresh check. `write_resource.rs` takes no identity; a server that uses it gets no replay. A later identity there must leave observation times out of the commitment. A shared step must not move the reading of FR-021 earlier or the witnessed checks of these calls later. Its witnessed check follows its clock reading: its owner decides whether that stays |
| HF-203: shared files | `anchored.rs`, `write.rs` and `sqlite_trust.rs`; ledger `lib.rs` length (767 lines before either change) and exports; pep `lib.rs`; its document script beside this one; `ARCHITECTURE.md`, `security-model.md`, `status.md`, `trust-policy.md`, `decision-receipts.md` |
| HF-212: decision path | `evaluate_in_transaction` there returns `(TrustRuling, DecisionReads)`. The identified call captures nothing, so a replay through HF-212 reports `no_record`. If it is wired later, a replayed operation captures nothing |
| HF-212: reads | `replay_read.rs`, a child of `sqlite.rs`, reads through `reconcile`, so it gets the identified entry hash; show that it replays an upgraded ledger. `choose` uses the loader that the decision path then has, `load_authenticated_records` |
| HF-212: shared files | `write.rs`, `anchored.rs`, `sqlite_trust.rs`, ledger `lib.rs` (length), pep `engine.rs` (not edited here), CLI `witness.rs` and `main.rs`, `cli.md`, `status.md`, `security-model.md`, `plugins/README.md`, `packaging/README.md`, `specs/architecture.md` |
| HF-206 | Share one new layout and one `upgrade-ledger` if it needs a layout change. Its window denial is final for its identity. A window is judged at the one reading of FR-021, and usage that depends on the time is loaded for that reading, so the load then follows it. `fresh_authority` must say which window counts the operation's own charge before it subtracts it. Its change of `load_quota_snapshot` applies there too |
| HF-103 | Owns `hf903_http_tests` and the other load-sensitive tests. The verification makes identified calls slower on a large ledger; no test here depends on a time limit |
| HF-911 | This story changes no prompt code or statement about a prompt. Reread the merged documents |
| HF-208 | The fresh check is one look at one moment. It is no recheck during a wait or a stream |
| HF-210 | The pilots use the identified call, the payload digest and the claim, and upgrade their ledgers first |
| Document checks | `check-hf202-documents.py`, `check-hf205-documents.py` and those of HF-203 and HF-212 pass on the merged tree |
| `log_files.rs` | `Step` gains three variants, `OperationVerified`, `OperationLookedUp` and `OperationInserted`; keep all three beside any that the others add. The clock cases of SC-018 move their clock at the first two |
