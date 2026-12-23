# HF-207 design plan

## Approach

A host names an intended action with an operation identity. One new ledger operation looks the identity up, chooses the chain with the HF-205 rule, appends the version 2 receipt, stores the identity with a keyed commitment to the request and applies the charges, all in the ledger's exclusive write transaction. A repeat returns the record and carries no authority. A second operation checks a recorded permit again and gives authority without recording anything. Everything that exists keeps its behavior. [Spec](spec.md) · [Decision and alternatives](research.md) · [Data](data-model.md) · [Interface](contracts/README.md) · [Proof](quickstart.md)

The change is `080-hf-207`. The planning base is `7853add27e31511707a8bcc7044b64c310ae45e0`. Statements about current behavior come from reading source at that base. No build or test ran, because this phase has no Rust toolchain.

### This design waits for the operator

The identity cannot be stored soundly without a ledger layout change. The design below is written for the recommendation of the [spec](spec.md#storage-decision): **C1**, one new table behind an explicit `handfest upgrade-ledger`, released after 0.1, with no receipt field. The design phase returns `upstream`, and no task is written until the spec records a ruling. Alternatives and costs are in [research](research.md#alternatives).

| Ruling | What happens to this design |
| --- | --- |
| C1, layout change after 0.1 | It stands as written |
| C2, the same table inside version 2 before 0.1 | The new-ledger path creates the table, `V2Operations` becomes the only version 2 layout, the upgrade serves pre-release ledgers, and 0.1 waits for this story |
| B2, a second file | The spec must first change FR-006, FR-013 and FR-014. The storage, audit and upgrade parts are designed again |
| D, a receipt field | Needs C as well, plus a new frame version. The receipt contract is designed again |

### What exists and what is new

Existing, at the base:

| Path | Symbols used |
| --- | --- |
| `crates/handfest-core/src/select.rs` | `CandidateSet`, `select`, `judge_chain`, `Selection`, `SelectionError`, `actor_mismatch_reason` |
| `crates/handfest-core/src/trust.rs` | `TrustBinding`, `GateInputs`, `TrustDenial` |
| `crates/handfest-core/src/gate.rs` | `ActionRequest`, `VerifiedFacts`, `QuotaSnapshot` |
| `crates/handfest-core/src/ast/` | `KeyId`, `MandateId`, `Scalar`, `Decimal` |
| `crates/handfest-ledger/src/write.rs` | `SqliteLedger::write`, `record_ruling`, `append_decision`, `PendingWrite`, `resolve_pre_gate_denial_reason` |
| `crates/handfest-ledger/src/write_select.rs` | `select_and_record_atomic`, the choice and the rewrite of a mismatch reason |
| `crates/handfest-ledger/src/schema.rs` | `LedgerLayout`, `classify_layout`, `verify_schema_integrity`, `require_writable` |
| `crates/handfest-ledger/src/history.rs` | `entry_hash`, `scan_history`, `load_tip`, `RecordedDecision` |
| `crates/handfest-ledger/src/reconcile.rs` | `reconcile` |
| `crates/handfest-ledger/src/quotas.rs` | `load_quota_snapshot`, `compute_quota_updates`, `apply_quota_updates` |
| `crates/handfest-ledger/src/revocations.rs` | `load_authenticated_revocations`, `authenticate_records` |
| `crates/handfest-ledger/src/anchored.rs` | `Anchor::check_before_write`, `anchor_decision`, `settle`, `keep` |
| `crates/handfest-ledger/src/log_files.rs` | The test-only `faults` module |
| `crates/handfest-pep/src/select.rs` | `authorize_candidates`, the shape of the new entry points |
| `crates/handfest-cli/src/transition.rs` | `execute_transition`, the shape of the upgrade command |

New files (none exists at the base):

| Path | Holds |
| --- | --- |
| `crates/handfest-core/src/operation.rs` | `OperationId`, `OperationIdError`, `OperationDigest`, `CommitmentKey`, `Payload`, `CommitmentInputs`, `Commitment`, HMAC-SHA-256 |
| `crates/handfest-core/tests/operation_tests.rs` | Identity form, HMAC and commitment vectors, bound items, canaries |
| `crates/handfest-ledger/src/operations.rs` | `OperationCall`, `Authorization`, `OperationRecord`, `DispatchAuthority`, errors, `OperationLedger`, `TransactionalOperationLedger`, compile-failure examples |
| `crates/handfest-ledger/src/write_operation.rs` | The SQLite transactions of the identified call and the fresh check, a child module of `write.rs` |
| `crates/handfest-ledger/src/write_operation_tests.rs` | Lock probe, injected faults and process death |
| `crates/handfest-ledger/src/anchored_operation.rs` | The witnessed forms, a child module of `anchored.rs` |
| `crates/handfest-ledger/src/operation_read.rs` | `SqliteLedger::find_operation` |
| `crates/handfest-ledger/src/upgrade.rs` | `SqliteLedger::upgrade`, `UpgradeError` |
| `crates/handfest-ledger/src/upgrade_tests.rs` | Faults at each upgrade step |
| `crates/handfest-ledger/src/schema_tests.rs` | The existing tests of `schema.rs`, moved verbatim |
| `crates/handfest-ledger/tests/operation_tests.rs` | Record, replay, conflict, scope, concurrency, parity, witness |
| `crates/handfest-ledger/tests/fresh_authority_tests.rs` | The fresh check |
| `crates/handfest-ledger/tests/operation_audit_tests.rs` | Audit of altered ledgers |
| `crates/handfest-ledger/tests/upgrade_tests.rs` | The upgrade and its refusals |
| `crates/handfest-pep/src/operation.rs` | `OperationInputs`, `authorize_operation`, `check_fresh_authority` |
| `crates/handfest-pep/tests/operation_tests.rs` | Entry points, clock, trust policy |
| `crates/handfest-pep/tests/common/outbox.rs` | The local outbox fixture and fake provider |
| `crates/handfest-pep/tests/hf207_outbox_tests.rs` | Host death after each step |
| `crates/handfest-cli/src/upgrade.rs` | `upgrade-ledger`, printing coverage with the existing `coverage_json` |
| `crates/handfest-cli/tests/upgrade_cli_tests.rs` | Command output and codes |
| `crates/handfest-cli/tests/hf207_compat_tests.rs` | Frozen values of the base |
| `crates/handfest-cli/tests/fixtures/hf207-base.json` | The values captured from the base |
| `crates/handfest-cli/examples/hf207_scan_cost.rs` | The time of identified calls by history size |
| `scripts/check-hf207-prior-program.py` | Capture at the base and the base program against an upgraded ledger |
| `scripts/check-hf207-documents.py` | The statements of FR-017 |
| `docs/reference/operations.md` | The one home of those statements |
| `docs/reference/operation-delivery.md` | Evidence for each criterion |

Edits to shared files, each kept to what is named here:

| Path | Edit |
| --- | --- |
| core `lib.rs` | `pub mod operation;` |
| core `trust.rs` | A `TrustBinding::tenant()` accessor, nothing else |
| ledger `lib.rs` | `mod` and `pub use` lines only (767 lines of 800, so no definition goes into it) |
| ledger `schema.rs` | The `operations` DDL, the `LedgerLayout::V2Operations` variant and its arms; its test module moves to `schema_tests.rs` (783 lines of 800) |
| ledger `history.rs` | `operation_entry_hash`; `scan_v2_frames` reads the joined row on the upgraded layout |
| ledger `reconcile.rs` | The new layout arm and the count of identified entries |
| ledger `audit.rs` | `AuditSnapshot::identified_operations` |
| ledger `write.rs` | Declare `write_operation.rs`. Split `record_ruling` and `append_decision` so that a caller can give the entry hash; their signatures and the bytes they write stay |
| ledger `write_select.rs` | Move the choice and the mismatch rewrite into one `choose` function, used by both |
| ledger `anchored.rs` | Declare `anchored_operation.rs` |
| ledger `transition.rs` | `require_v1` answers `already_transitioned` for the new layout |
| ledger `sqlite_trust.rs` | The module comment |
| ledger `log_files.rs` | Test-only steps `OperationLookedUp` and `OperationInserted` |
| pep `lib.rs` | Declare and export the module; the list in the crate document |
| CLI `main.rs` | The `UpgradeLedger` command |
| CLI `witness.rs` | `identified_operations` in the audit output when it is not zero |

`engine.rs`, `gate.rs`, `gate/evaluation.rs`, `gate_errors.rs`, the receipt module, `check.rs`, the proxies and the approver are not edited.

### The deciding transaction

`authorize_operation` computes the identity digest and the commitment before it opens anything. Then, inside the exclusive transaction of `SqliteLedger::write`:

1. On a witnessed ledger, `check_before_write`, also for a call that will turn out to be a replay.
2. Require the upgraded layout, else `NotUpgraded`.
3. Load and authenticate the stored revocations and add the host's.
4. A request that names another actor is chosen, recorded and hashed exactly as `select_and_record` does it, and bound to nothing. No identity is read.
5. Look up the row of `(actor key, identity digest)`.
6. Verify the whole ledger with `reconcile`, keeping the decision at the position the row names.
7. Found with another commitment: `Conflict`. Found with the same: return the verified record. Nothing is written.
8. Not found: `load_tip`, usage, `choose`, append with the identified entry hash, apply the charges, insert the identity row, then the witness step for a permit, and commit.

Step 6 costs time in proportion to the history, which a witnessed write already pays. It is what makes FR-006 hold on a plain ledger: a ledger that lost an identity row by a restore or an edit, while keeping the entry and its charge, is refused by the next identified call, not only by a later audit. Without it that retry would be charged again. The cheaper alternative, checking only the entry that was found, is in [research](research.md#alternatives). A rewrite that also recomputes every later entry hash passes step 6; only a retained checkpoint shows it (FR-013, SC-009). Calls without an identity do not gain this scan.

### The fresh check

`fresh_authority` runs steps 1 to 3 and 5 to 6 in one exclusive transaction and writes nothing. A request that names another actor is refused before step 5. Then:

1. No record: `NoRecord`. Another commitment: `Conflict`. The record's receipt hash differs from that of the `recorded` argument: `OtherRecord`. A recorded denial: `RecordedDenial`.
2. Take the candidate whose mandate IDs equal the receipt's. The commitment binds the set, so its absence is an integrity error.
3. Load the usage of that chain and subtract the receipt's own charges. A counter smaller than them is a `QuotaAccounting` error.
4. `judge_chain` with the trust policy, facts, revocations and time of this call. Permit gives `DispatchAuthority`; a denial gives `Refused` with its code, reason and trust cause. The receipt built here is dropped.

Subtracting the charge means a call or sum limit cannot refuse it on a sound ledger, since the stored total is within each limit.

### Upgrade

`SqliteLedger::upgrade` opens without classifying, refuses a layout other than version 2, sets rollback mode, takes one exclusive transaction, classifies again, runs `reconcile_in_tx`, authenticates every stored revocation, creates the table, reconciles again and commits. It changes no existing row, so hashes, counters and checkpoints stay as they are. It does not read the checkpoint log, because it records nothing that a log covers; `repair-checkpoint` works on either layout. The command uses the default verifier registry, like `transition-ledger`. It has no way back. A version 1 ledger is transitioned first.

### Trust boundaries

| Input or actor | Trust |
| --- | --- |
| Identity, actor key, facts, payload digest, key, candidates, revocations, policy, time | The host's. A model or requesting actor supplies none of them. A host may forward a client's identity inside that client's own actor scope |
| Payload | Handfest sees only its digest. The host computes it from the bytes that it will send |
| Commitment key | Held by the host, passed on each call, never stored, printed or serialized. It is not wiped from memory: `handfest-core` forbids `unsafe` and takes no dependency for it |
| Ledger file | Writable by the operator. A writer of the file is limited as today: audit, the witnessed scan and retained checkpoints show changes |
| Other actors | Separate scopes. No result of one reads another's identities |
| The outbox | The host's. Handfest cannot make it claim, compare or stop |

Every new path fails closed: any error is returned before a permit or authority value exists, and a failed or unknown commit is never a permit.

### Choices to confirm

Each changes what embedders see. The safer answer is designed; the other is in [research](research.md#alternatives).

* All facts are bound, so a moved live value gives a conflict.
* A denial is final for its identity.
* The commitment is keyed, so an auditor cannot recompute it from the inputs.
* The fresh check needs the recorded permit that the host holds, read from a replay or `find_operation`.
* `DispatchAuthority` can be built only inside `handfest-ledger`. That is what keeps a replay from becoming authority (FR-009), and it means a backend of another crate cannot implement `OperationLedger`. A new backend is added as a module of this crate.
* Every identified call verifies the whole ledger.
* No command takes an identity.
* The audit prints `identified_operations` only when it is above zero, so its output is unchanged for every ledger without identified entries.

## House rules

| Rule | How this design meets it |
| --- | --- |
| Seams and one home | New traits beside `ReceiptLedger` and `SelectionLedger`. The commitment encoding lives only in core `operation.rs`, the choice in one `choose`, the record step in `write.rs`, the entry hashes in `history.rs` |
| Configuration over code | The verifier registry, witness and trust policy are chosen as today. No new setting |
| Closed enums | `Authorization`, `Payload`, the errors and every `LedgerLayout` match list all variants without a wildcard |
| YAGNI | No command takes an identity; no expiry, claim state, cross-ledger identity or new receipt field |
| Limits | Functions at most 100 lines and 7 parameters (the inputs travel as `OperationCall`); production files at most 800 lines and test files 2000; no `#[allow]` |
| Safety and determinism | `#![forbid(unsafe_code)]` stays. Core reads no clock; time comes from the host |
| Fail closed | Typed errors; no authority or permit value on any error path |
| Dependencies | None added. `Cargo.toml` and `Cargo.lock` do not change |
| Tests | Every criterion below has a case that fails when its guard is removed on a disposable copy. Coverage is 100% of added and changed lines and branches. No existing test, assertion or timeout is weakened |

Exceptions to record: core gets its own HMAC-SHA-256, pinned by the RFC 4231 vectors, because no dependency may be added. The tests of `schema.rs` move to a file of their own, unchanged, to keep the production file under its limit. `DispatchAuthority` is closed to other crates, which limits extension on purpose.

## Verification

Commands are in the [quickstart](quickstart.md). Files named below are new unless the path says otherwise.

### Requirements

| ID | Met by | Proof |
| --- | --- | --- |
| FR-001 | `OperationId::parse`, the only constructor; no default and no generator | core `operation_tests.rs`, SC-005 |
| FR-002 | The lookup key is `(set.actor_key(), digest)`; a mismatch returns before the lookup | SC-005 |
| FR-003 | `Commitment::compute` over `CommitmentInputs`; `Payload` has no default | SC-004 |
| FR-004 | HMAC with `CommitmentKey`, redacted and not serializable; only the MAC is stored | SC-004, SC-005 |
| FR-005 | `OperationError::Conflict`, a variant without data, before any choice | SC-004, SC-005 |
| FR-006 | One `SqliteLedger::write`; lookup after authentication; full verification before a decision | SC-002, SC-003, SC-009 |
| FR-007 | The record is read from the verified history and returned; nothing is chosen or written | SC-001 |
| FR-008 | One row for each actor and identity, written for permits and denials only; refusals write no row | SC-001, SC-005 |
| FR-009 | `Authorization` separates `Permitted`, `Denied` and `Replayed`; `DispatchAuthority` has private fields, no `Clone` and no public constructor | SC-006 |
| FR-010 | `fresh_authority`, as above | SC-006 |
| FR-011 | No provider code in any product crate; `find_operation` gives none, denied or permitted; the fixture shows the host steps | SC-007 |
| FR-012 | No statement deletes or updates `operations`; no operation that does | SC-008 |
| FR-013 | `operation_entry_hash`, the key and unique constraints, the orphan check, `find_operation` | SC-009 |
| FR-014 | `upgrade`, `V2Operations`, `NotUpgraded` | SC-010 |
| FR-015 | Plain writes keep `entry_hash` and write no row; receipts are built by the same code | SC-011 |
| FR-016 | Ledger `OperationLedger` and pep `authorize_operation`, over a `CandidateSet`; witnessed through `AnchoredLedger` | SC-012 |
| FR-017 | `docs/reference/operations.md` and the changes in the table below | SC-013 |

### Success criteria

| ID | Test | Guard removed on the copy; the case must fail |
| --- | --- | --- |
| SC-001 | `operation_tests.rs`: permit, gate denial, trust denial, no match and last-quota permit, each reopened in a new process; every row compared | The return on a found record |
| SC-002 | Threads and processes released by a barrier; `write_operation_tests.rs` holds the call at `OperationLookedUp` and requires that a second connection with no busy wait cannot take the write lock | The lookup inside the exclusive transaction |
| SC-003 | `write_operation_tests.rs`: an error and a process abort at each step, at commit and after it, and at the witness stage and publish steps | The identity insert in the same transaction as entry and charges |
| SC-004 | One changed item for each bound row of the spec table, one for each unbound row, another key; frozen vectors | Each item of the encoding in turn; the comparison of commitments |
| SC-005 | Two actors, a mismatched actor, identities of 1, 128, 0 and 129 bytes and each other byte class; canaries in every `Debug`, `Display` and error | The actor in the lookup key; the byte check; a redaction |
| SC-006 | `fresh_authority_tests.rs` for each listed cause; compile-failure examples on `DispatchAuthority`, each beside one that compiles | The revocation load, the charge subtraction, the witness check; a public constructor or field |
| SC-007 | `hf207_outbox_tests.rs`: a child process dies after each host step and restarts | The claim; the fresh check before it |
| SC-008 | A retry after later decisions, revocations and expiry; a test that no product source holds a statement that changes or removes a row of `operations` | An added delete |
| SC-009 | `operation_audit_tests.rs`: row removed, altered, added, copied and moved; recomputed hashes against a retained checkpoint | Identity and commitment in the entry hash; the orphan check; the actor match; the unique constraint |
| SC-010 | `upgrade_tests.rs` in both places, `upgrade_cli_tests.rs`, and the prior-program script | The audit before the change; authentication; the single transaction |
| SC-011 | `hf207_compat_tests.rs` with `hf207-base.json` on a plain and an upgraded ledger; all existing suites | Any change of plain output, hash or counter |
| SC-012 | One and several chains, with and without policy and witness, against the existing paths; a profiled chain | The shared `choose` or record step replaced |
| SC-013 | `check-hf207-documents.py` and its `--self-test` | Each statement of FR-017 |
| SC-014 | Format, lint and test gates with default and all features, the embedded target check of core, branch coverage | Not a guard; the output is recorded |

Measurable checks, recorded in the delivery record: an identified decision adds exactly one row to `operations` and a replay none; audit output of a ledger without identified entries is byte for byte unchanged; the time of one identified call, one replay and one fresh check at 1, 1,000 and 10,000 entries, from `crates/handfest-cli/examples/hf207_scan_cost.rs`, with no pass or fail time.

A failure of a test outside the story is recorded with its output and owner. `hf903_http_tests` is HF-103's.

## Sentences and comments this story makes false

Found by searching the guides, references, architecture pages, plugin and package pages and source comments at the base. "Incomplete" marks a list or contract that stays true in what it says and no longer says all.

| Where | Today | Fault | Change |
| --- | --- | --- | --- |
| `docs/reference/decision-receipts.md:144` | "There is no new receipt field, code or frame, so a reader and an auditor from before this choice verify the ledger." | False on an upgraded ledger, which an earlier auditor refuses | Say "on a ledger that was not upgraded" |
| `docs/reference/decision-receipts.md:105` section | Stories and what each persists | Incomplete | Add HF-207 |
| `docs/reference/cli.md:14` | The list of `handfest` commands | Incomplete | Add `upgrade-ledger` |
| `docs/reference/cli.md:94` | "This applies to `check`, `init`, `revoke`, `audit`, `verify`, `transition-ledger` and `repair-checkpoint`" | Incomplete | Add `upgrade-ledger` |
| `docs/reference/cli.md:316` | "Beside a witnessed write, an upgrade or a repair" and "An audit that is open during an upgrade reads the version 2 ledger afterwards ... cannot be audited before its upgrade" | "Upgrade" meant the transition; now there are two | Say "transition", then state both commands |
| `docs/reference/cli.md:321-330` | The audit fields | Incomplete | Add `identified_operations` |
| `docs/reference/trust-policy.md:236` | "a program from before the version 2 ledger refuses it" | Incomplete: an earlier program also refuses an upgraded ledger | Add that case |
| `docs/reference/revocation-authentication.md:222-231` | The operations that authenticate stored revocations | Incomplete | Add identified call, replay, fresh check, `upgrade-ledger` |
| `docs/reference/grant-selection-delivery.md:195` | "The lookup of an earlier result belongs in `write_select.rs` before the choice" | False: the lookup has its own transaction, which shares the choice | Add where it went |
| `specs/078-hf-205/plan.md:95` | "HF-207 puts its lookup in `write_select.rs`" | False, as above | Left: a planning record of HF-205 |
| `ARCHITECTURE.md:56` | The `handfest-cli` command list | Incomplete | Add `upgrade-ledger` |
| `ARCHITECTURE.md:156` | "Each decision runs in one exclusive SQLite transaction. It loads persisted revocations and chain-wide quota usage, runs ... appends" | Incomplete: an identified call also verifies the ledger and looks up and stores an identity, and a replay appends nothing | Add the identified call |
| `ARCHITECTURE.md:157` | What the hardening checks verify | Incomplete | Add identity records |
| `ARCHITECTURE.md:168` section | The `handfest-pep` entry points | Incomplete | Add the two new ones |
| `docs/status.md:15` | The command list | Incomplete | Add `upgrade-ledger`; add an HF-207 row |
| `docs/status.md:60` | "Every decision, with or without a trust policy, every early denial and `load_revocations` authenticates every stored row" | Incomplete | Add replay, fresh check and upgrade |
| `docs/security-model.md:113` | The tampering row and its defenses | Incomplete | Add identity records and their entry hash |
| `docs/security-model.md`, "What an audit proves" | Totals and the boundary | Incomplete | Add identities and what audit cannot show |
| `docs/security-model.md`, "Restored copies" | "Restoring an older copy of a ledger restores its spent budget and loses its later revocations." | Incomplete: it also forgets later identities | Add that and the host's duty |
| `specs/architecture.md:15` | "a separate exclusive transaction for each write: one for a decision ... one for a verified revocation insert and one for each pre-gate denial", with a line link into `write.rs` | Incomplete, and the link moves | Add identified decision and upgrade; fix the link |
| `plugins/README.md:8`, `packaging/README.md:6` | The `handfest` command lists | Incomplete | Add `upgrade-ledger` |
| `crates/handfest-ledger/src/schema.rs:30` | "equal in both layouts but for the name" | Three layouts hold one | "in every layout" |
| `schema.rs:97` | "The tables that only the v2 layout has" | False: the upgraded layout has them too | Name both |
| `schema.rs:204` | "Accepts only the layout that a current writer may write." | False: two | Name both |
| `schema.rs:214` | "Accepts the two layouts that audit reads." | False: three | Say three |
| `history.rs:106` | "The hash that commits a v2 record, its reason text and everything before it." | False for an identified record | "of a record without an identity" |
| `write.rs:76` | "The one evaluation transaction" | Already one of two; now one of three | "The single-chain evaluation transaction" |
| `write.rs:234` | "one exclusive transaction of a v2 ledger" | Incomplete | "of a ledger that a current writer may write" |
| `write_select.rs:3-4` | "A step added there belongs here too." | Incomplete | Name `write_operation.rs` |
| `sqlite_trust.rs:1` | "in its one evaluation transaction" | False beside the identified call | "in the single-chain transaction" |
| ledger `lib.rs:342-344` | `verify_integrity` and the audits verify chain continuity and quota reconciliation | Incomplete | Add identity records |
| pep `lib.rs:1-16` | The list of the crate | Incomplete | Add the two entry points |

Read and left, because they stay true: "Upgrading stops every agent that uses a v1 ledger" (`README.md:47`, `plugins/README.md`, `packaging/README.md`, `cli.md:342`); "The ledger is in the v2 format, as every new ledger is" (`cli.md:353`); "The candidate set is not recorded" (`decision-receipts.md:152`, `security-model.md` §4), since the commitment is keyed and cannot be read back; the HF-202 release note on the ledger format (`guides/domain-profiles.md:264`); the doc comment of `TransitionLedger` in CLI `main.rs`; records of earlier deliveries and research notes.

`docs/reference/cli.md` gains a section for `upgrade-ledger`, and `docs/security-model.md` §4 a bullet for identified operations.

## Stale documents, left for the release refresh

| File | Row or entry |
| --- | --- |
| `docs/product-brief.md:140` | The HF-207 roadmap row |
| `docs/product-brief.md:274,275,280` | The `handfest-ledger`, `handfest-pep` and `handfest-cli` member rows |
| `docs/product-brief.md:44,327` | Line links into `write.rs` |
| `docs/product-brief.md:46,280,329` | Line links into CLI `witness.rs` and `main.rs` |
| `docs/reference/p256-review-packet.md:171,217` | Digest and expected result of `crates/handfest-core/src/lib.rs` |

`trust.rs`, which gains an accessor, is not a row of the packet's digest list.

## Recheck list

Each row is checked on the tree that holds both changes, whichever merges first. HF-203 was read at `5fca98d` and HF-212 at `caa5b11`. No code of theirs is copied.

| Story | Recheck |
| --- | --- |
| HF-203: record step | Its `append_and_charge` in `write.rs` and the split of `record_ruling` and `append_decision` here are one step: keep one function that takes the entry hash |
| HF-203: gate and gate transactions | Its changes to `gate.rs` and `gate/evaluation.rs` apply to `judge_chain` in the fresh check. `write_resource.rs` takes no identity; a server that uses it gets no replay. A later identity there must leave observation times out of the commitment |
| HF-203: shared files | `anchored.rs` and `write.rs` module lines; ledger `lib.rs` length (767 lines here before either change) and exports; pep `lib.rs`; `trust.rs`; its document script beside this one; `ARCHITECTURE.md`, `security-model.md`, `status.md`, `decision-receipts.md` |
| HF-212: decision path | `evaluate_in_transaction` there returns `(TrustRuling, DecisionReads)`. The identified call captures nothing, so a replay through HF-212 reports `no_record`. If it is wired later, a replayed operation captures nothing |
| HF-212: reads | `replay_read.rs` reconciles through `reconcile` and `scan_history`; it must take `V2Operations` and the identified entry hash. `load_authenticated_records` in `revocations.rs` |
| HF-212: shared files | `write.rs`, `anchored.rs`, `sqlite.rs`, ledger `lib.rs`, pep `engine.rs` (not edited here), CLI `witness.rs` and `main.rs` |
| HF-206 | Share one new layout and one `upgrade-ledger` if it needs a layout change. Its window denial is final for its identity. `fresh_authority` must say which window counts the operation's own charge before it subtracts it. Its change of `load_quota_snapshot` applies there too |
| HF-103 | Owns `hf903_http_tests` and the other load-sensitive tests. The new scan makes identified calls slower on a large ledger; no test here depends on a time limit |
| HF-911 | This story changes no prompt code or statement about a prompt. Reread the merged documents |
| HF-208 | The fresh check is one look at one moment. It is no recheck during a wait or a stream |
| HF-210 | The pilots use the identified call, the payload digest and the claim, and upgrade their ledgers first |
| Module lists and `log_files.rs` | `Step` gains two variants; merge with any added by the others |
