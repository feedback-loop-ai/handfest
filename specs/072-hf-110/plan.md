# HF-110 design plan

## Approach

SQLite writers record the delivered HF-109 v2 frame as the record of each decision and apply counter changes read from that frame. A new ledger layout holds the frozen v1 history, the v2 records, an explicit coverage boundary and a ledger hash chain that carries the refusal text. Checkpoints gain one optional field that commits to that chain, and are published to the log only after the decision commits. A write left unpublished stops later witnessed writes until an explicit repair command runs. Every published record that is the first to cover a revocation, and every record that repair publishes, is kept as a copy beside the log, and witnessed work is refused while the log lacks one. A write is refused before commit where a name beside the log cannot be created, and each new file takes the log's access. One explicit command moves a v1 ledger across. [Spec](spec.md) · [Decision and alternatives](research.md) · [Data](data-model.md) · [Interface](contracts/README.md) · [Proof](quickstart.md)

The change is `072-hf-110`. The planning revision is `6264fec` (`6264feccfb6b4ed03dce19e90afb80116ada3665`), the HF-108 commit that HF-110 was combined with. It is not on main; it contains main `096e087`, and so HF-106 and the two-parent integration `238033ed6`. The local `main` ref is `f49a673`, which holds neither. The design items below were first written for `d02429f` and were delivered up to `284d10f`; the [combination](#this-run-the-combination-with-hf-108) says what has changed since and what is left. The operator rulings of 2026-12-22 stand: writers refuse an untransitioned ledger; an interrupted witnessed write stops witnessed writes until it is repaired, with no automatic recovery; and a checkpoint log that has lost a saved record refuses witnessed writes and audit until someone has investigated. HF-108's ruling stands too: every enforcement surface needs an explicit policy or an explicit unpinned choice.

### This run: the combination with HF-108

The product change is committed at the start of this run, so delivery checks and proves it and does not write the story again. `7edd6c8` merges main `096e087`. `01288f3` merges HF-108 at `6264fec`: that commit, not main, is its source. `3aa7900`, `c0db8d4` and `7ddce78` answer the review at `284d10f`. Every task is open again because a run may not begin with finished ones; each is marked only when its proof has been rerun and holds, and code changes only where it is wrong or missing. No Rust toolchain was available to this phase. What follows about behavior is read from source, and the operator's report that local CI passed on `7ddce78` is a starting point, not proof.

#### What the combination decided

| Decision | Where it is in the tree | Existing proof |
| --- | --- | --- |
| (a) A policy refusal is a v2 denial with refusal code 29, `TrustPolicy`, no charge and the evidence digest of the gate's own evaluation. The policy identity, tenant and cause are in the recorded reason, which the entry hash covers and the receipt hash does not | `authorize_v2_admitting` in core `gate.rs`; `RefusalCode::TrustPolicy` in `receipt/mod.rs`; `append_decision` in ledger `write.rs` | `trust_gate_tests`; `policy_refusal_round_trips_as_a_v2_record` in `trust_ledger_tests`; `assert_recorded` in `trust_cases.rs`, which the surface suites run |
| (b) The gate runs once. The policy rules only on its permit and can only turn it into a denial | `authorize_v2_admitting` seals the evidence before it calls the policy, and calls it on a permit alone | `trust_gate_tests`; `hf108_admitted_request_is_recorded_as_without_a_policy` |
| (c) One evaluation transaction serves both ways. The policy runs inside it, the layout, repair and lost-record refusals are those of that transaction, and the witnessed paths share one anchoring step | `SqliteLedger::evaluate_in_transaction` with an optional `TrustBinding`; `sqlite_trust.rs`; `anchored_trust.rs`, which passes `check_before_write`, `anchor_decision` and `settle` as the unpinned path does | The `PolicyPermit` cases of `write_tests`; the witnessed `hf108_` cases of `trust_ledger_tests` |
| (d) HF-108's explicit choice comes before the ledger opens. `--unpinned` was added to this story's command and proxy tests for that reason | `resolve_trust_mode` in `handfest-pep`, called ahead of `SqliteLedger::open` in `check.rs` and the three proxy `main.rs` | `refuse_bad_choices` on a v2 ledger and on a missing one |
| (e) HF-108's captured v1 hashes stay frozen and are compared with v1 receipts rebuilt from the recorded decisions | `v1_receipt` and `v1_tip` in `trust_compat_tests.rs` | `hf108_both_modes_reproduce_the_parent_capture` |

One transaction instead of two is the important tradeoff. HF-108's own delivery had a second evaluation path that wrote v1 receipts. Keeping it beside the v2 path is the smaller merge, but a policy host would then record no charges, skip the layout, repair and lost-record refusals and put a v1 record after a v2 one, which the cursor refuses. The cost of one path is that the programs no longer print HF-108's v1 receipt hashes ([alternatives](research.md#the-combination-with-hf-108)).

#### What the receipt alone shows of a policy refusal

An auditor who holds only the receipt sees the previous receipt hash, the chain's mandate IDs, the actor key, the action and resource, the time, a denial with code 29, no charge, the evidence digest and the receipt's own hash. That auditor cannot see the policy identity, the tenant, the cause, the hop or the requirement. Two policies, or two tenants, that refuse one request on one history give the same bytes and hash. The digest covers what the gate consulted, not the policy, the tenant or the evidence attached to the grants.

**Does this meet HF-108's requirement that a denial is attributable?** Judgment of design, for analysis and review to check: **yes for the denial that Handfest records and returns, no for the receipt by itself.** The HF-108 brief asks for attributable, uncharged denials. Its requirements put attribution in two places: the hash-chained record names actor, chain, action, resource and time, and the cause names the policy identity, tenant and category, which the returned reason, the typed `TrustDenial` and the stored reason do. Its assumption says that an auditor attributes policy denials from the ledger. The one statement that the receipt identifies the policy, in its US3, is corrected under FR-036. So no finding is raised, with three limits that FR-032 has documented. Under HF-108 alone the v1 receipt hash covered the reason; now someone who can write the file can change the named policy and recompute the local hashes, and a retained receipt hash does not show it. Only a retained checkpoint taken after the record shows it, and a refusal writes none. No `handfest` command prints a stored reason. A receipt that names its policy would change v2 bytes, which is a non-goal and an operator decision.

#### What was left open, decided here

| Item | Decision |
| --- | --- |
| `handfest audit` (`witness.rs`) and `verify --ledger` (`main.rs`) were said to put the raw path ahead of a pre-revocation refusal | **They do not, and no product code changes.** `SqliteLedger::open_read_only` checks no layout, so the raw path there precedes only other failures to open. The refusal comes from the later read through `require_readable`, whose message quotes the path, after `audit integrity check failed: `, `audit witness checkpoint verification failed: ` or `failed to load ledger revocations: `, none of which names a path. `LedgerError::open_message` words a failure to open and is not used there. The test `hf107_checked_empty_revocation_source_fails_before_verification` requires the last prefix for another layout error, so it stays. Delivery proves the present behavior, with the control at those three reports and not at the opening (FR-035, SC-028) |
| Every other failure to open a ledger prints the raw path | **Recorded as a limitation**, not fixed. Quoting the prefix in `open_message` alone would not give one line, because storage errors of `preflight.rs` and `preflight_open.rs` carry the raw path inside their own text, which tests and callers hold (FR-003). The command reference says that `check`, `init`, `revoke`, `audit`, `verify`, `transition-ledger`, `repair-checkpoint` and the three proxies can print such a path as given, so that a line break splits the message; a JSON string escapes it |
| `scripts/hf108-compat-capture.py` would record v2 hashes on this code | **It refuses.** After its first step it reads its disposable ledger, and where a `receipts_v2` table exists it exits 1, before it prints any line, with a message that the capture holds the parent's v1 hashes and must not be replaced. Documentation alone depends on a reader, and the capture is frozen evidence. A program built from `6264fec` still reproduces the capture (FR-034, SC-027) |
| The cap of 64 descriptors in `preflight.rs` | **Recorded as a limitation** in the security model's ledger passage, with the storage error `deferred raw-open fd cap (64) reached while ledger handles are active`. It reaches a host that holds many ledgers open in one process. No code changes (FR-035, SC-028) |

#### What is left to do

No new product path, type or mechanism is planned, and no Rust product source is to change unless a proof finds a fault. The work is in tests, two scripts and documents. All listed paths exist at the starting commit.

| Work | Paths | For |
| --- | --- | --- |
| The capture script refuses a v2 program; its own text and that of the compatibility test say so | `scripts/hf108-compat-capture.py`, `trust_compat_tests.rs` | FR-034 |
| The prior-program check also builds `6264fec` | `scripts/check-hf110-prior-program.py` | FR-011, SC-009 |
| Proofs that the committed tests lack: two policies and two tenants with one receipt; a changed policy reason; a policy-bound call with each layout, unpublished-record and lost-record refusal | `trust_ledger_tests.rs` | SC-026 |
| Proofs that the committed tests lack: the surfaces on an untransitioned and a pre-revocation ledger at a path with a line break, with a policy, with `--unpinned` and with neither or both; `audit` in both forms and `verify --ledger` as they report today; `transition-ledger` and `repair-checkpoint` on the pre-revocation ledger; the stated limits in the documents | `transition_cli_tests.rs` and the three `transition_required_tests.rs` | SC-028 |
| What the receipt shows, its limits and that a v2 reader without code 29 rejects it. The trust policy reference also says that the reason is recorded beside the stored receipt and not in it: under *Causes in a denial*, which now names the stored receipt among the places of a reason, and in the limit *A permit does not name its policy*, which says what denials carry | `docs/reference/decision-receipts.md`, `docs/reference/trust-policy.md` | FR-032, FR-036 |
| The two limitations | `docs/reference/cli.md`, `docs/security-model.md` | FR-035 |
| Every documented decision command that this change adds or edits keeps a policy or `--unpinned` | The edited pages | FR-033 |
| The HF-108 corrections below | Six files of `specs/070-hf-108` | FR-036 |
| Brief, revision headers, moved links and the evidence record | The [pages](#the-product-brief) | FR-036 |
| Rerun every proof, gate, race, coverage report and mutation, and record them | `docs/research/hf-110-evidence.md` | SC-005 |

The SC-009 check gains three things. Programs built from `6264fec` get `--unpinned` for `check` and `handfest-mcp`, which the script decides by whether the built source holds `crates/handfest-pep/src/trust.rs`. Such a program also records one policy refusal on its v1 ledger before the transition, and the check requires that row unchanged afterwards and the audit to pass (FR-008). `6264fec` joins `a5c4eb9` and `77b81c18d` as a rollback-journal program; `04f08b8` is run as before.

#### The HF-108 records

These statements become false and are corrected. Every other requirement, ruling, finding and task line of HF-108 stays as it is.

| File under `specs/070-hf-108` | Correction |
| --- | --- |
| `spec.md` | US3: the ledger record identifies the policy and the cause, and the receipt shows code 29. SC-005: the programs reproduce verdicts, reasons and quota state, and the hashes through rebuilt v1 receipts; the two modes still give equal hashes. Assumptions: a policy ruling is recorded in a v2 receipt, and neither a permit nor the receipt of a refusal names the policy. Answered question on the v2 evaluators: code 29 names a trust policy and not its cause, and the v2 evaluators still take no policy. HF-110 row of the unmerged work: this delivery is the return to specification that it asked for; the cause is recorded beside the receipt, and the unchanged encodings, schema and rows of HF-108's FR-012 describe HF-108 alone |
| `plan.md` | The rows for FR-009, SC-005 and HF-110: a refusal is a v2 receipt and the capture's hashes are compared through rebuilt v1 receipts |
| `data-model.md` | Opening statement: with HF-110 a policy denial is a v2 `Deny` receipt with code 29. `TrustDenial` row: its `Display` is the recorded reason. Ruling, the sentence on building a new receipt: a refusal builds it through the gate's private builder, and the one evaluation seals one receipt, the refusal, with the gate's evidence, and builds no permit receipt first |
| `contracts/README.md` | `TrustRuling::receipt` is a `ReceiptV2` and the v2 refusal table has code 29. Cause grammar, the sentence on escaped fields: a v2 receipt frames its action and resource as raw text, so whoever displays them escapes them, and the cause line still holds no caller text. Compatibility row on bytes: the v2 layout stands and its code table gains 29, and the schema, rows and checkpoint bytes of a v2 ledger are those of HF-110. Row on the v2 evaluators and builder: they still take no policy, and the ledger and every surface that records a decision use them. Old-ledger row and rollback: an earlier program refuses a transitioned or new ledger, and there is no downgrade |
| `quickstart.md` | The capture section, the candidate commands and the expected results: run the script only with the parent's program; on this code it refuses, and `trust_compat_tests` makes the comparison |
| `research.md` | Rule row: the rule runs the v2 evaluation once. Cause carriage: the entry hash covers the cause and the receipt hash does not. The chosen receipt stays on record, with its replacement by HF-110 noted |

The other v1 mentions in those records report the source of HF-108's own delivery, bound what HF-108 itself changes, give rejected options or record done work. Its dated source lists are of the first kind: the recheck results and step 4 of the planning-time results in its specification, and DA-4, DA-5, the current-behavior table and the revocation forwarding list in its plan. Its statements that a required but missing or empty checkpoint log is an integrity error also stay: they concern neither v1 policy receipts nor SC-005, and where a retained copy or an unpublished record exists, this change's earlier refusal comes first, as its [contract](contracts/README.md#lost-saved-record) states. The specification [lists them all](spec.md#clarifications) with their reason. HF-108's FR-012 keeps its text: it bounds HF-108's own change.

#### Recheck of the merged stories

| Story | Result |
| --- | --- |
| HF-108 | Applied: code 29 is a denial class (FR-032, SC-001, SC-026); the gate's consultations are unchanged, so FR-015 to FR-017 and SC-010 stand with and without a policy; the code table gains 29 and frozen vectors keep their bytes; every decision write is one transaction, and the transition, repair, revocation recording and audit take no policy (FR-031, FR-033); the transition keeps a policy refusal of `6264fec` like any v1 denial (FR-008) |
| HF-106 | From `d02429f` to `096e087` the manifests, lock and `deny.toml` are unchanged, so the `rustix` edge and the verifiers stand. Its row for HF-110 asks that `record_revocation_tx` be reread, which was done: it still refuses an unbound attachment before it writes. Delivery runs the workspace tests and `scripts/check-review-packet.py` and records both. The runner's reviewed-files block is expected to fail for `lib.rs`, `gate.rs`, `gate/evaluation.rs`, `Cargo.toml` and `Cargo.lock` of this tree; the packet is bound to `0be4a67` and this delivery does not reissue it. The packet's own test, `scripts/test-review-packet.py`, is expected to fail too, inherited from HF-108: the analysis counted 48 failures at `26863dc` and at `6264fec`, against 5 at `096e087`, on a host without Cargo. It is run and recorded as it is |
| HF-105, HF-104, HF-901, HF-905 and HF-906 | Already inside the earlier planning revisions and rechecked there. `096e087` adds nothing that FR-015 to FR-018 or the fixtures rest on |
| The two test corrections in `096e087` | One removes a write race from the approver's missing-display popup test, one of the two approver failures recorded before; the other a race in an MCP transport test. No design point depends on either |

One obligation is not this story's and stays visible: the HF-106 record asks that when HF-108 merges, the use of `satisfies` by the gate be reread and the review packet reissued. Merging this delivery brings HF-108 to main, so the operator should know that the packet has not been reissued. Merging and pushing stay with the operator.

#### Recheck of HF-902 and HF-903

Both reached main before this story and were merged here at main `89f36625ed24ba2af21a22095a77c3919b4ee652`. No requirement or ruling of this story changes. What a caller must do changes in one way that HF-903 decided: a ledger that holds stored revocations decides only with a verifier attached.

| Point | Result |
| --- | --- |
| Revocation columns and spellings | Unchanged. HF-902 changed tests and documents only. `handfest_core::envelope` stays the one owner of the field encoding, and every stored row of either layout is read and written through it |
| Entry hashes | Unchanged. The HF-902 pins hold on `revocation_log` as on `revocations` |
| Rows the transition copies, FR-008 | Unchanged columns, copied as before |
| FR-007, the stored signature checks | Now HF-903's contract. `SqliteLedger::transition` takes a `RevocationAuthenticator` in place of a function, authenticates every row in sequence inside the upgrade transaction, and returns `LedgerError::RevocationAuthentication` with the id and `seq` of the first that fails. `TransitionRefusal::RevocationRejected` is removed. The command's code `revocation_rejected` stays |
| The one decision transaction (FR-031, FR-033) | It reads stored revocations through HF-903's authenticating loader, before the policy rules and before any receipt, charge or checkpoint. The early denial and `load_revocations` use the same loader, `load_revocations` on v1 ledgers too |
| Repair, audit and reconciliation | Structure only, as HF-903 expects, and labelled so. The loader they use returns records and can no longer give a revocation snapshot |
| Order of refusals | Layout first, then the files beside the log where the write is witnessed, then the stored revocations. A v1 ledger is refused for its format whatever its rows hold |
| v2 receipts, R3 | No format change. No receipt byte depends on the evidence that authentication attaches in memory. `attached_evidence_changes_no_byte_of_a_version_2_receipt` compares the frames |
| Fixtures of SC-006 and SC-010 | Unchanged files. Tests that decide on placeholder signatures attach the test stand-in of HF-903, and the program tests attach the default registry. No assertion was weakened: the transition's refusal is now asserted by its type, id and `seq` |
| HF-107 guard | It reads `revocation_log` and passes |
| Ledger-error example | Has arms for every variant of both stories |
| Paths the merge adds | The files of both stories, `tests/hf110_authentication_tests.rs`, and changes to `docs/reference/revocation-authentication.md` and to HF-902's and HF-903's ledger, engine and command-line tests. They are in [`repos.yaml`](repos.yaml) |

A v1 ledger with a stored revocation that does not authenticate cannot be upgraded, and nothing else may write to it. That follows from FR-007 and HF-903. No command repairs or removes such a record. HF-903 already lets an operator keep such a ledger as evidence, restore a copy that verifies or start a new ledger ([its specification](../126-hf-903/spec.md)), and nothing in this story forbids it. The refusal and the [command reference](../../docs/reference/cli.md#a-v1-ledger-with-a-revocation-that-does-not-authenticate) now say so, with the cost of a new ledger.

#### Recheck of HF-910

HF-910 was merged here at its revision `d3ac410` and again at `704a2f0`, which added a test and wording and no production code, before it reached main. A later change there is merged again. Its contract is the [HF-910 interface](../133-hf-910/contracts/README.md). No requirement or ruling of this story changes. An audit beside a writer now waits up to 5 s and says `ledger busy:`, `writer not established:` or that recovery is required.

| Point | Result |
| --- | --- |
| Openings | `open`, `open_existing`, the transition, the repair and the reopen after a failed commit all use the guarded writable opening and are counted in the handle registry. A read-only open uses HF-910's guarded opening and its gate, on v1 and v2 |
| Registration of a handle | Every writable handle is counted from its opening until its connection is gone: through attaching a verifier, a commit, a close after a failed commit and the reopen, and for the whole of a transition or a repair. Otherwise a read-only opening in the same process would drop the writer's lock. `every_writer_of_a_v2_ledger_stays_counted_and_keeps_its_lock` checks the count and the lock from another process in each case |
| Lock waits | `prepare_connection` installs `wait_for_lock` for every writable handle, so each wait of an opening, a transition, a repair or a reopen ends after 5 s. An operation with two waits, such as the first read and `BEGIN EXCLUSIVE`, can take both. In-memory ledgers have the same handler |
| Reads | `begin_read` starts every read transaction of a read-only handle: the three audits, the receipt list, the chain hashes, both revocation reads, the layout check and, through the full audit, the checkpoint-path report and both witness audits. The audit functions take the transaction instead of starting one |
| Keeping the gate | Attaching a verifier moves the gate to the new handle. A closed handle keeps gate and registration and refuses every call |
| Failed commit | The handle closes its connection and keeps its registration, so descriptors kept for the file outlive the lock of the second handle. The second handle registers itself, reads the commit back under the exclusive lock and goes first |
| Lock past `COMMIT` | In the exclusive locking mode SQLite zeroes the journal and removes it when the lock goes. A reader meanwhile finds the ledger locked and waits. A writer killed there leaves a journal of zeros, which HF-910 takes as clean, and the committed write is read |
| Journal mode of the transition | A write-ahead log is refused to readers before the transition. Its mode changes before the transaction, and SQLite refuses the change at once, without a wait, while another connection has the file open. From then on the file is a rollback-journal ledger under HF-910's rules |
| Readers beside a transition or a repair | They wait for its exclusive lock and then read v1 or v2 whole. After 5 s they report `ledger busy:` |
| Killed before the commit | The journal needs recovery, or its writer is not established where that cannot be proven. A transition that is run again replaces it. A repair does not, because it writes nothing to the ledger, and nor does an opening. The next recorded write does. The same held before HF-910 |
| Order of refusals of a reader | The journal and the lock first, then the layout, the structure and the signatures. A row is authenticated only in a snapshot that the gate admitted |
| HF-903's race test | Unchanged. It installs its own handler to see the wait. HF-910's tests cover the handler that ships |
| HF-910's tests | None removed and no assertion lost. The rows that they write go to `receipts_v2` and `revocation_log`. The list of gated reads gained the checkpoint-path report |
| Descriptor limit, R19 | 64 as before. HF-910 records when overlapping calls can pass it |
| New tests | `read_gate_v2_tests.rs`: readers beside a witnessed commit, a transition, a repair and a failed commit, the 5 s bound of transition, repair and reopen, a journal left by each kind of killed writer, a closed handle, a write-ahead log in use, and the registration of every writer |
| Measurements | The ledger crate differs from HF-910's `5cdf263`. HF-910's SC-002, SC-003 and FR-004 campaign was due again and was [met at `3b62f18`](../133-hf-910/spec.md#combination-with-hf-110). This story's SC-002 races were [repeated](../../docs/research/hf-110-evidence.md#combination-with-hf-910) |

### Open requirement defect

None. The rest of this section records what earlier passes settled.

#### The analysis of `0772fa9`

The analysis returned two low and one informational finding, none a security gap. None is waived, no requirement changes, no operator ruling changes and no path joins or leaves [`repos.yaml`](repos.yaml). Specify (`265bae3`) and Clarify (`3f470ee`) corrected the specification first; this revision follows it.

| Finding | Design | For the task list |
| --- | --- | --- |
| Low, `hf108-false-statement-list-incomplete`: the contract row that says no ledger or surface uses the v2 evaluators was not listed | The [HF-108 table](#the-hf-108-records) adds that row, the cause grammar sentence on escaped fields, the data model sentence on building a new receipt and checkpoint bytes beside schema and rows. The records that stay gain the dated source lists and the missing-log integrity error | T089 names the four added statements, and T090 reads each one as corrected |
| Low, `init-refusal-prefix-stale`: the quickstart and T040 say that `init` keeps its own prefix with the raw path | Since `7ddce78`, `init` words a ledger that it cannot open through `open_message` and prints `error: ` and the library message alone. The [transition case](quickstart.md#command-line-transition-and-audit-cases) and the mutation table require that line. No product code changes | T040 drops the present prefix and requires `error: ` and the library message alone, as one whole line, for the quote, control-character and line-break folders, with the note on a directory that is not UTF-8 |
| Info, `plan-task-correction-outstanding`: this plan still said that the task list carried the message edit | `0772fa9` had removed that edit, and the sentence is dropped | None |

Specify's reading of the published pages for the same claims found one more. The [trust policy reference](../../docs/reference/trust-policy.md) names the stored receipt as a place where the reason appears, and a v2 receipt holds no reason. T091 takes up the two passages named [below](#what-is-left-to-do).

#### The analysis of `26863dc`

The analysis returned one medium, one low and one informational finding, none a security gap, and judged the attribution question and decisions (b) to (e) without a finding. None is waived. Specify (`f362125`) and Clarify (`807c3c0`) corrected the specification first; this revision follows it.

| Finding | Design |
| --- | --- |
| Medium, `pre-revocation-open-site-wrong`: the design edited the opening call of `audit` and `verify`, which raises no layout refusal, so the edit changed nothing and its control could not fail | The edit is removed. The [open item](#what-was-left-open-decided-here), the contract, the research and the quickstart now prove the present behavior, with the control where each of the three reports is worded |
| Low, `hf108-false-statement-list-incomplete` | The [HF-108 table](#the-hf-108-records) holds the four missed statements and three more, and says why the other v1 mentions stay |
| Info, `review-packet-test-failure-unstated` | Stated in the [HF-106 row](#recheck-of-the-merged-stories) and the quickstart |

The task list took up these three rows at `0772fa9`.

#### Earlier passes

FR-011 now allows the two journal-mode rewrites that design returned: `04f08b8` may switch an upgraded ledger to write-ahead-log mode before it refuses, and a later refusal by a rollback-journal revision may switch it back. The design is unchanged by that wording. SC-009 now also runs the planning-revision program after the `04f08b8` program, and the proof below includes that step. [Replay](research.md#the-fr-011-mode-sequence)

Analyze then returned two design gaps, both closed here without changing a requirement. A killed witnessed writer could leave a log record for a decision that never committed, so SC-003 could not pass: see [publication](data-model.md#checkpoint-publication). The tail rule for partly witnessed ledgers was unstated: see [coverage rules](data-model.md#witness-coverage-rules).

A second analysis returned four more, again without a requirement change. `revoke --out` could overwrite the new staged checkpoint file. `revoke` loaded and used its signer before it opened the ledger, so SC-014 could not be met. The retry statement for an unpublished revocation was too broad. The named in-crate test filter could match no test. Items 9 and 10 below and the [quickstart](quickstart.md) close them. The task list then took up the `revoke.rs` work and these test names.

The review of that plan ended in a security hold, and the operator then ruled out automatic recovery. This revision answers both.

| Finding | Answer |
| --- | --- |
| Recovery deleted the only record of a stored revocation after a restore | No recovery. Repair refuses it with no override (items 10 and 12, SC-016) |
| A failed `COMMIT` can persist | Read the ledger again before removing anything (item 10, SC-018) |
| The committed sum alone can leave the decimal range | Fold from the carried amount and report not representable (item 5) |
| `$'...'` stays literal under `dash` | A POSIX `printf` form, run under `sh` (item 9) |
| Claims about uncovered ledgers ignored `BatchEvery` | Limited to SyncStrict; the transition takes the host's policy (items 6 and 11) |
| A stale cross-reference in the specification | Removed |
| The authenticated matrix was under-specified | SC-010 shapes named in the proof task |
| No proof that v1 evidence stays unavailable | Asserted on every transitioned v1 record |
| The README install text had no warning | `README.md` is a planned path |

Clarify then narrowed four points, and this design carries them:

| Clarified point | Design |
| --- | --- |
| Only a caller whose write the files show as committed may hear that no new revoke is needed (FR-023, SC-016) | Only the `Committed` line says it. `CommittedUnmarked` and `Unknown` tell a revoker to record it again after any restore |
| A partly staged record is set aside unasked (FR-023, SC-017) | A row of the repair table, with its own test |
| Repair takes effect one at a time with writes and other repairs (FR-024, SC-017) | One exclusive ledger transaction per run, with a two-run test |
| The transition command can refuse, and batched hosts use the library (FR-013) | Stated with the refusal and the failure code |

Later specification and clarification passes added the following, and this revision carries it.

| Requirement change | Design |
| --- | --- |
| Repair confirms durability before a record leaves its path (FR-022, SC-017) | Both published rows sync the log and its directory first. A failure is `storage_error`. Repair deletes no record ([order](data-model.md#repair)) |
| A sync after a failed one proves nothing, so published records keep a copy (FR-022, SC-017, R16) | The retained copy, which the loss check now reads (item 14) |
| Eight pages warn before their first build or install step (FR-013, SC-014) | All eight are in the manifest, with one anchor rule for Markdown and one for the HTML page that one test applies ([pages](contracts/README.md#compatibility)) |
| A persisted commit error on a write without a checkpoint names no staged record and no repair, and each host reports it (FR-026, SC-018) | Conditional on T002, with a separate typed outcome and a report for each host (design item 13) |
| The captured audit output in `docs/guides/folder.md` is stale (R14) | The walkthrough is in the manifest |

An earlier analysis also asked for two proofs. Audit requires a stored reason exactly on denials, tested with recomputed hashes, and the coverage report at boundary position 0 has its own assertions. Both are in the measures for SC-004 and SC-006.

This run's first analysis found no gap in either operator ruling and returned six points of wording and proof. No requirement, path or mechanism changes.

| Point | Answer |
| --- | --- |
| "Both witnessed verifiers" was ambiguous: there are three, and the count | Each is named, and the lost-record proof requires each on its own ([interface](contracts/README.md#lost-saved-record), [cases](quickstart.md#named-lost-record-cases)). The same now holds for the staged-file refusal |
| The quickstart placed new command-line unit tests in `main_tests.rs` | They are in `repair_tests.rs`, as this plan and the tasks say |
| The `--out` proof left out two kinds of path and the listing error | All are in `revoke_out_refuses_staged_checkpoint`, with a mutation |
| The interface named one exception to a failed transition changing nothing | It names all three, and a failed run also removes its copying file |

The tasks at `9b33ab2` carry the task corrections that followed from those six points.

The second analysis returned three points of wording, none about security. No requirement, path or mechanism changes.

| Point | Answer |
| --- | --- |
| The transition refusal quoted only the path in its command, so a newline in the path could split it | Every path in every message of the contract is the quoting function's word, so this also settles the repair, lost-record and pre-revocation messages ([interface](contracts/README.md#refusal-on-writable-opening)) |
| The quickstart gave the injected faults of `refused_transition_leaves_no_copy` to the integration suite | That suite runs the refusals of a check; the test of the same name in `transition::tests` injects the faults ([proof](quickstart.md#command-line-transition-and-audit-cases)) |
| A missing comma in T047 joins two warning placements | A task correction, below |

The task corrections that followed from these three points are in the task list since `6c7297a`.

The third analysis returned one low and two informational points, none about security. No requirement, path or mechanism changes.

| Point | Answer |
| --- | --- |
| The quickstart asked `init` for a whole one-line refusal, which its prefix of that time could not give | The proof then stated that limit. `7ddce78` has since removed the prefix, and the [proof](quickstart.md#command-line-transition-and-audit-cases) requires the whole line again |
| The task corrections of the second analysis still read as outstanding | The table is replaced by the sentence above |
| The encoding of a file name in a JSON field was not stated for a name that is not UTF-8 | The rule for [names in JSON fields](contracts/README.md#refusal-on-writable-opening), a named test and its control, carried by T053, T057, T069 and T071 |

These changes need this work and proof. The probe of the first two items has since run and [selected no typed outcome](research.md#observed-on-sqlite-3541):

- The probe fails each sync of a normal-mode `COMMIT`, for a row insert and a layout change, and records which design it selects.
- If it selects the typed outcome: the variant and its reading, one more transition code, the command-line lines, the MCP prefix change and the [library and host proofs](quickstart.md#commit-errors-without-a-checkpoint).
- The warning on all eight pages, and its test with the anchor rule.
- The copy check in every witnessed operation, retention by writers, repair and the transition, the named test and its control, and the documented way out with `documentation_describes_lost_checkpoint`.
- `scripts/test-packaging.sh` in the final gate run.

The operator then ruled that a checkpoint log which has lost a saved record must refuse. This revision carries that ruling:

| Ruling | Design |
| --- | --- |
| Refuse when the log loses a record that repair saved | Every witnessed operation checks the retained copies first ([rule](data-model.md#saved-records-and-retained-copies), item 14, SC-021, SC-022) |
| A reported revocation is never unenforced under a passing witnessed audit, also with an older ledger and log | Every writer keeps a copy of each record that first covers a revocation, and the transition keeps one for those already in the log (items 6 and 10) |
| Tell retained copies from set-aside records | Two names, `.published-` and `.set-aside-` |
| No automatic recovery; a deliberate way out | A documented file procedure and no command ([way out](contracts/README.md#way-out), SC-023) |
| State what remains | Deleting copies, restoring the directory, revocations no record covered, permit records that cover no new revocation, logs the transition did not see, the override on an unmarked record and earlier programs ([clarification](spec.md#clarifications)) |

A clarification pass after that design widened the retention rule, and this revision carries it:

| Clarified rule | Design |
| --- | --- |
| Keep the record that first covers a revocation, whichever write anchored it, so also a batched permit's (FR-027, SC-022) | One function compares `revocation_seq` with the record before; writers and the transition use it (items 10 and 14) |
| The transition keeps copies for revocations already published (FR-007, FR-028) | Copies from the verified log's raw lines, made atomically before the commit and removed if the run refuses ([rule](data-model.md#transition), item 6) |
| A revocation whose mark and retention both fail is not a plain success (FR-023, SC-016) | `CommittedUnmarked`, with a line that says to revoke again after a restore (item 10) |

The recheck after HF-105 and HF-107 merged found no change to the ledger layout, write paths, checkpoints, v2 frames or evaluator. It was repeated on this revision, whose product files equal `77b81c18d`, and moved these design points:

- Ledger writes keep the new evidence-binding refusal before any row, staged file or log change, on both layouts.
- `VerifiedRevocation` and `VerifiedMandate` are built outside core through `legacy`; rows decode without evidence.
- The transition's authentication function is `verify_stored_revocations_signatures`, which now returns a typed error and freshly verified values; the transition discards the values. (Superseded by [HF-903](#recheck-of-hf-902-and-hf-903): it is now the host's `RevocationAuthenticator`.)
- `main.rs` in the CLI is at 797 lines, so `check` and its argument types move to `check.rs` before any subcommand is added.
- `main_tests.rs` (1,991) and `witness_tests.rs` (1,999) have no room: new CLI unit tests go in `repair_tests.rs`, builders move out of the witness tests before the checkpoint field is added, and the authenticated pairs get their own test file.
- `round11_tests.rs` in the MCP crate has a new ledger double that the trait change reaches.
- HF-107's tests that seed v1 rows or fault the revocation index through a writable ledger need a v1 source or the new table.
- HF-107 added `hf107_downstream_ledger_error_example` in `main_tests.rs`, which compiles the exhaustive `LedgerError` match printed in `docs/reference/verified-evidence.md`. The new variants break it until that page gains their arms. The page also says that `SqliteLedger` callers keep v1 receipts and need no database change. It is now a planned path ([arms](contracts/README.md#exhaustive-matches)).
- HF-107's cases in `revocation_cli_tests.rs` read `list_receipts()` as `DecisionReceipt`s and call `verify_hash` on them. The results become `RecordedDecision`s, whose core `VerifiedReceipt` has no such method, so those assertions are restated.

The review of the planning set at `81b6da2` returned one medium, three low and three informational points, and Specify and Clarify [answered](spec.md#clarifications) them in the specification. This revision carries all seven into the design. No operator ruling changes, and no requirement or finding above is dropped.

| Point | Design |
| --- | --- |
| The set-aside choice reached a record whose ledger was provably restored | The choice needs a ledger that lacks only the unconfirmed write's own entry. Every other case, the v1 format beside a v2 record included, is the new refusal `ledger_restored_or_altered`, with a true message and no option ([rule](data-model.md#repair), item 12, SC-016) |
| A torn unpublished file that ends in a newline had no operator step | A documented manual step that keeps the file, named by the refusal ([step](contracts/README.md#unreadable-unpublished-checkpoint), SC-023) |
| The library transition read only the canonical log | It takes the host's log path, and every check and copy is beside that path (item 6, SC-022) |
| A JSON shell word whose format starts with a hyphen is rejected by `printf` | The hyphen is written `\055`, and a JSON word needs no `nl` variable ([names](contracts/README.md#refusal-on-writable-opening)) |
| The named lost-record test never repeated a revocation that the restored ledger held | The case records a first revocation before the copy and repeats it (SC-021) |
| Listed-receipt assertions of HF-107 cannot stay unchanged | Restated on `receipt()` and `reason()` of a recorded decision, without `verify_hash` ([expectations](quickstart.md#changed-expectations-in-existing-suites)) |
| Two documentation passages become stale | Listed with their lines under [planned paths](#planned-paths) |

The statement that a writer's success is always held by a mark or a copy is corrected in [research](research.md#a-log-that-loses-a-saved-record) and the [data model](data-model.md#checkpoint-publication): it holds for a write that anchors, not for a revocation that a batching host records before any record covers it.

The task corrections that followed from these seven points are in the task list since `8fa3331`.

#### The first review, rechecked

Each finding of the first review and of the earlier analysis was compared with this revision, after the ruling on lost records and on `77b81c18d`. Each is still answered. No product code or test was run.

| Finding | Where it is answered now |
| --- | --- |
| 1. Recovery could discard an announced revocation | No recovery; repair refuses with no override (SC-016, `repair_refuses_older_ledger_after_unpublished_revocation` and its control). After publication the retained copy holds it (SC-021). No text claims that no caller was told |
| 2. A persisted commit error | [Reading after a failed commit](data-model.md#a-commit-that-reports-an-error), T002, `commit_error_after_persist_keeps_record` (SC-018) |
| 3. The committed sum can overflow | Folded from the carried amount and reported as not representable (FR-010, SC-006, the large-sum case) |
| 4. `$'...'` under `dash` | POSIX `printf` form, run under `sh` (SC-014) |
| 5. `BatchEvery` hosts | Statements limited to SyncStrict; the transition takes the host's policy; transition and repair are proved under it (SC-007, SC-015) |
| 6. The stale cross-reference | The specification names no open-defect note |
| 7. Authenticated pairs | Both target kinds, assignments and insertion orders (SC-010, `revocation_pair_cli_tests`) |
| 8. v1 evidence from a transitioned ledger | Unavailable evidence and charges asserted on every v1 record (FR-017, SC-006) |
| 9. The install warning | `README.md` and seven other pages, with one test (FR-013, SC-014) |
| Stored reason exactly on denials | A check of its own, tested with recomputed hashes (FR-004, SC-004) |
| Coverage at boundary position 0 | Asserted on the transitioned fixtures with no v1 receipt (SC-006) |

#### The review at `37160f5` and the merge of `a5c4eb9`

The last review returned three low and three informational findings. None is waived, and no operator ruling changes. Specify and Clarify [answered](spec.md#clarifications) them in the specification (FR-029, FR-030 and SC-024, SC-025 are new), and this revision carries all six.

| Finding | Design |
| --- | --- |
| Low: derived names add 75 bytes and nothing checked the length before `COMMIT`, so ledger names of 163 to 227 bytes reported success and then stopped witnessed writes | The names are kept. A write, repair or transition that needs one creates and removes a probe name of the longest length first, and refuses with `CheckpointNameUnavailable` before anything changes. Limit, rename procedure and boundary test on both sides ([rule](data-model.md#names-and-the-name-check), item 15) |
| Low: a new 0600 file of the writing account beside a log that keeps its mode and owner | Every new file takes the log's mode, owner and group, never more than the log gives, and is owner-only where an access list is not ruled out, with the one stated exception. Account requirement in the compatibility table; both manual procedures correct permissions before moving anything ([rule](data-model.md#access-of-the-files-beside-the-log), item 16) |
| Low: one task kept coverage on a `RepairRequired` refusal while the coverage rules did not | [One rule](data-model.md#witness-coverage-rules), keyed on the reported failure, with its assertions. The task list must cite it instead of restating it |
| Info: step 4 of the way out left a restored v1 ledger untransitioned | The [way out](contracts/README.md#way-out) names the transition between the move and the new revocation, with its test |
| Info: one check order was given for writes and audits | Writers' order and verifiers' precedence are [stated separately](data-model.md#saved-records-and-retained-copies) |
| Info: nothing said that every v2 writer sets `ledger_tip_hash` | A [writer obligation](data-model.md#checkpoints), with a test that covers a revocation alone |

The merge changed these facts, and the artifacts now state them.

| Change from `77b81c18d` to `a5c4eb9` | Consequence here |
| --- | --- |
| `rusqlite` 0.41.1, `libsqlite3-sys` 0.39.1, bundled SQLite 3.54.1 in place of `libsqlite3-sys` 0.30.1 | When this merge was designed, no SQLite behavior the design relies on had been observed on it, so [T002](quickstart.md#confirm-first-t002) was to observe each before any product edit. The stopped run has since [recorded them](research.md#observed-on-sqlite-3541) |
| Minimum Rust 1.89, `serde_json` 1.0.157 | The toolchain pin stays 1.98.0. Probe and access code use only std calls at or below 1.89, T002 confirming the one error kind |
| In the ledger's shipping source only the read-only check of `sqlite.rs` | `sqlite.rs` is 789 lines. Write paths, layout, checkpoints and frames are as reviewed |
| HF-107 guard tests | `rehashed_revocation_row_with_invalid_proof_binding_is_refused_not_dropped` edits `revocations` rows and is aimed at `revocation_log`. `cli_revoke_refuses_absent_ledger_and_sidecar_out_paths_before_any_write` stays true |
| HF-908 cross-feature tests | Core assertions only; unaffected |
| Two timing tests and an earlier release of the finished upstream reader in the MCP transport | No ledger or ordering dependency of this design |
| A second rollback-journal program to refuse | SC-009 builds `a5c4eb9`, `77b81c18d` and `04f08b8` |

A recheck of the tests for this revision also found what the earlier expectation list missed: many tests alter `receipts` or `revocations` rows of a current writer's ledger, which become one-row views, and many read v1 receipt fields from writes that now return v2. [Expectations](quickstart.md#changed-expectations-in-existing-suites) gives the restatement of each class, so that none is relaxed.

#### The analysis of `c24e9dc`

The analysis returned two low and three informational findings, none a security gap. None is waived, and no operator ruling changes. Specify (`b9b32df`) and Clarify (`e37baa3`) corrected the specification first; this revision follows it.

| Finding | Design |
| --- | --- |
| Low: the names that witness today were given as ending at 227 bytes; the present limit is 237 for a ledger and 255 for a host's log | Contract, research and this plan say 163 to 237 and 181 to 255. SC-024 tests both sides of both limits. The check itself is unchanged |
| Low: access lists were read on Linux only, although releases include macOS binaries | The mode is copied only where a list is [ruled out](data-model.md#ruling-out-an-access-list); otherwise the new file is owner-only. This replaces the reading that an unsupported attribute means no list. The exception, its documentation and the unexercised systems are in the [contract](contracts/README.md#access-of-the-files-beside-the-log) |
| Info: the recheck list for HF-910 stopped at FR-028 | Corrected in the specification |
| Info: the statement of the merge stopped short of `a5c4eb9`, and a table was split | Corrected in this plan |
| Info: "such a name" in T057 did not say which length | For the task list: a ledger whose file name has 163 bytes |

Clarify also made two measures complete. SC-024 now completes a witnessed write with a host's log name of 180 bytes, and SC-025 adds a list that the new file gets from its directory, a group that cannot be set and a first copy made with no log. The [proof cases](quickstart.md#name-access-coverage-and-way-out-cases) carry them.

#### The analysis of `33da5e3`

The analysis returned three low findings, none a security gap. None is waived, no requirement changes and no operator ruling changes. The path manifest is unchanged. The task list was written before this revision, so the last column says what it must take up.

| Finding | Design | For the task list |
| --- | --- | --- |
| Low: three SQLite assumptions had no T002 row: the transition's rebuild and its `sqlite_sequence` rows, repair's rollback on a write-ahead-log file and the mode restore keeping its frames | Rows S9 to S11 of the [quickstart](quickstart.md#confirm-first-t002); S1 and S8 also name the lock release, the idle handle, the in-memory database and a transaction with DDL. An empty copied table may hold 0 in `sqlite_sequence` | T002 observes every row of the table and names no range of ids |
| Low: the library transition's refusal of `Disabled` had no error, position or proof | A typed argument refusal before the ledger is opened, with `WitnessPolicy::validate` there too ([table](data-model.md#transition)) | T020 implements the three argument refusals; T038 adds `transition_refuses_unverifying_policy` and its control |
| Low: no proof for a mode that cannot be set, repair's variant of it, or a staged path that cannot be examined | The mode step can be failed in tests, repair's decision is one pure rule, and one function reads an examination for every caller ([access](data-model.md#access-of-the-files-beside-the-log), [staged paths](data-model.md#checkpoint-publication), [cases](quickstart.md#name-access-coverage-and-way-out-cases)) | T077 adds the examination rule to `log_files.rs` and T019 uses it; T078 and T050 take the mode step and rule; T080 the two `log_files::tests::` mode cases and the examination case; T055 the repair case |

The same sweep for refusals without a named form or proof found these, closed here.

| Gap | Design | For the task list |
| --- | --- | --- |
| A handle closed by a failed lock release or commit had no named error | One `LedgerError::Storage` message ([publication](data-model.md#checkpoint-publication)) | T019 and T051 return it; T031 asserts it in `failed_lock_release_closes_the_handle` |
| No case failed the removal of a staged file before `COMMIT` or after a commit that persisted nothing | The file stays for repair, as designed | T031 adds `failed_cleanup_leaves_the_staged_file_for_repair` |
| Repair and the path-taking audit did not say what an empty log path does | Refused as the transition and `AnchoredLedger` refuse it | T050 and T052 refuse; T054 adds `empty_log_path_is_refused` |

### Behavior before this change

These files existed at `d02429f`, before any product edit of this story, and are the ground of the design items. The delivery built those items, the merge of HF-108 added `handfest_core::trust`, `handfest_pep::resolve_trust_mode` and the trust flags of the decision surfaces, and [what is left](#what-is-left-to-do) lists the only work that remains.

| Path | What it does now |
| --- | --- |
| `crates/handfest-ledger/src/sqlite.rs` | Three write paths (`evaluate_and_record_atomic`, `record_denial_atomic`, `record_denial_with_revocations_atomic`) and `record_revocation_atomic`, each in one `BEGIN EXCLUSIVE` transaction. They record v1 rows. `SqliteLedger::open` sets the journal mode before it checks the layout; `open_existing` checks first. It is 789 lines, at the 800-line ceiling. `commit_tx_or_rollback_guard` treats every commit error as nothing persisted. |
| `crates/handfest-ledger/src/revocations.rs`, `lib.rs` | `record_revocation_tx` refuses an evidence attachment that does not match its envelope, before any row, with `LedgerError::RevocationEvidenceBindingMismatch`. Rows decode through `VerifiedRevocation::legacy`. |
| `crates/handfest-ledger/src/quotas.rs` | `compute_quota_updates` derives new totals from the request facts, separately from anything the receipt commits. |
| `crates/handfest-ledger/src/audit.rs` | `verify_and_project_in_conn` checks v1 rows and reconstructs call totals. `validate_quota_sum_row` checks only the shape of each sum. |
| `crates/handfest-ledger/src/schema.rs` | `verify_schema_integrity` compares exact DDL for one layout on open and before each write. |
| `crates/handfest-ledger/src/checkpoint_store.rs`, `witness.rs`, `anchored.rs` | Checkpoints commit receipt and revocation positions and tips. `append_checkpoint_to_file` writes and syncs the log before `COMMIT`, and `PendingSidecarAppend::drop` truncates it only on unwind or a returned error, so a killed writer leaves an extra record that later reads as rollback. A new log is created with mode 0600 (`open_no_follow_append_0600` in `preflight_open.rs`), and an existing one keeps its mode and owner. |
| `verify_policy_tail_coverage` in `anchored.rs`, `audit_snapshot_with_witness` in the CLI `witness.rs` | Witnessed audit requires strict tail coverage: a permit or revocation after the last record is an error. Witnessed writers apply the same check under their policy, and its `BatchEvery` arm accepts uncovered records below the threshold. |
| `crates/handfest-core/src/gate.rs`, `gate/evaluation.rs` | `authorize_v2_with_revocations` returns a frame and no reason text. `LegacySink` and `V2Sink` drive the same `evaluate_decision`. |
| `crates/handfest-pep/src/engine.rs` | `GateEngine` returns `DecisionReceipt` to the command, HTTP and MCP enforcement points. |
| `crates/handfest-cli/src/main.rs`, `witness.rs` | `check`, `audit` and `verify`. `main.rs` was 797 lines. `verify` uses freshly re-verified stored revocations. |
| `docs/reference/verified-evidence.md`, `main_tests.rs` in the CLI | The page prints an exhaustive `LedgerError` match that a unit test compiles. |
| `proxy.rs` in the MCP crate, `witness.rs` in the CLI | They prefix ledger errors with `evaluation failed`, `denial recording failed` or `failed to record revocation in ledger`. The HTTP and command proxies pass the error text on without such a claim. |
| `README.md`, `docs/guides/quickstart.md`, `docs/guides/folder.md`, `plugins/README.md`, `plugins/codex/README.md`, `plugins/dsh/README.md`, `packaging/README.md`, `packaging/pages/index.html` | They hold the build and install steps that need the upgrade warning. `scripts/test-packaging.sh` reads the last two by heading and substring. |
| `crates/handfest-cli/src/revoke.rs` | `cmd_revoke` loads the signer, signs and writes `--out` before it opens the ledger. `FORBIDDEN_LEDGER_OUT_SUFFIXES` keeps `--out` off the ledger, its checkpoint log and the SQLite sidecars. Also the stored revocation signature check. |

### Design

1. **One evaluation yields both outputs.** Add `gate::authorize_v2_with_reason`, which returns `(Verdict, ReceiptV2)` from a single run of `evaluate_decision`. Its sink records evidence and charges as `V2Sink` does and keeps the reason text as `LegacySink` does. `authorize_v2_with_revocations` delegates to it and drops the verdict, so frame bytes are unchanged. Writers never evaluate twice.
2. **Counters come from the receipt.** A permit adds each charge group of its own frame to the prior snapshot. `compute_quota_updates` stops reading facts. Overflow and the `i64` call bound keep their typed `QuotaAccounting` errors and happen before any insert. A denial has no charge group, so it cannot touch a counter.
3. **New layout.** `receipts_v1` holds the copied v1 rows. `receipts_v2` holds `frame`, `detail` and `entry_hash`. `revocation_log` holds the copied revocation chain. `coverage_boundary`, `carried_calls` and `carried_sums` hold the boundary. The old names `receipts` and `revocations` become views with no usable columns, so SQL from an earlier rollback-journal build fails on read and write even if it never checks the schema.
4. **Ledger chain.** Each v2 record has an `entry_hash` over the previous entry, the receipt hash and the refusal text. The first entry starts from the boundary hash. One 32-byte tip therefore commits to the boundary, the carried totals, every later charge and every stored reason.
5. **Audit.** Verify v1 rows and v2 frames through core's `ReceiptCursor`, then the boundary, then the ledger chain. Expected totals start from the carried totals and add each committed charge in record order, as writers do. Compare both counter tables as exact key sets with canonical decimal text. Require a stored reason exactly on denials. Untransitioned v1 ledgers keep the present checks and report sums as not reconstructed. All of it reads one transaction.
6. **Transition.** `SqliteLedger::transition` takes the ledger path and the checkpoint log path that the ledger's writers use; the command passes the canonical one. It first refuses an unverifying policy or an empty log path. It then classifies the layout without writing, restores rollback-journal mode for a v1 ledger only, then takes one exclusive transaction and, inside it, classifies again, runs the full v1 audit, calls the host's revocation authentication, checks the retained copies beside that log, refuses a staged file there, verifies that log if present under the tail rule of the policy the caller passes (the command passes SyncStrict), rebuilds the layout, runs the v2 audit as a postcondition, keeps a copy of each verified log line that first covers a revocation and commits. Any failure drops the transaction and removes the copies the run made.
7. **Checkpoints.** `LedgerCheckpoint` gains `ledger_tip_hash`. It is absent on old records, whose digest bytes are unchanged, and is hashed under a new domain prefix when present.
8. **Classify before writing.** Every writable open and the transition disable checkpoint-on-close and read the layout before any pragma that can write. A v1 or pre-revocation ledger is refused unchanged, including one in write-ahead-log mode with frames left by a killed process. Only a v2 ledger or an empty file proceeds to set the journal mode.
9. **Enforcement points.** Writable opening of a v1 ledger returns `LedgerError::TransitionRequired`. One quoting function writes every path that a message names or puts in a command, in POSIX shell, so each message is one line even for a path that ends in newlines, and it never starts a `printf` format with a literal hyphen. Command, HTTP and MCP proxies open the ledger at startup, so they refuse before any tool starts or credential loads. Each write transaction repeats the layout check. `revoke --ledger` moves its opening of an existing ledger ahead of the signer: it calls `SqliteLedger::open` before `resolve_signer`, keeps the handle and records through it. A missing ledger is still created only after signing. Receipt-returning APIs change from `DecisionReceipt` to `ReceiptV2`.
10. **Publish after commit, never recover.** A witnessed writer anchors, syncs the record to `<log>.pending`, commits while keeping the write lock, renames the file to `<log>.committed`, appends the record to the log, removes the file (where the record is the first to cover a revocation, renames it to its retained copy) and only then releases the lock and returns. A revocation write whose mark and retention both fail returns `CommittedUnmarked` although the log holds its record. A writer killed before commit has not touched the log. Every later witnessed write is refused in its pre-check while a staged file exists, and no later write, opening or audit touches it. A failed `COMMIT` is followed by a reading of the ledger on a new connection, and the file is removed only when the write is absent. `PendingSidecarAppend` and its truncation are removed. Writes without a checkpoint keep the present commit path. The ledger crate gives the staged paths one public helper, `checkpoint_staged_paths`, and `revoke --out` refuses them, both kinds of retained file and the transition's copying file as it refuses the log.
11. **One tail rule.** Witnessed audit keeps its refusal of an uncovered permit or revocation and adds the covered position to it. The transition command applies the same strict rule to a log that is present, and accepts a missing log. A library host passes its own policy, so a healthy `BatchEvery` ledger transitions and keeps its log. Trailing denials pass.
12. **One repair command.** `handfest repair-checkpoint` checks ledger, log and staged record under one ledger lock, appends the record when the ledger holds its write and otherwise refuses. A record known to have committed has no override, nor has an unconfirmed one whose ledger lacks more than that record's own write. Where only that one entry is lacking, an explicit option sets the record aside. It never changes the ledger, only appends to the log and deletes no record: a published record leaves its staged path only after the log and its directory are synced, and it is kept as a retained copy ([table](data-model.md#repair)).
13. **A commit error without a checkpoint.** T002 probed the normal locking mode on the bundled SQLite and [no failed commit persisted](research.md#observed-on-sqlite-3541), so this delivery adds no type, code or message here. The rule for both results stays on record: If no failed commit persists, nothing changes. If one does, the writer reads the ledger again and returns `CommitUnconfirmed`, and each host selects it ahead of its failure prefix ([rule](data-model.md#a-commit-error-where-no-checkpoint-is-anchored), [hosts](contracts/README.md#commit-errors-without-a-checkpoint)).
14. **A lost saved record refuses.** One function lists `<log>.published-*`, requires each to be a regular, readable, well-formed record that matches its name and requires its bytes as a complete line of the log. Every witnessed writer, `checkpoint_count`, all three witnessed verifiers (`AnchoredLedger::verify_witness_checkpoints`, `verify_ledger_witness_checkpoints`, `verify_audit_snapshot_with_witness`), repair and the transition call it under the ledger lock before the staged-file and log checks. Failure is `LedgerError::PublishedRecordLost`. Nothing writes a line back, moves a copy or reads a set-aside file. The same module says which records are saved: repair's, and each that is the first to cover a revocation.
15. **Names are tried before commit.** `log_files.rs` creates and removes a name as long as the longest derived one. A write that will publish does this before it anchors, repair before it changes anything where a file is staged, and the transition before its DDL where it needs a copy. A name or path that is too long is `CheckpointNameUnavailable`; nothing is committed. The names, and with them the digest check of a copy, are unchanged.
16. **New files take the log's access.** The same module creates `.pending` and `.copying` with mode 0600, then gives them the log's owner, group and mode before any byte. Where the group cannot be set, the group bits are dropped and `other` is cut to what the group had. Unless an access list on both files is ruled out, which only Linux can do, the new one is owner-only. Repair applies the rule again before it moves a staged file. Nothing widens access to get past an unreadable file.

### Planned paths

[`repos.yaml`](repos.yaml) is the exact list. The paths that the merges of main `89f3662` and HF-910 brought or changed stand at its end; two of them, `sqlite_eval.rs` and `sqlite_rows.rs`, are deleted. Every other listed path exists at the starting commit of this run, so none is proposed; the files that this story created are in the second table below. The list also holds the product and test files that the combination changed, so that a fault found in one can be repaired within the approved scope, and it gains `scripts/hf108-compat-capture.py`, six files of `specs/070-hf-108`, `docs/reference/trust-policy.md`, `docs/reference/p256-conformance.md` and `docs/research/hf-901-ssh-sk-ed25519-fixture-evidence.md`. The list includes `docs/reference/verified-evidence.md`, the eight pages that carry the upgrade warning, `docs/product-brief.md`, `specs/architecture.md`, the evidence record `docs/research/hf-110-evidence.md` and the fixture folder `crates/handfest-ledger/tests/fixtures/hf110/`, which the stopped run froze at `94a8248`.

The delivery up to `284d10f` corrected the passages in this table, named with their line numbers at `d02429f`. They are kept as the record of what must stay true.

| Passage at `d02429f` | Why it was stale |
| --- | --- |
| `ARCHITECTURE.md`, section 3, lines 155 to 159 | It names the v1 `DecisionReceipt` writer, five checkpoint fields and append without staging |
| `docs/product-brief.md` | Its statements of version 1 writers, unrecorded charges, what audit and a checkpoint cover, HF-110 as proposed and its line links into edited files ([what changes](#the-product-brief)) |
| `specs/architecture.md`, design invariant 5 and the link in invariant 6 | Invariant 5 (line 14) says every ruling produces a hash-chained `DecisionReceipt` in the ledger, which writers no longer record, and that audit only checks the structure of sum counters. Invariant 6 links `sqlite.rs` lines 223 to 490, from which the write paths move |
| `docs/reference/decision-receipts.md`, line 46 | The frozen v1 prefix is no longer read from `SqliteLedger::list_receipts` as `DecisionReceipt`s; it is `receipt().as_v1()` of a recorded decision |
| `docs/reference/decision-receipts.md`, section "Migration & Persistence Boundary" | Shipped writers no longer remain on v1 |
| `docs/reference/verified-evidence.md` | Two sentences and the match arms ([interface](contracts/README.md#exhaustive-matches)) |
| `docs/security-model.md`, lines 55, 62 and 126 | The sequence diagram and the persistence boundary describe v1 recording |
| `plugins/codex/README.md`, line 12 | It says a `DecisionReceipt` is appended |
| `docs/status.md`, lines 61, 67 and 68 | They say persisted receipts are version 1, that no shipped writer, audit or checkpoint uses version 2 and that persisted sum-charge commitments are proposed. New and transitioned ledgers have them; the amounts of carried v1 records are not reconstructed |
| `docs/reference/cli.md`, line 144 | It says `revoke --out` writes its file before it opens the ledger. An existing ledger is now opened before the signer (FR-013), so the file is written after that opening and still before the ledger records anything |
| `docs/reference/cli.md`, line 159 | `--out` also refuses the staged, retained and copying files beside the log |
| The revision named at `ARCHITECTURE.md` line 3, `docs/reference/cli.md` line 3, `docs/status.md` line 3 and `docs/security-model.md` lines 3, 103 and 120 | They name `0be4a67`, which does not hold this behavior. They move with the brief's [evidence revision](#the-product-brief) |
| The command lists in `docs/status.md` line 15, `docs/reference/cli.md` line 14, `ARCHITECTURE.md` line 56, `packaging/README.md` line 6 and `plugins/README.md` line 6 | They omit `transition-ledger`, which T047 adds, and `repair-checkpoint`, which T059 adds once it exists |
| `docs/reference/cli.md`, line 5 | It names three commands whose runtime errors are structured JSON and lists the commands that print JSON on stdout. `transition-ledger`, which T047 adds to both, and `repair-checkpoint`, which T059 adds to both, do the same |
| `docs/reference/decision-receipts.md`, lines 7 and 13 | They call the v2 evaluators opt-in and list them without `authorize_v2_with_reason`. The shipped SQLite writers record v2 through it |

| Path created by this delivery | Responsibility |
| --- | --- |
| `crates/handfest-ledger/src/write.rs` | The three decision write paths and the one v2 append helper, moved out of `sqlite.rs`. |
| `crates/handfest-ledger/src/history.rs` | Ordered v1 and v2 reading, boundary and entry hashing, `RecordedDecision`. |
| `crates/handfest-ledger/src/reconcile.rs` | Expected totals, exact comparison and coverage reports, moved out of `audit.rs`. |
| `crates/handfest-ledger/src/transition.rs` | The transition and its refusals. |
| `crates/handfest-ledger/src/witness_audit.rs` | Offline checkpoint verification, the tail rule and coverage, moved out of `anchored.rs`. |
| `crates/handfest-ledger/src/staged.rs` | Staged paths, exclusive staging, the mark, publication, setting aside and the unpublished report. |
| `crates/handfest-ledger/src/log_files.rs` | The name check and the creation of a file beside the log with the log's access, with its in-crate tests. |
| `crates/handfest-ledger/tests/log_file_tests.rs` | The name boundary on both sides, the documented rename and the access cases. |
| `crates/handfest-ledger/src/repair.rs`, `repair_tests.rs` | The repair, and its in-crate kill cases under `repair::tests::`. |
| `crates/handfest-ledger/src/retained.rs` | Retained names, the rule for which records are saved, the atomic copy the transition makes, the copy check, its fault types and the one caller-facing function. |
| `crates/handfest-ledger/tests/lost_checkpoint_tests.rs` | The named lost-revocation test and the other loss, damage, order and way-out cases. |
| `crates/handfest-cli/src/check.rs` | `handfest check`, its arguments and its existing-ledger errors, moved out of `main.rs`. |
| `crates/handfest-cli/src/repair_tests.rs` | Renderings of each unpublished, commit-error and lost-record line, mounted by the CLI `repair.rs`. |
| `crates/handfest-cli/tests/revocation_pair_cli_tests.rs` | The authenticated same-ID pairs. |
| `crates/handfest-ledger/tests/checkpoint_repair_tests.rs` | Refusal until repair, restored ledgers and batched witnessing. |
| `crates/handfest-cli/src/repair.rs`, `crates/handfest-cli/tests/repair_cli_tests.rs` | `handfest repair-checkpoint`, its refusal line and audit's report. |
| `crates/handfest-ledger/src/write_tests.rs`, `transition_tests.rs` | In-crate failure injection and process termination at each step. `write.rs` and `transition.rs` mount them as `mod tests`, like `sqlite_tests.rs`, so the test names begin `write::tests::` and `transition::tests::`. |
| `crates/handfest-ledger/tests/common/mod.rs` | Fixture copying, digests, chains and requests shared by the new suites. |
| `crates/handfest-ledger/tests/reconciliation_tests.rs` | US1 scenario, mixed fixture, races and tampering. |
| `crates/handfest-ledger/tests/transition_boundary_tests.rs` | v1 transition, boundary, pre-revocation refusal and writer races. |
| `crates/handfest-ledger/tests/revocation_evidence_tests.rs` | Same-ID revocation pairs against the independent oracle. |
| `crates/handfest-ledger/tests/coverage_witness_tests.rs` | Checkpoint coverage and alteration with a mock witness. |
| `crates/handfest-cli/src/transition.rs` | `handfest transition-ledger`. |
| `crates/handfest-mcp/tests/support/in_memory_ledger.rs` | The `InMemoryLedger` test double, moved out of `mcp_tests.rs` so that file does not grow. |
| `transition_cli_tests.rs` in the CLI crate and `transition_required_tests.rs` in the exec, HTTP and MCP crates | Entry-point refusals, unchanged bytes and the printed command. |
| `scripts/check-hf110-prior-program.py` | Builds `a5c4eb9`, `77b81c18d` and `04f08b8` and drives them against upgraded ledgers. |

The two existing evidence paths hold these. `docs/research/hf-110-evidence.md` records the evidence, the two-parent review and the unverified items. The fixture folder holds the frozen pre-revocation and v1 ledgers, one of them taken before `v1_sum`'s revocation, two checkpoint logs, digests and the generator source.

### The product brief

`docs/product-brief.md` is in this delivery's paths. HF-101 published it with limits that delivery makes false, and its [integration rechecks](../063-hf-101/spec.md#integration-rechecks) ask that the statements be rechecked and the evidence revision moved ([alternatives](research.md#the-product-brief)). The delivery up to `284d10f` wrote edition 2 at the evidence revision `e71ccd8`, which holds neither HF-108 nor HF-106.

- **Evidence revision.** The brief and the pages that name a revision name the last commit of this delivery that changes `crates/`, `Cargo.toml`, `Cargo.lock` or `scripts/`. A commit cannot name itself, so the documentation follows in a later commit. A code repair after that moves the revision again, and the claims are reread. The edition stays 2: main holds edition 1, and edition 2 has not reached it.
- **HF-108.** The open limit on required evidence, the walkthrough's decision command, the trust boundaries, the `handfest-pep` capability row, the HF-108 row and the sentences that wait for HF-108 state what a trust policy does and what running unpinned does not establish.
- **HF-106.** Its row, the `handfest-anchors` capability row and the decision table state the recorded owner decision to keep the current verifier for v0.1, and that the independent review and the library evaluation are open. Nothing calls the verifier independently reviewed.
- **Release rehearsal.** HF-106 and HF-108 are delivered; HF-103 is not.
- **Links.** Every line-anchored link is read against the evidence revision; in the starting tree 28 of the 53 cite lines whose text differs from `e71ccd8`.
- **Observed results are observed again.** The six helper cases are kept only after a [named pass](quickstart.md#published-pages-and-the-product-brief) of each at the new evidence revision. A case that does not pass is recorded with its output and owner and named as unverified, without a retry or any change to the test.
- **Open limits it keeps.** Amounts before a transition are not reconstructed; a v1 ledger takes no write until it is transitioned; an interrupted witnessed write stops witnessed writes until repair; a log that lacks a saved record refuses until investigated; the retained copies protect only while they and the directory are kept; and every HF-907 and HF-911 note, with no further word on either defect.
- **Proof.** HF-101's [document and section checks](quickstart.md#published-pages-and-the-product-brief) on disposable copies, and a reading of each line-anchored link.

The revision in `docs/status.md`, `docs/security-model.md`, `docs/reference/cli.md` and `ARCHITECTURE.md` moves with the brief's, and the phrases that say HF-108 was added since an older revision go. HF-108's commit `96308e4`, already in the base, repointed the links of both records. The P-256 record needs no further move and the HF-901 record needs one: `crates/handfest-cli/src/main.rs#L85` on its line 116 becomes `#L89`, where `ssh_key: Option<PathBuf>` now stands. Every line link of both records is read again at the evidence revision. Both records describe runs at dated revisions and keep every cited number and result; each gains one sentence that its links open the tree at this delivery's evidence revision.

### Requirement coverage

| ID | How the design meets it | Proof |
| --- | --- | --- |
| FR-001 | Every write path appends a v2 frame inside the transaction that reads revocations and usage and changes counters. | SC-001, SC-003 |
| FR-002 | Counter updates are a function of the frame's charge groups, including zero amounts. Denial frames have none. | SC-001 |
| FR-003 | The shared evaluator gives the same verdict and reason. Error variants and messages are kept, including the invalid-timestamp pre-gate error through one core helper. The new refusals and commit outcomes are the only additions. | SC-005 |
| FR-004 | Cursor, ledger chain, boundary, exact two-way counter comparison folded from the carried amounts, and a reason exactly on denials. | SC-004 |
| FR-005 | The cursor and the boundary count refuse v1 after v2. The frame decoder refuses other versions and charged denials. One read transaction, no writes. | SC-004 |
| FR-006 | Track records use verdict, actor, leaf mandate and time, which both versions expose. | SC-004 |
| FR-007 | Exclusive transaction with audit, signature, saved-record, staged-file and witness checks, the last three on the log the caller names, before any DDL, using the tail rule of the caller's policy (SyncStrict for the command). Copies for the log's first-covering records are made before the commit and removed if the run refuses. A write-ahead-log v1 source has its mode restored first. A second run is refused. | SC-006, SC-007, SC-022 |
| FR-008 | Rows are copied column for column with their sequence numbers. No frame is produced for old rows. | SC-006 |
| FR-009 | Boundary and carried rows, their hash and the carried-plus-committed comparison. | SC-006, SC-012 |
| FR-010 | `LedgerCoverage` in every audit snapshot and CLI audit result, with a committed amount marked not representable where no decimal holds it. | SC-006 |
| FR-011 | Exclusive lock orders writers. The layout check, renamed tables and tombstone views refuse every earlier revision ([by path](research.md#earlier-programs)). `04f08b8` changes no receipt, revocation, counter value, row or schema object. In the file it rewrites database-header fields only: the journal versions (bytes 18 and 19), the change counter (24 to 27), the version-valid-for number (92 to 95) and, its SQLite being another version, the writer version (96 to 99). A later rollback-journal refusal restores bytes 18 and 19 only, which FR-011 allows. Current writers restore the mode and carry on. | SC-007, SC-009 |
| FR-012 | The exact pre-revocation layout maps to `LedgerError::PreRevocation`, decided before any write. Its text warns about usage restarting at zero. | SC-008 |
| FR-013 | New files start in the new layout. Writable paths refuse v1 with the command and write nothing. `revoke` refuses before it loads a signer or writes `--out`. The command can still refuse, and names the library transition where only the strict rule rejects a log. One sentence warns before the first build or install step of eight pages. Read-only audit accepts v1. | SC-007, SC-014 |
| FR-014 | `detail` holds the reason from the same evaluation and is covered by the ledger chain. Frame bytes are unchanged. | SC-004, SC-012 |
| FR-015 | Core selection and the persisted-then-supplied merge order are unchanged. An early denial has no evidence digest under HF-109; its stored reason names the revocation. | SC-010 |
| FR-016 | The stored frame is the evaluator's own result. | SC-010, SC-011 |
| FR-017 | v1 rows stay v1 and report evidence and charges as unavailable. | SC-006, SC-011 |
| FR-018 | `ledger_tip_hash` commits to the boundary even before the first v2 record, and every record that a current writer stages for a v2 ledger sets it. | SC-012 |
| FR-019 | Old checkpoint encoding and digest are unchanged. Publication and repair only append, and `revoke --out` refuses the log, the staged files and the retained files. A record without the new field is accepted up to the boundary, including position 0. | SC-006, SC-012 |
| FR-020 | Witnessed audit reports the covered positions and whether a verified checkpoint carries the ledger tip, on success and on the refusals that the one coverage rule names. Nothing beyond the last verified record is claimed. | SC-013 |
| FR-021 | A pre-check in every witnessed write refuses while anything is at a staged path of its log. No other write, opening or audit changes it. The command-line refusal is one line. | SC-015 |
| FR-022 | The ordered checks and the action table of repair, with typed results. A record leaves its staged path as published only after this run has synced the log and its directory, and is retained under a name the loss check reads. Repair unlinks no record; a writer removes only its own record that covers no new revocation, after its own successful sync, or a record whose write it knows did not persist. | SC-015, SC-017, SC-019 |
| FR-023 | The mark and any partial append prove a commit and have no override. A partly staged record is set aside unasked. A complete unmarked record needs the option where the ledger lacks only its own write's entry and has no override where it lacks more. Set-aside records are retained. No unmarked result says that no new revoke is needed, and an anchoring revocation write is plainly successful only when marked or retained. | SC-016, SC-017 |
| FR-024 | Each run holds one exclusive ledger transaction, and each step leaves a state the table resolves to the same end. | SC-017 |
| FR-025 | `audit_snapshot_with_checkpoint_path` reports the staged kind and whether the ledger holds the write. Witnessed verifiers and the transition refuse; a verifier reports a lost copy ahead of every log failure and the unpublished record only where nothing else fails. | SC-016, SC-020 |
| FR-026 | The failed-commit rule reads the ledger on a new connection and returns a typed state. Where T002 finds that other writes can persist a failed commit, they return `CommitUnconfirmed`, which names no checkpoint or repair, and every host reports it. | SC-018 |
| FR-027 | Writers retain the staged file of a record that first covers a revocation, repair every record it publishes or finds, and the transition copies the log's first-covering lines. One check, called by every witnessed operation, repair and the transition, compares each copy with the log. Audit lists failures. | SC-021, SC-022 |
| FR-028 | The documented way out, move-aside step and step for an unreadable unpublished file, each correcting permissions first and the way out naming the transition of a v1 ledger, the statement of what stays unprotected and tests that perform each on disposable files. | SC-023 |
| FR-029 | A probe of the longest derived name before a publishing write anchors, before repair changes a staged state and before the transition's DDL where it needs a copy. Typed error, documented limits and rename. | SC-024 |
| FR-030 | Files beside the log are created with the log's mode, owner and group, narrowed where the group cannot be set and owner-only where an access list is not ruled out; repair reapplies the rule; refusals never widen. Compatibility states the account requirement, where files are owner-only, the one exception for lists apart from mode bits and what was not exercised. | SC-025 |
| FR-031 | One `evaluate_in_transaction` takes an optional binding. The gate rules once, the policy rules on a permit only, and the witnessed policy path passes the same three anchoring hooks. | SC-026 |
| FR-032 | `authorize_v2_admitting` seals code 29 with no charge and the gate's evidence; the denial text is the stored reason. `decision-receipts.md` and `trust-policy.md` state what the receipt alone shows and its limits. | SC-026 and a reading of the two pages |
| FR-033 | `resolve_trust_mode` runs before any ledger is opened in `check` and the three proxies; the hook refuses before it runs `handfest`. Transition, repair, revocation recording and audit take no flag. | SC-028 |
| FR-034 | The capture stays in `trust_compat_tests.rs`, compared through rebuilt v1 receipts, and the script refuses a program that records v2. | SC-027 |
| FR-035 | A layout refusal raised at opening reaches `check`, `revoke`, `init` and the three proxies through `LedgerError::open_message`, which gives the library message alone; `transition-ledger` and `repair-checkpoint` print the library message. `audit` and `verify` meet the refusal when they read and already report it on one line, after words that name no path. The command reference and the security model record the two limitations. | SC-028 |
| FR-036 | The listed HF-108 statements are corrected, and each edited or revision-naming page is read against the delivered tree. | SC-027 |

| ID | Measurable check |
| --- | --- |
| SC-001 | `reconciliation_tests` runs the US1 amounts and the mixed fixture, then re-reads them in a child process. Each denial adds one record and no counter change. |
| SC-002 | 48 four-writer races with `TMPDIR` on disk and again on tmpfs, with every storage error printed and counted. |
| SC-003 | A named hook after each step fails or aborts, including after the staged record is synced and before `COMMIT`. Record count, tip, counters and log bytes equal their prior values. A kill that leaves a staged file needs repair with the explicit option before the next decision links to the prior tip. `revoke --out` aimed at a staged or set-aside file or an alias of it leaves its bytes unchanged. |
| SC-004 | One mutation per FR-004 and FR-005 class. Exact `Integrity` variant, unchanged file digest and an unaltered control. A reason added to a permit and one removed from a denial, with every later hash recomputed. |
| SC-005 | Locked format, lint and test gates for default and all features, core alone and the bare-metal check, plus LLVM line and branch reports. No existing test, assertion or timeout is weakened; each restated expectation, the HF-108 comparison among them, is listed with its reason, and a failure outside the story with its owner. |
| SC-006 | No-permit, call-only, sum and revocation-only v1 fixtures, and the sum fixture switched to write-ahead-log mode. Compare every old cell before and after, verify the old checkpoints, then permit and deny. A new ledger reports complete history. Assert the report at boundary position 0, unavailable evidence and charges on each v1 record and a committed sum that no decimal holds. |
| SC-007 | Fail and abort at each transition step, the making of each copy included, run twice, use failing sources, including each tail case, and race writers. Transition a batched ledger under its policy, and refuse one beyond it and one with a staged file. A refused run leaves no copy. |
| SC-008 | The three published digests match after each refused write, audit and transition. |
| SC-009 | Programs built from `6264fec`, `a5c4eb9` and `77b81c18d`, newly started and already running, leave transitioned and new ledgers byte-identical. The `04f08b8` program is refused on both with every row and schema object unchanged. Each rollback-journal program is then refused on each with rows and schema objects still unchanged. A current writer records the next decision and audit reports the earlier totals. |
| SC-010 | Both insertion orders and storage assignments, both proof shapes and both target kinds, against `receipt_v2_oracle.rs`. |
| SC-011 | A disposable source mutation removes one observation and the digest assertion fails. The evidence document records the review of `238033ed6`. |
| SC-012 | Recompute local hashes after altering a carried amount, the boundary or a charge, or remove covered records. A retained post-transition checkpoint refuses each. `every_staged_record_carries_the_ledger_tip` covers a permit, a revocation alone and repair. |
| SC-013 | Unwitnessed, partly witnessed and fully witnessed ledgers report exact positions. Partly witnessed means trailing denials, which pass, or a later permit or revocation, which fails and still reports the position. |
| SC-014 | Each entry point refuses with unchanged bytes. `revoke` with a signer that cannot load still reports the ledger refusal and writes no `--out` file. The whole refusal is one line and its printed command runs under `sh`, including for a path ending in a newline, and the same request and revocation then record. `upgrade_warning_precedes_install_step` finds the warning above the first build or install instruction of each of the eight pages. |
| SC-015 | Fault and kill at each point after staging, for a permit and a revocation, a new and an existing log, SyncStrict and `BatchEvery`. Then the refusal line, one repair and the next write. |
| SC-016 | Copy the ledger, fail the append of a revocation, restore the copy. Writes, witnessed audit and repair with and without the option refuse, and both files keep their bytes. The same for an unmarked record that first covers a batched revocation restored away, and for one staged on v2 beside the v1 copy, both `ledger_restored_or_altered`; a control that offers the choice for every unmarked record fails. Every `UnpublishedState` line is checked: only `Committed` says no new revoke is needed. A revocation whose mark and retention both fail returns `CommittedUnmarked`. Controls that drop what the ledger lacks, recover on the next write or report that case as success fail. |
| SC-017 | Kill before commit, then repair without and with the option, also where the record first covers an earlier revocation the ledger holds. A partly staged record needs no option and is kept. Kill repair at each of its steps and rerun. Run two repairs at once, then a third. Each refusal code leaves all files unchanged. Failing the log sync and the directory sync, after an append and on an already published record, gives `storage_error` with the staged file in place. A control that moves it without the sync fails. Every record published or found published leaves an unchanged retained copy. |
| SC-018 | Commit then report an error, report an error without committing, and make the reading fail. The control that removes the staged file on any commit error fails. Where T002 requires it, the same persisted case on a denial, a below-threshold permit, unwitnessed writes and the transition, reported by each host with no checkpoint or repair text. |
| SC-019 | One command run for each success status and each refusal code, and a usage error, asserting exit 0, 1 and 2, the typed JSON and, on refusal, unchanged digests. `repair_cli_tests` runs once without features and once with `witness-ots`. |
| SC-020 | `audit_reports_every_unpublished_state` crosses each staged kind with a ledger that holds and one that lacks the write, compares the report, requires unchanged digests and a failing result from each of the three witnessed verifiers, with the coverage that the one rule gives for an unpublished record alone, beside a partial log line and beside an uncovered permit. A control in which audit publishes, marks, moves or removes the record fails. |
| SC-021 | `lost_published_revocation_refuses_writes_and_witnessed_audit`: witnessed permit and first revocation, copy the ledger, leave a second revocation unpublished, repair, remove its line, restore the copy, then require the typed refusal from every write kind, a repeat of the first revocation included, from `checkpoint_count` and from each of the three witnessed verifiers, with unchanged files. Removing the check from any one of them must fail it. |
| SC-022 | `lost_checkpoint_tests` covers the current ledger under `SyncStrict` and `BatchEvery`, an older log with an older ledger for a repaired and a writer-published revocation, one first covered by a batched permit and one published before the transition, at the canonical path and at a host's own path, missing and empty logs, a v1 copy, every fault, set-aside records, repair, plain audit and an unwitnessed write, with the six controls of SC-022. |
| SC-023 | The way-out and move-aside cases on disposable files, the v1 way out with its transition, 64 copies with one line removed, the unreadable-file case and `documentation_describes_lost_checkpoint`. |
| SC-024 | `log_file_tests`: a ledger name of 162 bytes completes every witnessed step and a host's log name of 180 a witnessed write; 163 and 181 refuse before commit with rows, log and directory listing unchanged, while writes without a witness work. The documented rename moves every file. Controls that find the name after the commit or check only the earlier names fail. |
| SC-025 | `log_file_tests`: modes at 0600 and 0644 after write, repair and transition; a list on the log and one from a directory's default list; a first revocation with no log; unreadable files refusing until the mode is restored. The group that cannot be set and the answers that do not rule a list out are tested as rules in `log_files::tests::`. The documentation check finds the permission step before the move step, the account requirement and the access-list exception. A change of owner between accounts, macOS and NFSv4 are reported as not exercised. |
| SC-026 | The committed `trust_ledger_tests`, `trust_engine_tests` and the trust suites of the command and the three proxies give the record, code, charge, counters, reason, audit and checkpoint results. Three new ledger cases give the shared receipt of two policies and two tenants, the changed reason before and after rehashing, and the unpinned refusal for each layout, unpublished-record and lost-record state ([cases](quickstart.md#policy-refusal-and-open-limit-cases)). |
| SC-027 | `trust_compat_tests` passes with the capture byte-unchanged; a changed captured hash and a changed recorded reason each fail it. The script refuses this tree's program and matches the capture with the `6264fec` program. `git diff` of `specs/070-hf-108` shows only the listed statements, and each revision-naming page is read. |
| SC-028 | On untransitioned and pre-revocation copies at a path with a line break, each command and proxy gives a one-line refusal with files unchanged, `transition-ledger` and `repair-checkpoint` on the pre-revocation copy included, and the choice refusal with neither or both. A raw path put ahead where plain `audit`, witnessed `audit` or `verify` reports the refusal fails in each of the three. A documentation test finds the descriptor limit, its error and the path statement. |

### Dependencies on this revision

| Assumption | Recheck if HF-910 merges first |
| --- | --- |
| `evaluate_in_transaction` is the one decision transaction, and `evaluate_and_record_with_trust` the one policy entry point of a ledger. | FR-031, the three new ledger cases and HF-108's forwarding controls. |
| The policy sees only the gate's permit and adds no consulted evidence; refusal code 29 is the last of a closed table. | SC-010, SC-026, the frozen vectors and the statement of what the receipt shows. |
| Every surface resolves the trust choice before it opens a ledger. | FR-033, SC-028 and any new surface. |
| The source layout is the current four tables, one index and `sqlite_sequence`. | The classifier, copy statements, tombstones, v1 fixtures, SC-009 bases and published digests. New stored proof fields would change `revocation_log`, the v1 source and the entry hashes. |
| `VerifiedAnchorProof`, `VerifiedRevocation` and its HF-107 evidence attachment are as at `a5c4eb9`, and no v2 receipt byte commits to the attachment. | `authorize_v2_with_reason`, stored revocation columns, frozen vectors, the oracle, SC-010 and SC-011. |
| `evaluate_decision` and its two sinks are the only evaluator. | The single-evaluation claim and verdict and reason equality. |
| At the start of this run no production file exceeds 800 lines and no test file 2,000. The closest are `cnl.rs` (794), `policy.rs` (787), `schema.rs` (783), `receipt_v2_gate_tests.rs` (1,999), `witness_tests.rs` (1,984) and `main_tests.rs` (1,974). The files that gain code or tests here have room, `trust_ledger_tests.rs` at 719 and CLI `main.rs` at 548 among them. | Count again before adding, and add no case to a file within 30 lines of its ceiling. |
| Checkpoint fields and digest are as now. | The new field, both domain prefixes and monotonicity rules. |
| A permit adds exactly one receipt and no revocation, a revocation write adds at most one revocation and no receipt, and both chains are hash-linked. | The own-entry rule of repair, the bound on what the set-aside choice can drop and SC-016 and SC-017. Any write that adds more than one entry breaks the rule. |
| A checkpoint commits to positions and tips, and a revocation entry hash depends only on its predecessor and envelope. | The match that repair makes, the lost-revocation step in the interface and SC-016. |
| The policies are `Disabled`, `SyncStrict` and `BatchEvery`, with the present tail arms. | The transition's argument, the SyncStrict limits in the documents, SC-007 and SC-015. |
| Only the `handfest` command witnesses, at the canonical log path. A library host names its own path to the transition, repair and audit. | The refusal line, the hosts that refuse, the log paths of the repair and transition commands and any second log of one ledger. |
| SQLite can report a commit error for a persisted row only in the exclusive locking mode. Observed on the bundled 3.54.1: in the exclusive mode a failed journal sync leaves a persisted row, and in the normal mode no failed commit persisted (rows S3 and S4). | The failed-commit rule, SC-018 and whether `CommitUnconfirmed` is built, if the SQLite version moves. |
| The command-line and MCP prefixes are the only host wording that would claim a persisted write was lost, and every host takes ledger errors from the ledger's typed variants. | The host table, any new host or write path and each error match. |
| A successful sync proves durability except after a failed one. The Linux behavior after a failed sync is recalled, not looked up or reproduced. | The durability order, the retained copy, R16 and any new publication path or reader of the log. |
| A rename is atomic and the directory sync makes it durable, so a writer's saved record is always at its staged or its retained name and a transition's copy is never partly written under a retained name. | The retention step, R16 and R17. |
| Only writers, repair and the transition create retained copies, and nothing else writes a name that starts with `<log>.published-`. | New files beside the log, new publication paths and backup tools. |
| A record first covers a revocation exactly when its `revocation_seq` exceeds that of the record before it, and positions never fall along a log. | Checkpoint fields, monotonicity rules and any second log. |
| Only the two anchored write methods publish records, and `verified-evidence.md` holds the one compiled exhaustive match on `LedgerError`. | New anchored methods, new compiled examples or source-scanning tests. |
| `Decimal::checked_add` is exact with 28 places and a 128-bit coefficient. Core has no subtraction, so the committed difference is `checked_add` of the negated carried amount. | The audit fold, the committed difference and its not-representable case. |
| Seven Markdown pages and the package site index give the build and install steps, at the lines listed in the interface, and the folder walkthrough shows captured `handfest audit` output. HF-101 changed `README.md`, `docs/guides/quickstart.md`, `docs/guides/folder.md` and `packaging/README.md` among them. The first step of `README.md` moved from line 43 to 45; the other seven lines hold. | New steps or pages, the anchor rule, the captured output and `scripts/test-packaging.sh`. |
| The command, HTTP and MCP proxies open the ledger while they are built, before any tool, listener, upstream or credential. `cargo clippy --all-targets` also compiles `crates/handfest-cli/examples/paper2_bench.rs`, which should build unchanged because it names no receipt type and builds no checkpoint literal. | The startup order behind SC-014, and the manifest if either stops holding. |
| The log is written only by `AnchoredLedger` through `TransactionalLedger`'s atomic methods, with the present tail policy. | The publication order, the added hook, every implementer of the trait and the coverage rules. |
| `PRAGMA locking_mode = EXCLUSIVE`, set inside the transaction, keeps the write lock past `COMMIT` until `NORMAL` and one read. Observed on the bundled 3.54.1 (row S1). | The observation again if the SQLite version moves, and the reader test. |
| On a rollback-journal file, DDL and the copied rows are one transaction and `sqlite_sequence` follows as row S9 states; with checkpoint-on-close disabled, a write-ahead-log file keeps its bytes through an exclusive rollback and its rows through the mode change. Observed on the bundled 3.54.1 (rows S9 to S11). | The observations again if the SQLite version moves. A failure returns to design. |
| `LedgerError` variants and the `ReceiptLedger` signatures are as now. | Every match site, test double and enforcement point. |
| `cmd_revoke` keeps its present order and `--out` rules, and no other command takes both `--ledger` and an output path. | The early open, the forbidden paths, any new sidecar of the ledger or log and any new signing path. |
| `rusqlite` 0.41.1 exposes `SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`. Observed (row S5). | The observation again if `rusqlite` moves. |
| A name or path that is too long is reported as `io::ErrorKind::InvalidFilename` on Rust 1.89, and a file name has at most 255 bytes on the filesystems used. Both observed, the first on Rust 1.89. | The one function in `log_files.rs`, the documented limits and SC-024 on the target filesystem. |
| `rustix` 1.1.6, already in `Cargo.lock`, reads an extended attribute and tells `ENODATA` from `ENOTSUP`. T002 compiled the call and observed the answers. | The access rule, `Cargo.toml` and `deny.toml` if `rustix` moves. |
| On Linux, a filesystem that answers as the [rule](data-model.md#ruling-out-an-access-list) requires enforces no list apart from the mode bits. Observed here on ext4 only; NFSv4 behavior is recalled, not run. | The rule in `log_files.rs`, the documented limit and each new supported filesystem (R18). |
| HF-910 is merged here at `704a2f0` and [rechecked](#recheck-of-hf-910). | Recheck again if it changes `crates/handfest-ledger` once more. |
| `repos.yaml` names base `main`, as the manifest format requires. The local `main` ref in this checkout is `f49a673` and lacks the prerequisites. | This run commits on `planning/072-hf-110`; pushing and merging stay with the operator. A merge that rewrites commits moves the brief's evidence revision, and HF-108 reaches main with this delivery. |
| `238033ed6` is the integration boundary. | Review later changes to the revocation evaluator and rerun SC-010 on the new base. |

Delivery also needs the ignored C5 folder and builds of `6264fec`, `a5c4eb9`, `77b81c18d` and `04f08b8` with their own lock files, the last two with the crate sources of `libsqlite3-sys` 0.30.1. The observations the table cites are those [recorded](../../docs/research/hf-110-evidence.md) by the earlier runs; no row changes, so no new SQLite measurement is needed while the bundled version stays 3.54.1.

### Other unmerged stories

HF-904, HF-907 and HF-911 are not merged. HF-201 is, and its combination is [recorded](../../docs/research/hf-110-evidence.md#combination-with-hf-201-and-landing-review). HF-902 and HF-903 are, and are [rechecked above](#recheck-of-hf-902-and-hf-903). HF-910 is merged into this branch and [rechecked above](#recheck-of-hf-910). HF-106 and HF-108 are now in the planning revision and are [rechecked above](#recheck-of-the-merged-stories). The specification's [recheck list](spec.md#recheck-if-another-unmerged-story-merges-first) stays in force; these are the design points to recheck.

| Story | Design points |
| --- | --- |
| HF-201 | Grant bytes and units behind the carried and committed sum keys, the shared receipt modules, the patterns of a trust policy |
| HF-902, and HF-903 which requires it | Applied. Revocation columns and entry hashes that the transition copies, the v1 fixtures and the HF-107 guard aimed at `revocation_log` |
| HF-904 | The warning pages, the hook's trust settings and quoting of printed paths |
| HF-907 and HF-911 | Proxy test doubles, the baseline test inventory and the prompt notes on the edited pages |
| HF-910 | Applied at `704a2f0`. [Recheck](#recheck-of-hf-910) |

#### The stopped delivery run and the merge of `d02429f`

The planning set approved at `bb710c2` went to implementation. T001 and T002 ran, and the run stopped before any product edit because row S7 was worded too narrowly. The operator accepted the corrected wording. No requirement, mechanism, ruling or finding above changes.

| Change | Design |
| --- | --- |
| S7: the statements of `04f08b8` move header fields besides the journal versions, and only those versions are restored | The FR-011 row, the [compatibility table](contracts/README.md#compatibility) and the [mode sequence](research.md#the-fr-011-mode-sequence) say so. SC-009 compares rows and schema objects for every case with that build and whole files only for the rollback-journal programs before it, so it stands. The data model claims unchanged bytes only for refusals by current programs |
| Every other row and both calls outside SQLite held or were observed | [Recorded](research.md#observed-on-sqlite-3541). No new measurement is needed while no row changes. S4 found no persisted failed commit in the normal mode, so design item 13 adds nothing |
| Base `d02429f`: HF-101 and HF-909 | Source unchanged apart from the HF-909 test file. `docs/product-brief.md` and `specs/architecture.md` join the [paths](#planned-paths). Line links, first install lines and stale passages are rechecked |
| Base results of that run | With temporary files in memory every test passed. On disk three failed once and passed in three later runs alone: one ledger test of the slow-disk class, which HF-910 owns, and `tmux_internal_popup_binary_rejects_nul_and_missing_display` and `tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup` in the approver, which HF-103 owns. The evidence record names no story for the last two; T001 records that owner |

The task list must take up the following.

| Task | Change |
| --- | --- |
| T001 | Open again. Confirm `d02429f`, merged at `4c2d22e`, and `238033ed6`; HF-101 and HF-909 leave the stop list. Check the frozen fixtures and the C5 files by their digests without writing them again. Record the test names and results of this base and the owners of the three failures |
| T002 | Record its result against the corrected S7 row, from the recorded observations |
| T062 to T064 | Recorded as selected out by row S4 |
| Documentation tasks | `docs/product-brief.md`, `specs/architecture.md`, the revision headers, the `revoke --out` sentences and the three status rows, with every HF-907 and HF-911 note kept and HF-101's checks as their proof |
| Recheck tables | Drop HF-101 and HF-909; keep HF-106, HF-108, HF-201, HF-902 with HF-903, HF-904, HF-907 with HF-911, and HF-910 |

#### The analysis of `8483d3b`

The analysis returned one low and two informational findings, none a security gap. None is waived. No requirement, mechanism, ruling or listed path changes.

| Finding | Design | For the task list |
| --- | --- | --- |
| Low: edition 2 of the brief would keep the statement that six helper cases ran and passed for that edition, with no run required | The sentence and the acceptance row join the [brief's passages](#the-product-brief), and the [quickstart](quickstart.md#published-pages-and-the-product-brief) requires a named pass of each case at the new evidence revision | T082 keeps the sentence only on those passes and corrects the acceptance row. T083 runs the named-pass block and records each result |
| Info: three sentences still said that SQLite behavior, the earlier programs or the `rustix` call had not been observed | Each now says when that was true and links the [recorded observations](research.md#observed-on-sqlite-3541). T002 records its result and measures again only what changed | None beyond T002 |
| Info: the plan did not name the receipt type in design invariant 5 | Named in the [passage list](#planned-paths) | T082 corrects the receipt type with the sum-counter statement |

## House rules

- **Seams.** Verification of revocation signatures and witnesses is supplied by the host, so the ledger gains no dependency on anchors. Enforcement points keep using `ReceiptLedger`.
- **One home.** Receipt encoding and chain linking stay in core. The timestamp refusal, the boundary hash, the entry hash and the command quoting each have one function.
- **Exception.** The ledger's refusal text names the `handfest` command so that four hosts do not each format it. This is deliberate and limited to that message.
- **Typed, closed sets.** Layout, transition refusal and coverage state are exhaustive enums. No untyped JSON value enters storage. An unpublished checkpoint and a repair refusal have their own error variants and exhaustive states.
- **Fail closed.** The tail refusal is not relaxed. These costs follow. A partly and strictly witnessed v1 ledger is refused by the transition until the operator moves its log aside. A failed or killed witnessed write after commit leaves a charge for an action that never runs, and it stops witnessed writes until repair. A busy or unreadable existing ledger now stops `revoke --ledger` before it writes `--out`; running it without `--ledger` still produces the signed file. A record marked after a commit error whose write is later lost to power failure has no override, so for a permit witnessed writes stay refused until a ledger copy holds it. An operator who restores an older ledger or log on purpose is now refused while a saved record is missing from the log, until the documented procedure is followed. A ledger that lacks more than an unmarked write's own entry, a pre-transition copy beside a record staged on v2 included, has no override. A ledger named with 163 to 237 bytes, or a host's own log named with 181 to 255, which witnesses today, is refused until renamed. A log shared by accounts that cannot give files its owner or group, through an access list, or on macOS or a filesystem that cannot rule a list out, needs the access of new files granted by hand. There a list that applies apart from the mode bits can also give a new file access that the log does not give, the one exception of FR-030. Each witnessed operation also lists the log's directory and reads every retained copy. Existing witness tests that remove or truncate a record that first covered a revocation now meet the lost-record refusal first ([expectations](quickstart.md#changed-expectations-in-existing-suites)).
- **Ceilings.** `main.rs` in the CLI gives up `check` to `check.rs` and takes only the two new subcommand arms, whose arguments live in their own modules. The new modules keep production files under 800 lines, functions under 100 lines and parameters at seven or fewer. `mcp_tests.rs` already exceeds the test ceiling; moving its test double out brings it under.
- **The combination.** The policy rule stays in core and the choice in `handfest-pep`; the ledger takes a `TrustBinding` and holds no policy logic. The reason text of a refusal has one source, and no new dependency enters.
- **Recorded limitations.** A stored reason is protected by local hashes and later checkpoints only; a failure to open a ledger other than a layout refusal may print a path on two lines; a process that holds many ledgers can meet the descriptor cap.
- **Dependencies.** One development dependency, the workspace `sha2`, lets ledger tests use the existing independent oracle. One runtime edge on Linux, `rustix` from the workspace with its `fs` feature, on the storage boundary: std cannot read a file's access list without `unsafe`, and without that answer no copy could safely take the log's group or other bits ([alternatives](research.md#access-of-the-files-beside-the-log)). It carries its justification comment in `Cargo.toml`, is already in `Cargo.lock` through `tempfile` and has a licence that `deny.toml` allows.
- **Deterministic.** Nothing is estimated or inferred. Unknown history is reported as unknown.

## Verification

Before marking anything, rerun on the starting commit: confirm the base (T001), record the [T002](quickstart.md#confirm-first-t002) result against its rows from the recorded observations, then run the commands in the [quickstart](quickstart.md), with HF-101's checks for the published pages. They cover FR-001 to FR-036 and SC-001 to SC-028 as the tables above map them. A task is marked only when its proof passed in this run. Commit each finished group of tasks as it is proven, since a coding attempt ends after 7,200 seconds. Implementation may report success only with the locked format, Clippy and test gates green for default and all features, core alone and the bare-metal check, the publication abort tests, the plugin hook tests, the packaging test, the prior-program script, both storage media, coverage reports and the mutation controls. Report disk lock and hot-journal failures as observed, a failure outside the story with its owner, and MCP failures from client session shutdown timing apart from ledger outcomes. A real OpenTimestamps confirmation and behavior across power loss stay unverified; the abort tests cover process death only, and the sync-failure cases inject an error instead of losing data. The failed-commit tests inject the observed result at the commit step; only the T002 probe produces it from a real sync failure.
