# HF-110 · Reconcile SQLite quota totals from receipts and checkpoints

## Scope

An auditor can check every quota total stored in a Handfest SQLite ledger against the charges committed by its receipts, and is told which historical amounts cannot be reconstructed. [Source brief](../../.brokkr/state/tasks/handfest-roadmap/HF-110.md) · [Public story](../../backlog/stories/HF-110.md)

At the planning revision every shipped writer records unversioned (v1) receipts. A v1 permit names the charged mandates, so call totals can be reconstructed. It records no amounts, so audit can only check that each stored sum is well formed, and sum totals sit outside what a witness checkpoint commits to. HF-109 added a versioned (v2) receipt that commits exact charges but does not store it. This change covers recording those commitments with each decision, reconciling them in audit, moving existing ledgers across safely and stating what remains unverifiable. [Ledger write path](../../crates/handfest-ledger/src/sqlite.rs) · [Audit](../../crates/handfest-ledger/src/audit.rs) · [Recorded boundary](../../docs/security-model.md#L120) · [Receipt contract](../../docs/reference/decision-receipts.md)

**In scope.** Every decision path that records into the SQLite ledger (command line; command, HTTP and MCP enforcement; ordinary and early denials; with and without a witness), ledger audit and its reports, the transition of existing ledger files, checkpoint coverage, and documentation of these boundaries.

**Non-goals.** Changing authorization or charging rules, the mandate language or the v2 receipt bytes. Storing evidence or replaying decisions from it (HF-212). Fact provenance (HF-202). Enabling witnessing on enforcement points that lack it (HF-301). Counters shared across ledger files or hosts. Durable operation identity and idempotent request retry. Recovering historical amounts from current balances or from data outside the ledger. Correcting the recorded intermittent lock and journal test failures, which need their own scope.

## User scenarios

### US1 Reconcile totals against committed charges (P1)

Given a root mandate limited to 10 USD and its child limited to 5 USD and 3 EUR of fees, when the child transfers 2 USD with a 1.5 EUR fee, a transfer of 3 USD with a 1.5 EUR fee is rolled back before commit, four writers then retry it at once, and a separate process reopens the ledger and asks for 0.01 USD more with a 1.5 EUR fee, then exactly one retry is permitted and the other requests are denied without charge. Audit reconstructs 2 calls and 5 USD for the root, and separately 2 calls, 5 USD and 3 EUR for the child. The two 5 USD counters describe the same operations at two delegation levels and are never added together. [Rehearsed observations](../../.brokkr/state/tasks/handfest-roadmap/CHARGE-REHEARSAL.md)

Given that ledger, when someone changes a stored total, a counter row or a recorded charge, then audit fails with an integrity error and writes nothing.

Failure cases: a counter or decimal leaving its storable range; a storage error, refused commit, failed witness or killed process between the decision and the commit; a busy or unrecovered database. Each leaves no receipt without its charge and no charge without its receipt.

### US2 Carry an existing ledger across without inventing history (P1)

Given a ledger holding a v1 permit and a v1 denial with stored sum totals, when the operator moves it to the new format and later permits a transfer, then the old records and hashes are unchanged, the new record links to the old tip, and audit reports each sum total as a carried amount that it could not reconstruct plus the amount committed since.

Given one of the pre-revocation ledgers, when any current writer or the transition is run on it, then it is refused with the reason and the file is byte-identical afterwards. [Three prior ledgers](../../.brokkr/state/tasks/handfest-roadmap/HF-110-C5/README.md)

Failure cases: a source ledger that already fails audit or disagrees with its retained checkpoints; interruption partway; a second transition attempt; writers running during the transition; an earlier program opening the result.

### US3 Keep revocation eligibility and evidence exact in stored decisions (P1)

Given one authorized revocation effective at 10:00 and two authenticated envelopes for it whose proofs start at 10:05 and 10:15, one recorded in the ledger and one supplied with the request, when requests are decided at 10:04:59, 10:10 and 10:15, then the first is permitted and the others are denied without charge, whichever envelope is stored. Each stored denial commits to the evidence read from the envelope that won, and audit accepts the history.

Failure cases: an implementation that skips an observation or takes it from the losing envelope while the verdict stays correct; a historical receipt for which evidence would have to be assumed.

### US4 Know what a checkpoint covers (P2)

Given a ledger with a retained checkpoint taken after the transition, when someone alters a carried amount, moves the coverage boundary or rewrites a covered charge and recomputes the local hashes, then verification against that checkpoint fails.

Given a ledger with no checkpoint, or with records newer than the latest one, when audit runs, then it claims no external coverage for them.

Failure cases: only a checkpoint taken before the transition; a missing or truncated checkpoint log; a ledger restored from an older copy.

## Functional requirements

- **FR-001** (US1) Every decision recorded by a writer on a ledger in the new format must be a v2 receipt under the HF-109 contract, for permits, evaluated denials and early denials alike. The revocation check, prior-usage read, receipt and every counter change must take effect together or not at all, against one serialized ledger state.
- **FR-002** (US1) A permit must change the stored counters by exactly the charges its receipt commits: one call for each distinct mandate and the exact decimal amount for each declared sum, including a declared zero. A denial must commit an empty charge set and leave every counter and row unchanged.
- **FR-003** (US1) For the same inputs, callers must see the same verdicts, first refusal, reason text and typed ledger errors as before.
- **FR-004** (US1) Audit must verify every record under its own version's rules, the links between records, and agreement between each record and anything the ledger stores or reports about it. It must reconstruct call totals from the whole history and sum totals from the committed charges, then require exact equality with the stored counters in both directions. A missing, extra or altered row, amount, unit, field or mandate is an integrity failure. A missing row stays distinct from a stored zero.
- **FR-005** (US1) Audit must refuse a v1 record after a v2 record, an unsupported or malformed version and a denial carrying a charge. It must read one consistent snapshot and change nothing.
- **FR-006** (US1) Actor track-record counts must not depend on the receipt version of the decisions counted.
- **FR-007** (US2) There must be one defined transition for a current-format v1 ledger. Before changing anything it must require the source to pass the full current audit, the stored revocation signature checks and verification of any checkpoint log found with it. It must be atomic: an interrupted or refused transition leaves the source usable and logically unchanged. Repeating it must never establish new carried amounts.
- **FR-008** (US2) The transition must preserve every earlier receipt, hash, link, revocation entry, counter value and row presence. It must not re-encode, backfill or estimate anything.
- **FR-009** (US2) The ledger must record an explicit coverage boundary: the last v1 record and the call and sum totals held at that point. The record must be tamper-evident, and later audits must check each stored sum against carried plus committed amounts.
- **FR-010** (US2) Every audit report must state its coverage: whether the whole history is covered, or where the boundary lies and, for each mandate, unit and field, the carried, committed and stored amounts. Carried sums must be labelled as not reconstructed. Unavailable history must never be shown as zero, and a report over partial history must never claim full reconciliation. A ledger with no v1 permit reports complete sum coverage.
- **FR-011** (US2) The transition and concurrent decisions must order cleanly: a decision commits entirely before the boundary as v1 or entirely after it as v2, or is refused with nothing recorded. No charge is lost or counted twice. A program of an earlier revision, including one that already had the ledger open, must be refused on its next read or write of an upgraded ledger without modifying it.
- **FR-012** (US2) Pre-revocation ledgers must be refused by every write path and by the transition, with a typed reason and unchanged bytes. [NEEDS CLARIFICATION: see open decision 3]
- **FR-013** (US2) New ledgers must start in the new format with complete coverage. What ordinary writers do with a v1 ledger that has not been transitioned must be one documented rule, and ordinary opening must never alter an existing ledger's format. [NEEDS CLARIFICATION: see open decision 1]
- **FR-014** (US2) The refusal detail kept in stored history for new decisions must follow one documented rule, protected by the same integrity checks as the receipt. [NEEDS CLARIFICATION: see open decision 2]
- **FR-015** (US3) Stored decisions must preserve the delivered revocation rule: eligibility at `max(effective_at, proof.valid_from)`, inclusive; the first admitted envelope on equal cutoffs; continuing effect after an admitted proof ends; distinct statement IDs independent; mandate and key targets alike.
- **FR-016** (US3) A stored decision's single evidence digest must commit to what was actually consulted from the winning envelope. A reached matching target contributes its effective time, the proof start only when that check runs, and the issuer only when authority is consulted.
- **FR-017** (US3) No evidence may be assigned to a v1 receipt. A difference between expected and recorded evidence must fail and may not be waived.
- **FR-018** (US4) A checkpoint must commit, directly or through the record chain, to every charge up to its position and, when taken after a transition, to the coverage boundary and carried amounts.
- **FR-019** (US4) Checkpoints retained from before the transition must keep verifying against the preserved history. Existing checkpoint records must not be rewritten.
- **FR-020** (US4) Witnessed audit must say up to which record external coverage extends and whether it includes the coverage boundary. It must claim none for later records or unwitnessed ledgers, and must not present coverage of carried amounts as proof that they were historically correct.

## Success criteria

- **SC-001** (US1) The US1 scenario and a mixed fixture with several hops, a call-only mandate, a declared zero, a 28-place decimal, keys sharing a unit or a field and every reachable denial class reconcile with exact per-mandate totals before and after a restart in a separate process. Each denial adds one record and changes no counter.
- **SC-002** (US1) At least 48 four-writer races on each of disk-backed and memory-backed storage never admit a request past the remaining budget. Totals equal the committed charges after every trial. Every storage refusal is reported as observed and leaves no partial state; no retry hides it.
- **SC-003** (US1) Forced failure at each step between the revocation read and the commit, including counter overflow, witness failure and process termination, leaves record count, tip, counters and checkpoint log at their prior values after recovery. The next accepted decision links to the prior tip.
- **SC-004** (US1) Each alteration in FR-004 and FR-005, including a total changed by 10^-28, a removed and an added row and a changed stored detail of a record, makes audit fail with an integrity error that leaves the file unchanged. The unaltered control passes. Track-record counts for the same decisions match the v1 results.
- **SC-005** (US1) The locked format, lint and test gates pass for default and all features, with the line and branch coverage required by the [house rules](../../docs/house-rules.md). Existing expectations for verdicts and reason text at caller boundaries still hold.
- **SC-006** (US2) For v1 fixtures with no permits, call-only permits and sum permits, the transition preserves every earlier row and hash, verifies earlier checkpoints and, after further permits and denials, reports carried, committed and stored amounts as FR-010 requires. A new ledger reports complete coverage.
- **SC-007** (US2) Interrupting the transition at each step, running it twice and running it against a failing source leave the stated prior or completed state and never a partial one. Races with writers satisfy FR-011 in every trial.
- **SC-008** (US2) Disposable copies of `calls.sqlite`, `sum.sqlite` and `both.sqlite` match their published digests after every refused write, read-only audit and transition attempt.
- **SC-009** (US2) A program built from the planning revision is refused on a transitioned ledger and on a new ledger, and each file is byte-identical afterwards.
- **SC-010** (US3) Authenticated disposable same-ID pairs with differing proof starts, and with equal starts and different ends, in both insertion orders and both file and ledger assignments, for mandate and key targets, give the expected full v1 and v2 decisions before, between and at the cutoffs. An independently written oracle reproduces the single digest and the complete receipt from the winning envelope. Stored rows, zero denial charges, unchanged counters and audit acceptance are checked for each case.
- **SC-011** (US3) A disposable control that skips a consulted observation while keeping the verdict fails the digest assertion. The delivery records an independent review of the actual two-parent diff of the integration commit and reruns SC-010 on the delivered revision.
- **SC-012** (US4) Against a retained post-transition checkpoint, alteration of a carried amount, the boundary or a covered charge with all local hashes recomputed, and removal of covered records, each fail. Pre-transition checkpoints still verify.
- **SC-013** (US4) Audit of unwitnessed, partly witnessed and fully witnessed ledgers reports the exact covered position in each case and no coverage beyond it.

## Open decisions

1. **What do writers do with a v1 ledger that has not been transitioned?** [NEEDS CLARIFICATION: choose A, B or C]
   - A (proposed): an explicit operator transition; until then writers refuse and record nothing. No sum is added outside the commitments. Enforcement stops after a program upgrade until the operator acts.
   - B: an explicit transition; until then writers keep recording v1. No interruption, but unreconstructable history keeps growing without the operator noticing.
   - C: the first write transitions the ledger. No operator step, but an irreversible change happens without consent and earlier programs stop working on that file.
2. **What refusal detail does stored history keep for new decisions?** [NEEDS CLARIFICATION: choose A or B] A v2 receipt holds only a closed refusal code, which is `PreGate` for every early denial. HF-102 delivered stored early denials that identify the applicable revocation or runtime failure.
   - A (proposed): also keep the current reason text with each record, under the same tamper evidence and checkpoint coverage, outside the v2 receipt bytes. No loss of audit detail; stored disclosure stays as it is today.
   - B: keep the code only. Less is disclosed, but the revocation statement, hop and early-denial cause can no longer be read from the ledger, which withdraws an HF-102 guarantee about stored receipts.
3. **What happens to a pre-revocation ledger?** [NEEDS CLARIFICATION: choose A or B]
   - A (proposed): explicit refusal. Such a file cannot be told apart from a current one whose revocation history was removed. The operator has no in-place path, and starting a new ledger resets quota usage to zero, which the refusal and documentation must warn about.
   - B: upgrade it by adding an empty revocation history. Quota state is kept, but a stripped current ledger would be accepted and revoked authority could return.

FR-012, SC-008 and the pre-revocation example in US2 are written for 3A. A different answer to any decision changes the matching requirement: 1 changes FR-013, 2 changes FR-014 and FR-003's stored-history consequences, 3 changes FR-012 and SC-008.

## Assumptions

- **R1.** The planning revision is `873183a6e`. It contains HF-102, HF-905 and HF-109. The two-parent integration named by the brief is `238033ed6`, with parents `4e646239e` (main) and `795e2bf17` (HF-109), confirmed from Git. Its resolution in `crates/handfest-core/src/revocation.rs` keeps the observed evaluator of HF-109 with the HF-905 cutoff: the effective-time check, then the `max(effective_at, valid_from)` check.
- **R2.** HF-107 and HF-910 are not merged. Both are stated to change the ledger and core. No brief for HF-910 is readable in this checkout, so its effect is unknown.
- **R3.** Every shipped writer records v1; the v2 evaluators and reader exist only in core. Verified grant and revocation values are those of this revision.
- **R4.** The ledger format is this revision's receipt, call, sum and revocation tables, checked exactly on opening and before each write. The revocation history holds one envelope per statement ID.
- **R5.** Checkpoints commit to the receipt and revocation tips and positions. They are written only where witnessing is configured, at present by the command line.
- **R6.** Local hashes detect partial changes. Someone able to rewrite the file can recompute them; only an externally retained checkpoint detects that, and only for what it covers. Nothing can establish that carried amounts were right.
- **R7.** Restoring a copy taken before the transition or before later decisions restores spent budget. Only a later retained checkpoint reveals it. There is no downgrade.
- **R8.** All proofs use local disposable data, test grants and mock witnesses. No live signing, publication or external check is part of acceptance; a real OpenTimestamps confirmation remains unverified.
- **R9.** Recorded lock and hot-journal failures on disk storage predate this change. Results on both storage media are reported separately, including failures. [Observations](../../.brokkr/state/tasks/handfest-roadmap/LEDGER-OBSERVATIONS.md) · [Client trials](../../.brokkr/state/tasks/handfest-roadmap/CLIENT-AND-LEDGER.md)

## Recheck if HF-107 or HF-910 merges first

| Depends on | Recheck |
| --- | --- |
| R1 | The new base contains `238033ed6`; review later changes to the revocation evaluator, evidence observations and envelope selection; rerun SC-010 and SC-011 there. |
| R2 | Read both delivered contracts, including HF-910 once its brief is available, for overlap with FR-001 to FR-020. |
| R3 | Verified proof and revocation shapes and constructors, any newly consulted evidence, v2 bytes, frozen vectors and caller-visible errors. |
| R4 | Ledger tables, stored revocation fields, any format identifier or transition already introduced, and what counts as the source format for FR-007 and SC-009. |
| R5 | Checkpoint fields, digest and log format, and which enforcement points witness. |
| All | The specification number, affected paths, file-size ceilings, house-rule gates and documentation of the persistence boundary. |
