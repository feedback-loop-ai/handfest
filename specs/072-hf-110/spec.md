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

Given that ledger after a program upgrade and before the operator moves it, when any request is decided or a revocation is recorded, then it is refused, nothing is recorded, the message gives the exact transition command and a read-only audit still works.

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
- **FR-003** (US1) On a ledger in the new format, the same inputs must give callers the same verdicts, first refusal, reason text and typed ledger errors as before. FR-013 defines the new refusal on an untransitioned ledger.
- **FR-004** (US1) Audit must verify every record under its own version's rules, the links between records, and agreement between each record and anything the ledger stores or reports about it. It must reconstruct call totals from the whole history and sum totals from the committed charges, then require exact equality with the stored counters in both directions. A missing, extra or altered row, amount, unit, field or mandate is an integrity failure. A missing row stays distinct from a stored zero.
- **FR-005** (US1) Audit must refuse a v1 record after a v2 record, an unsupported or malformed version and a denial carrying a charge. It must read one consistent snapshot and change nothing.
- **FR-006** (US1) Actor track-record counts must not depend on the receipt version of the decisions counted.
- **FR-007** (US2) There must be one defined transition for a current-format v1 ledger. Before changing anything it must require the source to pass the full current audit, the stored revocation signature checks and verification of any checkpoint log found with it. It must be atomic: an interrupted or refused transition leaves the source usable and logically unchanged. Repeating it must never establish new carried amounts. A current-format v1 ledger that an earlier program left in write-ahead-log mode is also a source; restoring its journal mode may precede those checks and is not a logical change.
- **FR-008** (US2) The transition must preserve every earlier receipt, hash, link, revocation entry, counter value and row presence. It must not re-encode, backfill or estimate anything.
- **FR-009** (US2) The ledger must record an explicit coverage boundary: the last v1 record and the call and sum totals held at that point. The record must be tamper-evident, and later audits must check each stored sum against carried plus committed amounts.
- **FR-010** (US2) Every audit report must state its coverage: whether the whole history is covered, or where the boundary lies and, for each mandate, unit and field, the carried, committed and stored amounts. Carried sums must be labelled as not reconstructed. Unavailable history must never be shown as zero, and a report over partial history must never claim full reconciliation. A ledger with no v1 permit reports complete sum coverage.
- **FR-011** (US2) The transition and concurrent decisions must order cleanly: a decision commits entirely before the boundary as v1, which only an earlier program can still record, or entirely after it as v2, or is refused with nothing recorded. No charge is lost or counted twice. A program of an earlier revision, including one that already had the ledger open, must be refused on its next read or write of an upgraded ledger. For every earlier revision that uses a rollback journal, the refusal must leave the file unchanged. The refusal of `04f08b8`, the one earlier revision that uses a write-ahead log, must change no receipt, revocation entry, counter value, row or schema object, but that program may rewrite the file's journal mode first. Current writers must still be able to use the ledger afterwards, with the same history and totals.
- **FR-012** (US2) Pre-revocation ledgers must be refused by every write path and by the transition, with a typed reason and unchanged bytes. The refusal and the documentation must warn that a new ledger starts quota usage at zero.
- **FR-013** (US2) New ledgers must start in the new format with complete coverage. On a current-format v1 ledger that has not been transitioned, every write path, including recording a revocation, must refuse with one typed error, permit nothing and leave the file unchanged. The error must state that the ledger needs the transition and give the exact command that performs it. No writer may transition a ledger on its own, and ordinary opening must never alter an existing ledger's format. Read-only audit of an untransitioned v1 ledger must keep working wherever it works at the planning revision.
- **FR-014** (US2) Stored history for each new denial must keep the reason text that callers receive, under the same tamper evidence and checkpoint coverage as its receipt, without changing the v2 receipt bytes.
- **FR-015** (US3) Stored decisions must preserve the delivered revocation rule: eligibility at `max(effective_at, proof.valid_from)`, inclusive; the first admitted envelope on equal cutoffs; continuing effect after an admitted proof ends; distinct statement IDs independent; mandate and key targets alike.
- **FR-016** (US3) A stored decision's single evidence digest must commit to what was actually consulted from the winning envelope. A reached matching target contributes its effective time, the proof start only when that check runs, and the issuer only when authority is consulted.
- **FR-017** (US3) No evidence may be assigned to a v1 receipt. A difference between expected and recorded evidence must fail and may not be waived.
- **FR-018** (US4) A checkpoint must commit, directly or through the record chain, to every charge up to its position and, when taken after a transition, to the coverage boundary and carried amounts.
- **FR-019** (US4) Checkpoints retained from before the transition must keep verifying against the preserved history. Existing checkpoint records must not be rewritten.
- **FR-020** (US4) Witnessed audit must say up to which record external coverage extends and whether it includes the coverage boundary. It must claim none for later records or unwitnessed ledgers, and must not present coverage of carried amounts as proof that they were historically correct.

## Success criteria

- **SC-001** (US1) The US1 scenario and a mixed fixture with several hops, a call-only mandate, a declared zero, a 28-place decimal, keys sharing a unit or a field and every reachable denial class reconcile with exact per-mandate totals before and after a restart in a separate process. Each denial adds one record and changes no counter.
- **SC-002** (US1) At least 48 four-writer races on each of a disk-backed and a memory-backed (tmpfs) filesystem never admit a request past the remaining budget. Totals equal the committed charges after every trial. Every storage refusal is reported as observed and leaves no partial state; no retry hides it.
- **SC-003** (US1) Forced failure at each step between the revocation read and the commit, including counter overflow, witness failure and process termination, leaves record count, tip, counters and checkpoint log at their prior values after recovery. The next accepted decision links to the prior tip.
- **SC-004** (US1) Each alteration in FR-004 and FR-005, including a total changed by 10^-28, a removed and an added row and a changed stored detail of a record, makes audit fail with an integrity error that leaves the file unchanged. The unaltered control passes. Track-record counts for the same decisions match the v1 results.
- **SC-005** (US1) The locked format, lint and test gates pass for default and all features, with the line and branch coverage required by the [house rules](../../docs/house-rules.md). Existing expectations for verdicts and reason text at caller boundaries still hold.
- **SC-006** (US2) For v1 fixtures with no permits, call-only permits and sum permits, the transition preserves every earlier row and hash, verifies earlier checkpoints and, after further permits and denials, reports carried, committed and stored amounts as FR-010 requires. A new ledger reports complete coverage. A v1 fixture left in write-ahead-log mode transitions with the same rows and hashes.
- **SC-007** (US2) Interrupting the transition at each step, running it twice and running it against a failing source leave the stated prior or completed state and never a partial one. Races with writers satisfy FR-011 in every trial.
- **SC-008** (US2) Disposable copies of `calls.sqlite`, `sum.sqlite` and `both.sqlite` match their published digests after every refused write, read-only audit and transition attempt.
- **SC-009** (US2) A program built from the planning revision is refused on a transitioned ledger and on a new ledger, and each file is byte-identical afterwards. A program built from `04f08b8` is refused on both with every row and schema object unchanged, after which a current writer records the next decision and audit reports the earlier history and totals.
- **SC-010** (US3) Authenticated disposable same-ID pairs with differing proof starts, and with equal starts and different ends, in both insertion orders and both file and ledger assignments, for mandate and key targets, give the expected full v1 and v2 decisions before, between and at the cutoffs. An independently written oracle reproduces the single digest and the complete receipt from the winning envelope. Stored rows, zero denial charges, unchanged counters and audit acceptance are checked for each case.
- **SC-011** (US3) A disposable control that skips a consulted observation while keeping the verdict fails the digest assertion. The delivery records an independent review of the actual two-parent diff of the integration commit and reruns SC-010 on the delivered revision.
- **SC-012** (US4) Against a retained post-transition checkpoint, alteration of a carried amount, the boundary or a covered charge with all local hashes recomputed, and removal of covered records, each fail. Pre-transition checkpoints still verify.
- **SC-013** (US4) Audit of unwitnessed, partly witnessed and fully witnessed ledgers reports the exact covered position in each case and no coverage beyond it.
- **SC-014** (US2) On disposable untransitioned v1 ledgers, every decision path in scope and revocation recording refuse with the typed error of FR-013, start no protected tool, load no credential and leave each file byte-identical. Read-only audit succeeds. Running the command named in the error, as printed, completes the transition, after which the same request and the same revocation are recorded.

## Clarifications

No question is open. The operator ruled on writers and untransitioned ledgers on 2026-12-22. The other answers come from the brief, delivered contracts and the code at the planning revision. None of those records an operator approval.

### Operator ruling

**What do writers do with a current-format v1 ledger that has not been transitioned?** Ruled A by the operator on 2026-12-22: refuse until someone runs the transition. The refusal message gives the exact command.

The options considered:

- **A (ruled):** an explicit operator transition. Until then every write, including recording a revocation, is refused and records nothing. No sum is added outside the commitments. After a program upgrade the command-line, MCP, command and HTTP enforcement points permit nothing on that ledger until the operator acts, and new revocations cannot be stored in it.
- **B (rejected):** an explicit transition with v1 writes until then. The upgraded program would keep adding permits whose amounts can never be reconstructed, and both write paths would have to be kept and proved.
- **C (rejected):** the first write transitions the ledger. The file would change irreversibly without consent, and an ordinary writer does not perform all the checks that FR-007 requires first.

Consequence: upgrading the program stops every agent that uses an existing ledger until the transition is run. The upgrade documentation must say so before the upgrade step. A revocation that arrives in that interval cannot be stored in the ledger. Nothing is permitted from that ledger meanwhile, and the operator must record it after the transition and before resuming work. [HF-109](../071-hf-109/spec.md#assumptions) keeps a working v1 path for storage callers "through the separate persistence rollout"; under this ruling that path ends for SQLite writers with this change, and v1 receipts stay readable. Applied in US2, FR-013 and SC-014. The command's name and form belong to design.

### Answered

**What refusal detail does stored history keep for new decisions?** The current reason text, kept with each record under the same tamper evidence and checkpoint coverage, outside the v2 receipt bytes. [HF-102](../064-hf-102/spec.md#functional-requirements) delivered the requirement that each completed denial records its reason, and that the receipt identifies the applicable revocation or runtime failure. A [v2 receipt](../../docs/reference/decision-receipts.md) holds only a closed code, which is `PreGate` for every early denial, so keeping the code alone would withdraw that guarantee. Nothing in the brief authorizes that. Stored disclosure stays as it is today, and the HF-109 exclusion of free text from v2 frames and diagnostics still holds. Design must cover two facts: the v2 hash does not commit to this text, and the public v2 evaluators return no reason text. The text and the receipt must come from one evaluation of one snapshot.

**What happens to a pre-revocation ledger?** It is refused by every write path and by the transition, and its bytes are unchanged. The [brief](../../.brokkr/state/tasks/handfest-roadmap/HF-110.md) accepts an explicit safe refusal that preserves receipt and quota state. Adding an empty revocation history instead would also accept a current ledger whose revocation table had been dropped, so revoked authority could return. The [house rules](../../docs/house-rules.md) treat such a fail-open path as a security hold. Writers [already refuse these files](../../.brokkr/state/tasks/handfest-roadmap/HF-110-C5/README.md). The cost is that the operator has no in-place path, and a new ledger starts quota usage at zero.

**Who may run the transition, and what does it trust?** Whoever can write the ledger file and its directory; this change adds no separate identity check. The ledger crate accepts [externally verified proof metadata](../011-persisted-revocations/spec.md), so the host running the transition supplies the revocation signature and witness verifiers. FR-007 applies the existing fail-closed audit: a checkpoint log that the running program cannot verify (unsupported witness kind, pending proof or unavailable verifier) refuses the transition and leaves the source unchanged. A deleted checkpoint log cannot be told apart from a ledger that was never witnessed, and the result claims no earlier external coverage.

**Can an untransitioned v1 ledger still be audited?** Yes, read-only. The brief requires honest reporting of unreconstructable amounts, [HF-109](../071-hf-109/spec.md) keeps v1 receipts readable and [ledger audit](../012-ledger-audit/spec.md) is a delivered operation. FR-013 states this.

**Which earlier programs must be refused, and may any of them touch the file?** Revisions from `4400ae3` to the planning revision use a rollback journal and re-check the layout on each write. `ea58445` uses a rollback journal and has revocation history, but its write transactions do not re-check the layout. `60f105e` and `631936b` use a rollback journal, have no revocation history and likewise check no layout when writing. The first ledger build, `04f08b8`, uses a write-ahead log and switches the journal mode before it checks anything in the file. Design therefore returned the earlier wording of FR-011, which promised an unmodified file for every earlier program, as unachievable. A replay of that build's opening statements in SQLite 3.46.1 changed the two journal-mode header bytes and no schema object; the program itself has not been built or run. FR-011 now states the exception. This is a correction by Specify, not an operator approval. The exposure is one superseded build: the repository's only tag, `paper-v2-arxiv`, already uses a rollback journal. After such an attempt, read-only audit refuses the file until a current writer has opened it, as it does for any write-ahead-log file at the planning revision. SC-009 demonstrates the planning revision and `04f08b8`. The other revisions are not individually demonstrated; FR-011 still applies to them, so design and analysis must show how it holds. Clarify re-read these groups in the Git history and left the exception resolved. The stronger wording came from this specification, not from the brief or a ruling, and the exception keeps the receipt and quota state that the [brief](../../.brokkr/state/tasks/handfest-roadmap/HF-110.md) requires a transition or refusal to preserve.

**Can a v1 ledger in write-ahead-log mode still be transitioned?** It must be. The same replay shows that `04f08b8` accepts a ledger holding the current tables and leaves it in write-ahead-log mode. Current writers restore the mode on opening today, but under FR-013 they refuse an untransitioned ledger without changing it. Without the clause in FR-007, such a file could be neither written nor transitioned. Its read-only audit stays refused until the mode is restored, as at the planning revision.

**What was checked at the integration boundary?** The combined diff of `238033ed6` differs from both parents only in [revocation.rs](../../crates/handfest-core/src/revocation.rs): HF-109's observed evaluator now applies the HF-905 cutoff after observing the proof start. At the planning revision, admitted-envelope selection matches FR-015 and the order of observations matches FR-016. Clarify confirmed the single conflicted file with `git show --remerge-diff 238033ed6`. This is a reading of the source. No test was run in this phase, so SC-010 and SC-011 remain to be executed. HF-102 and HF-109 are present; no HF-107 or HF-910 branch is in this checkout.

## Assumptions

- **R1.** The planning revision is `873183a6e`. It contains HF-102, HF-905 and HF-109. The two-parent integration named by the brief is `238033ed6`, with parents `4e646239e` (main) and `795e2bf17` (HF-109), confirmed from Git. Its resolution in `crates/handfest-core/src/revocation.rs` keeps the observed evaluator of HF-109 with the HF-905 cutoff: the effective-time check, then the `max(effective_at, valid_from)` check.
- **R2.** HF-107 and HF-910 are not merged. Both are stated to change the ledger and core. No brief for HF-910 is readable in this checkout, so its effect is unknown.
- **R3.** Every shipped writer records v1; the v2 evaluators and reader exist only in core. Verified grant and revocation values are those of this revision.
- **R4.** The ledger format is this revision's receipt, call, sum and revocation tables, checked exactly on opening and before each write. The revocation history holds one envelope per statement ID.
- **R5.** Checkpoints commit to the receipt and revocation tips and positions. They are written only where witnessing is configured, at present by the command line.
- **R6.** Local hashes detect partial changes. Someone able to rewrite the file can recompute them; only an externally retained checkpoint detects that, and only for what it covers. Nothing can establish that carried amounts were right.
- **R7.** Restoring a copy taken before the transition or before later decisions restores spent budget. Only a later retained checkpoint reveals it. There is no downgrade.
- **R8.** All proofs use local disposable data, test grants and mock witnesses. No live signing, publication or external check is part of acceptance; a real OpenTimestamps confirmation remains unverified.
- **R9.** Recorded lock and hot-journal failures on disk storage predate this change. Results on both storage media are reported separately, including failures. [Observations](../../.brokkr/state/tasks/handfest-roadmap/LEDGER-OBSERVATIONS.md) · [Client trials](../../.brokkr/state/tasks/handfest-roadmap/CLIENT-AND-LEDGER.md) MCP failures caused by client session shutdown timing are reported apart from ledger outcomes.
- **R10.** Delivery needs two inputs that the planning revision does not track. The [C5 folder](../../.brokkr/state/tasks/handfest-roadmap/HF-110-C5/README.md) is ignored local state, so another checkout needs a copy; its `SHA256SUMS` check passed in Clarify. SC-009 needs programs built from `873183a6e` and `04f08b8` with their own lock files. Neither was built during planning, and Clarify had no Rust toolchain.

## Recheck if HF-107 or HF-910 merges first

| Depends on | Recheck |
| --- | --- |
| R1 | The new base contains `238033ed6`; review later changes to the revocation evaluator, evidence observations and envelope selection; rerun SC-010 and SC-011 there. |
| R2 | Read both delivered contracts, including HF-910 once its brief is available, for overlap with FR-001 to FR-020. |
| R3 | Verified proof and revocation shapes and constructors, any newly consulted evidence, v2 bytes, frozen vectors and caller-visible errors. |
| R4 | Ledger tables, stored revocation fields, any format identifier or transition already introduced, the set of earlier revisions that FR-011 covers, and what counts as the source format for FR-007 and SC-009. |
| R5 | Checkpoint fields, digest and log format, and which enforcement points witness. |
| All | The specification number, affected paths, file-size ceilings, house-rule gates and documentation of the persistence boundary. |
