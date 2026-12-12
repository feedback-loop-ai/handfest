# HF-102 · Apply the earliest valid revocation across verification and enforcement

## Scope

An operator who supplies the same verified revocations, chain and clock must see the same withdrawal take effect in `handfest verify`, ordinary gate evaluation and revocation-aware early denial. Today, verify gives a stored envelope precedence over a file with the same statement ID. Enforcement gives the file precedence. Between the two proof start times, verify can report a revoked chain while the gate permits a request against it. [HF-102 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-102.md) · [Documented source ordering](../../docs/paper2/handfest-systems-ceremony.tex#L332)

The decision covers repeated files and file evidence combined with a persistent ledger, for both mandate and key targets. Non-goals include changing statement identity, signing, durable record admission, proxy file reload, quota policy or the checks that distinguish chain verification from request authorization.

## User scenarios

### US1 Recognize a withdrawal at its earliest valid time (P1)

Given one authorized statement effective at 10:00 UTC and two verified envelopes for it with proof windows [10:05, 10:08) and [10:15, 10:25) on the same day, when the operator checks the chain at 10:10, then verification reports the same revocation that enforcement records. The earlier proof establishes the 10:05 cutoff even in the gap between windows. Swapping which envelope is in the ledger gives the same result.

The following outcomes assume an otherwise permitted request. The last column uses the same chain with an unmapped tool.

| Evaluation time (UTC) | Chain verification | Ordinary gate | Early-denial reason |
| --- | --- | --- | --- |
| 10:04:59 | Verified | Permit | Unmapped tool |
| 10:05:00 (first proof starts) | Revoked | Deny | Revocation |
| 10:08:00 (first proof ends) | Revoked | Deny | Revocation |
| 10:10:00 (between windows) | Revoked | Deny | Revocation |
| 10:15:00 (second proof starts) | Revoked | Deny | Revocation |
| 10:25:00 and later, while the chain is valid | Revoked | Deny | Revocation |

### US2 Attribute a denied request after restart (P1)

Given the same envelopes and a request with an unmapped tool, when enforcement reopens the ledger, receives the same file and records an early denial at 10:10, then the receipt identifies the applicable revocation and quota usage stays at its prior values. Given a runtime-invalid chain in the same case, when enforcement records the denial, then the receipt carries the runtime failure.

## Functional requirements

- **FR-001** (US1) Group admitted envelopes by the `RevocationId` of their canonical statement. For each ID, eligibility begins at the minimum of `max(EFFECTIVE, proof.valid_from)` across its envelopes, inclusive. Evaluate against the supplied clock on each check. Passing `proof.valid_until` does not reinstate authority.
- **FR-002** (US1) Verification and enforcement must apply that rule independently of file order, source assignment, grouping and repetition. Tied cutoffs yield the same ruling and matching ID, hop and target. Across distinct IDs, keep the existing root-first hop order, mandate then FROM then TO checks, ascending ID order within each check, and signer authority rules.
- **FR-003** (US1) Each input must pass its existing admission checks even if its ID was already seen. An invalid file signature, invalid proof window, signer binding failure or ledger integrity failure must fail closed at the boundary that checks it. An authenticated statement from a signer without authority over the target cannot revoke the chain.
- **FR-004** (US2) Ordinary and early-denial decisions must check runtime chain validity before revocation. An active authorized revocation takes precedence over a fallback mapping denial. Each completed denial must record its reason and charge zero calls and zero amount at every hop.
- **FR-005** (US2) Reopening a ledger with the same supplied evidence and clock must reproduce the revocation outcome. Verify and request evaluation treat file evidence as transient. Only an explicit recording operation makes a revocation durable.

## Success criteria

- **SC-001** (US1) For mandate and key targets, every row of the US1 table must hold for both file orders and both assignments of envelopes to file and ledger. Each revocation denial must identify the expected hop, target and statement ID. Replaying 10:04:59 after 10:25 with the same evidence and initial quotas must reproduce the first row.
- **SC-002** (US1) Replaying an identical envelope, using equal windows, and using different windows with starts before a common EFFECTIVE time must each give the single-statement outcome immediately before and at the cutoff. Adding an unrelated ID or an unauthorized statement changes zero rulings. A separate applicable ID still revokes a chain when the duplicated ID is ineligible.
- **SC-003** (US1) Pair valid evidence with a same-ID file containing an invalid signature, an empty proof window or a signer inconsistent with BY. In either file order each case must return its validation failure. A valid file paired with a corrupt ledger history must produce an integrity failure. These cases produce zero verified successes, permits or quota charges.
- **SC-004** (US2) For both file/ledger assignments, reopen the ledger and repeat verification, normal evaluation and early denial with the same file and clock between cutoffs. The matched revocation must agree before and after restart. At 10:10 after restart with the file omitted, the stored 10:05 envelope alone must yield revocation on all three paths. With only the stored 10:15 envelope, verification must succeed, ordinary evaluation must permit the eligible request and early denial must record the fallback. Audit must still accept the original stored history.
- **SC-005** (US2) Compare receipts and per-hop call and amount totals against pre-request values. A runtime-valid chain between cutoffs must yield the revocation reason in both denial paths. The early-denial controls must yield the fallback reason before activation and the runtime reason for a runtime-invalid chain. Every completed denial adds one denial receipt with the expected reason and zero quota delta.

## Assumptions

HF-102 is independent. This specification selects the brief's earliest-valid option because an independently verified later envelope cannot delay a withdrawal already in force. Examples use disposable local evidence, fixed UTC times and otherwise eligible chains and requests except where a failure is specified. The proof window must have positive duration at admission. Existing durable recording accepts an exact replay idempotently and rejects a different envelope for an already recorded ID. [Revocation authority](../007-revocation-authority/spec.md) · [Durable revocations](../011-persisted-revocations/spec.md) · [Ledger recording contract](../../crates/handfest-ledger/src/revocations.rs#L132)

## Clarifications

- **Which cutoff applies when two envelopes prove the same statement?** The brief permits preserving the earliest valid revocation, and the HF-102 specification at the prepare revision (`fd70994`) selects it. At a supplied clock time, one authorized, admitted envelope whose effective time and proof start have both arrived suffices. A later proof start or an earlier proof end cannot postpone the withdrawal. A tie yields the same statement ID, hop and target. [HF-102 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-102.md) · [HF-102 assumptions](#assumptions) · [Authority and timing](../007-revocation-authority/spec.md)
- **Who can withdraw authority, and which evidence can establish it?** For a mandate, the grantee at that hop or any grantor through that hop may revoke. For a key, the key itself or any grantor through the checked hop may revoke. Supplying a file confers no signing authority. Each file must authenticate and its proof must bind to the statement's `BY` key and actor kind. CLI verification also rechecks stored signatures. Ledger enforcement validates its recorded history and proof bindings. A duplicate cannot mask an admission failure. [Authority contract](../007-revocation-authority/spec.md) · [CLI verification](../../crates/handfest-cli/src/main.rs#L509) · [Durable trust boundary](../011-persisted-revocations/spec.md)
- **Which outcome must agree across paths?** Compare the revocation match for the same valid chain, evidence and clock. Before the cutoff an otherwise eligible request can proceed and an unmapped tool gets its mapping denial. At the cutoff both enforcement paths record the active revocation. A runtime-invalid chain takes precedence in enforcement. Each completed denial adds one receipt and leaves call and amount usage unchanged at every hop. [US1 boundary cases](#us1-recognize-a-withdrawal-at-its-earliest-valid-time-p1) · [Denial contract](../011-persisted-revocations/spec.md)
- **What happens if a recording races a decision?** Ordinary evaluation and revocation-aware early denial each read the stored history and write the receipt in one exclusive ledger transaction. A recording that commits before the decision acquires that transaction is part of its evidence. A recording serialized afterward affects later decisions. Separate invocations can therefore observe different committed histories even at the same clock time. [Ordinary evaluation](../../crates/handfest-ledger/src/sqlite.rs#L222) · [Early denial](../../crates/handfest-ledger/src/sqlite.rs#L436) · [Concurrent recording test](../../crates/handfest-ledger/src/sqlite_tests.rs#L1070)
- **What survives restart, and how is the change demonstrated?** Reopen the same ledger. Resupplying the file reproduces the combined cutoff. Omitting it leaves only the durable evidence. Explicit recording accepts exact replay and refuses conflicting envelope metadata for an existing ID. HF-102 has no prerequisite delivery. SC-001 through SC-005 define the local proof using disposable evidence, fixed clocks, both source orders, unrelated IDs, restart, audit and per-hop quota deltas. [Recording contract](../../crates/handfest-ledger/src/revocations.rs#L132) · [Success criteria](#success-criteria) · [Brief and prerequisites](../../.brokkr/state/tasks/handfest-roadmap/HF-102.md)
