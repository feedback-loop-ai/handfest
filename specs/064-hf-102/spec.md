# HF-102 · Apply the earliest valid revocation across verification and enforcement

## Scope

An operator who supplies the same verified revocations, chain and clock must see the same withdrawal take effect in `handfest verify`, ordinary gate evaluation and revocation-aware early denial. Today, verify gives a stored envelope precedence over a file with the same statement ID. Enforcement gives the file precedence. Between the two proof start times, verify can report a revoked chain while the gate permits a request against it. [HF-102 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-102.md) · [Documented source ordering](../../docs/paper2/handfest-systems-ceremony.tex#L332)

The decision covers repeated files and file evidence combined with a persistent ledger, for both mandate and key targets. Non-goals include changing statement identity, signing, durable record admission, proxy file reload, quota policy or the checks that distinguish chain verification from request authorization.

## User scenarios

### US1 Recognize a withdrawal at its earliest valid time (P1)

Given an authorized statement effective at 10:00 UTC and two verified envelopes for it whose proof windows start at 10:05 and 10:15 on the same day, when the operator checks an otherwise valid chain at 10:05, then verify reports the chain revoked and the gate denies an otherwise permitted request at the same hop. Swapping which envelope is in the ledger produces the same result. At 10:04:59 neither envelope revokes the chain.

### US2 Attribute a denied request after restart (P1)

Given the same envelopes and a request with an unmapped tool, when enforcement reopens the ledger, receives the same file and records an early denial at 10:10, then the receipt identifies the applicable revocation and quota usage stays at its prior values. Given a runtime-invalid chain in the same case, when enforcement records the denial, then the receipt carries the runtime failure.

## Functional requirements

- **FR-001** (US1) Group admitted envelopes by the `RevocationId` of their canonical statement. For each ID, eligibility begins at the minimum of `max(EFFECTIVE, proof.valid_from)` across its envelopes, inclusive. Evaluate against the supplied clock on each check. Passing `proof.valid_until` does not reinstate authority.
- **FR-002** (US1) Verification and enforcement must apply that rule independently of file order, source assignment, grouping and repetition. Tied cutoffs yield the same ruling and matching ID, hop and target. Across distinct IDs, keep the existing root-first hop order, mandate then FROM then TO checks, ascending ID order within each check, and signer authority rules.
- **FR-003** (US1) Each input must pass its existing admission checks even if its ID was already seen. An invalid file signature, invalid proof window, signer binding failure or ledger integrity failure must fail closed at the boundary that checks it. An authenticated statement from a signer without authority over the target cannot revoke the chain.
- **FR-004** (US2) Ordinary and early-denial decisions must check runtime chain validity before revocation. An active authorized revocation takes precedence over a fallback mapping denial. Each completed denial must record its reason and charge zero calls and zero amount at every hop.
- **FR-005** (US2) Reopening a ledger with the same supplied evidence and clock must reproduce the revocation outcome. Verify and request evaluation treat file evidence as transient. Only an explicit recording operation makes a revocation durable.

## Success criteria

- **SC-001** (US1) For both target kinds, use the two starts in US1. Exercise both file orders and both assignments of early and late envelopes to file and ledger. At one second before 10:05, at 10:05, between starts, at 10:15 and after both windows end, verify and normal enforcement must agree in every case on whether revocation applies and, when it does, on the matching hop, target and ID.
- **SC-002** (US1) Replaying an identical envelope, using equal windows, and using different windows with starts before a common EFFECTIVE time must each give the single-statement outcome immediately before and at the cutoff. Adding an unrelated ID or an unauthorized statement changes zero rulings. A separate applicable ID still revokes a chain when the duplicated ID is ineligible.
- **SC-003** (US1) Pair valid evidence with a same-ID file containing an invalid signature, an empty proof window or a signer inconsistent with BY. In either file order each case must return its validation failure. A valid file paired with a corrupt ledger history must produce an integrity failure. These cases produce zero verified successes, permits or quota charges.
- **SC-004** (US2) For both file/ledger assignments, reopen the ledger and repeat verification, normal evaluation and early denial with the same file and clock between cutoffs. The matched revocation must agree before and after restart. With the file omitted, only the persisted cutoff applies. Audit must still accept the original stored history.
- **SC-005** (US2) Compare receipts and per-hop call and amount totals against pre-request values. A runtime-valid chain between cutoffs must yield the revocation reason in both denial paths. The early-denial controls must yield the fallback reason before activation and the runtime reason for a runtime-invalid chain. Every completed denial adds one denial receipt with the expected reason and zero quota delta.

## Assumptions

HF-102 is independent. This specification selects the brief's earliest-valid option because an independently verified later envelope cannot delay a withdrawal already in force. Examples use disposable local evidence, fixed UTC times and otherwise eligible chains and requests except where a failure is specified. The proof window must have positive duration at admission. Existing durable recording accepts an exact replay idempotently and rejects a different envelope for an already recorded ID. [Revocation authority](../007-revocation-authority/spec.md) · [Durable revocations](../011-persisted-revocations/spec.md) · [Ledger recording contract](../../crates/handfest-ledger/src/revocations.rs#L132)
