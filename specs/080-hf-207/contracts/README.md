# HF-207 contracts

[Plan](../plan.md) · [Data](../data-model.md)

## Interface

### Core, `handfest_core::operation`

```rust
pub const MAX_OPERATION_ID_BYTES: usize = 128;
pub struct OperationId; // parse(&str) -> Result<Self, OperationIdError>; digest()
pub enum OperationIdError { Empty, TooLong { len: usize }, ForbiddenByte { index: usize } }
pub struct CommitmentKey; // new([u8; 32])
pub enum Payload { Absent, Digest([u8; 32]) }
pub struct CommitmentInputs<'a> { /* candidates, request, facts, tenant, payload */ }
pub struct Commitment; // compute(&CommitmentKey, &OperationId, &CommitmentInputs<'_>); as_bytes()
```

### Ledger

```rust
pub struct OperationCall<'a> {
    pub operation: &'a OperationId,
    pub key: &'a CommitmentKey,
    pub payload: Payload,
    pub candidates: &'a CandidateSet,
    pub request: &'a ActionRequest,
    pub facts: &'a VerifiedFacts,
    pub extra_revocations: &'a RevocationSnapshot,
    pub trust: Option<&'a TrustBinding>,
}

pub enum Authorization {
    Permitted(DispatchAuthority),  // this call committed a permit
    Denied(OperationRecord),       // this call committed a denial or a no match
    ActorMismatch { reason: String, receipt: Box<ReceiptV2> }, // recorded, bound to nothing
    Replayed(OperationRecord),     // an earlier call committed it; no authority
}

pub trait OperationLedger: ReceiptLedger {
    fn authorize_operation(&mut self, call: OperationCall<'_>, now: &dyn Fn() -> i64)
        -> Result<Authorization, OperationError>;
    fn fresh_authority(&mut self, call: OperationCall<'_>, recorded: &OperationRecord,
        now: &dyn Fn() -> i64) -> Result<DispatchAuthority, FreshAuthorityError>;
}
pub trait TransactionalOperationLedger: TransactionalLedger + OperationLedger {
    /* the witness hooks, as those of TransactionalSelectionLedger */
}

impl<A> SqliteLedger<A> {
    pub fn find_operation(&self, actor: &KeyId, operation: &OperationId)
        -> Result<Option<OperationRecord>, OperationError>;
}

impl SqliteLedger {
    pub fn upgrade<A: RevocationAuthenticator>(path: &Path, authenticator: &A)
        -> Result<LedgerCoverage, UpgradeError>;
}
```

`SqliteLedger` implements both traits. `AnchoredLedger` implements `OperationLedger` only, over an inner ledger that implements `TransactionalOperationLedger`: it does not implement `TransactionalLedger`, the supertrait. This is the shape of the selection traits. `OperationRecord` has `position()`, `receipt()`, `reason()` and `is_permit()`. `DispatchAuthority` has `record()` and `payload()`. `AuditSnapshot` gains `identified_operations`.

`now` is the host's clock. `OperationCall` holds no time.

`OperationLedger` owes the contract of `ReceiptLedger` and this: one exclusive transaction for lookup, decision, identity and charges; the whole ledger verified in it before anything is recorded or returned; `now` called exactly once by a call that judges, in that transaction, after the verification and the lookup and just before the choice or judgment, and not at all by a replay, a conflict or a refusal before the judgment; on a witnessed ledger, the checks before a write ahead of that call; a record returned only as it was committed; authority only as `Authorization::Permitted` or a successful fresh check.

### Library entry points, `handfest_pep`

```rust
pub fn authorize_operation<L: OperationLedger, C: Clock + ?Sized>(
    ledger: &mut L, call: OperationCall<'_>, clock: &C)
    -> Result<Authorization, OperationError>;
pub fn check_fresh_authority<L: OperationLedger, C: Clock + ?Sized>(
    ledger: &mut L, call: OperationCall<'_>, recorded: &OperationRecord, clock: &C)
    -> Result<DispatchAuthority, FreshAuthorityError>;
```

Both pass `&|| clock.now_unix()` to the ledger and read nothing themselves. The receipt of an identified decision carries the time of the reading under the lock, which can be later than the time of the request. `authorize_candidates` and the other existing calls keep reading their clock before the ledger call.

### Command

```text
handfest upgrade-ledger --ledger <PATH>
```

Success prints `{"status":"upgraded","coverage":{...}}` and exits `0`. A refusal prints `{"error":"ledger_upgrade_failed","code":"...","message":"..."}` on `stderr` and exits `1`.

| Code | Cause |
| --- | --- |
| `missing_ledger` | No file at the path |
| `already_upgraded` | The ledger already takes identified calls |
| `transition_required` | A version 1 ledger; run `transition-ledger` first |
| `pre_revocation_ledger` | No revocation history |
| `invalid_ledger` | Unknown layout or failed audit |
| `revocation_rejected` | A stored revocation does not authenticate |
| `storage_error` | A lock, permission or I/O failure |

These are command error codes, not receipt refusal codes. `handfest audit` prints `"identified_operations": N` when N is above zero.

### Refusals and errors

Every error leaves the ledger unchanged, except a failure of the commit or of publishing its checkpoint, which the error says, and gives no authority. One more exception: a refused upgrade changes no row and no checkpoint, but can leave a ledger that was in write-ahead-log mode in rollback mode.

| Error | When | Carries |
| --- | --- | --- |
| `OperationIdError` | The identity does not have its form | Length or position, never the text |
| `OperationError::NotUpgraded` | The ledger lacks the table | The path; the message names the command, or says that a ledger in memory cannot record identities |
| `OperationError::Conflict` | The identity is recorded with another commitment | Nothing |
| `OperationError::Refused(SelectionError)` | Whole-request refusals of HF-205 | As today |
| `OperationError::Ledger(LedgerError)` | Integrity, busy, unauthenticated revocation, witness repair, failed write or commit | As today |
| `FreshAuthorityError::Operation(..)` | Whatever refuses a replay, and a conflict | |
| `FreshAuthorityError::NoRecord` | No record | |
| `FreshAuthorityError::RecordedDenial` | The record is a denial | |
| `FreshAuthorityError::OtherRecord` | The passed permit is not the recorded one | Nothing |
| `FreshAuthorityError::ActorMismatch` | The request names another actor; no identity is looked up and no denial recorded | |
| `FreshAuthorityError::Refused` | The gate or the trust policy refuses the recorded chain now | `code`, `reason`, and `denial` for the policy |
| `UpgradeError` | `AlreadyUpgraded` or a `LedgerError` | |

The typed causes of FR-010 are the existing refusal codes: a revocation gives `RevokedMandate` or `RevokedKey`, an expired proof `InvalidProof`, and a policy `TrustPolicy` with its denial. No code is added. `NotUpgraded` and `Conflict` are not `LedgerError` variants, so no existing match changes.

### Host duties

* A host that witnesses its ledger makes the call and the fresh check through `AnchoredLedger`. A plain `SqliteLedger` checks no checkpoint.
* Keep the identity, inputs, payload and a reference to the key durably before the first call.
* Use one identity for one intended provider action, in the authenticated actor's scope. Callers that share an actor key share the scope.
* Keep the key secret and unchanged while anyone can retry. A changed key turns retries into conflicts.
* Compute the payload digest from the bytes that will be sent, and compare again before sending.
* Never treat a replay as permission. Get authority just before the claim.
* Claim the handoff durably, with one claimant, before the provider call. Do not send a claimed operation again without proof from the provider or a person's decision.
* Pass the trust policy and revocations to the fresh check as to the call. A host that passes no policy gets no policy check.
* Give both calls a clock that returns promptly and does not use the ledger: it runs while the ledger is locked.
* Record a revocation in the ledger so that a call that already waits sees it. Extra revocations, the policy and the facts are those the host read before the call.
* A permit and a fresh check hold at the judged time, not at the time the call returns. Claim and send without delay, or ask again.
* Finish or give up open operations before a key rotation of the actor.
* After a restore or with a new ledger, compare the outbox with the ledger before any work, and do not call again for what was claimed or sent.
* Where conditions rest on live state, check that state yourself. The fresh check judges the committed facts.

Handfest calls no provider and claims no exactly-once delivery.

## Compatibility

| Surface | Before the upgrade | After it |
| --- | --- | --- |
| `handfest check`, the proxies, hooks, `ReceiptLedger`, `SelectionLedger`, `GateEngine`, `authorize_candidates` | Unchanged | Same behavior, output, reasons, receipts, entry hashes and counters |
| `handfest audit`, `verify --ledger`, `init`, `revoke`, `repair-checkpoint`, `transition-ledger` | Unchanged | Accept the ledger; `transition-ledger` answers `already_transitioned`; audit adds the count when there are identified entries |
| Checkpoint logs and witnesses | Unchanged | Unchanged form; existing checkpoints verify |
| Version 1 and 2 receipts and codecs | Unchanged | Unchanged. An identified decision's receipt has the bytes of an unidentified one at that position |
| A 0.1 or earlier program | Unchanged | Refuses the whole ledger and writes nothing |
| Rust API | Additions; `AuditSnapshot` gains a public field, so code that builds that struct literally must add it. The receipt writers that the commitment reuses become visible inside `handfest-core` only | |

**Migration.** Stop writers, copy the ledger with every file beside it, install all programs from one release, run `handfest upgrade-ledger`, then start. A program that was still running refuses at its next write. There is no way back; restoring the copy forgets every charge and identity made since.

**Audit limits.** It shows that each identity belongs to one decision. It cannot show that a host used one identity, or any, for one real action, or how often a provider was called. A writer of the file who recomputes later hashes is caught only against a retained checkpoint from a later permit or revocation; denials write none. A replay under HF-212 does not cover identities. A reader of two ledgers that hold the same identity and request under one key sees equal commitments.
