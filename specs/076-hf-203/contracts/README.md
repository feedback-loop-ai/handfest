# HF-203 contracts · Interfaces, refusals and rechecks

## Interface

Names are the design's; signatures are abbreviated.

### `handfest-core::gate` (proposed `gate/resource.rs`)

```rust
pub struct ResourceQuestion<'a> { chain, registry, policy, caller_tenant, request, blinding }
pub struct ResourceState<'a>    { usage, revocations, prev_receipt_hash, now }

pub enum ResourceScreen<'a> { Clear(ResolvedProfiledChain<'a>), Refused(RefusedResource) }
pub enum ResourceRuling     { Permit(ReceiptV2), Refused(RefusedResource) }
pub struct RefusedResource  { pub receipt: ReceiptV2, pub refusal: ResourceRefusal }
pub struct ResourceRefusal  { pub code: RefusalCode, pub reason: String, pub cause: RefusalCause }

pub fn refuse_unverified_resource(policy, caller_tenant, request, now, prev) -> Result<RefusedResource, ReceiptError>;
pub fn screen_resource(q, state)             -> Result<ResourceScreen, ReceiptError>;
pub fn refuse_unavailable_resource(q, state) -> Result<RefusedResource, ReceiptError>;
pub fn authorize_resource(q, facts, state)   -> Result<ResourceRuling, ReceiptError>;
```

`DecisionRecord` in `handfest-pep` gives what FR-013 names; the previous receipt hash and the decision time are members of its receipt. `ReceiptError` arises only for a clock reading that a pre-gate receipt cannot carry: at rows 1 and 2 and for an unverified envelope. Row 3 records such a reading with code 4, also when it is first met after a view failed to open, so row 9 never carries it. `Clear` is not a permit. These functions store nothing; a replay calls them with a `DecisionRecord` and the server's own inputs.

| Cause | Rows | Code | Recorded reason | Typed content |
| --- | --- | --- | --- | --- |
| `TenantMismatch` | 1 | 1 | `tenant_mismatch` | none |
| `ChainUnverified` | 2 | 1 | `chain_unverified` | none; from `refuse_unverified_resource`, after row 1 |
| `Grants(ProfileChainError)` | 2 | 1 | the error's stable code | hop and structure or grant error |
| `Proof(RuntimeChainError)` | 3 | 3 to 8 | the evaluator's text | the check, with the hop where the error has one; an actor mismatch holds both keys, a time error the reading |
| `Revoked(DenyReason)` | 4 | 9, 10 | the evaluator's text | hop, mandate or key, revocation ID |
| `Operation` | 5 | 11 to 13 | the evaluator's text | the code names the part |
| `Profile(ProfileRefusal)` | 6, 7, 10, 11 | 14, 15, 19 to 22, 25 to 28, 31 to 47 | the profile code | hop and field |
| `Trust(TrustDenial)` | 8 | 29 | the denial text | policy ID, tenant, cause, hop, requirement |
| `ResourceUnavailable` | 9 | 1 | `resource_unavailable` | none |

No member holds an observed value, a blinding value or a quota total. Reasons of rows 3 to 5 may quote the request's own strings, as today.

Every `RefusedResource` of a verified chain names `mandate_id` of every grant in `q.chain`, in that order, at every row. `refuse_unverified_resource` names none.

### `handfest-ledger` (proposed `resource.rs`, `write_resource.rs`, `anchored_resource.rs`)

```rust
pub struct ResourceCall<'a> { question, extra_revocations, clock: &dyn Fn() -> i64 }
pub struct UnverifiedCall<'a> { policy, caller_tenant, request, clock: &dyn Fn() -> i64 }
pub trait ResourceLedger {
    fn record_resource_unverified(&mut self, call)       -> Result<RefusedResource, LedgerError>;
    fn screen_resource(&mut self, call)                  -> Result<Screening, LedgerError>;
    fn record_resource_unavailable(&mut self, call)      -> Result<Recorded<RefusedResource>, LedgerError>;
    fn record_resource_decision(&mut self, call, facts)  -> Result<Recorded<ResourceRuling>, LedgerError>;
}
pub trait TransactionalResourceLedger: TransactionalLedger + ResourceLedger { /* the four with hooks */ }
```

`Screening` is the clear resolved chain or a recorded refusal. `Recorded` carries the outcome with the usage and revocations it was judged on. Contract for any implementation: each method is one exclusive transaction that authenticates every stored revocation before judging, judges with the core function, appends with the reason and applies exactly the receipt's charges, all or nothing; `Ok` with a permit means the commit is known to have succeeded. A screen that is clear writes nothing. `record_resource_unverified` reads no stored revocation and no usage, and appends with no mandate ID. Hooks run only when a row is about to be appended. Implemented for `SqliteLedger<A: RevocationAuthenticator>` and `AnchoredLedger`. The compiler cannot enforce the duties on another backend. A receipt that cannot be built for its clock reading is `LedgerError::Integrity`, as for the existing early denial.

The server's `clock`, the handle's revocation authenticator and, witnessed, the witness run inside these transactions, in the last two methods while the caller holds a view. Each must finish within a bounded time and never wait, on its own thread or through another, for a view, a lock on a resource or this ledger through any handle. Nothing checks this.

### `handfest-pep` (proposed `resource.rs`)

```rust
pub struct Operation { pub action, pub resource_kind, pub resource_id }
pub struct Caller    { pub actor_key: KeyId, pub tenant: Option<TenantId> }
pub struct GateCall<'a> { pub chain, pub caller, pub operation, pub blinding: EvidenceBlinding }
pub struct ViewUnavailable;
pub struct Permit<'call>;            // receipt(), operation()
pub struct DecisionRecord { pub receipt, pub facts, pub revocations, pub usage }
pub struct RefusedCall    { pub refusal: ResourceRefusal, pub record: DecisionRecord }
pub enum GateOutcome<T, E> { Refused(RefusedCall), Permitted { used: Result<T, E>, record: DecisionRecord } }

ResourceGate::new(policy: TrustBinding, reference: ProfileRef, definition: &[u8], ledger, clock)
    -> Result<Self, ProfileRegistryError>
gate.with_revocations(RevocationSnapshot) -> Self
gate.refuse_unverified(&caller, &operation) -> Result<RefusedCall, LedgerError>
gate.enforce(call,
    open:     FnOnce(&Operation) -> Result<V, ViewUnavailable>,
    use_view: for<'p> FnOnce(&mut V, Permit<'p>) -> Result<T, E>,
) -> Result<GateOutcome<T, E>, LedgerError>      // V: FactProvider
```

`verify_mandate_envelopes_with(verifier, signed)` and `verify_mandate_envelopes(signed)` verify each envelope and its postconditions and **not** the chain structure. The gate judges structure at row 2; every other consumer of the result already checks it.

Refusals are `Ok`. `Err` means no permit and no use, and after or during a commit does not say that nothing was recorded. The use's own error is `Ok(Permitted { used: Err(..) })`: the call was recorded and charged.

`Permit<'call>` owns copies of the receipt and operation behind private members, with no `Clone`; `for<'p>` on the use keeps it from leaving the call.

The server's duties are those of FR-011, the wait duty above among them, and are stated in the embedding guide. A `Permit` shows that the gate committed a permit for that operation; it says nothing about the server's policy choice or other paths to the resource.

### Example (proposed `crates/handfest-pep/examples/resource_server/`)

One server core, `handle(caller, operation)`. REST shape: `GET /mailboxes/{mailbox}/folders/{folder}/messages/{message}/{code|headers|body}`. MCP shape: a `tools/call` object naming `mail.code.read`, `mail.headers.read` or `mail.body.read` with `mailbox`, `folder` and `message`. Both take the caller from a session that the fixture states, never from the request. A request that either adapter cannot frame is refused by the adapter before the core and is not compared.

## Compatibility

* Additive only: new types, functions, traits and modules. No existing signature, error variant, receipt code or byte changes. `decide_profiled`, `GateEngine`, every ledger entry point and every command behave as before.
* No schema change and no migration. A version 1 ledger needs `handfest transition-ledger` as for every writer. A program from before codes 30 to 47 cannot verify a ledger that holds them.
* Code 29 from the gate can stand where the grant would not have permitted, because it is judged before the observations, so its evidence digest covers the checks before them only, unlike `TrustBinding::authorize`, whose digest covers its whole evaluation. Codes 14 and 15 from the gate cover no observation either. The receipt reference states both, and no longer says that code 29 comes only after a permit.
* A profiled grant that replaces an unprofiled one is another mandate with counters at zero; the issuer revokes the old one.
* The shipped commands still refuse profiled grants. Their trust choice flags do not change that.
* The source comments and document statements in the [plan's table](../plan.md#design), eight comments in core, ledger and pep among them, are restated because the gate makes them false. No behavior changes with them.
* Left room for: several chains (HF-205 can choose a chain before or inside the ledger method), per-row checks (HF-204), time windows (HF-206), operation identity (HF-207), rechecks (HF-208), storage of `DecisionRecord` (HF-212). None is implemented.
* `scripts/check-hf202-documents.py`: the statement "limit of that use" becomes a statement that `decide_profiled` alone records, charges and holds nothing, plus one that enforcement goes through the resource gate. It checks at least as much.

### Other unmerged stories

Each row is repeated on the tree that holds both changes, whichever merges first. No code of another story is copied. The design confirms the specification's list of shared places, with one difference: core `lib.rs` is listed there and is not edited, and neither are `gate_errors.rs` and pep `engine.rs`. The record path is ledger `write.rs` and `anchored.rs` with the proposed `resource.rs`, `write_resource.rs` and `anchored_resource.rs`.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-907 (`09dfeb0`) | `crates/handfest-approver`, its `Cargo.toml`, `Cargo.lock`, `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md`, `docs/reference/cli.md`, `README.md`, the quickstart and folder guides | Both stories' statements stay in `ARCHITECTURE.md`, the security model and the status page. The approver still refuses a profiled request before any prompt. Run the dependency and license checks on the merged lock file; this story's checks for unchanged lock and test files hold only on its own branch. |
| HF-904 (`cc90a34`) | `crates/handfest-cli` (`main.rs`, new modules), `plugins`, `ARCHITECTURE.md` (the CLI row of the crate table), `docs/reference/cli.md`, the quickstart, `packaging/README.md` | `resource_gate_ledger_tests` passes with its `revoke` command. No installed guidance claims a shipped command enforces a profiled grant. A revocation made by its documented steps on a shared ledger refuses the gate. The CLI reference keeps its refusal wording. |
| HF-205 | core `gate.rs`, `gate/evaluation.rs` and `evaluation/scope.rs`, `gate/profiled.rs`, `gate/resource.rs`, `trust.rs`, `lib.rs`, `receipt/mod.rs`; ledger `lib.rs`, `resource.rs`, `write.rs` (the shared append-and-charge function), `anchored.rs`, `sqlite_trust.rs` (a comment); pep `engine.rs`, `lib.rs`, `resource.rs`; `ARCHITECTURE.md`, the security model, status page, receipt and CLI references | Selection must not bypass the order, tenant, policy, scope or definition checks, must charge only the chosen chain on the gate path too, and must keep the typed causes. Recheck exports and which mandate IDs a refusal names when several chains were considered. Decide whether its no-match outcome needs a row and a cause. Each story's statements stay in the shared documents. |
| HF-212 | core `gate.rs`, `gate/evaluation.rs`, `gate/profiled.rs`, `gate/resource.rs`, `lib.rs`, `receipt/mod.rs`; ledger `lib.rs`, `resource.rs`, `sqlite_trust.rs` (a comment) and the record path; pep `engine.rs`, `lib.rs`, `resource.rs`; `ARCHITECTURE.md`, `docs/reference/decision-receipts.md`, `docs/reference/cli.md`, the embedding guide, security model and status page | It can record every member of `DecisionRecord` and the question's inputs, policy bytes and tenant among them. Its replay reaches the resource functions and not only `authorize_profiled_v2`. Redaction keeps FR-014. Where it stores inputs, those of a gate receipt commit in the same transaction as the receipt and its charges, on a plain and a witnessed ledger, for all four appending methods of `ResourceLedger`, `record_resource_unverified` included. The envelopes that did not verify never reach the gate, so it has to add them to that call. No gate receipt is left without its inputs. |
| HF-911 | `crates/handfest-approver`; statements naming it in `README.md`, `ARCHITECTURE.md`, `docs/security-model.md`, `docs/status.md`, `docs/reference/cli.md`, the quickstart and folder guides and the product brief | Not started. This story changes no prompt code and leaves each statement in place. A profiled draft is still refused before any prompt. Older delivery and evidence records that name it are history and are not changed. |
| HF-103 | `crates/handfest-http/tests/hf903_http_tests.rs`; `write_resource_tests`, `resource_ledger_tests`, `resource_gate_tests`, `resource_gate_order_tests`, `resource_example_tests`, `resource_gate_ledger_tests` | It owns the load-sensitive HTTP target, which this story does not change. A failure there is recorded as HF-103's. Recheck this story's concurrent and busy-ledger tests under its changes. |
