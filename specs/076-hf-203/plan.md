# HF-203 design · Enforce a grant on a resource your own server holds

## Approach

Add one enforcing call, `ResourceGate::enforce` in `handfest-pep`, over one pure judgment in `handfest-core` and one write path in `handfest-ledger`. It reuses HF-201's definition, HF-202's facts and source interface, HF-108's policy, the version 2 receipt and the HF-110 tables. There is no new receipt code, receipt version, ledger schema, dependency or network access. [Specification](spec.md) · [Alternatives](research.md) · [Data](data-model.md) · [Interfaces](contracts/README.md) · [Proof](quickstart.md)

This design rests on source reading at `716025c`, whose files outside this change directory are those of the planning base `30965c2`. No Cargo toolchain is available to this phase (`cargo` and `rustc` are not found), so no statement here is a build or test result, and every claim about what compiles is an inference. No requirement defect was found.

This revision carries into the design the corrections that followed the analysis: the clock reading of row 3 (SC-006), the wait duty of the clock, revocation authenticator and witness (FR-002, FR-011), the statements that the gate makes false (FR-016, SC-013), the wider [recheck rows](spec.md#integration-rechecks) and the shared test support. It also repairs the permit-lifetime trial of SC-009, which could not run, and restates other trials so that the edited copy still compiles. The earlier corrections stand: every refusal of a verified chain names every grant (FR-005), [`ARCHITECTURE.md`](../../ARCHITECTURE.md) is in scope, and the refusal of an unverified envelope is judged in core and appended by the gate's own ledger trait.

### Current behavior (existing files)

| Path | Symbols and present behavior |
| --- | --- |
| [core `gate/profiled.rs`](../../crates/handfest-core/src/gate/profiled.rs) | `authorize_profiled_v2`, `refuse_before_observations`, `ProfiledInputs`, the private `Recorders`. No policy, nothing stored. |
| [core `gate/evaluation.rs`](../../crates/handfest-core/src/gate/evaluation.rs) | `check_before_observations` covers rows 3 to 6 of the spec's order. `evaluate_mandate` judges `ALLOW` and `ON` after the facts. Runtime and revocation failures reach a sink as a code and a string; the typed value is lost. |
| [core `profile/validation.rs`](../../crates/handfest-core/src/profile/validation.rs) | `resolve_profiled_chain`, the typed `ProfileChainError`, `ResolvedProfiledChain::required_fields`. |
| [core `trust.rs`](../../crates/handfest-core/src/trust.rs) | `TrustBinding::authorize` runs the unprofiled gate first; `admit_resource` and the bound tenant are private, with no accessor. The doc of `TrustCause` speaks of a request that the grant chain permits. |
| [core `receipt/mod.rs`](../../crates/handfest-core/src/receipt/mod.rs) | `into_refusal_code` is crate-private. A comment says that a trust policy gives code 29 to the gate's permit. |
| [ledger `write.rs`](../../crates/handfest-ledger/src/write.rs) | `write` opens an exclusive transaction, refuses a version 1 layout and settles a failed commit. `evaluate_in_transaction` authenticates revocations, reads tip and usage, appends and charges. It takes `VerifiedFacts` only. The early denial names `mandate_id` of every grant, which cannot fail. |
| [ledger `anchored.rs`](../../crates/handfest-ledger/src/anchored.rs) | `check_before_write`, `anchor_decision`, `settle`; `anchored_trust.rs` is a child module that reuses them. |
| [pep `facts.rs`](../../crates/handfest-pep/src/facts.rs) | `FactProvider`, `FactQuery`, `FactsUnavailable`, `decide_profiled`, private `all_unknown`. Records nothing. The doc of `FactProvider` says that the signed grant terms are judged only after it. |
| [pep `lib.rs`](../../crates/handfest-pep/src/lib.rs) | The crate documentation speaks of a single enforcement kernel shared by the three adapters. |
| [pep `chain.rs`](../../crates/handfest-pep/src/chain.rs) | `verify_profiled_mandate_chain` also checks structure, so a widened child never becomes a chain that a gate could refuse and record. |
| [`ARCHITECTURE.md`](../../ARCHITECTURE.md) | Section 3 says that each decision runs `authorize_v2_with_reason`; section 4 describes `GateEngine` as the shared enforcement runtime. Neither knows a second write path or gate. |

### The seven design questions

The specification's [clarifications](spec.md#clarifications) give the choices and the rejected alternatives. In the design they become:

1. **Stable view.** Screen (ledger transaction) → open view → observe → decide, charge, commit (ledger transaction) → use → drop view. The server holds the view; the ledger lock is held only inside its two transactions. The clock, the revocation authenticator and, on a witnessed ledger, the witness run inside the second one while the view is held. The only lock order is therefore view before ledger **only as long as** none of them waits for a view, a lock on a resource or this ledger (FR-011). One that does blocks its own thread with the ledger lock held until it gives up, and every other writer of the file fails at its bounded wait. Handfest cannot check this. The view is the `FactProvider` and the argument of the use, so the call offers no other order. The view must exclude a change in between, by a lock or an immutable version. A failed commit runs no use. A failed use keeps the charge.
2. **Atomic write.** One exclusive transaction reads and authenticates revocations, reads usage and tip, reads the clock, calls the pure judgment and appends receipt, reason and charges. The source is outside it, and no server code runs inside but the three named in question 1. Inside, everything is judged again except the observation itself.
3. **Owners and profiles.** One pure function applies the rows in the spec's order, each with its own cause. The policy sees the operation's action and resource in the vocabulary of the gate's single definition.
4. **Actor and tenant.** `Caller` is separate from `Operation`. Its key becomes the request's actor; its tenant must equal the policy binding's.
5. **Structured refusals.** `ResourceRefusal { code, reason, cause }`, where `cause` wraps the existing typed errors.
6. **Equivalence.** The example has one server core with a REST and an MCP adapter.
7. **Version 1 and shared ledgers.** A version 1 ledger does not open for writing (`TransitionRequired`), and each gate transaction checks the layout again, so no view is opened. A version 2 ledger is shared unchanged; shipped commands add only uncharged denials for a profiled chain and **still refuse profiled grants**.

### Design

**Pure judgment (proposed `crates/handfest-core/src/gate/resource.rs`).** `ResourceQuestion` holds what is fixed for a call, `ResourceState` what one moment reads. Three of its four functions share one first stage:

| Function | Rows | Used by |
| --- | --- | --- |
| `screen_resource` | 1 to 8; returns the resolved chain when none refuses | the first transaction |
| `refuse_unverified_resource` | 1, else `chain_unverified`; takes no chain | an envelope that did not verify |
| `refuse_unavailable_resource` | 1 to 8, else row 9 | a view that cannot be opened |
| `authorize_resource` | 1 to 8, then 10 and 11 | the commit, and replay |

Rows 1, 2 and 9 use `build_denial_receipt_v2` (code 1), which refuses a clock reading outside the receipt range: an error on rows 1 and 2 and for an unverified envelope. Row 3 judges that reading before row 9, so a view that fails to open after the clock has left the range records row 3 with code 4, and no row 9 receipt carries such a time. Rows 3 to 6 call `check_before_observations`, so their bytes equal those of `refuse_before_observations`. Row 7 is the new `check_profiled_scope`. Row 8 is the policy, code 29. Rows 7 and 8 are sealed with the same recorders as rows 3 to 6, so their evidence digest covers no observation. Rows 10 and 11 and a permit come from the body of `authorize_profiled_v2`, moved into a helper that both call, so a permit has exactly its bytes.

**Mandates on a refusal.** Every receipt of a verified chain names every grant the gate was given, in the order given. Rows 1, 2 and 9 hand `build_denial_receipt_v2` the `HandfestAst::mandate_id` of each grant, from one helper in `gate/resource.rs` that asks for no resolution and has no failure case. Rows 3 to 8 and 10 to 11 seal with the resolved `chain_ids`, which are the same hashes. An empty chain names none, and so does an unverified envelope.

**Changes to shared core code**, each a move or an addition that leaves existing output as it is:

* The `ALLOW` and `ON` checks move from `evaluate_mandate` to proposed `gate/evaluation/scope.rs`; `evaluate_mandate` calls them, and `check_profiled_scope` runs them over every hop, root first.
* `EvalSink` gains `fail_precondition(cause, code, reason)`, which by default calls `fail`. The runtime and revocation branches call it. Only `ProfiledSink` keeps the cause. The member `refusal` of `ProfiledDenial` becomes one `RefusalCause`, which every profiled denial has: a profile refusal, a proof error, a revocation, or `Operation` from `fail`, whose only caller on the profiled path is the check of the request's syntax. So no cause is derived from a code and no branch is unreachable. `authorize_profiled` and `authorize_profiled_v2` still publish only a profile refusal.
* `TrustBinding` gains crate-private `tenant` and `admit`; `authorize` calls `admit`.

**Ledger.** Proposed `resource.rs` holds `ResourceCall`, `UnverifiedCall`, `ResourceLedger` and `TransactionalResourceLedger`. `ResourceLedger` is the only way the gate appends, the unverified envelope included, and asks for no `ReceiptLedger` method. Proposed `write_resource.rs`, a child module of `write`, implements them for `SqliteLedger`: it reuses `write`, so version refusal, commit settlement and fault seams are the existing ones. The append-and-charge lines of `evaluate_in_transaction` move into one function that both paths call. Proposed `anchored_resource.rs`, a child of `anchored`, implements `ResourceLedger` with the existing checkpoint hooks: a denial runs the pre-write check, a permit is also anchored. The ledger computes the judgment itself from the question; a caller cannot hand it a receipt. A pre-gate receipt that cannot be built for its clock reading gives `LedgerError::Integrity`, as the existing early denial does.

**Gate (proposed `crates/handfest-pep/src/resource.rs`).** `ResourceGate::new(policy, reference, definition, ledger, clock)` builds a registry of exactly that one definition. `enforce` runs the order of question 1; `refuse_unverified` calls `record_resource_unverified`, whose transaction reads the clock and the previous entry and no revocation, and records `tenant_mismatch` if row 1 fails and `chain_unverified` otherwise. `chain.rs` makes the envelope-only verification public as `verify_mandate_envelopes` and `verify_mandate_envelopes_with`; every consumer of its result checks structure itself. `Permit<'call>` owns a copy of the committed receipt and of the operation, tagged with a marker of the call's lifetime. Its members are private, it has no `Clone`, and it reaches the use through `for<'p>`. Because it owns its data, the library still compiles when a guard trial gives the use one lifetime that the caller chooses.

**Example.** Proposed `crates/handfest-pep/examples/resource_server/`: a server core with synthetic messages and a locking view, a REST-shaped and an MCP-shaped adapter, its own definition and a demo. It uses `serde_json`, which the crate already has, and fixed seeds for disposable keys. Its demo draws blinding values from `/dev/urandom` and stops if that fails.

**Shared test and example code.** Proposed `tests/common/resource_gate.rs` holds only what several targets need: the signed delegated chain, definition, policy, temporary ledger, controlled clock and a counting view. The gate and order tests and the CLI ledger test include it by path. Views, fault doubles and the order log that one target uses live in that target. `resource_example_tests` includes the example's `server.rs`, `rest.rs` and `mcp.rs` by path, and these name each other through `crate::`, which both roots declare. A target that does not use everything it includes states `#[expect(dead_code, reason = "…")]` on that include, and only where the expectation is fulfilled, so no item is used artificially.

**Documents.** `ARCHITECTURE.md` gets the gate's write path in section 3 (a screening transaction that appends only a refusal, then a commit transaction that judges with the resource functions of core, appends and charges, witnessed or not), the gate beside `GateEngine` in section 4 with the statement that no shipped enforcement point uses it, the order in which the gate applies a policy in section 1, and the new names in the crate table. Its statements about open prompt defects stay as they are. The profile guide and status page get a row for the gate, and the guide, the security model and the trust policy reference get the order, the duties and the policy's meaning (FR-016).

**Statements the gate makes false.** Each is restated, narrowly. In source the change is to comments only. The quoted text stands at the base.

| File | Base text | Restated as |
| --- | --- | --- |
| core `receipt/mod.rs` | "which a trust policy gives to its permit" | A trust policy gives it: to a permit of the unprofiled gate, or before any observation in the resource gate. Same number of lines. |
| core `trust.rs` | "refused a request that the grant chain permits" | Why a trust policy refused a request. |
| pep `facts.rs` | "the signed grant terms are judged only after it" | `decide_profiled` judges them after it; the resource gate judges `ALLOW` and `ON` before it, and conditions and limits after it. |
| core `gate/profiled.rs` | "Only [`authorize_profiled_v2`] permits." | This function never permits: only `authorize_profiled_v2` or the resource gate's judgment does. |
| ledger `write.rs` | "The one evaluation transaction" | The one transaction of the `evaluate_and_record` calls. The resource gate's methods have their own. |
| ledger `sqlite_trust.rs` | "in its one evaluation transaction" | In the transaction of its `evaluate_and_record` calls. |
| pep `chain.rs` | "Enforcement points have no trusted profile definitions" | The shipped enforcement points have none, so this function refuses such a chain. The resource gate is given one, and its chain comes from the envelope-only verification beside this function. |
| pep `lib.rs` | "a single audited enforcement kernel" | The kernel of the three adapters, and the resource gate for an embedding server. |
| [receipt reference](../../docs/reference/decision-receipts.md) | "No writer records one of a profile-aware decision." | Only the resource gate's ledger methods record one. |
| the same | "after the gate itself has permitted the request" | After a permit of the grants, or, in the resource gate, after the signed `ALLOW` and `ON` terms and before any observation. |
| the same | "and the evaluation calls of the ledger record code 30" | The `evaluate_and_record` calls record it; the gate's methods take a definition. |
| the same | "carries the digest of the complete gate evaluation, as the permit would have" | True of `TrustBinding::authorize` and the shipped programs. A code 29 digest from the resource gate covers only the checks before the observations. |
| the same | "and the pre-gate builder (`gate::build_denial_receipt_v2`)" as the end of the list of producers | The list also names the resource functions of core. The phrase on the profile-aware evaluator, which `check-hf202-documents.py` requires, stays. |
| the same | "`authorize_profiled_v2` adds scopes 21 to 23." | So do the resource functions, with scope 23 only once an observation is judged. |
| the same | "No ledger write path." for HF-202 | True of HF-202. An HF-203 entry beside it states the gate's ledger write path. |
| the same | "to reproduce a receipt byte for byte with `authorize_profiled_v2`" | True of a decision by that function or by `decide_profiled`. A decision of the resource gate is reproduced with the resource functions of core, from the listed inputs and also the exact policy bytes, the tenant for which the policy was bound and the caller's tenant. A code 1 refusal of the gate (rows 1, 2 and 9, and an unverified envelope) carries no evidence digest and is also what `build_denial_receipt_v2` builds. |
| [profile guide](../../docs/guides/domain-profiles.md) | "Profiled chains cannot be enforced yet" | No shipped command enforces a profiled chain; the resource gate does in an embedding server. The advice stays: keep the old chain in service for `check` and the shipped enforcement points, and revoke it only when they no longer need it. |
| the same | "`handfest-ledger`" among those that refuse | The ledger's `evaluate_and_record` calls refuse. |
| [trust policy](../../docs/reference/trust-policy.md) | "A request that the grants refuse stays refused, for the same reason and with the same receipt." | True of `TrustBinding::authorize` and the shipped programs. The gate asks the policy before conditions and limits, so its reason can be the policy's. A policy still only refuses. |
| the same, "Order of refusals" | "The existing checks run first: the chain, revocations, the request's syntax, then each grant's actions, resources, conditions and limits." | The list is the order of `TrustBinding::authorize` and the shipped programs. The resource gate asks the policy after the signed `ALLOW` and `ON` terms and before the observations, conditions and limits; the page links to its order. |
| [status page](../../docs/status.md) | "and enforce nothing" | `decide_profiled` alone enforces nothing; the resource gate enforces. |
| [embedding guide](../../docs/guides/embedding-facts.md) | "**Enforcing a profiled grant is not supported yet.**" | `decide_profiled` alone enforces nothing; enforcement goes through the resource gate. |
| the same | "They reproduce the receipt byte for byte" | They reproduce a decision of `decide_profiled`. For the gate the guide links to the further inputs in the receipt reference. |
| the same | "or wants to replay a decision, call `authorize_profiled_v2`" | That replays a decision of `decide_profiled`; one of the gate is replayed with the resource functions. |
| the same | "The signed `ALLOW` and `ON` terms are judged after the observations" | That holds for `decide_profiled`; the gate judges them first. |

### Trust boundaries, errors, compatibility

The gate trusts the server: its verifier, authentication, view, clock, ledger choice and use. It does not trust the operation's strings, the grants before they pass the rows, or stored revocations before authentication. Server code that runs inside a ledger transaction is the clock, the revocation authenticator and the witness, and no other. They run while the call may hold a view, so each must finish within a bounded time and never wait, on its own thread or through another, for a view, a lock on a resource or this ledger through any handle. The guide states the duty and the document check holds it there; no type can enforce it.

Construction fails with the existing `ProfileRegistryError`, a call with the existing `LedgerError`; no error type or variant is added. An error at or after a commit does not claim that nothing was recorded, and no use runs after any error. A server-written `ResourceLedger` owes the same atomicity as `ReceiptLedger`; the compiler cannot enforce it.

All public additions are additive and no migration is needed. Interfaces, the refusal table and the compatibility notes are in the [contracts](contracts/README.md).

### Order of work

Commit each group when its tests pass: (1) core moves and `fail_precondition`, with the existing vectors unchanged; (2) core judgment, its three comment corrections and replay tests; (3) ledger write path, fault and witness tests; (4) gate, loader, the three PEP and two ledger comment corrections and gate tests; (5) example and fixtures; (6) documents, check scripts, shared-ledger CLI test, coverage and guard trials. Tasks record only proven work, within the 7,200 second attempt limit.

### Requirements

| ID | Design decision and evidence |
| --- | --- |
| FR-001 | `ResourceGate::new` requires policy binding, definition, ledger and clock; `enforce` runs the order; no member of `GateCall` carries time, usage or previous hash; no unpinned constructor. |
| FR-002 | `record_resource_decision` in one exclusive transaction; the clock is a function the ledger calls inside it; view, source and use have no way into it, so of the server's code only the clock, authenticator and witness run there. |
| FR-003 | The use runs only on `Ok` with `ResourceRuling::Permit`; its result is returned beside the record; no refund path exists. |
| FR-004 | Same tables; `write` refuses version 1; `anchored_resource.rs`; shared-ledger test with `handfest check`, `revoke` and `audit`. |
| FR-005 | `screen_resource` before the view, judged in the appending transaction; rejudged at commit and before row 9; `record_resource_unverified` with no mandate ID; every other refusal names `mandate_id` of every grant in the order given. |
| FR-006 | `Caller` and `Operation` are separate types; `tenant_mismatch` compares `Option<TenantId>` for equality. |
| FR-007 | `TrustBinding::admit`, the existing rules and causes, at row 8; `authorize` and `forecloses` behave as before. |
| FR-008 | One-definition registry; `check_profiled_scope` over every hop before the view. |
| FR-009 | The view type is the `FactProvider` and the first argument of the use; it is dropped on every way out, also on unwinding; no lock is held across open, observe or use. |
| FR-010 | `Permit<'call>`; compile pairs. |
| FR-011 | A duties section in the embedding guide, the wait duty of clock, authenticator and witness among them, each held by the document check. |
| FR-012 | `ResourceRefusal` and the closed `RefusalCause`, filled by the judgment that sealed the receipt, also for an unverified chain. |
| FR-013 | `DecisionRecord` and the three pure functions; `build_denial_receipt_v2` for pre-gate records. |
| FR-014 | Unit errors for view and source; manual redacted `Debug` for `DecisionRecord` and `GateOutcome`, which needs no `Debug` of the use's types; no `Debug` that prints usage on `ResourceState` or the ledger's `Recorded`; canary tests. |
| FR-015 | The example and its fixtures; existing example definitions are not touched. |
| FR-016 | Guide and its index, trust policy, receipt, profile, security model, status and `ARCHITECTURE.md` documents; the statements of the table above; the HF-202 check restated; proposed `scripts/check-hf203-documents.py`, which requires the new statements and the absence of the false ones. |
| FR-017 | Additive API, unchanged frozen vectors and existing tests, unchanged `Cargo.toml` and `Cargo.lock`, unproved points in the delivery record. |

## House rules

| Rule | How the design meets it |
| --- | --- |
| Sound abstractions, dependency inversion | The gate depends on `ResourceLedger`, `Clock` and `FactProvider`; SQLite stays in the ledger crate. |
| Single responsibility | Rules and order in core, row 1 of an unverified chain included; persistence in the ledger; ordering of server code in PEP. |
| DRY, one model | Existing facts, policy, receipt and typed errors; one judgment for gate and replay; one append-and-charge function; one scope check. |
| YAGNI | No host trait for opening views, no accessor on the gate's ledger or on a binding's tenant, no stored-input format, no new error type. |
| Complexity and size | New modules; no file passes 800 lines (ledger `lib.rs` has 765 and gains only declarations and exports). `GateCall` keeps `enforce` within seven parameters. No `#[allow]`. |
| Pure core, fail closed | Core reads no clock and draws no randomness. Every error runs no use. |
| Deterministic, AI-native | Exact comparisons; typed outcomes; agents are ordinary actor keys. |
| Zero new dependencies | None. |

Exceptions: none to a house rule. Two points a reviewer should see: shared functions of `evaluation.rs`, `write.rs` and `trust.rs` are edited by small extractions, because a copy would break DRY; and a permitted call takes the ledger's exclusive lock twice.

## Verification

Commands and the guard-trial procedure are in the [quickstart](quickstart.md); proposed files are listed in [repos.yaml](repos.yaml). Each guard is removed alone on a disposable copy and the named test must fail. Coverage counts only lines and branch arms this story adds or changes.

Each trial edits a disposable copy so that it still compiles; a `compile_fail` pair is shown by its rejected program starting to compile. The types already fix some orders: `open` is `FnOnce`, the use takes the view and the ledger takes facts, not a source. Their trials relax that type on the copy too.

| ID | Deterministic evidence (proposed test files) | Guard removed on the copy |
| --- | --- | --- |
| SC-001 | `resource_gate_tests`: an order log reads open, observe, commit, use, release; a read-only handle inside the use finds receipt and charges at both hops; `authorize_profiled_v2` on the returned inputs gives the receipt. | Before `record_resource_decision`, run the use with a permit over a receipt judged in memory. Relax `open` to `Fn`, drop the view after observing and open another for the use. |
| SC-002 | `write_resource_tests`: at each fault step from `RevocationsRead` to `CommitReport`, receipt and charge are both present or both absent, no permit returns and no error says nothing was recorded. `resource_gate_tests`: a ledger wrapper that commits and then errs, a failing witness anchor and an unpublished checkpoint run no use and release the view; a use that errs or panics leaves one receipt and charge and a released view, and the next call is judged with that charge; a panicking view or source leaves neither. | On a ledger error, run the use with a permit judged in memory. Apply the counters in a second transaction after the commit. |
| SC-003 | `resource_ledger_tests` (witnessed permit checkpointed, later witnessed write accepted); `write_resource_tests` (a version 1 file on an unclassified handle gives `TransitionRequired`, bytes unchanged); CLI `resource_gate_ledger_tests` (`check` records code 30, `revoke` refuses the next call, `audit` passes, a version 1 ledger does not open for the gate). | Anchor no resource permit. Remove the layout check of the shared `write`. |
| SC-004 | `resource_gate_order_tests`: one case per row 1 to 8 and each adjacent pair; counters show no view and no source call; advancing clock; forged stored revocation on rows 1 and 2; out-of-range clock on row 1. Exact mandate IDs on every receipt, at rows 1 and 2 too, all of a delegated chain in order, with a widened child and a reversed chain among the row 2 cases; none for an unverified envelope, which is still recorded beside a forged stored revocation. `resource_judgment_tests` holds the same order and IDs in core, an empty chain included. | Each row's check. The screen judges rows 1 and 2 only. Pair the reason of one clock reading with the receipt of a second. Name no ID, or only those before the failing hop, at rows 1 and 2. Skip authentication in the screen. |
| SC-005 | `resource_example_tests`: child reads the code; headers, body and outside message refused with no view; widened child refused at row 2 and recorded. | `check_profiled_scope`. |
| SC-006 | `resource_gate_tests`: view unavailable, with and without a revocation recorded by `open`, the latter naming every mandate ID; an `open` that moves the clock out of range and fails records row 3 with code 4; every observation refusal; a fact stale at commit; exhausted limit; failed condition. | Build row 9 without judging rows 1 to 8 again. Judge the commit at the screen's time. Name no ID at row 9. |
| SC-007 | `resource_gate_tests`: `try_lock` probes from source, commit-time clock and use are blocked, and succeed after a permit, a refusal and an error; a snapshot view ignores a change. | Relax `open` to `Fn`, drop the view after observing and open another for the use. |
| SC-008 | `resource_gate_tests`: a second gate on another handle permits during observation and the first call is exhausted; a revocation during observation refuses; a write from the commit-time clock is busy. | The ledger method takes a function for the facts and calls it inside the transaction. Carry usage, or revocations, from the screen. |
| SC-009 | Documentation tests on `Operation` and `Permit`, each pair differing in one expression: `Operation` given `actor_key`, `tenant` or `facts`; `Permit { ..permit }` outside the gate; a `Clone` bound on `Permit`; the permit assigned to a variable outside the use. | Add the named member to `Operation`. Make every member of `Permit` public. Derive `Clone`. Give the use one lifetime that the caller chooses. |
| SC-010 | `resource_judgment_tests` and `resource_gate_order_tests`: exact cause fields per category, revoked mandate and key at a middle hop; byte reproduction of a permit and each denial kind, and a changed input changes it. | The `ProfiledSink` override of `fail_precondition`. Keep only the extra revocations, or no usage, in the record. |
| SC-011 | `resource_gate_tests`: canaries raw and hex searched in receipts, stored reasons, refusals, errors and debug forms; the debug form of a record is asserted whole, so it shows no observation and no usage total. | Derive `Debug` on `DecisionRecord` or on `GateOutcome`. Put a value in a reason. |
| SC-012 | `resource_example_tests`: each expressible case through both adapters on equal ledgers, clocks and blinding; equal verdict, frame bytes, charges and data; no socket type in the sources. | Change one adapter's mapping of tenant or action. |
| SC-013 | `check-hf203-documents.py` and `--self-test`; `check-hf202-documents.py` and `--self-test`; added lines naming an open prompt defect reviewed. | The self-test removes each required statement and restores each false one, one at a time. |
| SC-014 | Format, lint and tests, default and all features; `llvm-cov --branch`; isolated `CARGO_TARGET_DIR`; no existing test file changed; outside failures recorded with owner. | Recorded per row in the delivery record. |

The error codes of `compile_fail` pairs are notes: stable rustdoc does not check them, so each pair rests on differing in one expression. Delivery records the diagnostic of the pinned compiler.

The [recheck list](contracts/README.md#other-unmerged-stories) names every place to repeat for HF-907, HF-904, HF-205, HF-212, HF-911 and HF-103. Stale and left alone: [product brief](../../docs/product-brief.md) lines 130, 136, 252, 272, 274, 275, 278 and 288, and the line links that this story shifts, into core `gate.rs` (lines 272 and 287) and ledger `write.rs` (lines 44 and 327); [P-256 review packet](../../docs/reference/p256-review-packet.md) digest and expected-result rows for core `gate.rs` and `gate/evaluation.rs`, and its file list, which does not name the new `gate/evaluation/scope.rs` that takes checks out of a listed file. The corrected comment in core `receipt/mod.rs` keeps its number of lines, so the brief's line link into that file does not shift, and the packet does not list it. `scripts/check-review-packet.py` already fails at the base.
