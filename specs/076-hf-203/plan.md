# HF-203 design · Enforce a grant on a resource your own server holds

## Approach

Add one enforcing call, `ResourceGate::enforce` in `handfest-pep`, over one pure judgment in `handfest-core` and one write path in `handfest-ledger`. It reuses HF-201's definition, HF-202's facts and source interface, HF-108's policy, the version 2 receipt and the HF-110 tables. There is no new receipt code, receipt version, ledger schema, dependency or network access. [Specification](spec.md) · [Alternatives](research.md) · [Data](data-model.md) · [Interfaces](contracts/README.md) · [Proof](quickstart.md)

This design rests on source reading at `0a81ec4`, whose product files are those of the planning base `30965c2`. No Cargo toolchain was available to this phase, so no statement here is a build or test result. No requirement defect was found.

This revision follows the corrected specification: a refusal names every grant of the chain (FR-005), [`ARCHITECTURE.md`](../../ARCHITECTURE.md) is in scope (FR-016) and the [recheck rows](spec.md#integration-rechecks) are wider. It also corrects the first design in one place. The gate was to judge the tenant itself for an unverified envelope, which it cannot: the bound tenant of a `TrustBinding` has no public accessor. That refusal is now judged in core and appended by the gate's own ledger trait.

### Current behavior (existing files)

| Path | Symbols and present behavior |
| --- | --- |
| [core `gate/profiled.rs`](../../crates/handfest-core/src/gate/profiled.rs) | `authorize_profiled_v2`, `refuse_before_observations`, `ProfiledInputs`, the private `Recorders`. No policy, nothing stored. |
| [core `gate/evaluation.rs`](../../crates/handfest-core/src/gate/evaluation.rs) | `check_before_observations` covers rows 3 to 6 of the spec's order. `evaluate_mandate` judges `ALLOW` and `ON` after the facts. Runtime and revocation failures reach a sink as a code and a string; the typed value is lost. |
| [core `profile/validation.rs`](../../crates/handfest-core/src/profile/validation.rs) | `resolve_profiled_chain`, the typed `ProfileChainError`, `ResolvedProfiledChain::required_fields`. |
| [core `trust.rs`](../../crates/handfest-core/src/trust.rs) | `TrustBinding::authorize` runs the unprofiled gate first; `admit_resource` and the bound tenant are private, with no accessor. |
| [ledger `write.rs`](../../crates/handfest-ledger/src/write.rs) | `write` opens an exclusive transaction, refuses a version 1 layout and settles a failed commit. `evaluate_in_transaction` authenticates revocations, reads tip and usage, appends and charges. It takes `VerifiedFacts` only. The early denial names `mandate_id` of every grant, which cannot fail. |
| [ledger `anchored.rs`](../../crates/handfest-ledger/src/anchored.rs) | `check_before_write`, `anchor_decision`, `settle`; `anchored_trust.rs` is a child module that reuses them. |
| [pep `facts.rs`](../../crates/handfest-pep/src/facts.rs) | `FactProvider`, `FactQuery`, `FactsUnavailable`, `decide_profiled`, private `all_unknown`. Records nothing. |
| [pep `chain.rs`](../../crates/handfest-pep/src/chain.rs) | `verify_profiled_mandate_chain` also checks structure, so a widened child never becomes a chain that a gate could refuse and record. |
| [`ARCHITECTURE.md`](../../ARCHITECTURE.md) | Section 3 says that each decision runs `authorize_v2_with_reason`; section 4 describes `GateEngine` as the shared enforcement runtime. Neither knows a second write path or gate. |

### The seven design questions

The specification's [clarifications](spec.md#clarifications) give the choices and the rejected alternatives. In the design they become:

1. **Stable view.** Screen (ledger transaction) → open view → observe → decide, charge, commit (ledger transaction) → use → drop view. The server holds the view; the ledger lock is held only inside its two transactions, so the only lock order is view before ledger. The view is the `FactProvider` and the argument of the use, so the call offers no other order. The view must exclude a change in between, by a lock or an immutable version. A failed commit runs no use. A failed use keeps the charge.
2. **Atomic write.** One exclusive transaction reads and authenticates revocations, reads usage and tip, reads the clock, calls the pure judgment and appends receipt, reason and charges. The source is outside it. Inside, everything is judged again except the observation itself.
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

Rows 1, 2 and 9 use `build_denial_receipt_v2` (code 1). Rows 3 to 6 call `check_before_observations`, so their bytes equal those of `refuse_before_observations`. Row 7 is the new `check_profiled_scope`. Row 8 is the policy, code 29. Rows 7 and 8 are sealed with the same recorders as rows 3 to 6, so their evidence digest covers no observation. Rows 10 and 11 and a permit come from the body of `authorize_profiled_v2`, moved into a helper that both call, so a permit has exactly its bytes.

**Mandates on a refusal.** Every receipt of a verified chain names every grant the gate was given, in the order given. Rows 1, 2 and 9 hand `build_denial_receipt_v2` the `HandfestAst::mandate_id` of each grant, from one helper in `gate/resource.rs` that asks for no resolution and has no failure case. Rows 3 to 8 and 10 to 11 seal with the resolved `chain_ids`, which are the same hashes. An empty chain names none, and so does an unverified envelope.

**Changes to shared core code**, each a move or an addition that leaves existing output as it is:

* The `ALLOW` and `ON` checks move from `evaluate_mandate` to proposed `gate/evaluation/scope.rs`; `evaluate_mandate` calls them, and `check_profiled_scope` runs them over every hop, root first.
* `EvalSink` gains `fail_precondition(cause, code, reason)`, which by default calls `fail`. The runtime and revocation branches call it. Only `ProfiledSink` keeps the cause. The member `refusal` of `ProfiledDenial` becomes one `RefusalCause`, which every profiled denial has: a profile refusal, a proof error, a revocation, or `Operation` from `fail`, whose only caller on the profiled path is the check of the request's syntax. So no cause is derived from a code and no branch is unreachable. `authorize_profiled` and `authorize_profiled_v2` still publish only a profile refusal.
* `TrustBinding` gains crate-private `tenant` and `admit`; `authorize` calls `admit`.

**Ledger.** Proposed `resource.rs` holds `ResourceCall`, `UnverifiedCall`, `ResourceLedger` and `TransactionalResourceLedger`. `ResourceLedger` is the only way the gate appends, the unverified envelope included, and asks for no `ReceiptLedger` method. Proposed `write_resource.rs`, a child module of `write`, implements them for `SqliteLedger`: it reuses `write`, so version refusal, commit settlement and fault seams are the existing ones. The append-and-charge lines of `evaluate_in_transaction` move into one function that both paths call. Proposed `anchored_resource.rs`, a child of `anchored`, implements `ResourceLedger` with the existing checkpoint hooks: a denial runs the pre-write check, a permit is also anchored. The ledger computes the judgment itself from the question; a caller cannot hand it a receipt.

**Gate (proposed `crates/handfest-pep/src/resource.rs`).** `ResourceGate::new(policy, reference, definition, ledger, clock)` builds a registry of exactly that one definition. `enforce` runs the order of question 1; `refuse_unverified` calls `record_resource_unverified`, whose transaction reads the clock and the previous entry and no revocation, and records `tenant_mismatch` if row 1 fails and `chain_unverified` otherwise. `chain.rs` makes the envelope-only verification public as `verify_mandate_envelopes` and `verify_mandate_envelopes_with`; every consumer of its result checks structure itself. `Permit<'call>` has private members, no `Clone`, and reaches the use through a higher-ranked bound.

**Example.** Proposed `crates/handfest-pep/examples/resource_server/`: a server core with synthetic messages and a locking view, a REST-shaped and an MCP-shaped adapter, its own definition and a demo. It uses `serde_json`, which the crate already has, and fixed seeds for disposable keys. Its demo draws blinding values from `/dev/urandom` and stops if that fails.

**Documents.** `ARCHITECTURE.md` gets the gate's write path in section 3 (a screening transaction that appends only a refusal, then a commit transaction that judges with the resource functions of core, appends and charges, witnessed or not), the gate beside `GateEngine` in section 4 with the statement that no shipped enforcement point uses it, the order in which the gate applies a policy in section 1, and the new names in the crate table. Its statements about open prompt defects stay as they are. The receipt reference also restates that code 29 comes only after a permit, which the gate makes false. `check-hf203-documents.py` holds the new statements of every document FR-016 names, this one included.

### Trust boundaries, errors, compatibility

The gate trusts the server: its verifier, authentication, view, clock, ledger choice and use. It does not trust the operation's strings, the grants before they pass the rows, or stored revocations before authentication. Server code that runs inside a ledger transaction is the clock, the revocation authenticator and the witness, and no other.

Construction fails with the existing `ProfileRegistryError`, a call with the existing `LedgerError`; no error type or variant is added. An error at or after a commit does not claim that nothing was recorded, and no use runs after any error. A server-written `ResourceLedger` owes the same atomicity as `ReceiptLedger`; the compiler cannot enforce it.

All public additions are additive and no migration is needed. Interfaces, the refusal table and the compatibility notes are in the [contracts](contracts/README.md).

### Order of work

Commit each group when its tests pass: (1) core moves and `fail_precondition`, with the existing vectors unchanged; (2) core judgment and replay tests; (3) ledger write path, fault and witness tests; (4) gate, loader and gate tests; (5) example and fixtures; (6) documents, check scripts, shared-ledger CLI test, coverage and guard trials. Tasks record only proven work, within the 7,200 second attempt limit.

### Requirements

| ID | Design decision and evidence |
| --- | --- |
| FR-001 | `ResourceGate::new` requires policy binding, definition, ledger and clock; `enforce` runs the order; no member of `GateCall` carries time, usage or previous hash; no unpinned constructor. |
| FR-002 | `record_resource_decision` in one exclusive transaction; the clock is a function the ledger calls inside it; view, source and use have no way into it. |
| FR-003 | The use runs only on `Ok` with `ResourceRuling::Permit`; its result is returned beside the record; no refund path exists. |
| FR-004 | Same tables; `write` refuses version 1; `anchored_resource.rs`; shared-ledger test with `handfest check`, `revoke` and `audit`. |
| FR-005 | `screen_resource` before the view, judged in the appending transaction; rejudged at commit and before row 9; `record_resource_unverified` with no mandate ID; every other refusal names `mandate_id` of every grant in the order given. |
| FR-006 | `Caller` and `Operation` are separate types; `tenant_mismatch` compares `Option<TenantId>` for equality. |
| FR-007 | `TrustBinding::admit`, the existing rules and causes, at row 8; `authorize` and `forecloses` behave as before. |
| FR-008 | One-definition registry; `check_profiled_scope` over every hop before the view. |
| FR-009 | The view type is the `FactProvider` and the first argument of the use; it is dropped on every way out, also on unwinding; no lock is held across open, observe or use. |
| FR-010 | `Permit<'call>`; compile pairs. |
| FR-011 | A duties section in the embedding guide, each duty held by the document check. |
| FR-012 | `ResourceRefusal` and the closed `RefusalCause`, filled by the judgment that sealed the receipt, also for an unverified chain. |
| FR-013 | `DecisionRecord` and the three pure functions; `build_denial_receipt_v2` for pre-gate records. |
| FR-014 | Unit errors for view and source; manual redacted `Debug` for `DecisionRecord` and `GateOutcome`, which needs no `Debug` of the use's types; no `Debug` that prints usage on `ResourceState` or the ledger's `Recorded`; canary tests. |
| FR-015 | The example and its fixtures; existing example definitions are not touched. |
| FR-016 | Guide and its index, trust policy, receipt, profile, security model, status and `ARCHITECTURE.md` documents; the HF-202 check restated; proposed `scripts/check-hf203-documents.py`. |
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

| ID | Deterministic evidence (proposed test files) | Guard removed |
| --- | --- | --- |
| SC-001 | `resource_gate_tests`: an order log reads open, observe, commit, use, release; a read-only handle inside the use finds receipt and charges at both hops; `authorize_profiled_v2` on the returned inputs gives the receipt. | Run the use before the decision write; drop the view before the use. |
| SC-002 | `write_resource_tests`: each fault step from `RevocationsRead` to `CommitReport` leaves neither or reports an error claiming neither. `resource_gate_tests`: a ledger wrapper that commits and then errs, a failing witness anchor and a failing publication run no use; a use that errs or panics leaves one receipt and charge and a released view, and the next call is judged with that charge; a panicking view or source leaves neither. | Run the use on an error; charge outside the transaction. |
| SC-003 | `resource_ledger_tests` (witnessed permit checkpointed, later witnessed write accepted); `write_resource_tests` (a version 1 file on an unclassified handle gives `TransitionRequired`, bytes unchanged); CLI `resource_gate_ledger_tests` (`check` records code 30, `revoke` refuses the next call, `audit` passes, a version 1 ledger does not open for the gate). | Anchor no resource permit; open the transaction without the layout check. |
| SC-004 | `resource_gate_order_tests`: one case per row 1 to 8 and each adjacent pair; counters show no view and no source call; advancing clock; forged stored revocation on rows 1 and 2; out-of-range clock on row 1. Exact mandate IDs on every receipt, at rows 1 and 2 too, all of a delegated chain in order, with a widened child and a reversed chain among the row 2 cases; none for an unverified envelope, which is still recorded beside a forged stored revocation. `resource_judgment_tests` holds the same order and IDs in core, an empty chain included. | Each row's check; skip the screen; take the reason from an earlier reading; name no ID, or only those before the failing hop, at rows 1 and 2. |
| SC-005 | `resource_example_tests`: child reads the code; headers, body and outside message refused with no view; widened child refused at row 2 and recorded. | `check_profiled_scope`; load with the structure-checking loader. |
| SC-006 | `resource_gate_tests`: view unavailable, with and without a revocation recorded by `open`, the latter naming every mandate ID; every observation refusal; a fact stale at commit; exhausted limit; failed condition. | Rejudging before row 9; judging the commit at the screen's time; name no ID at row 9. |
| SC-007 | `resource_gate_tests`: `try_lock` probes from source, commit-time clock and use are blocked, and succeed afterwards; a snapshot view ignores a change. | Release the view before the use; open a second view for the use. |
| SC-008 | `resource_gate_tests`: a second gate on another handle permits during observation and the first call is exhausted; a revocation during observation refuses; a write from the commit-time clock is busy. | Observe inside the transaction; carry usage or revocations from the screen. |
| SC-009 | Documentation tests on `Operation` and `Permit`: accepted and `compile_fail` pairs that differ in one expression. | Make a member public, add `Clone`, or bind the use to one outer lifetime. |
| SC-010 | `resource_judgment_tests` and `resource_gate_order_tests`: exact cause fields per category, revoked mandate and key at a middle hop; byte reproduction of a permit and each denial kind, and a changed input changes it. | The `ProfiledSink` override of `fail_precondition`; any replay input. |
| SC-011 | `resource_gate_tests`: canaries raw and hex searched in receipts, stored reasons, refusals, errors and debug forms; the check script finds no print or log macro. | Derive `Debug` on `DecisionRecord` or `GateOutcome`; put a value in a reason. |
| SC-012 | `resource_example_tests`: each expressible case through both adapters on equal ledgers, clocks and blinding; equal verdict, frame bytes, charges and data; no socket type in the sources. | Change one adapter's mapping of tenant or action. |
| SC-013 | `check-hf203-documents.py` and `--self-test`, `ARCHITECTURE.md` among its documents; `check-hf202-documents.py` and `--self-test`; added lines naming an open prompt defect reviewed. | Each statement removed from a copy. |
| SC-014 | Format, lint and tests, default and all features; `llvm-cov --branch`; isolated `CARGO_TARGET_DIR`; no test weakened; outside failures recorded with owner. | Recorded per row in the delivery record. |

The [recheck list](contracts/README.md#other-unmerged-stories) names every place to repeat for HF-907, HF-904, HF-205, HF-212, HF-911 and HF-103. Stale and left alone: [product brief](../../docs/product-brief.md) lines 130, 136, 252, 272, 274, 275, 278 and 288, and the line links that this story shifts, into core `gate.rs` (lines 272 and 287) and ledger `write.rs` (lines 44 and 327); [P-256 review packet](../../docs/reference/p256-review-packet.md) digest and expected-result rows for core `gate.rs` and `gate/evaluation.rs`, and its file list, which does not name the new `gate/evaluation/scope.rs` that takes checks out of a listed file. `scripts/check-review-packet.py` already fails at the base.
