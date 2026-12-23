# HF-211 design · A run broker decided by the resource gate

## Approach

Add one runnable example, `run_broker`, to `handfest-pep`: a synthetic broker in memory that reaches its store only through HF-203's `ResourceGate`. It has a closed table of four operations, one `handfest.domain-profile/v1` definition pinned by a literal SHA-256, one gate for each realm and, for an operation the table does not hold, the ledger's public `record_denial`. No library source, grammar, ledger schema, receipt field, refusal code, command or dependency changes, so no operator decision on evidence bytes is needed. [Specification](spec.md) · [Alternatives](research.md) · [Data](data-model.md) · [Interfaces](contracts/README.md) · [Proof](quickstart.md)

**The broker server does not exist and Brokkr supports none of this.** Everything about a server is a proposal.

This design rests on source reading at `11851b5`, whose files outside this change directory are those of the planning base `0c6879f`. No Cargo toolchain is available to this phase (`cargo` and `rustc` are not found), so no statement here is a build or test result and every claim about what compiles is an inference. Issues 61 and 1463 were not read, for lack of network access. No requirement defect was found.

The main tradeoff is **the order of the gate and the broker's own transaction**: the charge commits first. A broker change that fails or is interrupted leaves a charged permit with no effect and no refund. The other order could leave an effect with no record, or beyond a limit.

### Current behavior (existing files)

| Path | Symbols and present behavior |
| --- | --- |
| [pep `resource.rs`](../../crates/handfest-pep/src/resource.rs) | `ResourceGate::new`, `enforce`, `refuse_unverified`, `Operation`, `Caller`, `GateCall`, `ViewUnavailable`. One policy, one definition, one ledger handle. No access to the gate's ledger. |
| [core `gate/resource.rs`](../../crates/handfest-core/src/gate/resource.rs) | `screen_resource` judges tenant, grants, clock, proofs, actor, revocations, request, signed `ALLOW` and `ON`, then the trust policy, before anything is opened. A view that does not open is recorded as `resource_unavailable`, code 1. |
| [ledger `sqlite.rs`](../../crates/handfest-ledger/src/sqlite.rs) | Public `record_denial(chain_ids, request, now, reason)` appends a denial with code 1 and charges nothing. It reads no stored revocation. |
| [core `profile/decode.rs`](../../crates/handfest-core/src/profile/decode.rs) | Several actions, two resource kinds and a `str` fact with no unit fit the schema as it is. Action meanings are free text on one line. |
| [core `ast/mod.rs`](../../crates/handfest-core/src/ast/mod.rs) | `glob_matches` lets `*` span `/`. A pattern without `*` matches one string. |
| [core `trust.rs`](../../crates/handfest-core/src/trust.rs) | `TrustPolicy::bind` pairs a policy with one tenant. `TenantId::parse` accepts exactly the name form of the specification. |
| [core `lattice/mod.rs`](../../crates/handfest-core/src/lattice/mod.rs) | A child must keep the parent's definition, narrow `ALLOW`, `ON` and conditions, and carry a call limit no higher than the parent's. |
| [`examples/resource_server`](../../crates/handfest-pep/examples/resource_server/server.rs) | HF-203's example: a view is a lock taken with `try_lock`, and tests include its modules by path. |

### The nine design questions

1. **Mapping and its versions.** A closed table in code, not a file an operator edits, because repointing a row would change what a signed grant permits. Each row carries the operation name, its effect, its action, its resource kind, a summary and its preconditions. The definition's meaning of each action is composed from the row, and a test compares the two. So a row cannot change without new definition bytes, and new bytes cannot load under the literal digest. A new version is a new table with a new definition revision and new grants. **Each table is used only with the gates of its own definition, never one table with another's gate.** While old grants live, a server keeps the old table, definition and gates as one unit behind its own endpoint or deployment, beside the new one. The server's configuration fixes the pair of each endpoint; nothing in a request, its grants included, chooses it. A grant sent to the other endpoint is refused as `profile_unknown_revision`, uncharged. All endpoints over one store share its holds and one ledger. An old grant keeps the old preconditions until its endpoint is retired, and after that permits nothing.
2. **Names.** `realm/<realm>/run/<run>` and `realm/<realm>/queue/<queue>`, each name accepted by `TenantId::parse`, so none holds `/` or `*`. A pattern without `*` covers one resource; a whole realm name and its `/` before any `*` covers no other realm; a queue selector never covers a run because the kinds differ. `realm/*` and `realm/alpha*` do span realms, as the signed text says, so isolation also rests on the policy's tenant and on the broker's lookup, each sufficient alone.
3. **Trusted facts.** The broker establishes the caller's key and realm from its own authentication, and assignment, stored head, cancellation and platform label from its store under its hold. The client supplies the operation name, the names, the head it states, the content it appends and its grants; none is trusted. Platform is the one fact of the definition. Assignment, head and cancellation are preconditions, because a condition that a grant may omit cannot protect them.
4. **Profile.** Yes: HF-201's definition and HF-104's delegation checks, with no new grammar. A condition cannot compare a fact with the acting key, and a call limit counts every allowed operation, so assignment is a precondition and claims get their own child grant.
5. **Gate and transaction.** Screen (ledger transaction) → look up and take the hold → check preconditions and read the label → the gate asks the view for it → decide, charge, commit (ledger transaction) → change or disclose → release. A failure before the commit permits, charges and changes nothing. That includes a failed read of the label: the gate alone would permit a grant that needs no fact after a source failed, so the broker reads while it opens the view, and a failed read is a view that did not open. A ledger error leaves the store unchanged and the ledger state unknown. After the commit a failed, unconfirmed or interrupted change keeps the charge; the store is unchanged or unknown to the caller, and nothing reconciles the two.
6. **Narrowing.** The operator issues the worker host a child grant for claims (`broker.queue.claim`, queues of `alpha`, `LIMIT 2 calls`, no further delegation) and a second child for appends (runs of `alpha`, with a call limit because the parent has one). The parent's limit counts the calls of all its children, appends included.
7. **Home.** An example of `handfest-pep`, beside `resource_server`, with its tests. A library module or a new crate would publish an interface for a server that does not exist.
8. **Brokkr side.** The duties are in [the contract](contracts/README.md#proposed-contract-for-a-server), marked as proposed, with their own page at delivery. Nothing consumes it.
9. **Evidence.** A run of the example and its tests shows what Handfest decides, records and charges against a fixture that behaves. It shows nothing about a real server's authentication, isolation, transaction, crash behavior, labels, assignment, other paths to its runs, clock or shared ledger. The delivery record keeps the two apart.

### Design

All paths here are proposed, under `crates/handfest-pep/examples/run_broker/`.

**`mapping.rs`.** `PROFILE_ID`, the literal `PROFILE_SHA256`, the definition bytes and the closed table:

| Operation | Effect | Action | Kind | Preconditions |
| --- | --- | --- | --- | --- |
| `run.view` | `View` | `broker.run.view` | `run` | `Exists` |
| `queue.claim` | `Claim` | `broker.queue.claim` | `queue` | `Exists`, `WaitingEntry` |
| `run.append` | `Append` | `broker.run.append` | `run` | `Exists`, `NotCancelled`, `Assigned`, `HeadStored` |
| `run.cancel` | `Cancel` | `broker.run.cancel` | `run` | `Exists`, `NotCancelled` |

`map(operation, realm, name)` returns the row with a parsed realm and name, or nothing. It is the only source of an action. A row composes its own meaning as `Broker operation <operation>: <summary>. Resource realm/REALM/<kind>/NAME. Only if <precondition words>.` `Effect`, `Kind` and `Precondition` are enums matched without a wildcard.

**`broker-runs-v1.json`.** ID `broker.runs.v1`; the four actions with those meanings; resources `queue` and `run`, both with `id_scope` `realm/*`; the fact `work.platform`, type `str`, no unit, producer `broker.store`. A `.gitattributes` beside it keeps its line ends, since the digest covers the bytes.

**`store.rs`.** Each realm has queues and runs. A queue is a lock over its waiting entries, each with a run name, a platform label and the empty slot of that run. A run is a filled slot with a lock over its assignment, label, cancellation and lines; its head is the number of lines. A queued entry is therefore not yet a run. Each operation takes exactly one hold, without waiting: the queue for a claim, the run for the others. A claim moves the front entry into its slot, which cannot fail and cannot replace a run. The store reports the steps `Lookup`, `Hold`, `Observe`, `Change` and `Release` to a watcher that may fail a lookup, a read or a change. The demo prints the steps; tests use them to order, to inject faults and to read the ledger at a step.

**`broker.rs`.** `Broker` holds a `BTreeMap<TenantId, ResourceGate<..>>` over one ledger file, one further ledger handle for unmapped denials, a clock and the shared store. `handle(caller, grants, request, blinding)` does, in order:

1. Take the gate of the caller's authenticated realm. A caller with no realm or no gate is turned away, with nothing recorded.
2. `map` the operation and names. If that gives nothing, record `unmapped_operation` with the fixed request words `broker.unmapped`, `unmapped`, `unmapped`, the caller's key and no mandate ID.
3. Verify the envelopes; on failure call `refuse_unverified`.
4. `enforce`. Opening reports `Lookup`, requires that the resource's realm is the caller's and looks the name up in the caller's realm: a queue, or a run, which is a filled slot. That settles `Exists`, which holds from then on, since no queue or run is removed. It then takes the hold and, **under the hold**, judges the waiting entry of a queue, or a run's cancellation, assignment and head, and reads the label of that run or entry (the step `Observe`). Every failure, the failed read among them, is `ViewUnavailable`, and the typed cause goes to the broker's own log.
5. The view is the fact source: it answers the gate with the label it read, stamped with the clock at that read and a limit of 30 seconds, or with an explicit unknown where the store holds none. Its `observe` cannot fail.
6. The use performs the effect that the hold was taken for, and nothing else.

A second `Broker` with its own handles serves a concurrent call over the same store. A request has a member for the client's other statements (`claims`), which nothing reads; `#[expect(dead_code)]` with its reason makes the compiler report a read in the example.

**`fixture.rs` and `main.rs`.** Fixed disposable keys for an owner, an operator and two worker hosts, the signed grants, the policy text with one rule for runs and one for queues in each realm (each pattern `realm/<that realm>/*`), and a synthetic store with realms `alpha`, `beta` and `alpha-2` that use the same queue and run names. The demo claims twice, is refused a third claim, appends, is refused a cancel and an enqueue, and prints outcomes and recorded reasons. It draws blinding values from `/dev/urandom` and stops if that fails. It opens no socket.

### Trust boundaries, errors, compatibility, migration

The broker is HF-203's trusted embedding server: Handfest checks neither its authentication, its hold, its use nor that no other path reaches the store. Untrusted are the request and the grants before their envelopes verify. Each realm is guarded twice: the policy's tenant and resource patterns, and the lookup.

A caller is told only that it was refused. `BrokerError` is `UnknownRealm`, `Ledger(LedgerError)` or `ChangeFailed(StoreFault)`; the text of the second says that the ledger state is unknown. The ledger is the version 2 file that the shipped commands write. There is no migration and nothing existing behaves differently. Every authenticated call that reaches step 2 appends a row, so a server has to bound its request rate, as at every enforcement point.

### Sentences and comments made false

Searched: `README.md`, `ARCHITECTURE.md`, `specs/architecture.md`, `docs/guides`, `docs/reference`, the status page, security model, product brief, review packet, `plugins`, `packaging` and the source comments of all crates, for the broker, HF-211, examples, the resource gate, `resource_unavailable`, unopened resources and lists of added capabilities.

| File | Base text | Treatment |
| --- | --- | --- |
| [status page](../../docs/status.md), introduction | "and the choice of one grant among several chains (HF-205) added since." | The list of additions would be incomplete. Restated to add the run broker example (HF-211), with its own row marked as an example of a proposed server. Other stories restate the same sentence: see the [rechecks](contracts/README.md#rechecks-with-other-stories). |
| [product brief](../../docs/product-brief.md), HF-211 row | "Brokkr capability broker integration \| Proposed" | Left alone; refreshed before the release rehearsal. |
| the same, gap row | "None yet. HF-211 proposes the Handfest side." | Left alone. |
| the same, `handfest-mcp` row | "The Brokkr broker adapter is proposed (HF-211)." | Left alone. |

Checked and kept, because each stays true:

| Text | Why |
| --- | --- |
| pep `lib.rs`, "no adapter uses it" | That crate documentation names the shipped MCP, CLI and HTTP adapters. The example is none of them. |
| security model and status page, "No shipped enforcement point uses the gate" | The example is not shipped. |
| `gate/resource.rs`, pep `resource.rs` and the receipt reference, on a resource that "could not be opened" | The broker's view does not open. Its guide says that for this broker the reason also covers its own preconditions, as the embedding guide already allows. |
| [`specs/architecture.md`](../../specs/architecture.md), "Brokkr capability broker integration" | It stands under a roadmap declared historical and not a description of support. |
| comments on a "broker" in pep `secret.rs` and `error.rs`, core `policy.rs` and the plugin guidance | They mean the process that holds credentials or facts. |

The [P-256 review packet](../../docs/reference/p256-review-packet.md) lists no file this story edits, so it gains no stale row. [`ARCHITECTURE.md`](../../ARCHITECTURE.md), the security model and the embedding guide get no edit.

The recheck list for the other stories is in the [contracts](contracts/README.md#rechecks-with-other-stories).

### Order of work

Commit each group when its tests pass: (1) definition, mapping and its tests; (2) store, fixture, broker and the permitted controls; (3) refusals, narrowing, facts, failures and concurrency; (4) demo and the shared-ledger CLI test; (5) documents and their check; (6) gates, coverage, guard trials and the delivery record. A task is marked only when proven, within the 7,200 second attempt limit.

The analysis of `91411c5` returned to this design. The task list and checklist have to carry: the pairing statement in the guide, the contract page and the document check; the label read at the opening, with its guide statement and its cases without a condition; the held-run cases and both new guard removals; and the status page among the recheck places.

### Requirements

| ID | Design decision and evidence |
| --- | --- |
| FR-001 | Closed table; `map` before the gate; `record_denial` with fixed words, the caller's key and no mandate. |
| FR-002 | Literal ID and digest beside the table; meanings composed from rows; the gate refuses any other pin; no request member selects a table; a second revision would have its own endpoint with its own table and gates. |
| FR-003 | Every mapped call with verified grants ends in `enforce`; the hold is taken in `open` and dropped with the view. |
| FR-004 | The version 2 `SqliteLedger` and policy format; CLI test with `handfest revoke` and `handfest audit`. |
| FR-005 | Two child grants in the fixture; proposed `docs/guides/run-broker.md` states the narrowing and the limit and cross-product rules. |
| FR-006 | One refusal test for each, each with a control that differs in that respect alone. |
| FR-007 | Name check by `TenantId::parse`, the two resource forms and kinds; the guide states which patterns span realms. |
| FR-008 | Gate chosen by the caller's realm, that realm's rules naming its own resources, lookup refused outside it. |
| FR-009 | Caller separate from request; facts and preconditions from the held store; a claim takes the front entry without reading a grant. |
| FR-010 | The order and each failure in the guide, the receipt's limits among them. |
| FR-011 | Fault and concurrency tests through the store's watcher. |
| FR-012 | Proposed `docs/reference/run-broker-contract.md`. |
| FR-013 | Proposed `docs/reference/run-broker-delivery.md`, with tested results, what a real integration has to show and operator decisions apart. |
| FR-014 | Only new example, test, script and document files, plus a status row and a guide index row; the two tables above. |

## House rules

| Rule | How the design meets it |
| --- | --- |
| Sound abstractions, dependency inversion | The broker decides through `ResourceGate`, `Clock` and `FactProvider`. It names `SqliteLedger` only where it builds its handles, as the composing program. |
| Single responsibility | Mapping, store, broker, fixture and demo are separate modules. |
| Configuration over code | Meanings, resources and the fact are in the definition, owners in a policy document, authority in signed grants. The operation table is code on purpose: see the exceptions. |
| Composition, closed sets | Operations, kinds, preconditions, steps and causes are exhaustive enums; the watcher is one function. |
| DRY | Name grammar from `TenantId::parse`; one table gives actions, resource forms and meanings. |
| YAGNI | Nothing public in a library; no second revision, server, transport or operation beyond the four. |
| Complexity and size | Five small modules; `handle` takes four parameters; no `#[allow]`. |
| Pure core, fail closed, deterministic | Core is untouched. Unknown operations, names and realms, held locks, store faults and ledger errors all refuse or stop. |
| AI-native | The worker host is an `agent` actor with its own key. |
| 100% coverage, zero dependencies | Counted on the new code; no manifest or lock change. |

Exceptions, for a reviewer to see: the operation table is Rust and not a configuration file, since a table that an operator can edit apart from the signed digest is what FR-002 forbids; the unmapped denial is written on a second ledger handle beside the gates, since a gate offers no entry for it; and `claims` carries an `#[expect(dead_code)]` to show that nothing reads it.

## Verification

Commands and the guard-trial procedure are in the [quickstart](quickstart.md); proposed files are listed in [repos.yaml](repos.yaml). Each guard is removed alone on a disposable copy and the named check must fail. Coverage counts only lines and branch arms this story adds or changes. Concurrent cases are ordered by channels on the store's steps, never by time.

Test files, all proposed: `run_broker_mapping_tests` and `run_broker_tests` in `handfest-pep`, with shared setup in `tests/common/run_broker.rs`, and `run_broker_ledger_tests` in `handfest-cli`.

| ID | Deterministic evidence | Guard removed on the copy |
| --- | --- | --- |
| SC-001 | `run_broker_tests`: for each of the four operations the watcher logs lookup, hold, observe, change and release; a read-only handle finds no new receipt at observe and the permit with its charges at change; the receipt names the action and resource of what changed. | Perform the effect while opening the view, before the decision. |
| SC-002 | `run_broker_mapping_tests`: enqueue, reindex, migrate, an invented name and each malformed realm, queue and run name, under the operator's grant: no `Lookup` step, no charge, a denial with code 1, `unmapped_operation`, the fixed words, no mandate ID and no canary from the request anywhere in the ledger file. | Map an unknown operation to a row. Drop the name check. Record the client's operation name. |
| SC-003 | `run_broker_mapping_tests`: the definition's actions, resource kinds, fact and meanings equal those composed from the table; its digest equals both the literal of `mapping.rs` and one frozen in the test; a gate of a synthetic second revision refuses a version 1 grant and the version 1 broker a second-revision grant, both uncharged. The rule that a table goes only with its own gates is a duty of the contract, held by SC-010, since the example has one table. | Change one row's summary, then one precondition list, without the definition. Change a meaning of the definition and keep the digest. |
| SC-004 | `run_broker_ledger_tests`: broker permit, refusal and unmapped denial on one file; `handfest revoke` of the host's claim grant; the next claim is refused with code 9; `handfest audit` passes and counts every row. | Open the gates' ledger without the authenticator of stored revocations. |
| SC-005 | `run_broker_tests`: two claims with calls charged at both grants, the third `profile_calls_exhausted` with the entry still waiting, then an append that charges no call to the claim grant. | Give the fixture one grant for claim and append with the same limit. |
| SC-006 | `run_broker_tests`: beta, cancel, a child widened in realm, in actions (`broker.*`) and in limit, child revoked, parent revoked, and an envelope whose signature does not verify (`chain_unverified`): the exact cause, reason and code of the specification's failure cases, nothing charged, an equal store snapshot, each beside its permitted control. | Perform the effect without reading the gate's outcome. Then, for each case, remove its one difference and require the case to fail. |
| SC-007 | `run_broker_mapping_tests`: exact patterns for one run, one queue and one realm against `alpha-2`, a longer run name and the other kind (a queue selector whose pattern also matches the run's ID); `realm/*` and `realm/alpha*` cover two realms, are refused by the policy with code 29, and under a broad policy by the lookup with code 1, with the same names in both realms; a caller with no realm, or a realm without a gate, is turned away with nothing recorded. | Give a realm's policy rule the pattern `realm/*`. Drop the realm comparison of the lookup, looking the name up in the caller's realm and then in the resource's. |
| SC-008 | `run_broker_tests`: claims about worker, realm, platform, assignment and head change no outcome; an unknown run and queue, a waiting entry named as a run, another host's run, an unassigned run, append and second cancel on a cancelled run, a stale head, an absent head and an empty queue refuse uncharged with an unchanged store and the exact logged cause; viewing a cancelled run is permitted; a label that differs and a missing one refuse under a platform condition with codes 19 and 38. | Each precondition, one at a time. Observe the label from `claims`. Take assignment or head from `claims`. |
| SC-009 | `run_broker_tests`: a failed lookup refuses uncharged; at each of the four operations a failed read of the label refuses uncharged with `resource_unavailable` under a grant **without** a condition, as under one with it; an append is stopped at observe, and a later one at change, and each time a second broker's cancel and append on that run are refused uncharged before the first one completes; a failing change leaves one receipt, one charge and an equal store, and the repeat is charged again; a forged stored revocation written at the observe step makes the commit a ledger error with an unchanged store; with one waiting entry, a claim made while the first is stopped at observe is refused uncharged and the entry is taken once. | Perform the effect after a ledger error. Change the store before the fault of the change is read. Release the queue lock after copying the front entry. Release the run lock before the change. Turn a failed read into an unknown field instead of a view that did not open. |
| SC-010 | `scripts/check-hf211-documents.py` and `--self-test`: required statements of the contract page (proposed, and Brokkr does not support it; a table only with its own gates; no act after a failed read), of the guide (order and failures, the failed read and the pairing among them; narrowing and naming) and of the delivery record; the status row and the index row; in the status introduction the words that name HF-211, and the old ending `(HF-205) added since.` absent. It does not hold the whole sentence, so another story's addition passes. | The self-test removes each required statement and restores the false sentence, one at a time. |
| SC-011 | A source test that the example names no socket type; format, lint and tests with default and all features; `llvm-cov --branch`; `git diff` shows no change under any `src`, no manifest or lock change and no changed existing test. | Add a socket type to a copy. |
| SC-012 | Every disposable copy has its own `CARGO_TARGET_DIR` outside this checkout and is deleted; outside failures are recorded with output and owner in the delivery record. | Recorded per row. |

A guard whose removal does not compile is replaced by an edit that does; a compile error proves nothing.
