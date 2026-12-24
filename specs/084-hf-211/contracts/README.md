# HF-211 contracts · Interfaces, refusals, the proposed server and rechecks

**No server described here exists, and Brokkr supports none of it.** The interface is that of an example. The server contract is a proposal.

## Interface

### The example (proposed `crates/handfest-pep/examples/run_broker/`)

No library item is added. Names are the design's; signatures are abbreviated.

```rust
// mapping.rs
const PROFILE_ID: &str = "broker.runs.v1";
const PROFILE_SHA256: &str = "sha256:...";          // literal, of broker-runs-v1.json
enum Effect { View, Claim, Append, Cancel }
enum Kind { Queue, Run }
enum Precondition { Exists, WaitingEntry, NotCancelled, Assigned, HeadStored }
fn map(operation: &str, realm: &str, name: &str) -> Option<Mapped>;

// broker.rs
struct Request { operation, realm, name, head: Option<u64>, line: String, claims: BTreeMap<String, String> }
enum Reply { Refused, Viewed(RunView), Claimed(String), Appended(u64), Cancelled }
enum BrokerError { UnknownRealm, Ledger(LedgerError), ChangeFailed(StoreFault) }
Broker::new(ledger_path, policy, realms, clock, store) -> Result<Broker<C>, ..>
broker.handle(&Caller, &[SignedMandate], &Request, EvidenceBlinding) -> Result<Reply, BrokerError>

// store.rs
enum Step { Lookup, Hold, Observe, Change, Release }
Store watcher: Fn(Step) -> Result<(), StoreFault>
```

### Outcomes

| Case | Returned | Recorded | Charged | Store |
| --- | --- | --- | --- | --- |
| Caller without a realm or gate | `UnknownRealm` | nothing | nothing | not looked up |
| Unmapped operation or malformed name | `Refused` | `unmapped_operation`, code 1 | nothing | not looked up |
| Unverified envelope | `Refused` | `chain_unverified` or `tenant_mismatch`, code 1 | nothing | not looked up |
| Refusal of the gate before the view | `Refused` | the gate's reason and code | nothing | not looked up |
| Unmet precondition, held queue or run, failed lookup, failed read of the label | `Refused` | `resource_unavailable`, code 1, or an earlier reason that arose in between | nothing | unchanged |
| Signed condition or limit fails, a condition on a label the store does not hold among them | `Refused` | the gate's reason and code | nothing | unchanged |
| Ledger error at any step | `Ledger` | unknown | unknown | unchanged |
| Permit, change succeeds | the effect's reply | permit | as the receipt | changed or disclosed |
| Permit, change fails | `ChangeFailed` | permit | as the receipt, no refund | unchanged in the fixture; unknown in general |

The codes of the specification's cases: unmapped 1, unverified 1, other revision 1 (`profile_unknown_revision`), widened child 1 (`attenuation_failed`), revoked 9, action not in the grant 14, resource not in the grant 15, failed condition 19, no call left 21, trust policy 29, unavailable 1.

`Refused` carries no reason. A repeated request is a new decision.

### Proposed contract for a server

**Proposed. Brokkr does not support it, and nothing consumes it.** At delivery it becomes `docs/reference/run-broker-contract.md`.

A server would have to **supply**: authentication of every caller, giving one actor key and one realm; one hold for each queue and run, shared by every endpoint over that store, that makes a change of what a decision reads impossible until its own change has ended; and a fresh blinding value of 32 bytes for each decision.

It would have to **hold**: the runs, queues, assignments, heads, cancellations and platform labels, under names that it never uses again for something else and compares byte for byte; the trust policy; for each definition revision it serves, one table, that definition and their gates as one unit behind its own endpoint or deployment; and one ledger for all writers of a grant, apart from the transaction of its own store.

It would **never**: let a client or worker host reach the store by another path, or write the policy, definition, mapping or ledger; take a caller, realm, assignment or platform label from the request it is deciding; act for an operation that its table does not hold; use a table with a gate of another definition, or pick the pair from anything in a request, its grants included; act after a read of its own state has failed, whether or not a grant needs that value; change or disclose before a committed permit, or keep a permit for later; append to or cancel a run that has ended; or change a table without a new definition revision.

It also keeps every duty of HF-203's [embedding guide](../../../docs/guides/embedding-facts.md#your-duties-to-the-gate), bounded waits and the wait rule of the clock, authenticator and witness among them. It has to bound its request rate, since each refusal adds a ledger row. Handfest checks none of this.

## Compatibility

* Additive only. No library source, manifest, lock file, command, ledger schema, receipt frame, code, digest or frozen vector changes, and there is no migration.
* The example writes the ledger that the shipped commands write. A version 1 ledger does not open for it. `handfest check` and the three proxies still refuse its profiled grants.
* A grant signed for `broker.runs.v1` pins one digest. A change of an operation, resource form, fact or precondition is a new revision that the issuer signs into new grants.
* A second revision, when there is one, is a second endpoint or deployment over the same store, holds and ledger. A grant of one revision is refused by the other as `profile_unknown_revision`. Only version 1 is built.
* Two existing documents gain lines: the status page and the guide index. The restated sentence is in the [plan's table](../plan.md#sentences-and-comments-made-false).
* Nothing here is a claim about Brokkr's interfaces.

## Rechecks with other stories

The base is `0c6879f`. HF-206, HF-207 and HF-212 were read at `refs/operator/`; HF-204 and HF-208 have no ref. No code is copied. Each row is repeated on the tree that holds both changes, whichever merges first. `run_broker` names the example directory; its test targets are `run_broker_mapping_tests`, `run_broker_tests` and `run_broker_ledger_tests`.

**Status page and guide index.** This story restates the introduction of `docs/status.md`, adds a status row there and a row to `docs/guides/README.md`. Another story that edits either has to keep both sets of additions: one introduction that names each, and every row. `check-hf211-documents.py` holds the words of the introduction that name HF-211, the old ending's absence, the status row and the index row. After a merge, run it with the document checks of HF-202, HF-203, HF-205 and of the other story. At their refs, HF-207 and HF-212 add to the same introduction and HF-206 edits the status page.

| Story | Places | Recheck |
| --- | --- | --- |
| HF-103 | `crates/handfest-http/tests/hf903_http_tests.rs`; `run_broker_tests`, `docs/status.md` and `docs/guides/README.md` if it edits them | It owns the load-sensitive target, which this story does not change; a failure there is recorded as HF-103's. Repeat the concurrent claim under its changes. |
| HF-204 | `run_broker/mapping.rs`, `broker-runs-v1.json`, `store.rs`, `docs/guides/run-broker.md`, `docs/status.md`, `docs/guides/README.md` | A list operation is a new row and a new revision. The statement that a claim takes the broker's pick without reading the grant stays unless a later story searches the queue. |
| HF-205 | `run_broker/broker.rs` (`handle`), pep `resource.rs`, the guide, `docs/status.md` | The example presents one chain for each call. If selection admits profiled grants, the claim and append grants could be chosen for a host, and the one-chain statement changes. |
| HF-206 | `run_broker/fixture.rs`, `run_broker_tests`, the guide, `check-hf211-documents.py`, ledger `write_resource.rs`, `docs/status.md`, `docs/guides/README.md` if it adds a row | A claim grant with a limit over a period must be derived and charged on the gate's write path, or be refused there. The statement that a limit is for the lifetime of the grant changes, with its required sentence. The example's grants keep their meaning. |
| HF-207 | `run_broker/broker.rs`, `run_broker_tests`, `run_broker_ledger_tests`, `docs/status.md`, the contract page, `docs/guides/README.md` if it adds a row | A repeated claim has no identity and is charged again. Run the example, its tests and `audit` on a ledger before and after the opt-in upgrade. |
| HF-208 | `run_broker/broker.rs`, `mapping.rs`, the guide and contract page, `docs/status.md`, `docs/guides/README.md` | Following a run is a stream. `run.view` is one read decided at its time; a follow operation is a new row with its own rechecks. |
| HF-212 | `run_broker/broker.rs` and `store.rs`, core `gate/resource.rs`, ledger `write_resource.rs` and `sqlite.rs` (`record_denial`), pep `lib.rs`, `docs/status.md`, `specs/architecture.md`, `docs/guides/README.md` if it adds a row | A replay of a broker refusal needs to know that the view did not open; the precondition itself is only in the broker's log. An unmapped denial has no recorded inputs and is written outside the gate. Check both against its capture and its statements about what is replayed. Both stories edit the status introduction. |
