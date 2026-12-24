# Decide in Your Own Server with Your Own Facts

A resource server knows things about a request that the caller must not be able to state: how large an object is, who the recipient of a message is, whether a build passed. This guide shows how such a server decides a request on a grant that pins a [domain profile](domain-profiles.md), with facts it read from its own state, and how it [enforces the decision](#9-enforce-on-your-own-resource) on a resource of its own. Lists and searches over many resources have [a gate of their own](#11-list-and-search-your-own-resources).

## 1. Is this a supported use?

**Deciding is supported.** A server may link `handfest-core` and `handfest-pep` and be the source of the facts that decide a request.

**The decision call alone enforces nothing.** `decide_profiled` records no receipt, charges no quota and does not hold the resource still between the observation and its use. It also does not check who may own the resource. A permit from this call is an answer to a question and not an enforced permission.

**Enforcement goes through the resource gate.** `ResourceGate` decides before your server opens the resource, records and charges the decision, and only then runs your use of it. It filters no rows: **lists and searches go through the list gate**, `ListGate`, in [section 11](#11-list-and-search-your-own-resources). [Section 9](#9-enforce-on-your-own-resource) has its order, your duties and what it leaves unproved. For a caller who waits, a stream or a queued effect, [section 10](#10-recheck-waits-streams-and-queued-effects) adds the wait gate.

**The shipped commands refuse profiled grants.** `handfest check`, `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request` and `handfest-approver` have no profile definitions and refuse such a chain. Nothing in this guide changes that.

## 2. From signed envelopes to a decision

```rust
use handfest_core::profile::{resolve_profiled_chain, ProfileRegistry};
use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::{
    decide_profiled, verify_profiled_mandate_chain, verify_revocations, HostState, SystemClock,
};

// 1. Definitions you chose and reviewed, each under the digest that grants pin.
let registry = ProfileRegistry::build(&[(reference, definition_bytes)])?;

// 2. Verify every signature, what each verifier returned, and the chain structure.
let chain = verify_profiled_mandate_chain(&signed_mandates)?;

// 3. Bind the chain to the one definition that all its grants pin.
let resolved = resolve_profiled_chain(&chain, &registry)?;

// 4. State what only you know. Nothing here has a default.
let revocations = verify_revocations(&signed_revocations)?;
let state = HostState {
    usage: &prior_usage,
    revocations: &revocations,
    prev_receipt_hash,
    blinding: EvidenceBlinding::new(fresh_random_bytes),
};

// 5. Decide. The source is your own implementation of `FactProvider`.
let evaluation = decide_profiled(&resolved, &request, &mut source, &SystemClock, state);
```

`verify_profiled_mandate_chain` makes the same signature and post-verification checks as the loader of the enforcement points. Use `verify_profiled_mandate_chain_with` for your own verifier. The existing `verify_mandate_chain` and `GateEngine` still refuse a profiled chain.

`decide_profiled` works in this order:

1. It reads your clock and applies every check that needs no fact: the time windows of the signatures, the actor's key, revocations, the form of the request, and the profile's vocabulary. If one fails, it returns that refusal and does not ask your source.
2. It asks your source once, with the request, the pinned profile and the fields the grants need.
3. It reads the clock again and decides from the start at that second reading.

The result holds the verdict, a sealed [version 2 receipt](../reference/decision-receipts.md), the typed refusal if there is one, and the observations that were used. The decision time is the timestamp of the receipt.

Implement `FactProvider` for your source. The Rust documentation of the trait has a complete example. For a field your source cannot establish, call `insert_unknown`. For a claim you could not authenticate, call `insert_unverified`. If the source fails as a whole, return `FactsUnavailable`: every field the grants need is then unknown. A decision on one request is refused. A list leaves out the row that it asked about, and the call can still be permitted. **Grants that need no field are decided as if the source had answered.** It carries no text, so log the cause yourself.

If your code already has the facts, or wants to replay a decision of `decide_profiled`, call `authorize_profiled_v2` in `handfest-core`. A decision of the resource gate is replayed with [other functions](../reference/decision-receipts.md#recorded-inputs-of-a-profiled-decision). A list is replayed with `screen_list`, `refuse_list_source` and `authorize_list`. `refuse_before_observations` is its first part alone. If that returns `None`, nothing has been permitted.

## 3. What an observation states

Every value names all of these. None can be left out.

| Member | Meaning |
| --- | --- |
| `value`, `unit` | The typed value, and its unit or `None` |
| `producer` | The source you authenticated. The definition lists which ones count |
| `resource_kind`, `resource_id` | What the value is about. It must be the resource of the request, byte for byte. In a list that is the row of the question |
| `observed_at` | When the source read it, in UTC seconds |
| `max_age_seconds` | How long you accept it |
| `profile` | The digest of the definition you read it for |

An observation is current while `observed_at <= now < observed_at + limit`, with no allowance for clocks that differ. A definition may also set `max_age_seconds` for a fact. The smaller limit applies, so neither side can widen the other.

If several sources answer for one field, every answer must pass every check and all values must agree. Two answers from one source fail, even if they are equal and even if your code ignored the error on insertion: a decision on one request is refused, and a list leaves the row out. The [refusal codes](domain-profiles.md#4-refusal-codes) name each failure.

Types keep other values out. A `VerifiedFacts` map, a bare value, a request field and a fact from a policy map cannot be passed as an observation. No type stops your own code from copying a tool argument into an observation and naming a trusted source. That stays your duty.

## 4. Your duties

These hold for `decide_profiled`. With the resource gate, those about the source, its values, the lookup and the blinding value hold too. The gate takes over the others: it reads usage and stored revocations itself, asks a trust policy who may own the resource, and enforces its permit. [Section 9](#9-enforce-on-your-own-resource) adds the duties that it brings. The same duties hold with the list gate, which takes over the same others. [Section 11](#11-list-and-search-your-own-resources) adds its own.

* **Authenticate the source** before you name it.
* **Read values from your own authoritative state,** never from the caller.
* **Bind each value to the resource you read it for,** and use one stable form of its ID.
* **State an honest time** of observation, and a limit that fits how fast the value changes.
* **Ask every source you rely on,** not only the one whose answer you prefer.
* **Treat identifiers in the request as untrusted** when you look them up.
* **Let a lookup change nothing and reveal nothing to the caller.** `decide_profiled` judges the signed `ALLOW` and `ON` terms after the observations, so your source can be asked about a request that the grant does not allow. The resource gate judges them first. The list gate judges them first for the action of each field that it reads. Its question for the list action names a row on which they were not judged for that action.
* **Pass current, authenticated revocations and true prior usage.** The call uses the ones you passed in before the lookup. A revocation that arrives during the lookup is not seen. A grant with a [limit over a period](../reference/windowed-limits.md#library-use) also needs the usage of that period, or the call refuses it. Build it for a time no later than the decision, such as your clock's reading before the call.
* **Accept only chains whose root signers you trust.** The loader and the decision do not check who may own the resource.
* **Do not treat a permit as enforced.** Two decisions on the same prior usage can both permit.
* **Check what a value depends on.** An observation names only the resource. If its value depends on the actor or the action, read it for the actor and the action of this request. In a list, "this request" is the question put to you. It names one judged action, which can be the list action on a row. The answer holds for that action and no other, and a value that a signed sum reads must be the same for every judged action.
* **Draw a fresh, unpredictable blinding value of 32 bytes for each decision.** Keep it with the recorded inputs and protect it like them. Handfest cannot check that it was random.

## 5. What Handfest cannot show

A permit or a matching digest does not show:

* that a source told the truth,
* that the source's clock or yours was right,
* that the source was asked at all,
* that a source name belongs to whoever supplied the value,
* that the resource stayed unchanged after it was observed.

## 6. Confidential values

No observed value and no blinding value enters a receipt, a reason, an error or a debug output, with one exception.

> [!WARNING]
> **A receipt publishes the amount of every summed field.** A grant with `LIMIT 9.0 USD sum(message.cost)` puts the exact cost of each permitted request into the receipt, for everyone who holds it. A permitted list puts the total of its returned rows there, also of a field that the caller may not read. Do not sum a confidential value.

For a decision on one request, the verdict and the code also tell the holder of a receipt whether the signed condition was met. **A permitted list does not show that any row met a signed condition.**

For a decision on one request, the evidence digest covers every observed value that was reached. For a list, it covers the facts of rows and the result only through a value derived from the call secret. Without the blinding value, someone who holds the receipt and can list the few values a fact may take could try each one. With it, they cannot. A refusal before the profile's vocabulary is checked holds no observed value and is not blinded.

## 7. Unprofiled grants

For a grant without a profile, facts travel as `VerifiedFacts`. **No type separates server facts from tool arguments there.** Only your code keeps them apart. A version 1 receipt also quotes the rejected value when a predicate fails. So does the reason that a ledger records beside a version 2 receipt. Put confidential facts on profiled grants.

## 8. Reproduce a decision later

Keep the inputs listed in the [receipt reference](../reference/decision-receipts.md#recorded-inputs-of-a-profiled-decision). For a decision of `decide_profiled` they reproduce the receipt byte for byte, with no clock, source or network. A decision of the resource gate needs the further inputs that the same section lists. A decision of the list gate also needs its query, its call record, its call secret and the cursor key. They hold confidential values, so protect them as such. Handfest does not store them for you. [`profiled_record`](../reference/decision-replay.md) builds a record of a `decide_profiled` decision for your own store. There is none for the gate.

The proof runs offline with disposable keys:

```bash
cargo test --offline --locked -p handfest-pep --test profiled_embedding_tests --test profiled_replay_tests
```

## 9. Enforce on your own resource

`ResourceGate` in `handfest-pep` is for a server that owns the resource: it reads the message, returns the object or merges the branch itself.

```rust
use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::{verify_mandate_envelopes, GateCall, GateOutcome, ResourceGate, SystemClock};

// Once: the operator's policy, the one definition you implement, and the ledger all writers share.
let mut gate = ResourceGate::new(policy, reference, definition_bytes, ledger, SystemClock)?;

// For each call: who asks comes from your own authentication, what they ask from the request.
let Ok(chain) = verify_mandate_envelopes(&signed_mandates) else {
    let refused = gate.refuse_unverified(&caller, &operation)?;
    return Ok(deny(refused));
};
let call = GateCall {
    chain: &chain,
    caller: &caller,
    operation: &operation,
    blinding: EvidenceBlinding::new(fresh_random_bytes),
};
let outcome = gate.enforce(
    call,
    |operation| {
        let tenant = caller.tenant.as_ref();
        store.lock(tenant, &operation.resource_id).ok_or(ViewUnavailable)
    },
    |view, permit| view.read(&permit.operation().action),
)?;
match outcome {
    GateOutcome::Permitted { used, record } => { /* `used` is what your use returned */ }
    GateOutcome::Refused(refused) => { /* match on `refused.refusal.cause` */ }
}
```

The view that you open is also the source of the facts: it implements `FactProvider`. The gate asks nothing else, and your use gets that same view.

### The order

| Step | What happens |
| --- | --- |
| 1. Judge without the resource | The caller's tenant, the grants, the clock, the proofs, the actor's key, revocations, the request, the definition's vocabulary, the signed `ALLOW` and `ON` terms of every grant, and the trust policy, in this order. The first that fails is recorded, and **the resource is not opened** |
| 2. Open | Your first function returns the view |
| 3. Observe | The view is asked once for the fields the grants need |
| 4. Commit | One ledger transaction authenticates the stored revocations, reads usage and your clock, judges everything again from the start with the observations, records the receipt and applies its charges |
| 5. Use | Your second function runs once, **only after a permit is known to be committed** |
| 6. Release | The view is dropped, whatever the outcome |

The gate holds no ledger lock while your code opens, observes or uses the resource.

### Your duties to the gate

The gate cannot check any of these.

* **Hold the resource still.** Open a view that makes a change impossible, by holding a lock, or irrelevant, by reading and using one immutable version.
* **Write conditionally.** A change to the resource needs that lock, or a write that takes effect only on the version you observed. If the condition fails, the use has failed.
* **Give the gate a verified chain only.** Use `verify_mandate_envelopes`, or `verify_mandate_envelopes_with` for your own verifier. Report a call whose envelopes fail with `refuse_unverified`.
* **Give one chain for each call.** The gate judges exactly that chain and never chooses among several. The [choice of one grant among several chains](../reference/cli.md#several-candidate-chains) refuses every profiled grant.
* **Attach the authenticator of stored revocations** to the ledger handle.
* **Write a witnessed ledger through its witness.** Give the gate an `AnchoredLedger`, never the plain handle of a witnessed file.
* **Look the resource up within the caller's tenant,** under one stable form of its ID.
* **Observe from the view alone.** A value read elsewhere can be of another moment.
* **Bound every wait** in opening, observing and using.
* **Never wait inside the ledger's transaction.** Your clock, the revocation authenticator and, on a witnessed ledger, the witness run inside it while you hold the view. Each must finish within a bounded time and must never wait, on its own thread or through another, for a view, a lock on a resource or this ledger through any handle. One that does blocks the call with the ledger locked, and every other writer fails.
* **Do exactly what was decided.** Perform the action of the permit on the resource of the permit, and return only what that action covers.
* **Take the actor's key and the tenant from your own authentication,** through a mapping that you control, and never from the request.
* **Draw a fresh blinding value for each call.**
* **Keep one ledger for all writers of a grant.** Limits count only what that ledger holds. Under a [limit over a period](../reference/windowed-limits.md#what-a-decision-costs) each call reads the receipts of the whole ledger, while you hold the view and the ledger is locked.
* **Control every other path to the resource.** The gate cannot see a read that does not go through it.
* **Register only a definition whose meanings your code implements.** One gate enforces one definition. A new revision needs a second gate.

### What each outcome means

| Outcome | Recorded | Charged | Your use |
| --- | --- | --- | --- |
| `Refused` | The denial, with its reason. It names every grant you gave, or none for an unverified envelope | Nothing | Did not run |
| `Permitted`, `used` is `Ok` | The permit | As the receipt says | Ran once |
| `Permitted`, `used` is `Err` | The permit | As the receipt says. **There is no refund** | Ran and failed |
| Your use panics | The permit | As the receipt says | Ran and failed. The view is released |
| Opening or observing panics | Nothing | Nothing | Did not run |
| `ViewUnavailable` | A denial with the reason `resource_unavailable`, or an earlier one that arose in between | Nothing | Did not run |
| `FactsUnavailable`, and the grants need a field | A denial: each needed field is unknown, or an earlier reason that arose in between | Nothing | Did not run |
| `FactsUnavailable`, and the grants need no field | The decision, as if the source had answered. **It can be a permit** | As the receipt says | Runs once after a permit |
| `LedgerError` | **Unknown.** An error during or after a commit does not say that nothing was recorded | Unknown | Did not run |

**These rows are for a single call.** In a [wait gate](#10-recheck-waits-streams-and-queued-effects) a committed permit does not yet mean that the use runs: a last judgment can still withhold it.

Grants need a field when one of them has a condition on a field other than `context.time`, or a limit on a sum. Grants with no such condition whose only limit is a number of calls need none, so a source that fails does not stop a single call; a wait gate delivery is withheld, and its permit and charge stand. If the failure means that the resource itself cannot be used, let your use return an error, which keeps the charge, or check it when you open the view and return `ViewUnavailable`.

A second call is a new decision with a new charge. Match on the cause of a refusal and do not parse its reason. The gate records no text of your view, your source or your use, and shows none of what the use returns.

### Which ledger

The gate writes the ledger that the shipped commands write, with no change to its layout. A revocation that `handfest revoke` records refuses the next call, and `handfest audit` verifies the gate's receipts and charges. The [shipped commands still refuse profiled grants](#1-is-this-a-supported-use) and record that with code 30.

* **Shared.** Several gates and programs may write one ledger, each with its own handle. A writer that finds it locked waits for a bounded time and then fails.
* **Witnessed.** A permit of the gate is checkpointed under the same policy as every other permit. If the witness fails, nothing is recorded. If only the publication fails, the permit is recorded and the call is an error.
* **Version 1.** Such a ledger does not open. Run `handfest transition-ledger` first. An earlier program cannot verify a ledger that holds [codes 30 to 47](../reference/decision-receipts.md#closed-refusal-code-table).

### What stays unproved

[Section 5](#5-what-handfest-cannot-show) holds for the gate too, except that a view which keeps its duty also keeps the resource unchanged until the use has ended. In addition, a permit does not show:

* that the view held the resource still,
* that your server used only the resource and the action of the permit,
* that no other path reached the resource,
* that a use took effect, or took effect only once,
* that your authentication named the right caller.

### Example

[`examples/resource_server`](../../crates/handfest-pep/examples/resource_server/main.rs) is a complete server over synthetic messages. A narrowed grant lets an agent read the sign-in code of a message and not its headers or its text. A REST-shaped and an MCP-shaped adapter call one core. It opens no connection.

```bash
cargo run --offline --locked -p handfest-pep --example resource_server
cargo test --offline --locked -p handfest-pep --test resource_gate_tests --test resource_gate_order_tests --test resource_example_tests
```

## 10. Recheck waits, streams and queued effects

A caller who waits for a message, reads a stream or has a send queued is allowed at the start and can lose the grant before anything happens. **One permit is never enough for what comes later.** `WaitGate` in `handfest-pep` takes a `ResourceGate` for itself and decides every event anew.

```rust
use handfest_pep::{
    Attempt, Event, Outcome, Registering, ServerRevocations, SystemMonotonicClock, WaitGate, WaitLimits,
};

// Once: the numbers and the lifetime have no default. The maximum revocation age is one second.
let limits = WaitLimits::new(10_000, 20, 3_600)?;
let monotonic = SystemMonotonicClock::new();
let mut waits = WaitGate::new(gate, monotonic, limits, ServerRevocations::StoredOnly);

// The caller starts to wait. `call` names the watched resource, here `mailbox/pilot/inbox/`.
let Registering { outcome, ended } = waits.register(call);
wake(ended);
let Ok(id) = outcome else {
    return Ok(deny());
};

// For each event that arrives for this registration:
let event = Event { resource_id: "mailbox/pilot/inbox/17", blinding };
let Attempt { outcome, ended } = waits.deliver(id, event, open, use_view);
wake(ended);
match outcome {
    Outcome::Used { used, record } => { /* `used` is what your use returned */ }
    not_shown => log(not_shown),
}

// At least once in each maximum revocation age:
wake(waits.check(|_| fresh_blinding()).ended);
```

`open` and `use_view` are those of [section 9](#9-enforce-on-your-own-resource). A registration permits nothing and charges nothing, and one that opens records nothing. It binds the caller, the chain, one action and one watched resource. A watched ID that ends in `/` covers every ID that begins with it, and any other covers itself alone. The grants and the trust policy must cover the watched ID itself: a grant `ON message "mailbox/pilot/inbox/*"` covers `mailbox/pilot/inbox/`.

* **A wait or a stream** is one `deliver` for each event. Each has its own receipt and its own charge.
* **A queued effect that cannot be taken back**, such as a send, is one `handoff`. It is attempted at most once. Its registration lives in memory, so after a restart the same send is a new decision. A send that must keep one decision over a restart is an identified operation, as in [Approve One Exact Draft](exact-draft-approval.md). One send never uses both.
* **An idle caller** is rechecked by `check`, which discloses and charges nothing.

### The order of a delivery

| Step | What stops it | Recorded | Charged | The registration |
| --- | --- | --- | --- | --- |
| 1. Look up | The registration is unknown or has ended | Nothing | Nothing | |
| 2. Clocks | Its lifetime has passed, or a clock went back | Nothing | Nothing | Ends. A clock that went back ends all |
| 3. Watched resource | The event's resource is outside it | Nothing | Nothing | Stays |
| 4. Revocation source | It cannot answer, or its answer is too old or states a later time than your wall clock | Nothing | Nothing | Stays |
| 5. Resource gate | Any refusal in [its order](#the-order) | The denial | Nothing | Ends on a standing refusal, stays on an event refusal |
| 6. Last judgment | See below | The permit | As the receipt says | Ends on a cancellation, its lifetime, a clock that went back or a standing refusal. Stays otherwise |
| 7. Use | Nothing any more. It runs once | | | Stays |

**The last judgment comes after the commit.** It withholds the use if the registration was cancelled, its lifetime has passed, a clock went back, a reading of the revocations has grown too old or your fact source failed. It also asks the gate's whole judgment once more, on exactly what the committing transaction read and at the present time. It records nothing: a refusal found here has no receipt in the ledger, and **the charge of the withheld permit stands**.

A handoff follows the same order. It ends its registration as soon as the resource gate has been asked, whatever the outcome, and also if your code panics.

### What each result means

| Result | Recorded | Charged | Your use |
| --- | --- | --- | --- |
| `NotAttempted` | Nothing | Nothing | Did not run |
| `Refused` | The denial, with its reason | Nothing | Did not run |
| `LedgerUnknown` | **Unknown** | Unknown | Did not run |
| `Withheld` | The permit | As the receipt says. There is no refund | Did not run |
| `Used` | The permit | As the receipt says | Ran once, with its own success or error |

**No receipt shows that anything was delivered or sent.** The ledger does not tell a withheld permit from a used one, or from one whose host stopped before the use.

A refusal is of one of two kinds.

* **A standing refusal ends the registration for good:** the tenant, the grants or their proofs, a revocation, the trust policy, or an exhausted limit on the number of calls. A limit on calls [over a period](../reference/windowed-limits.md) counts too, although it admits calls again later: the caller then registers again.
* **An event refusal leaves a wait open:** the event's resource, its facts, a condition, a limit on a sum, also over a period, or a resource that could not be opened.

**Every ending is reported once.** `register`, `deliver`, `handoff` and `check` each return every registration that has ended and was not yet reported, with the cause. `EndCause::Refused` has its denial in the ledger, and `EndCause::Unrecorded` has none that is known. A cancellation answers for itself and is not listed.

### How soon a revocation counts

* **Before the commit.** A revocation that is in effect and was recorded before the committing transaction took the ledger's lock refuses the delivery, at any configured age.
* **At the use.** No use starts on a reading of the revocations that is older than the maximum revocation age. The default is one second, and no smaller value is accepted. The limit on whole seconds below applies.
* **A passed window.** No use starts when, at the last judgment, a grant has expired, a revocation that the transaction read has taken effect or an observation is no longer current.
* **An idle wait** ends at the first check after the revocation is recorded and in effect. If the check can read the ledger and you check at least once in each maximum revocation age, that is within this age and the duration of one check.

These limits remain:

* A revocation that is recorded after the committing transaction does not stop that delivery. The use still starts within the maximum revocation age. How long it runs is up to you.
* A revocation that your revocation source learns of after it answered does not stop that delivery.
* A revocation that nobody recorded or reported is not seen, and a wrong reading time from your source is believed.
* A pause of the host between the last judgment and the first instruction of the use is not seen.
* A wait gate serves one call at a time. While one observation or use runs, or your revocation source answers, no other registration is checked.
* The wall clock counts whole seconds, so the age of an answer from a cache, and any age across a suspend, can be understated by less than one second.
* Two wrong clocks that agree are not detected.
* Under a [limit over a period](../reference/windowed-limits.md#what-a-decision-costs) the ledger counts its receipts after it has read the clock. On a ledger so large that this takes longer than the maximum revocation age, every delivery is charged and then withheld. Raise the age or start a new ledger.

### Clocks and contact

**Age is the greater of two elapsed times,** one on the wall clock and one on the monotonic clock. A monotonic clock can stand still while the host is suspended, and the wall clock can be set. The age of the stored revocations counts from the clock reading inside the committing transaction. The age of your source's answer counts on the wall clock from the time that the answer states, and on the monotonic clock from the moment the wait gate asked. An elapsed time that cannot be computed is over every bound.

**A clock that goes back ends every registration.** Nothing opens and nothing is used while a clock reads below the highest value seen.

**Lost contact stops delivery and ends no wait.** A ledger error, a revocation source that cannot answer, a resource that cannot be opened and a fact source that fails each prevent the use. Unlike a single call, a delivery is withheld when the fact source fails also where no grant needs a fact. The registration stays open until its lifetime ends it. The wait gate keeps no event and delivers nothing later: offer the event again, and it is decided and charged from the start.

**A revocation from your source is remembered.** A revocation is permanent, so every one that an answer has given stays in force for the life of the wait gate. This includes one from an answer that was refused as too old. A later answer that leaves it out restores nothing.

**A check goes on without the source.** It reads the stored revocations once, without the ledger's exclusive lock, and judges on what it could read. It reports a failed source and a failed ledger in two fields. If the stored revocations cannot be read, it judges nothing. If a denial cannot be recorded, the registration ends all the same.

### The point of no return

**Once the use has started, nothing in Handfest can stop it or take it back.** A cancellation that arrives then says so with `use_may_be_running`. Only your server can know whether the effect of a handoff happened. If your host stops during the use, the ledger does not tell, and Handfest repeats nothing.

`Canceller` cancels from any thread. It does not wait for the ledger or for a delivery in progress, and it writes no record. A caller can cancel only what they registered. For another caller's registration they get the answer for an unknown one.

### Your duties to the wait gate

The [duties to the gate](#your-duties-to-the-gate) hold for every delivery. These come on top, and the wait gate cannot check them.

* **Check at least once in each maximum revocation age,** and at once after a suspend. `next_due` gives the time on your monotonic clock.
* **Bound every observation, every use and every answer of your revocation source,** so that checks can run. A source that cannot answer in time says so.
* **Cancel a registration when its session ends** or its authentication does.
* **Wake the callers whose registrations ended.** Every call returns them.
* **Offer only events of the watched resource,** and one event in each delivery. Disclose that event and no other.
* **Show the caller no difference between a withheld event and none.** The difference would tell them that something arrived.
* **Never disclose a withheld event without a new delivery.**
* **Answer from the revocation source with its whole set,** authenticated by you, and never only with the news.
* **State the time of the original reading,** also for an answer from a cache.
* **Supply two honest clocks** that return at once and never wait for the view or the ledger. Both run inside the ledger's transaction.
* **Keep the whole effect of a handoff inside its use.**
* **Build a new wait gate after a change** of the trust policy or the definition, and have callers register again.

### Example of a waiting caller

[`examples/wait_server`](../../crates/handfest-pep/examples/wait_server/main.rs) shows two deliveries, a revocation before the third event, a check that ends an idle wait and a queued send that stays unsent. It opens no connection and prints no item.

```bash
cargo run --offline --locked -p handfest-pep --example wait_server
cargo test --offline --locked -p handfest-pep --test wait_example_tests
```

## 11. List and search your own resources

`ListGate` in `handfest-pep` is for a server that lists or searches rows that it owns: the messages of a folder, the objects under a prefix, the pull requests of a repository. The resource gate decides one operation on one resource and filters no rows. A server that lists through it gives every row to whoever may list.

```rust
use handfest_core::receipt::EvidenceBlinding;
use handfest_pep::{ListGate, ListGateCall, ListOutcome, SystemClock, ViewUnavailable};

// Once: as for the resource gate, and also what a list of this server can show and the cursor key.
let mut gate = ListGate::new(
    policy, &reference, definition_bytes, description, ledger, SystemClock, cursor_key,
)?;

let call = ListGateCall {
    chain: &chain,
    caller: &caller,
    request: &request,
    blinding: EvidenceBlinding::new(fresh_random_bytes),
};
let outcome = gate.list(call, |folder| {
    store.snapshot(caller.tenant.as_ref(), folder).ok_or(ViewUnavailable)
})?;
match outcome {
    ListOutcome::Permitted { page, record } => { /* send `page` and nothing else */ }
    ListOutcome::Refused { refusal, record } => { /* match on `refusal.cause` */ }
}
```

The description, `ListTerms`, names the list action, the kinds of the collection and of its rows, each field with the action that reads it, the order field and, if you want limits on rows, the row-count field. The view implements `ListView`. It hands over all candidates and answers for one row at a time. It never sees the caller's cursor or page limit, and it sees the search term only beside values that the caller may read.

### The two checks

* **The call is checked once, for the list action on the collection,** before the collection is opened. The grants must also allow the action of every field that the call reads: the asked fields and the order field. A field that they do not allow refuses the whole call.
* **Each row is checked for the action of every field that the call reads.** The definition, every grant and the trust policy must admit each action on that row, and every signed condition must hold on the facts of each judged action.
* **The judged actions of a row** are the distinct actions of the fields that the call reads and, when a grant has a condition on a row, the list action.
* **You are asked for the facts once for each judged action of each admitted row,** also after an answer that fails. No action's answer ever serves another.
* A row that fails is left out, as if it did not exist. The call record names the cause, and the caller is told nothing.

### The order of a list

1. Judge the call without the collection. The first check that fails is recorded, and the collection is not opened.
2. Open the view, read all candidates, and judge each row.
3. Match the term, only against asked searchable fields of visible rows.
4. Order by the order value and then by the row ID, both of visible rows alone.
5. Skip to the cursor's position and take the page.
6. Commit: one ledger transaction judges the call and every row again at your clock, applies the limits, and records one receipt with its charges.
7. Return the page, only after the permit is known to be committed.

**There is no total and no hit count.** A cursor exists only when a further visible row exists. Each page is a new call with a new decision, receipt and charge.

### What is charged

* **`LIMIT ... calls` counts list calls, not rows.** A permitted call costs one, also with an empty page. It does not bound how many rows are returned.
* **`sum(field)` charges the total over the returned rows.** Rows that are left out are never summed. A page over a limit refuses the whole call and is never cut. Ask for a smaller page.
* **To limit rows, sum the row-count field,** for example `LIMIT 100.0 rows sum(message.count)`.
* **A wildcard gains the list action.** If a definition declares a list action, a grant of `mail.*` allows it.
* **Where a signed condition reads the row count, the source decides.** You are asked for it for every judged action. A row is left out unless every answer is accepted and is exactly one, also under a condition such as `message.count >= 1.0` that another number would meet.
* **Where only a sum limit reads the row count, the gate decides.** A chain whose only use of the field is a sum limit takes the gate's count of one for each returned row, and your answer for that field is not read.
* **What a list may then return and charge that a single read would not:** a row for which your source gives no count, which a single read refuses, and a charge of one where a single read charges another amount. Nothing catches a description that names the wrong field.

### Bounds

* At most 1,000 candidates for each call. More refuse the call with `too_many_candidates`.
* A page limit from 1 to 100, 1 to 16 asked fields, a term of at most 256 bytes and a cursor of at most 2,048 bytes.
* At most 65,536 bytes of field values on one row, and 256 bytes for an order value and for a row ID. A row above that is left out.
* At most 18 questions for each row and 18,000 for each call. **Handfest sets no bound on the size of facts.**

### What the questions cost

* **Each question costs time and memory.** It lengthens the call, adds a set of facts to memory and to the call record, and adds a judgment to the transaction that holds the ledger. A grant with conditions or a wide list of fields makes a call slower, and hidden rows delay it too, so its partitions must be smaller.
* **What your source learns:** the caller's key, the ID of every admitted row and so their number, the action of every field that is read, the order field's included, and, from a question for the list action, that a list runs under a condition. It learns no term, cursor, page limit or result.
* **Nothing checks which action an answer was made for.** An observation names no action, so the gate cannot notice an answer that was made for another one.

### What a caller can still learn

| Channel | What the gate prevents | What stays a limit |
| --- | --- | --- |
| Rows and hits | No hidden row or field is returned or matched | None |
| Counts | No total exists. A page counts visible rows | None |
| Short and empty pages | A page is short only when no further visible row exists | **Clock time can change a page.** Hidden rows make a call longer. A fact, or a time condition, can lapse or begin during a slow call, so a visible row is left out or let in |
| Order | It uses a permitted value of the row itself and its ID | IDs or order values from a sequence that hidden rows share show gaps |
| Cursor | It names only a returned row, and nobody can make or change one without the key | **It holds that row's order value and ID, so protect it like the page** |
| Refusals | No hidden row's content causes, changes or names one | More than 1,000 candidates refuse the call. A proof or time condition that ends during a slow call refuses it |
| Charges | Only returned rows are summed | A slow call can change what is charged. A limit refusal compares the remaining budget, which all users of the grants share, with the total of the visible rows of the page |
| Receipt | Its length and public members do not depend on what is hidden | It publishes the page's total of every summed field, also of a field that the caller may not read |
| Timing | Nothing | The time of a call, and how long it holds the ledger, grow with the number of candidates and questions |
| Your own code | Matching and ordering get permitted values of one row at a time | No type stops your code from using other data, or from serving rows on another path |

* **A sequence of pages is no snapshot.** A row that arrives before the cursor's position is not on later pages, and a row whose order value changes can be missed or returned twice.
* **Events are not covered.** A wait, a stream or a notification about new rows needs its own decision. A returned page or cursor is no authority for one.

### Your duties to the list gate

The gate cannot check any of these. [The duties to the resource gate](#your-duties-to-the-gate) hold too: the verified chain, your own authentication of the caller, the tenant, one ledger, the authenticator and the witness, bounded waits, no wait inside the transaction, every other path, and a definition that you implement.

* **Hand over only rows of the named collection,** chosen without regard to the term or the cursor, as the whole collection or a fixed partition of it.
* **Split a collection above 1,000 rows** into partitions that are collections with IDs of their own. Keep each small enough that a call is short against the age limits of its facts.
* **Keep each row's facts small.**
* **Read everything from one consistent state:** candidates, their fields and their facts. Use an immutable version, or hold the state still until the call returns. The gate drops the rows and the view only after the decision was recorded, so a lock in either holds that long.
* **Let no row depend on another.** Its facts, fields and order value must not come from other rows, as a relevance score over the whole collection or a count of replies does.
* **Let no answer depend on how many questions came before.** A source that stops answering after a number lets hidden rows use up the answers of visible ones.
* **Answer each question for the action and the caller that it names,** also where it asks about a row for the list action.
* **Give one value of a summed field in every answer for a row.** A row with two different values is left out.
* **Take a question for no access and no use of the row.** Change nothing and record no access for it.
* **Report a row that you cannot read as unknown.** Do not fail the call for it.
* **Refuse a request whose rows would show too much by being there.** The gate judges the fields that a call reads and no others. A list of references alone therefore returns every row whose reference the caller may read, also those that lack the field, or hold it out of the caller's reach, for which the grant was meant. If the caller must not learn that such rows exist, refuse the request before the gate.
* **Give rows IDs that show no sequence.**
* **Name as the row-count field only a fact that is one for every row.**
* **Keep or log the call record for the operator.** It holds row IDs and facts. It is the only place that says why a row was left out.
* **Send the caller the page and its cursor, and nothing of the call record.**
* **Keep the cursor key and the secret of each call secret.** Draw a fresh secret for each call. A new cursor key ends all cursors.
* **Give the trust policy a rule for the list action on the collection** and one for the action of each field on the rows.

### What a list receipt shows

* **A permitted list call does not show that any row met a signed condition.** The page can be empty, and the receipt does not say so.
* **The digest covers rows and results only through a value derived from the call secret.** Check it by rebuilding that value from the call record with [the list function](../reference/decision-receipts.md#recorded-inputs-of-a-profiled-decision), and not from the evidence entries alone.

### Example of a list

[`examples/list_server`](../../crates/handfest-pep/examples/list_server/main.rs) lists a synthetic mailbox, newest first. A narrowed grant shows an agent the codes of its sign-in messages and nothing else. A request for bodies is refused before the mailbox is opened.

```bash
cargo run --offline --locked -p handfest-pep --example list_server
cargo test --offline --locked -p handfest-pep --test list_gate_tests --test list_paired_tests --test list_order_tests --test list_action_facts_tests --test list_example_tests
```
