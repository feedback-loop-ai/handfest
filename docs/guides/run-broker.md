# Let a Worker Host Do Less Than You

A run broker is a server in front of the run stores of several hosts. Hosts ask it to claim queued work and to add to the runs they were given. This guide shows how an operator can give one host less than the operator's own authority, and how the broker decides each request on that grant.

> [!IMPORTANT]
> **No such server exists.** Everything here runs in the synthetic example [`run_broker`](../../crates/handfest-pep/examples/run_broker/main.rs), whose store is in memory. Brokkr does not support it. What a server would have to do is in the [proposed contract](../reference/run-broker-contract.md).

```bash
cargo run --offline --locked -p handfest-pep --example run_broker
```

The example claims twice, is refused a third claim, appends to a run it claimed, and is refused a cancel and an operation that the broker does not have.

## 1. The four operations

| Operation | Action | Resource | The broker also requires |
| --- | --- | --- | --- |
| `run.view` | `broker.run.view` | `run "realm/<realm>/run/<run>"` | The run exists in the caller's realm |
| `queue.claim` | `broker.queue.claim` | `queue "realm/<realm>/queue/<queue>"` | The queue exists in the caller's realm and has a waiting entry |
| `run.append` | `broker.run.append` | `run "realm/<realm>/run/<run>"` | The run exists in the caller's realm, is not cancelled, is assigned to the caller's key, and the head that the client states is the stored head |
| `run.cancel` | `broker.run.cancel` | `run "realm/<realm>/run/<run>"` | The run exists in the caller's realm and is not cancelled |

The last column holds for every grant, and no grant can leave it out. Everything else, for example enqueue, reindex or migrate, is refused before any grant is looked at. The ledger then holds `unmapped_operation` with fixed words and none of the request's text.

A claim takes the entry that the broker picks. The broker does not read the grant to pick it. **So a grant whose condition the front entry does not meet is refused on every claim from that queue,** until another host takes the entry.

A grant can add one condition, `WHERE work.platform == "linux"`. It is judged on the label that the broker's own store holds for the run or for the entry a claim would take. A label in the request changes nothing. Where the store has no label, a grant with the condition is refused.

The [definition](../../crates/handfest-pep/examples/run_broker/broker-runs-v1.json) that every grant pins states these operations and preconditions, so a signer reads them during review. See [Domain Profiles](domain-profiles.md).

## 2. Narrow your grant for one host

The operator holds all four actions in the realms `alpha` and `beta`, with `LIMIT 100 calls` and one further delegation. It signs **two child grants** for the host's key, each with no further delegation:

```text
ALLOW broker.queue.claim
ON queue "realm/alpha/queue/*"
LIMIT 2 calls
```

```text
ALLOW broker.run.append
ON run "realm/alpha/run/*"
LIMIT 100 calls
```

The first is for claims alone, in the queues of one realm, and its limit in calls is the number of claims. The second lets the host work on what it claimed. The host presents one of the two chains for each call.

Keep these rules in mind when you choose the terms:

* **One grant with both actions and one call limit counts appends as claims.** That is why there are two.
* **A limit is for the lifetime of the grant,** unless its text names a [period](../reference/windowed-limits.md). `LIMIT 100 calls` with `AND 2 calls in any 1 hour` below it gives two claims in every hour and 100 in all.
* **A parent's call limit counts the calls of all its children, appends included.** It also obliges every child to carry a call limit that is no higher. A limit over a period alone does not satisfy that: a child with only `LIMIT 2 calls in any 1 hour` is refused. So 100 calls bound all hosts below this operator together.
* **Each action that a grant allows applies to every resource of its kind that the grant selects.** A grant for view and cancel over two realms allows both in both. Different actions for different realms take separate grants.

What the host is then refused:

| The host | Recorded reason | Code |
| --- | --- | --- |
| Claims a third time | `profile_calls_exhausted` | 21 |
| Claims in `beta` | `profile_resource_not_matched` | 15 |
| Cancels a run | `profile_action_not_allowed` | 14 |
| Presents a child with another realm, more actions or a higher limit than the operator has | `attenuation_failed` | 1 |
| Claims after its grant, or the operator's, was revoked | The revocation and the grant it names | 9 |

Each refusal is recorded, charges nothing and leaves the store as it was. A revocation that `handfest revoke` records refuses the next call. It does not take back a run that the host already claimed.

> [!WARNING]
> **To stop a host, revoke both of its grants.** If you revoke only the claim grant, the host still appends to the runs that are assigned to it. You can instead revoke the host's key, or your own grant, which stops every host below it.

## 3. Names, and what a star covers

A realm, queue or run name is an ASCII letter or digit, then at most 127 letters, digits, `.`, `_` or `-`. No name holds `/` or `*`.

* A pattern without `*` covers one resource.
* A pattern that writes a whole realm name and the `/` after it before any `*` covers no other realm. `realm/alpha/*` does not cover `realm/alpha-2/run/one`.
* A grant for a queue never covers a run, or the reverse, whatever its pattern matches.
* **A pattern whose `*` comes before the `/` after a realm name covers more than one realm.** `realm/*` and `realm/alpha*` do, because the signed text says so.

The broker does not rest the isolation of realms on that wording. The trust policy is bound to the caller's own realm and names only the resources of that realm, and the broker looks a name up only within that realm. Each of the two refuses by itself.

## 4. The order, and what a failure leaves

The broker decides through the [resource gate](embedding-facts.md#9-enforce-on-your-own-resource). Its own change comes last.

| Step | What happens |
| --- | --- |
| 1. Map | The broker finds the operation in its table and checks the form of the names |
| 2. Verify | It verifies the signatures of the one chain that was presented for this call |
| 3. Judge without the store | The gate judges the grants, revocations, signed `ALLOW` and `ON` terms and the trust policy |
| 4. Hold and read | The broker takes the queue or the run without waiting, checks its preconditions and reads the platform label |
| 5. Commit | The ledger judges everything again, records the decision and charges a permit |
| 6. Change | **Only after a committed permit** the broker changes its store or discloses the run |
| 7. Release | The hold ends |

| Failure | Recorded and charged | The broker's store |
| --- | --- | --- |
| Before the commit | Nothing is permitted or charged. A refusal is recorded. An interruption records nothing | Unchanged |
| **The broker cannot read the label** | `resource_unavailable`, nothing charged | Unchanged |
| The ledger returns an error | **Unknown.** An error does not say that nothing was recorded | Unchanged |
| After the commit, the broker's change fails, is interrupted or is never confirmed | The permit and its charge stand. **There is no refund** | Unchanged, or unknown to the caller. Nothing reconciles the two |

* **A failed read refuses every grant, with or without a condition.** The label is read while the view is opened. The gate alone would permit a grant that needs no fact, so a broker that reported the failure later could act after it.
* **A caller whose realm the broker does not serve is turned away with nothing recorded,** like one that it cannot authenticate. Every other refusal is recorded.
* **The denial of an operation that is not in the table reads no stored revocation,** even when the caller presented grants, because the broker has not looked at them. So it is recorded even where a stored revocation fails its authentication and an operation of the table gets a ledger error. It permits nothing and charges nothing.
* **In the example, a call that is interrupted while it holds a queue or a run leaves it closed for good,** before the commit as after it. No later call on it is permitted.
* `resource_unavailable` also covers the broker's own preconditions: an unknown name, an empty queue, a cancelled run, a run of another host, a stale head or a queue or run that another call holds. The cause is in the broker's own log, and the caller learns only that it was refused.
* A repeated request is a new decision with a new charge.
* **A receipt shows that an operation was permitted.** It does not show that it took effect, which entry was claimed or what was appended.

## 5. One table for one definition

The table of operations belongs to exactly one revision of the definition, which every grant pins by its digest. Any change of an operation, a resource form, the fact or a precondition is a new table, a new revision and new grants. So a new version never changes what a signed grant permits.

**Each table is used only with the gates of its own definition.** While old grants live, the old table, definition and gates stay together as one unit behind their own endpoint or deployment, beside the new one. **Nothing in a request, its grants included, chooses the pair.** A grant that is sent to the other endpoint is refused as `profile_unknown_revision`. When the old endpoint is retired, its grants permit nothing.

The example has one table and one revision.

## 6. Check it

```bash
cargo test --offline --locked -p handfest-pep --test run_broker_mapping_tests --test run_broker_tests
cargo test --offline --locked -p handfest-cli --test run_broker_ledger_tests
```

What these runs show, and what only a real integration can show, is in the [delivery record](../reference/run-broker-delivery.md).
