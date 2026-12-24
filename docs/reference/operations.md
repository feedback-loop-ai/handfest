# Operations: idempotent authorization

A host can lose the answer to an authorization: the process dies, or a connection drops after the decision was recorded. If it asks again, an ordinary call decides and charges again. An **identified call** names the one action that the host intends. Handfest decides and charges that operation once and gives every later identical call the recorded decision.

This is a library interface of `handfest-pep` and `handfest-ledger`. The ledger must be [upgraded](#upgrade-a-ledger) first. The [delivery record](operation-delivery.md) holds the evidence and the measurements.

```rust
use handfest_pep::{authorize_operation, check_fresh_authority, Authorization};

let authority = match authorize_operation(&mut ledger, call, &clock)? {
    // This call committed the permit.
    Authorization::Permitted(authority) => authority,
    // An earlier call committed it. Ask what it still allows.
    Authorization::Replayed(record) if record.is_permit() => {
        check_fresh_authority(&mut ledger, same_call, &record, &clock)?
    }
    Authorization::Replayed(_) | Authorization::Denied(_) => return Ok(()),
    Authorization::ActorMismatch { .. } => return Ok(()),
};
// Claim the handoff durably, then send the payload that `authority` is bound to.
```

`OperationCall` holds everything but the time: the identity, the commitment key, the payload digest or `Payload::Absent`, the candidate chains, the request, the facts, extra revocations and the trust policy. All of it is the host's. A model or a requesting actor must supply none of it.

## Which calls take an identity

Only `authorize_operation` and `check_fresh_authority`, the ledger methods behind them (`OperationLedger`) and the read `SqliteLedger::find_operation` take an identity. `handfest check`, the MCP, HTTP and command proxies, the hooks, `GateEngine`, `authorize_candidates` and every other call take none. They decide and charge each request, also on an upgraded ledger, and behave there as they did before.

`check_fresh_authority` returns authority or a refusal. It is no second authorization, so it writes no receipt.

## Identity

An identity is 1 to 128 bytes of ASCII letters, digits, `.`, `_`, `:` and `-`, compared byte for byte. Any other text is refused before anything is recorded. Handfest never makes up or changes an identity.

* **Use one identity for one intended provider action.** Two identities for one action are two decisions and two charges. One identity for two actions gives a conflict or a replay, and the second action is never authorized.
* **The scope of an identity is one ledger file and the actor key that the host authenticated.** Two actors can use the same identity without effect on each other. Callers that share an actor key share the scope.
* A request that names another actor than the candidates were built for is denied and recorded, as it is without an identity. No identity is looked up or bound.
* The ledger keeps a digest of the identity and not its text.

## What the commitment binds

The first call stores a keyed commitment to the request beside the identity. A later call under the identity must match it.

| Bound | Not bound |
| --- | --- |
| Version of the encoding | Decision time |
| Actor key | |
| Tenant of the trust policy, or that there is none | Rules of the trust policy, and whether one without a tenant is used at all |
| Action, resource kind and resource ID | Stored and extra revocations |
| Every fact: name, type and canonical value | Usage and counters |
| The payload digest, or that there is no payload | Signatures and validity windows of the grants |
| Every candidate chain as its mandate IDs, in selection order | File names and the order in which the chains were given |

**If a bound value differs, the call gives a conflict.** It records and charges nothing, judges no chain and says nothing about the recorded operation. All facts are bound, so a fact that the host reads again and finds changed gives a conflict: keep the facts of the first call.

**The commitment key is a 32-byte secret of the host.** The ledger never stores it, and no result or error shows it. Without it, a reader of the ledger cannot confirm a guess at a bound value. Keep it secret and unchanged for as long as anyone can retry: another key turns every retry into a conflict. A release that changes the version of the encoding has the same effect. Handfest does not wipe the key from memory. Use one key for one ledger. Under one key, the same identity and request give equal commitments in two ledgers.

Handfest sees only the digest of the payload. **Compute it from the bytes that you will send**, and compare it with `authority.payload()` again before you send them.

## Replay

The same identity and the same bound values return the recorded decision: the same receipt, position, chain and denial reason. **A replay writes nothing, charges nothing and chooses no chain.** Later revocations, expiry, usage and policy rules do not change it.

**A recorded denial is final for its identity**, as a permit is. If the denied action becomes allowed, use a new identity for a new attempt. A call that recorded nothing, such as one on a busy ledger or one with a refused input, leaves the identity free.

**A replayed permit is not authority to act.** It says what was allowed then. Its type, `OperationRecord`, cannot be used where a `DispatchAuthority` is needed: such a program does not compile. Only the permit that this call committed and a successful check for fresh authority give a `DispatchAuthority`.

## Fresh authority

`check_fresh_authority` takes the same call and the recorded permit and says whether that permit still allows the action. It judges only the recorded chain, on the committed request and facts, with the current stored and extra revocations and the trust policy of this call. It records and charges nothing.

It leaves the operation's own charge out of the usage. A limit that this operation filled therefore does not refuse it, and neither does a lifetime limit that later ones used up.

**Under a [limit over a period](windowed-limits.md), later operations can refuse it.** The period is counted back from the time of the check. When others have filled the period, acting now would exceed the limit. This happens once this operation's own charge no longer counts there, or if the clock went back and later operations count as well. The refusal is `CallQuotaExhausted` or `SumQuotaExceeded`, and it ends when the others stop counting.

**The period limits when permits are given, not when they are used.** A passed check takes up no period. A host that holds permits back can hand over more actions within one period than the limit names, though never more than it has permits. If the pace of the actions matters, hand each one over soon after its permit.

It refuses:

* a revocation of a mandate or key of the chain (`RevokedMandate`, `RevokedKey`), an expired grant (`InvalidProof`), a full period as above and a trust policy that no longer admits the request (`TrustPolicy`, with its cause);
* an identity without a record, a recorded denial, a conflict, a permit other than the recorded one and a request that names another actor;
* everything that refuses a replay: a stored revocation that does not authenticate, a ledger that fails its checks, a busy ledger and, on a witnessed ledger, everything on which a witnessed write is refused.

Pass the policy and the extra revocations to the check as you pass them to the call. **A host that passes no policy gets no policy check.** The check judges the committed facts and not the live state behind them. If your conditions rest on live state, check that state yourself.

## The time of a judgment

**Both calls take the host's clock and read it once, under the write lock, after the ledger is verified and the identity is looked up, just before they judge.** That one reading decides every expiry, every effective time and what still counts in a period, and it dates the receipt. The receipt can therefore carry a later time than the request. A grant that expires while the call waits is denied, and that denial is recorded and final. A replay, a conflict and a refusal before the judgment do not read the clock.

**What happens after the reading is not covered.** The commit, the publication of a checkpoint on a witnessed ledger, the return of the call and everything that the host does before it sends come after it. A permit and a fresh check say what held at the judged time. Claim and send without delay, or ask again.

The host has these duties for the clock and for the values that it reads before the call:

* **The clock runs while the ledger is locked.** It must return promptly and must not use the ledger.
* **Extra revocations, the policy and the facts are those that the host read before the call.** A call can wait for the lock after that. Record a revocation in the ledger so that a call that already waits sees it.

The [resource gate](../guides/embedding-facts.md#9-enforce-on-your-own-resource) and the [list gate](../guides/embedding-facts.md#11-list-and-search-your-own-resources) also read their clock under the lock. Every other call reads it before it waits for the lock.

## What the host does around the calls

**Handfest calls no provider and does not know whether one was called.** It knows three states of an identity: no record, denied, and permitted and charged. The host keeps the rest.

| Step | Durable before the next step | If the host dies here |
| --- | --- | --- |
| 1. Prepare the identity, request, facts, payload, candidates and a reference to the key | Yes, before the first call | Nothing happened. Start again |
| 2. Authorize | Handfest commits | Make the same call again. It replays or decides |
| 3. Note the result | A denial ends the operation | Make the same call again. It replays |
| 4. Get authority: from the committing call, or by a fresh check | Nothing to keep | Nothing was handed off. Ask again |
| 5. Claim the handoff, for one claimant | Yes, before the provider call | Unknown whether the provider acted |
| 6. Send the committed payload, with the provider's own idempotency key if it has one | | Unknown |
| 7. Record the provider's answer | | Unknown until it is recorded |

* **Get authority just before the claim.** Two retries can both get it, so only the claim keeps them from sending twice. A host that must notice what changes while it claims asks once more after the claim, with a fresh check, and hands nothing off if that refuses or fails. [Approve One Exact Draft](../guides/exact-draft-approval.md) shows this order.
* **Never send a claimed operation again** without proof from the provider or a person's decision. After a claim without an answer, the outcome is unknown.
* Finish or give up open operations before you rotate the actor's key. Its successor is another actor and has its own identities.
* **On a witnessed ledger, make both calls through `AnchoredLedger`.** The ledger does not remember that it is witnessed, so a call on the plain `SqliteLedger` checks no checkpoint.

Handfest cannot enforce any of these, and **it does not claim exactly-once delivery**. An operation that was permitted and never sent keeps its charge.

`crates/handfest-pep/tests/common/outbox.rs` is a small local outbox that follows these steps. It is a test fixture and not a product.

## Retention, restored copies and new ledgers

**An identity is kept for as long as its ledger exists.** It never expires, and no operation removes or reuses it.

**An older copy of a ledger, and a new ledger, have forgotten the later identities**, and their charges with them. A retry is then decided and charged again. After a restore or with a new ledger, compare your outbox with the ledger before any other work, and do not call again for what was claimed or sent. `SqliteLedger::find_operation` gives the recorded decision for an actor and an identity, without the key. It verifies the whole ledger before it answers, also before it answers that there is no record. It gives no authority.

## What an audit shows

The audit of an upgraded ledger verifies that each identity record belongs to one decision of the same actor, that no actor has one identity twice and that no decision has two. The ledger hash of an identified decision commits its identity and commitment, so a record that was removed, changed, added or moved is found. `handfest audit` prints the number of identified operations as `identified_operations` when there are any.

**An audit cannot show:**

* that a host used one identity, or any, for one real action, or how often a provider was called;
* the identity or the bound values, which the ledger holds only as a digest and a keyed commitment;
* that nobody who can write the file replaced a record and recomputed every later hash. Only a checkpoint retained from after the record shows that. A permit and a revocation on a witnessed ledger write one. A denial writes none.

## Cost and busy writers

**Every identified call and every check for fresh authority verifies the whole ledger while it holds the write lock**, a replay included. A lost identity record is therefore refused and never charged again. **The time grows with the history, and other writers wait for it. A writer that waits longer than 5 seconds fails as busy.** It has recorded nothing and can be retried.

On the machine of the [measurement](operation-delivery.md#measurement), an identified call took 3.6 ms with 1,000 entries, 34 ms with 10,000 and 177 ms with 50,000. That is about 3.5 ms for each 1,000 entries. A chain with a [limit over a period](windowed-limits.md#what-a-decision-costs) adds one more reading of the receipts. No waiting writer ran out of its wait up to that size. The times depend on the machine, on the disk and on the stored revocations, each of which is authenticated too. Measure your own ledger, and start a new one, with the duties above, before the wait becomes a problem.

A call without an identity does not verify the ledger in this way. A ledger that lost an identity record still decides such calls, so audit it regularly.

## Upgrade a ledger

A ledger takes identified calls only after an explicit upgrade. A new ledger is not upgraded, and an identified call on it is refused with `NotUpgraded` and never falls back to a call without an identity. **A ledger in memory cannot be upgraded**, so it takes no identified call.

```bash
handfest upgrade-ledger --ledger <PATH>
```

1. Stop every program that writes the ledger.
2. Copy the ledger with every file beside it.
3. Install all programs from one release that knows the command.
4. Run the command. The [CLI reference](cli.md#handfest-upgrade-ledger---ledger-path) lists its output and errors.
5. Start the programs.

The upgrade adds one table in one transaction. It keeps every record, hash, counter and checkpoint. It refuses a ledger that fails its audit or holds a revocation that does not authenticate. **There is no way back, and a program from before the upgraded layout refuses the ledger whole.** A program that was still running refuses at its next write. Restoring the copy forgets every charge and identity made since.

A version 1 ledger is moved with `handfest transition-ledger` first.

## Errors

Except for a failure of the commit or of publishing its checkpoint, an error leaves the ledger as it was. No error gives authority.

| Error | Cause |
| --- | --- |
| `OperationIdError` | The identity does not have its form |
| `OperationError::NotUpgraded` | The ledger was not upgraded |
| `OperationError::Conflict` | The identity is recorded with other bound values or another key |
| `OperationError::Refused` | The whole request is refused, as for [several candidate chains](cli.md#several-candidate-chains) |
| `OperationError::Ledger` | The ledger fails its checks, is busy or needs a repair, or the write failed |
| `FreshAuthorityError` | One of the above, or a [refusal of the check](#fresh-authority) |

**A commit that failed or whose outcome is unknown is an error and never a permit.** The record can exist. Make the same call again: it replays or decides. On a witnessed ledger, an unpublished checkpoint is [repaired](cli.md#handfest-repair-checkpoint---ledger-path---set-aside-unconfirmed) first. The message then says that witnessed writes are refused, and that includes a replay and a check for fresh authority.
