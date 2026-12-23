# Decide in Your Own Server with Your Own Facts

A resource server knows things about a request that the caller must not be able to state: how large an object is, who the recipient of a message is, whether a build passed. This guide shows how such a server decides a request on a grant that pins a [domain profile](domain-profiles.md), with facts it read from its own state.

## 1. Is this a supported use?

**Deciding is supported.** A server may link `handfest-core` and `handfest-pep` and be the source of the facts that decide a request.

**Enforcing a profiled grant is not supported yet.** The decision call records no receipt, charges no quota and does not hold the resource still between the observation and its use. It also does not check who may own the resource. HF-203 is the story for that contract. Until it is delivered, a permit from this call is an answer to a question and not an enforced permission.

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

Implement `FactProvider` for your source. The Rust documentation of the trait has a complete example. For a field your source cannot establish, call `insert_unknown`. For a claim you could not authenticate, call `insert_unverified`. If the source fails as a whole, return `FactsUnavailable`: every field the grants need is then unknown. It carries no text, so log the cause yourself.

If your code already has the facts, or wants to replay a decision, call `authorize_profiled_v2` in `handfest-core`. `refuse_before_observations` is its first part alone. If that returns `None`, nothing has been permitted.

## 3. What an observation states

Every value names all of these. None can be left out.

| Member | Meaning |
| --- | --- |
| `value`, `unit` | The typed value, and its unit or `None` |
| `producer` | The source you authenticated. The definition lists which ones count |
| `resource_kind`, `resource_id` | What the value is about. It must be the resource of the request, byte for byte |
| `observed_at` | When the source read it, in UTC seconds |
| `max_age_seconds` | How long you accept it |
| `profile` | The digest of the definition you read it for |

An observation is current while `observed_at <= now < observed_at + limit`, with no allowance for clocks that differ. A definition may also set `max_age_seconds` for a fact. The smaller limit applies, so neither side can widen the other.

If several sources answer for one field, every answer must pass every check and all values must agree. Two answers from one source refuse the request, even if they are equal and even if your code ignored the error on insertion. The [refusal codes](domain-profiles.md#4-refusal-codes) name each failure.

Types keep other values out. A `VerifiedFacts` map, a bare value, a request field and a fact from a policy map cannot be passed as an observation. No type stops your own code from copying a tool argument into an observation and naming a trusted source. That stays your duty.

## 4. Your duties

* **Authenticate the source** before you name it.
* **Read values from your own authoritative state,** never from the caller.
* **Bind each value to the resource you read it for,** and use one stable form of its ID.
* **State an honest time** of observation, and a limit that fits how fast the value changes.
* **Ask every source you rely on,** not only the one whose answer you prefer.
* **Treat identifiers in the request as untrusted** when you look them up.
* **Let a lookup change nothing and reveal nothing to the caller.** The signed `ALLOW` and `ON` terms are judged after the observations, so your source can be asked about a request that the grant does not allow.
* **Pass current, authenticated revocations and true prior usage.** The call uses the ones you passed in before the lookup. A revocation that arrives during the lookup is not seen. A grant with a [limit over a period](../reference/windowed-limits.md#library-use) also needs the usage of that period, or the call refuses it. Build it for a time no later than the decision, such as your clock's reading before the call.
* **Accept only chains whose root signers you trust.** The loader and the decision do not check who may own the resource.
* **Do not treat a permit as enforced.** Two decisions on the same prior usage can both permit.
* **Check what a value depends on.** An observation names only the resource. If its value depends on the actor or the action, read it for the actor and the action of this request.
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
> **A receipt publishes the amount of every summed field.** A grant with `LIMIT 9.0 USD sum(message.cost)` puts the exact cost of each permitted request into the receipt, for everyone who holds it. Do not sum a confidential value.

The verdict and the code also tell the holder of a receipt whether the signed condition was met.

The evidence digest covers every observed value that the decision reached. Without the blinding value, someone who holds the receipt and can list the few values a fact may take could try each one. With it, they cannot. A refusal before the profile's vocabulary is checked holds no observed value and is not blinded.

## 7. Unprofiled grants

For a grant without a profile, facts travel as `VerifiedFacts`. **No type separates server facts from tool arguments there.** Only your code keeps them apart. A version 1 receipt also quotes the rejected value when a predicate fails. So does the reason that a ledger records beside a version 2 receipt. Put confidential facts on profiled grants.

## 8. Reproduce a decision later

Keep the inputs listed in the [receipt reference](../reference/decision-receipts.md#recorded-inputs-of-a-profiled-decision). They reproduce the receipt byte for byte, with no clock, source or network. They hold confidential values, so protect them as such. Handfest does not store them for you.

The proof runs offline with disposable keys:

```bash
cargo test --offline --locked -p handfest-pep --test profiled_embedding_tests --test profiled_replay_tests
```
