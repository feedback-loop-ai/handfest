# HF-108 design research

Delivery revision `98be79908159a39ff5a58b351b131c2d61ab1dfb`, which merges main `874c7a7547d9f02f287d8737d0e2ba544aa1bf7b`. The source facts below were read again on it.

## Decision

Put the rule in core as a wrapper around the existing gate, and add ledger extension traits so the existing transaction can call it.

| Piece | Choice |
| --- | --- |
| Rule | `TrustBinding::authorize` runs the v2 evaluation once and may turn its permit into a denial |
| Atomicity | New `TrustPolicyLedger` and `TransactionalTrustPolicyLedger`, mirroring the existing `ReceiptLedger` and `TransactionalLedger` pair |
| Engine | `GateEngine::with_trust_policy`, available only where the ledger implements the trait |
| Format | A separate strict JSON document, `handfest.trust-policy/v1` |
| Identity | SHA-256 of the exact file bytes |
| Cause | One fixed `key=value` reason line produced from a typed `TrustDenial` |
| Shipped templates | Name a trust policy file, never `--unpinned` |

**The main tradeoff** is surface area for separation. The chosen shape adds two traits, one child module per ledger and a builder on the engine and two proxies. In return the policy stays in core and the engine, the ledger only stores what core ruled, callers get a typed cause, no existing signature changes and a backend without support cannot be given a policy at all.

The evidence for the constraint is in the source. `AtomicEvalRequest` has all-public fields, so a new field breaks existing struct literals. `ReceiptLedger` is a public trait, so a new required method breaks implementers. `evaluate_and_record_atomic` in `crates/handfest-ledger/src/sqlite.rs` is where revocations, usage and the receipt tip are read, so a ruling made outside it cannot be atomic.

Compile-level details such as storing the trait method as a function pointer in `GateEngine` are unverified, since nothing was compiled for the design. If that does not compile cleanly, a private one-method trait object in the engine gives the same property.

## Alternatives

### Where the ruling happens

| Option | What it saves | Why not chosen |
| --- | --- | --- |
| **Simplest: check in each surface, then record a pre-gate denial** | No ledger or core receipt change | Not atomic with quotas and revocations. It would have to deny before knowing whether the existing checks permit, which changes existing reasons and precedence. Four surfaces would each order causes. Fails the atomic and precedence requirements |
| **Simpler: the `SqliteLedger` handle holds the policy** | No new trait, no engine or proxy change, witnessing covered for free | Puts authorization policy in the persistence layer against [house rules §1](../../docs/house-rules.md). Only the SQLite backend could enforce it, and the engine would have no typed cause. It remains the fallback if review judges the two traits too much |
| Wrapper ledger implementing `ReceiptLedger` | No engine change | The typed cause cannot pass through the existing method, short of keeping it as hidden state |
| New field or constructor argument on existing types | Least new naming | Breaks public signatures |
| **Chosen: extension traits** | | |

### Policy format and location

| Option | Consequence |
| --- | --- |
| Extend `ToolPolicyMap`, `CliPolicyMap` and `HttpPolicyMap` | Three formats for one rule, and direct-mode `check` and the library have no map. Mapping translates a call; ownership is a different statement |
| Put owners and requirements into grant text | Needs a new grant version and lets the grantor state who owns the resource. Excluded by the specification |
| Policy file per tenant | Cross-tenant review needs several files and the tenancy declaration has no home |
| **Chosen: one separate document** | One decoder, one identity, one format for every surface |

### Policy identity

| Option | Consequence |
| --- | --- |
| Digest of a canonical re-encoding | Reformatting and rule reordering keep the identity. Needs an injective encoder and its own proofs, and an operator cannot reproduce it with ordinary tools |
| Operator-declared version label | Two different documents can share a label, which the specification forbids |
| **Chosen: digest of the exact bytes** | Equal bytes give equal identity everywhere and any ruling change alters it. `sha256sum` matches a retained file to a denial. A whitespace edit also changes the identity |

The requirement speaks of identity derived from content alone. This design reads content as the document's bytes.

### Cause carriage

A separate structured object in each surface's output would need four serializers and a second source of truth beside the reason that the ledger already stores. One grammar string is identical everywhere. Since HF-110 the ledger entry hash covers it and the receipt hash does not. Rust callers use the typed value and do not parse the string.

### Shipped templates and examples

Templates with `--unpinned` would keep the old first-run experience but make unprotected operation the copy-paste default. Templates name `trust-policy.json`, which the operator must write; a placeholder owner denies everything. Benchmark and bootstrap scripts use `--unpinned` so that they keep measuring the same path as before.

### Receipt format of a policy denial

HF-109 added `ReceiptV2`, so there are now two formats.

| Option | Consequence |
| --- | --- |
| **Chosen: the v1 receipt that the ledger already writes** | No new format, schema or migration. The cause is the hashed reason text. The v2 evaluators stay policy-free, and their documentation says so. **Replaced by [HF-110](../072-hf-110/research.md#the-combination-with-hf-108):** the ledger writes v2 receipts, and a refusal has the new code 29 with its cause recorded beside the receipt |
| A policy variant of the v2 evaluators with a new refusal code | A new receipt format, which the specification excludes. No ledger or surface writes v2, so nothing would record it, and a closed code cannot carry the policy identity |

### Rejected additions

A policy builder API, hot reload, "any of" requirements, an owner wildcard and a parser for the reason line have no consumer in this story.

### Choices added after the first review

The specification now requires binding on every hop, a policy in every witness setting and a refusal of any owner entry containing `*`. These are the design alternatives.

| Choice | Chosen | Alternative and why not |
| --- | --- | --- |
| How every hop is checked | A separate first pass over the public `VerifiedMandate::inspect`, discarding the status | A new binding method in `evidence.rs` reads more directly but edits the verified-evidence module, a security boundary that HF-107 shipped with its own proofs, for one caller. Asking inside the requirement loop cannot report a binding failure ahead of unmet evidence, and never reaches a hop no rule selects |
| Where `check` chooses the pinned or unpinned call | One helper in `witness.rs`, generic over `TrustPolicyLedger`, used by both witness modes | One call in each branch is two places to forget the binding, one of them compiled only with a feature that `ci.yml` does not enable |
| Room for the new `check` flags | A `CheckCliArgs` struct in `check.rs`, the pattern `Init`, `Request` and `Revoke` use | A wrapper that only shortens `run` leaves `main.rs` at 797 of 800 lines |
| Stub for the witnessed `check` tests | Move the existing script to `tests/common/fake_ots.rs` | A second copy in the new test file duplicates about sixty lines of proof format |

The binding pass costs one retained-projection comparison per hop on each permit. It buys refusal of an altered grant that no rule happens to select, as [house rules §7](../../docs/house-rules.md) asks. It reads evidence through the HF-107 interface. RA-1 holds on the delivery revision and is checked again on the delivery parent.

### Choices added after review at bbf8807

| Choice | Chosen | Alternative and why not |
| --- | --- | --- |
| Proving the hook's own refusal | Point the hook at a stand-in that records each call and permits | Assert the code against the candidate binary: simpler, but the binary answers with the same code, so the assertion cannot fail. Run against a previous release: needs a second build kept in step |
| Line links shifted by the change | Move the `#L` numbers and compare the target text | Pin the links to the tested revision: they would never shift again, but it rewrites links in records of other changes and depends on a hosted URL. Leave them: they would point at unrelated code |
| Rules that differ only in list order | Identical, refused as `Duplicate` | Compare as written: one derived equality, and no ruling would change, but a reordered copy, which says nothing new, would load while an exact copy is refused |

### Choices added after review at 49b7baf

The policy call of the witnessed ledger uses another inner method, so it needs the checkpoint hooks of the policy-free call.

| Option | Consequence |
| --- | --- |
| **Chosen: two call sites that pass the same two named functions, each tested** | One definition of validation and anchoring. The policy-free closure body moves into a function without change. The second call site still has to be proved, since it could pass something else |
| Copy the closure into `anchored_trust.rs` | No edit of the existing path, but two definitions of a security check that can drift, against [house rules §4](../../docs/house-rules.md) |
| One call site, through a wrapper ledger that injects the binding into `evaluate_and_record_atomic` | No second sequence to prove. The wrapper has to implement three ledger traits, and the typed cause could only leave it as hidden state, which is why a wrapper was rejected above |
| Move the validation into `SqliteLedger` | Checkpoint policy and sidecar storage belong to the decorator. The inner ledger would have to know about witnessing |

The tradeoff of the chosen option is a small edit to a shipped witnessed path, which the existing rollback tests cover, and tests of its own for the policy call.

### Choices added after the landing review at 86442f6

The duplicate check compared every list entry and every rule with all earlier ones. A policy of about 90,000 actions, within the size limit, took about 31 seconds to load, on every command.

| Option | Consequence |
| --- | --- |
| **Chosen: ordered sets of the decoded values** | Same refusals, same order of refusals, no new limit. The four small types gain or already have a total order. The list and the rules are held twice while the file loads |
| A limit on the number of entries | Simple, but refuses files that load today and adds a number to explain |
| Compare the JSON text of the entries | Two spellings of one value would pass as different, if a type ever accepts them |
