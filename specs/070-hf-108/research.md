# HF-108 design research

## Decision

Put the rule in core as a wrapper around the existing gate, and add ledger extension traits so the existing transaction can call it.

| Piece | Choice |
| --- | --- |
| Rule | `TrustBinding::authorize` runs `authorize_with_revocations`, then may turn a permit into a denial |
| Atomicity | New `TrustPolicyLedger` and `TransactionalTrustPolicyLedger`, mirroring the existing `ReceiptLedger` and `TransactionalLedger` pair |
| Engine | `GateEngine::with_trust_policy`, available only where the ledger implements the trait |
| Format | A separate strict JSON document, `handfest.trust-policy/v1` |
| Identity | SHA-256 of the exact file bytes |
| Cause | One fixed `key=value` reason line produced from a typed `TrustDenial` |
| Shipped templates | Name a trust policy file, never `--unpinned` |

**The main tradeoff** is surface area for separation. The chosen shape adds two traits, one child module per ledger and a builder on the engine and two proxies. In return the policy stays in core and the engine, the ledger only stores what core ruled, callers get a typed cause, no existing signature changes and a backend without support cannot be given a policy at all.

The evidence for the constraint is in the source. `AtomicEvalRequest` has all-public fields, so a new field breaks existing struct literals. `ReceiptLedger` is a public trait, so a new required method breaks implementers. `evaluate_and_record_atomic` in `crates/handfest-ledger/src/sqlite.rs` is where revocations, usage and the receipt tip are read, so a ruling made outside it cannot be atomic.

Compile-level details such as storing the trait method as a function pointer in `GateEngine` are unverified, since no toolchain ran here. If that does not compile cleanly, a private one-method trait object in the engine gives the same property.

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

A separate structured object in each surface's output would need four serializers and a second source of truth beside the reason that the receipt already stores. One grammar string is identical everywhere and is hashed into the receipt. Rust callers use the typed value and do not parse the string.

### Shipped templates and examples

Templates with `--unpinned` would keep the old first-run experience but make unprotected operation the copy-paste default. Templates name `trust-policy.json`, which the operator must write; a placeholder owner denies everything. Benchmark and bootstrap scripts use `--unpinned` so that they keep measuring the same path as before.

### Rejected additions

A policy builder API, hot reload, "any of" requirements, an owner wildcard and a parser for the reason line have no consumer in this story.
