# HF-903 research

## Decision

Supply the verifier as a type parameter of `SqliteLedger`, with a default that refuses; keep the contract in `handfest-core` and its one adapter in `handfest-anchors`; let only one loader, inside the deciding transaction, build a snapshot from stored rows.

### The important tradeoff

The type parameter makes a missing verifier visible in the type, lets a host declare that it has one and lets the compiler hold merged code to it. The price is churn: `impl` blocks and functions that name `SqliteLedger` by value or `&mut` gain a parameter, including in the three unmerged stories, and a public type gains a generic (source compatible for code that only writes `SqliteLedger`, because of the default). The smaller alternative, a boxed verifier stored in the unchanged type, touches fewer lines, but a ledger with and without a verifier would look the same everywhere. The spec asks that the absence be explicit, so the design pays the churn.

### Facts the design rests on

| Fact | Evidence |
| --- | --- |
| Enforcement loads rows by structure only | [sqlite.rs](../../crates/handfest-ledger/src/sqlite.rs): `evaluate_and_record_atomic` (call at line 249), `record_denial_with_revocations_atomic` (454), `load_revocations` (329); [revocations.rs](../../crates/handfest-ledger/src/revocations.rs): `verify_and_load_revocations` |
| The engine's discovery check reads through `load_revocations` | [engine.rs](../../crates/handfest-pep/src/engine.rs) line 197, `check_revocation_status` |
| Ledger has no dependency on anchors; anchors depends on core | The crates' `Cargo.toml` files |
| A revocation verifier contract exists on anchors | `AnchorVerifier::verify_revocation`, `verify_revocation_with` and its postconditions in [revocation.rs](../../crates/handfest-anchors/src/revocation.rs); the trait's default refuses the scheme |
| The stored table holds every signed field | [schema.rs](../../crates/handfest-ledger/src/schema.rs), so no schema change is needed |
| v2 receipts do not read evidence attachments | [receipt/evidence.rs](../../crates/handfest-core/src/receipt/evidence.rs) observes cutoff, proof start, issuer and match |
| Reopened rows have no attachment; verification recovers it | [verified-evidence.md](../../docs/reference/verified-evidence.md), "Consumers and binding" |
| The MCP proxy's verifier parameter checks mandate files only | [proxy.rs](../../crates/handfest-mcp/src/proxy.rs): `from_chain_files_with_verifier`; file revocations arrive verified through `with_revocations` |
| `init` checks stored signatures without a test | [init.rs](../../crates/handfest-cli/src/init.rs) lines 415-437; review `04c55403` |

### Cost

No measurement exists yet; this seat has no Rust toolchain. For orientation only, and not as evidence for this code: `openssl speed` on the design machine reported about 105 microseconds per Ed25519 verification. The shipped verifiers are different implementations (the P-256 one is in-house Rust, [p256.rs](../../crates/handfest-anchors/src/p256.rs)), so the plan requires measurement of each scheme before the limit is stated. The expectation that 100 rows stay far below 1 s is untested.

## Alternatives

| Question | Alternative | Why not |
| --- | --- | --- |
| Verifier entry | Runtime slot `Option<Box<dyn RevocationAuthenticator>>` | Less churn, but absence is invisible in the type |
| Verifier entry | Keep structural acceptance by default and opt in to verification | Fail open |
| Verifier entry | Require a verifier to open a ledger | Breaks every record-only and audit-only caller |
| Verifier entry | Extra argument on each `ReceiptLedger` method | Breaks every implementation and call site, and lets two calls on one ledger use different verifiers |
| Contract home | `handfest-ledger` depends on `handfest-anchors` | Inverts the dependency rule and fixes the registry |
| Contract home | Contract in `handfest-ledger` with the adapter in each host | Three or four copies of one adapter |
| Contract home | Move `AnchorVerifier` into core | Public move with no need; the ledger needs one operation |
| Other backends | Leave the trait documentation as it is, since every shipped path uses `SqliteLedger` | An embedding backend could meet the written contract and decide on structural rows |
| Other backends | Add an authenticator parameter or marker to `ReceiptLedger` so the compiler holds implementers to it | Breaks every implementation, and a marker proves nothing about what a method does. The duty is written instead, and stays unenforced outside `SqliteLedger` |
| Host after a refusal | Answer each request with the error and keep MCP and HTTP running | Changes the handling of every ledger error; the current exit is fail-closed and already documented on `serve_connection` |
| Missed merge sites | Keep the loader returning `(rows, snapshot)` and authenticate afterwards | Merged code could go on using the unauthenticated snapshot and compile |
| Failure | Drop the failing row | Fail open; the brief forbids it |
| Snapshot content | Admit the stored unattached value after authentication | Byte-identical to today, but discards the evidence the verifier just established; no ruling or receipt differs either way |
| Where verification runs for `load_revocations` | Commit the read transaction, then verify the rows in memory | Shortens writer blocking and checks the same bytes; kept inside the transaction to hold one rule for all three kinds. Revisit with measurements |
| MCP proxy verifier | The proxy rebinds the ledger it is given from its own `verifier` | Needs a rebinding method on `ReceiptLedger`, which every custom ledger would have to implement. Instead the caller binds the same verifier to the ledger it passes; an unbound ledger refuses |
| Verify at record time | Refuse unauthenticated revocations in `record_revocation` | Does not protect against a written database file; changes recording, which the spec leaves alone |
| Cache | Keyed on exact row bytes and verifier | Needs a new decision with proof that it cannot serve an altered row |
| Simplest possible | Each host calls `verify_stored_revocations_signatures` before deciding | A second read: the rows checked need not be the rows used, and embedding callers stay unprotected |

### Interpretations to confirm in review

- The spec says the supplied verifier includes one passed to the MCP proxy. The design reads this as: the caller binds that verifier to the ledger it hands the proxy. The proxy adds no verifier of its own, so nothing falls back.
- Discovery forwards `tools/list` upstream before it reads the ledger (current behaviour). "0 upstream calls" is read as no tool invocation or upstream effect; the response becomes the ledger error and lists no tool.
