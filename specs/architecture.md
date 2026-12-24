# Handfest Architecture

## Design Invariants

1. **Functional core, imperative shell:** `handfest-core` performs no I/O, no clock reads, no randomness, and no network access. Timestamps, trust-anchor snapshots, verified facts, prior quota counts, and what still counts for each limit over a period enter as pure arguments, so the same original inputs always give the same ruling and receipt, byte for byte. A stored receipt does not contain those inputs. Repeating a recorded decision also needs the signed chain, policy, trust evidence, facts, evaluation time, revocation state and prior usage. With `--capture`, Handfest keeps the inputs of each evaluated decision, and `handfest replay` repeats it offline. Nothing is kept unless capture is on. See the [replay reference](../docs/reference/decision-replay.md).
2. **Canonical WYSIWYS bijection:** Every `HandfestAst` has one canonical Controlled-English rendering (`HANDFEST v1`), and `render(parse(canon)) == canon`. Signers always sign the exact canonical text whose digest locks the AST.
3. **Monotonic lattice attenuation:** Every sub-mandate (`PARENT sha256:...`) must satisfy `subsumes(parent, child)`:
   - `child.from.key == parent.to.key`
   - `parent.max_hops >= 1` and `child.max_hops <= parent.max_hops - 1`
   - `child.allow <= parent.allow` and `child.on <= parent.on`
   - Every `parent.where` predicate is implied by `child.where`
   - Each parent limit is implied by one child limit. For lifetime limits this is `child.limit <= parent.limit`. A lifetime limit of the child can imply a limit over a period, and never the reverse. Two periods compare by the [delegation rule](../docs/reference/windowed-limits.md#delegation). Runtime usage is charged atomically across every mandate in the chain.
4. **Interchangeable trust anchors:** Signature schemes live in `handfest-anchors` behind the `AnchorVerifier` trait and normalize into `VerifiedAnchorProof`. The [default registry](../crates/handfest-anchors/src/lib.rs#L301-L311) holds seven verifiers: `ed25519`, `ssh-sk-ed25519`, `ssh-sk-p256`, `fido2-ed25519`, `openpgp-ed25519`, `piv-ed25519` and `webauthn-p256`. Crypto wallets, EUDI `SD-JWT VC`/`mdoc` and eIDAS ETSI TS 119 612 QES are proposed adapters with no verifier today.
5. **Verifiable track record:** Every `Permit` or `Deny` decision that a ledger records is a hash-chained version 2 receipt (`ReceiptV2`) in `handfest-ledger`. A ruling made only in memory, such as a wait gate's further judgment before a use, leaves no receipt there and charges nothing. A transitioned ledger keeps its earlier version 1 receipts unchanged. Plain and witnessed `handfest audit` verify the receipt and revocation hash chains, reconcile call and sum counters with the charges of the permits and authenticate stored revocations before reporting success. Sums from before a transition are carried, not reconstructed. For a selected actor the track record gives decision, permit and denial counts, distinct leaf mandates and the earliest and latest recorded decision times. An audit checks the record and does not evaluate the decisions again.
6. **Cryptographic grant revocation (`HANDFEST REVOKE v1`):** Revocations use a bijective WYSIWYS grammar (`render(parse(canon)) == canon`), domain-separated trust-anchor signing (`b"handfest-v1-revoke\0"`, strictly disjoint from mandate signing), pure `#![no_std]` cascading chain evaluation (`RevocationSnapshot` -> typed `DenyReason::MandateRevoked` / `DenyReason::KeyRevoked`), and hash-chained tamper-evident persistence. The [SQLite ledger](../crates/handfest-ledger/src/write.rs#L58-L268) uses a separate exclusive transaction for each write: one for a decision with its receipt and any permit quota update, one for a verified revocation insert and one for each pre-gate denial. A recorded decision reads the stored revocations inside its own transaction. A wait gate judges once more on what that transaction read, and its check also reads them without the exclusive lock; neither adds a permit or a charge.

## Roadmap

These four early slices are historical. They record the first plan and do not describe current support. The [product brief](../docs/product-brief.md#milestones) lists the five current milestones and what is delivered.

- **Slice 1 (`v0.1`):** `handfest-core` (parser, canonical formatter, lattice checker, chain evaluator, receipt types), `handfest-ledger` (SQLite/JSONL), Ed25519/OpenSSH anchor, `handfest-cli`.
- **Slice 2 (`v0.2`):** `handfest-mcp` proxy/middleware + Brokkr capability broker integration.
- **Slice 3 (`v0.3`):** WebAuthn Passkeys, EIP-191/712 wallets, optional `handfest-cedar` bridge.
- **Slice 4 (`v0.4`):** EUDI `SD-JWT VC` / `mdoc` + ETSI TS 119 612 EU LOTL / JAdES QES verification.
