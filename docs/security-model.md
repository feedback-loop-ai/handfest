# Handfest Security Model

Adapted from Section 6 (*Attacks and Hardening*) and Section 8 (*Limitations*) of [*Executable Ricardian Mandates*](paper/handfest-ricardian-mandates.pdf) and updated for the 9-crate workspace at `ef40b08`, with decisions from a server's own facts added since by HF-202.

---

## 1. Threat Model & Trust Boundaries

Handfest assumes an adversary who:
* **Controls the LLM and agent harness** (e.g., via indirect prompt injection), including all drafted mandate text, tool arguments, and JSON-RPC / CLI / HTTP bytes sent to a Policy Enforcement Point.
* **May control an intermediate delegate** attempting to widen authority, spoof an `ActorKind` or `AssuranceLevel`, forge a revocation, or split a budget across multiple child mandates.
* **May run a hostile or buggy upstream tool server** attempting to confuse the proxy with malformed JSON-RPC frames, case-folded keys, or unsolicited server requests.
* **Can inspect or tamper with the SQLite ledger file between runs** (deleting recent receipts, planting triggers, altering collations, corrupting indexes, or restoring an older copy of the database). What an audit can and cannot show then is set out under [ledger history and checkpoints](#ledger-history-and-checkpoints).

What Handfest trusts:
* **The principal's signing device and out-of-band confirmation path** (`handfest-approver` prompt + hardware token / local key).
* **The compiled gate binaries** (`handfest`, `handfest-approver`, `handfest-mcp`, `handfest-exec`, `handfest-http`) and the **operator/launcher** that supplies `--chain`, `--actor-key`, `--policy-map`, `--ledger`, the trust policy and tenant (`--trust-policy`, `--tenant`) or the choice to run without one (`--unpinned`), upstream target, and host clock.
* **OS process and filesystem isolation** keeping the untrusted agent and upstream subprocess away from private keys, `0600` approver sockets, outside-workspace `~/.handfest` config/mandates/ledgers, and operator-held `CredentialSource` secrets.

```mermaid
sequenceDiagram
    autonumber
    box rgba(255,235,235,0.5) Untrusted (Inside Harness / Model)
        participant Agent as LLM / Agent Harness
    end
    box rgba(235,245,255,0.5) Out-of-Band Principal TCB
        participant Approver as handfest-approver (0600 socket)
        participant Key as Hardware Key / Trust Anchor
    end
    box rgba(235,255,235,0.5) Deterministic Gate TCB (Outside Model)
        participant PEP as PEP (mcp / exec / http)
        participant Core as handfest-core (no_std)
        participant Ledger as SqliteLedger (local SQLite)
    end
    box rgba(250,245,230,0.5) Protected Resources
        participant Upstream as Upstream Tool / Binary / API
    end

    Agent->>Approver: Draft HANDFEST v1 text + window (via handfest request)
    Approver->>Approver: Re-parse, render canonical text, reject Bidi/control chars
    Approver->>Key: Explicit human confirmation (desktop / tmux / tty)
    Key-->>Approver: Domain-separated SignedMandate
    Approver-->>Agent: SignedMandate (independently re-verified by client)

    Agent->>PEP: Tool call / CLI args / HTTP request (untrusted input)
    PEP->>PEP: Policy map + host Clock (MCP also runs fail-closed ChainReloader)
    alt Pre-gate mapping failure or MCP chain reload failure
        PEP->>Ledger: record_pre_gate_denial / record_chain_unavailable_denial (quotas unchanged)
        Ledger-->>PEP: Committed pre-gate Deny (receipt_hash)
        PEP-->>Agent: Structured denial (-32001 / exit 1 / HTTP 403), upstream NEVER called
    else Core authorization
        PEP->>Ledger: Exclusive transaction (load quotas + revocations)
        Ledger->>Core: authorize_v2_with_reason(chain, request, facts, usage, revocations, now, tip), then the configured trust policy
        alt Verdict::Permit
            Core-->>Ledger: Permit + ReceiptV2 with its charges
            Ledger->>Ledger: Append hash-chained v2 receipt + apply its charges to ALL ancestor quotas
            Ledger-->>PEP: Committed Permit
            PEP->>Upstream: Forward to prestarted upstream (MCP) or inject CredentialSource secret & dispatch (exec / http)
            Upstream-->>PEP: Upstream response (not secret-scrubbed)
            PEP-->>Agent: Relay response (EXEC buffers & relays verbatim)
        else Verdict::Deny
            Core-->>Ledger: Deny { reason } + ReceiptV2 without charges
            Ledger->>Ledger: Append hash-chained denial receipt (quotas unchanged)
            Ledger-->>PEP: Committed Deny (receipt_hash)
            PEP-->>Agent: Structured denial (-32001 / exit 1 / HTTP 403), upstream NEVER called
        end
    end
```

> [!NOTE]
> **Per-PEP scope boundaries:** Only `handfest-mcp` runs `ChainReloader` (while `handfest-exec` and `handfest-http` load their chain at startup). `handfest-mcp` forwards permitted `tools/call` requests to its prestarted upstream without injecting `CredentialSource` secrets (`CredentialSource` injection is scoped to `handfest-exec` and `handfest-http`), and filters `tools/list` separately during discovery using pre-call policy metadata (listed tools can still be denied at `tools/call` time, including on call-time arguments or exhausted quotas). Shipped PEPs write directly to `SqliteLedger` and do not attach OpenTimestamps (`CheckpointWitness`) proofs — external witnessing is invoked today via `handfest check --witness ots` and `handfest revoke --witness ots`. Upstream responses are not secret-scrubbed (for example, `handfest-exec` buffers and relays child `stdout`/`stderr` verbatim, and an upstream API or tool response can still return sensitive data).

### Deployment Topology Trust Boundaries

The strength of the out-of-band approval boundary depends on how the agent, prompt surface, and signing key are isolated at the OS layer:

> [!WARNING]
> The `tmux` popup approves only on one clear answer and denies ambiguous input. A popup that is closed from outside, interrupted with Ctrl-C while it is still opening, or cannot be confirmed closed for another reason keeps its place: after two of them the process refuses further `tmux` prompts, and the error says to restart it. This applies to every topology below that confirms in a `tmux` popup. `--prompt auto` can select the popup on Linux.

* **Same-UID `tmux` + software `human.key.json` (convenience guardrail, NOT a hard adversarial boundary):** Running an unsandboxed AI agent under the *same* Linux UID as your `tmux` server and a local `0600` `human.key.json` prevents accidental or prompt-injected tool misuse, but is **not** a hard boundary against a compromised agent shell — any same-UID process can reach the `tmux` server socket (or read `0600` files owned by that UID).
* **Physical YubiKey touch (`ssh-sk-ed25519`, `ssh-sk-p256`, `fido2-ed25519`, `openpgp-ed25519`, `piv-ed25519`):** Hardware touch / PIN enforcement raises the bar substantially because software on the host cannot physically press the YubiKey touch sensor, **but cryptographic proof of touch differs by anchor**:
  * **FIDO2 / SSH-SK (`ssh-sk-ed25519`, `ssh-sk-p256`, `fido2-ed25519`):** Handfest's offline verifiers explicitly require the signed CTAP2/FIDO2 User Presence (`UP`, bit `0x01`) flag inside `authenticatorData` / SSHSIG.
  * **OpenPGP & PIV (`openpgp-ed25519`, `piv-ed25519`):** Both emit plain detached Ed25519 signatures — **neither signature proves a fresh physical touch on its own** to an offline verifier. Touch enforcement depends strictly on configuring the YubiKey's **on-card touch policy**: set OpenPGP `sig` touch policy to `on` or `fixed` (e.g. `ykman openpgp keys set-touch sig on`), and generate/configure PIV slot `9c` with `--touch-policy always` (especially when exporting `HANDFEST_PIV_PIN` for unattended login so a cached or environment-supplied PIN never permits touchless signing). Note that `openpgp-ed25519` currently supports Ed25519 OpenPGP keys only (not RSA-4096).
* **SSH `RemoteForward` to a local laptop YubiKey:** Running `handfest-approver --prompt desktop` on a local laptop and forwarding `approver.sock` over SSH to a remote Linux dev box keeps both the **principal's signing key material** and the WYSIWYS approval GUI off the remote host entirely — a compromised remote agent cannot tamper with the local modal or press the laptop's YubiKey. (Remote `handfest init` still creates the local `0600` delegate `~/.handfest/agent.key.json` on the dev box, which cannot sign root mandates or revocations for the principal.)
* **OS UID / container isolation:** For a hard local boundary against a compromised agent shell, run the agent harness under a separate OS user or container and mount **only** a group-controlled `0660` `approver.sock` (`handfest-approver --socket-mode 0660` inside a `0750` parent directory) into the agent container, keeping private keys, ledger write permissions, and the `tmux`/desktop session outside the agent's namespace.
* **Windows via WSL2 (`usbipd-win`):** Attaching a physical YubiKey into WSL2 via `usbipd-win` exposes the USB device inside the WSL2 VM; combine physical touch with separate OS UID / container isolation when defending against a compromised agent inside WSL2.

---

## 2. Core Security Guarantees

1. **WYSIWYS 1:1 Bijection (Theorem 1):** Every valid `HandfestAst` has one canonical Controlled-English string, and `parse_canonical` accepts input iff `render(ast) == input` byte-for-byte. `MandateId = SHA-256(render(ast))` commits to both the human text and the machine AST, and the signed envelope guarantees cryptographic integrity of the exact canonical `HANDFEST v1` text that was signed. Private AST fields and validating constructors block renderer-injection second preimages. **Human presentation assurance** comes from the approval path itself — either `handfest-approver` displaying `WysiwysPromptView` (which rejects control characters and Unicode Bidi overrides before popup/TTY confirmation) or human review of `handfest fmt` output before `handfest sign`; invoking `handfest sign` directly on an unreviewed file proves integrity of what was signed, not that a human read it. The `tmux` popup approves only on one clear answer and denies ambiguous input. The standalone terminal prompt (`--prompt tty`) has an open input-handling defect (HF-911); give exactly one answer to each request and do not paste or type ahead.
2. **Sound Monotonic Attenuation Without an SMT Solver (Theorem 2 & Proposition 3):** `subsumes(parent, child)` proves $[\![\text{child}]\!] \subseteq [\![\text{parent}]\!]$ in $O((n_P + n_C)^2)$ pure Rust (where $n_P$ and $n_C$ are the parent and child canonical text lengths, accounting for child predicate normalization as well as parent comparisons). Every hop verifies `child.from.key == parent.to.key`, strict hop decrement, action/resource coverage, per-field predicate implication, and equal-or-tighter quotas.
3. **Anti-Splitting Chain-Wide Quotas (Proposition 4):** Every recorded `Permit` increments `quota_calls` for **every** `MandateId` in the chain and increments `quota_sums` for each chain mandate's declared `sum(...)` limits inside a single exclusive SQLite transaction. Minting 100 children under a `LIMIT 5 calls` root still allows at most 5 calls total. Lossless 28-decimal-place arithmetic blocks IEEE 754 float-rounding attacks, and negative bounds, amounts, or recorded totals are rejected at every layer.
4. **Authenticated Envelopes & Domain-Separated Revocations:** Signatures authenticate all envelope metadata (anchor ID, assurance level, actor kind, signer key, `valid_from`, `valid_until`) alongside the canonical text under disjoint prefixes (`handfest-v1-envelope\0` vs `handfest-v1-revoke\0`), with `#[serde(deny_unknown_fields)]`. Revocations (`HANDFEST REVOKE v1`) cascade across any affected hop once `effective_at <= now` and `rev.proof.valid_from <= now`, provided the revoker is authorized for that hop: for a mandate digest (`TARGET mandate sha256:...`) at hop `i`, the signer must be an issuer or upstream ancestor (`m_j.from` with `j <= i`) or the hop's grantee (`m_i.to`, self-renunciation); for a key (`TARGET key ...`) at hop `i`, the signer must be that key itself (self-revocation) or an upstream principal (`m_j.from` with `j <= i`). Unauthorized third-party revocations are ignored. A stored revocation counts only after a ledger transaction has authenticated its signature (HF-903): every recorded decision, early denial and `load_revocations` authenticates every stored row in its own transaction, and one row that fails refuses the whole ledger with an error that names it. Nothing is then decided, charged or recorded. A wait gate judges further only on stored revocations that such a transaction authenticated, together with those that the server itself supplies and has authenticated. The one exception is a denial recorded because no mandate chain is available: it reads no stored revocation, permits nothing and still appends its receipt.
5. **Fail-Closed Chain Hot-Reload (`handfest-mcp`):** `ChainReloader` binds file fingerprints to open descriptors (`O_NONBLOCK`, regular-file check, `<= 4 MiB`, pre- and post-verification symlink-swap checks, leaf `TO == actor_key`). Any error clears cached state and fails closed — the proxy never falls back to a stale chain.
6. **Zero Plaintext Credentials in LLM Context:** `handfest init` writes only public `KeyId`s into `profile.json`; private keys stay in `0600` files or hardware tokens behind `handfest-approver`. `handfest-exec` and `handfest-http` load operator-held `CredentialSource` secrets into redacted `SecretString`s and inject them strictly after `Verdict::Permit` commits.

---

## 3. Attack Families & Hardening Matrix

Adapted from Table 1 of the paper and expanded for `ef40b08`:

| Attack Surface | Layer | Failure Mode Prevented | Implemented Defense | Regression Tests |
| --- | --- | --- | --- | --- |
| **Renderer second preimage** | `handfest-core` | Injecting `\nWHERE ...` into a field to collide two ASTs under one digest | Private fields, validating constructors, control characters forbidden in all strings | [`crates/handfest-core/tests/core_tests.rs`](../crates/handfest-core/tests/core_tests.rs) |
| **Negative usage & float rounding** | `handfest-core`, `handfest-cli`, PEPs | Negative total widens budget; `100.000000000000001` rounds to `100.0` in `f64` | Negative bounds/amounts/totals refused; `ExactJson` preserves raw number tokens for exact 28-decimal conversion | [`crates/handfest-core/tests/gate_tests.rs`](../crates/handfest-core/tests/gate_tests.rs), [`crates/handfest-cli/tests/cli_tests.rs`](../crates/handfest-cli/tests/cli_tests.rs) |
| **Unsigned envelope & cross-type replay** | `handfest-anchors` | Extending `valid_until`, spoofing `AssuranceLevel`, replaying revocation as mandate | Length-prefixed domain-separated payloads (`handfest-v1-envelope\0` vs `handfest-v1-revoke\0`); `deny_unknown_fields` | [`crates/handfest-anchors/tests/anchors_tests.rs`](../crates/handfest-anchors/tests/anchors_tests.rs), [`crates/handfest-anchors/tests/revocation_tests.rs`](../crates/handfest-anchors/tests/revocation_tests.rs) |
| **Visual spoofing in approval prompt** | `handfest-approver` | Bidi overrides or ANSI control bytes hiding mandate clauses | Daemon re-parses & re-renders canonical text into `WysiwysPromptView`; rejects control & Unicode Bidi chars | [`crates/handfest-approver/tests/prompt_and_signer_tests.rs`](../crates/handfest-approver/tests/prompt_and_signer_tests.rs) |
| **Wire framing & parser differentials** | `handfest-mcp`, `handfest-exec`, `handfest-http` | Stray `\r` smuggling, duplicate/case-folded keys (Go `encoding/json`), `result`+`error`, queue flooding, shell injection | Strict LF/CRLF without stray CR; duplicate/non-ASCII/case-colliding keys refused; `result` XOR `error`; 1,024-entry fail-closed bounds; zero-shell direct child spawn (`.env_clear()`); loopback-only HTTP | [`crates/handfest-mcp/tests/case_collision_tests.rs`](../crates/handfest-mcp/tests/case_collision_tests.rs), [`crates/handfest-mcp/tests/session_transport_tests.rs`](../crates/handfest-mcp/tests/session_transport_tests.rs), [`crates/handfest-exec/tests/policy_and_argv_tests.rs`](../crates/handfest-exec/tests/policy_and_argv_tests.rs), [`crates/handfest-http/tests/policy_and_http1_tests.rs`](../crates/handfest-http/tests/policy_and_http1_tests.rs) |
| **Hot-reload TOCTOU / stale fallback** | `handfest-mcp` | Symlink swap during reload or continuing with revoked/stale chain after corruption | `O_NONBLOCK` regular-file open, pre/post `stat`/`fstat` fingerprint checks, `last_fingerprint` cleared on failure | [`crates/handfest-mcp/tests/hot_reload_tests.rs`](../crates/handfest-mcp/tests/hot_reload_tests.rs) |
| **Ledger file tampering & rollback** | `handfest-ledger` | Tail deletion, planted triggers, altered collation, corrupt index, whole-file rollback | `sqlite_sequence` count check, normalized DDL comparison, `PRAGMA integrity_check`, `quota_calls` and `quota_sums` reconciliation with v2 receipts, copies of saved checkpoint records, optional `CheckpointWitness` / `witness-ots` + `--expected-checkpoint` | [`crates/handfest-ledger/tests/hardening_and_denial_tests.rs`](../crates/handfest-ledger/tests/hardening_and_denial_tests.rs), [`crates/handfest-ledger/tests/witness_rollback_tests.rs`](../crates/handfest-ledger/tests/witness_rollback_tests.rs), [`crates/handfest-ledger/tests/reconciliation_tests.rs`](../crates/handfest-ledger/tests/reconciliation_tests.rs), [`crates/handfest-ledger/tests/lost_checkpoint_tests.rs`](../crates/handfest-ledger/tests/lost_checkpoint_tests.rs) |
| **Verified evidence separation & binding (HF-107)** | `handfest-core`, `handfest-anchors`, `handfest-ledger`, `handfest-approver` | Confusing wire `AssuranceLevel` labels, self-asserted UV flags, or stale/swapped assertions with verified identity, signature, seal, UP, or UV | Opaque act-typed tokens (`MandateEvidenceToken` / `RevocationEvidenceToken`) bound via SHA-256 over domain `handfest-v1-verified-evidence\0`, v1 payload, and exact `signature_hex`; verifier postconditions enforce binding on `AnchorVerifier::verify` / `verify_revocation`; SQLite rejects mismatched writes (`LedgerError::RevocationEvidenceBindingMismatch`) | [`crates/handfest-core/tests/evidence_tests.rs`](../crates/handfest-core/tests/evidence_tests.rs), [`crates/handfest-anchors/tests/verified_evidence_tests.rs`](../crates/handfest-anchors/tests/verified_evidence_tests.rs), [`docs/reference/verified-evidence.md`](reference/verified-evidence.md) |

---

## 4. Explicit Non-Goals & Remaining Assumptions

Several limitations noted in the paper (`344df89`) have since been implemented (at `ef40b08`): the operator trust policy (`--trust-policy`), hardware-backed YubiKey trust anchors (`ssh-sk-ed25519`, `ssh-sk-p256`, `fido2-ed25519`, `openpgp-ed25519`, `piv-ed25519`), out-of-band WYSIWYS approval (`handfest-approver`), cryptographic revocation (`HANDFEST REVOKE v1`), CLI and HTTP PEPs (`handfest-exec`, `handfest-http`), optional external checkpoint witnessing (`CheckpointWitness` / `witness-ots`), and declarative harness plugins (`plugins/`).

The following boundaries remain **explicit non-goals or open assumptions**:
* **Popup confirmation (HF-907).** The trust placed in the confirmation path assumes that an approval reflects the principal's answer. The `tmux` popup approves only on one clear answer and denies ambiguous input. It cannot tell who types that answer: whoever can type into the attached `tmux` client can approve.
* **Standalone terminal prompt (HF-911).** The standalone terminal prompt (`--prompt tty`) has an open input-handling defect (HF-911); give exactly one answer to each request and do not paste or type ahead.
* **Limits over a period of time (HF-206).** [`in any 1 hour`](reference/windowed-limits.md) and the like hold in decision times:
  * **Whoever controls the clock controls the period.** A wrong or chosen time can make a full limit free again. Lifetime limits do not depend on it.
  * **A decision trusts the stored receipts.** It compares their number and amounts with the counters and does not verify the hash chain. Someone who can write the ledger file can change both. `handfest audit` finds a change that does not also recompute the chain.
  * **The work of a decision grows with the ledger**, while the ledger is locked.
* **Several candidate chains (HF-205).** [`handfest check --candidate`](reference/cli.md#several-candidate-chains) and `handfest_pep::authorize_candidates` take several chains of one actor and charge one. The choice, its record and its charge happen in one exclusive ledger transaction. The first eligible chain in the order of the mandate IDs from the root is charged. A user can compute that order from the signed texts. The limits of this are:
  * **The request's content decides which chains are eligible.** Whoever controls an amount or a resource can make an earlier chain ineligible, so that a later one is charged. They cannot pass over a chain that is eligible.
  * **Whoever signs a mandate can influence its place in the order.** The order follows the mandate IDs, and an ID follows the text. A signer can vary a text until its ID sorts before another chain that shares the mandates above it.
  * **The host chooses the candidates**, from a source that the requesting actor cannot write. Offering a chain offers its whole authority: a parent offered beside its narrower child permits what the child does not.
  * **Extra revocations, facts and the decision time are the host's.** Whoever controls one of them can make an earlier chain ineligible. Whoever controls the time can also make a full [limit over a period](reference/windowed-limits.md#clocks) free again.
  * **A revocation stops only the chains it applies to.** Another offered chain can still permit the request. To stop an actor, revoke every chain, or revoke the actor's key with a signer that has this right on every chain.
  * **Only a denial of one chain skips it.** A duplicate, a chain that does not load, verify or link, a pinned profile, a stored revocation that does not authenticate, an unreadable counter, a history of a grant with a limit over a period that contradicts its counters or cannot be decoded, or a failed write refuses the whole request, and no other chain is tried. A set holds at most 16 candidates and 64 mandates.
  * **A result says something about the other chains.** A no match gives the caller the mandate IDs and refusal code of every candidate, and the policy's text where the trust policy refused one. A permit shows that every offered chain before the charged one was ineligible.
  * **The ledger does not record the candidate set.** It does not show whether other candidates were offered, and the receipt of a no match commits no candidate's evidence.
  * **Every other enforcement point takes one chain.** Two independent roots given as one chain are still refused.
* **Single-file ledger scope:** Chain-wide quota soundness holds for one SQLite ledger file. Distributed multi-host quota counters are not implemented.
* **Many open ledgers in one process:** While ledger handles are open, the checks that run before a ledger is opened keep at most 64 file descriptors back in the process. A host that holds many ledgers open can therefore get the storage error `deferred raw-open fd cap (64) reached while ledger handles are active` when it opens another. Nothing is recorded by that attempt.
* **Sum-counter receipts & persistence boundary:** `SqliteLedger` records version 2 receipts ([`docs/reference/decision-receipts.md`](reference/decision-receipts.md)), which commit each mandate's call and exact sum charges. `handfest audit` reconciles both counters with them. The boundary is a ledger's transition from version 1: version 1 receipts record no amounts, so sums from before it are carried, not proven. See [ledger history and checkpoints](#ledger-history-and-checkpoints).
* **Authentication of stored revocations (HF-903).** The shipped programs use the default registry and have no flag to change it. A library caller attaches its verifier with `SqliteLedger::with_revocation_authenticator`; a `SqliteLedger` without one refuses to decide once it holds a stored revocation. A [trust policy](reference/trust-policy.md) changes none of this: the ledger authenticates before the policy rules. Another ledger backend has the same duty under the `ReceiptLedger` contract, but the compiler does not enforce it. `list_stored_revocations`, `verify_integrity` and the library audits stay structural: they check encoding, hashes and sequence, and do not assert that a signature is genuine. Recording does not authenticate. The limits are:
  * Trusted code in the same process can attach an authenticator that accepts anything, or write to the database directly.
  * A ledger with a record that does not authenticate is refused as a whole. `handfest transition-ledger` refuses to upgrade it and changes no row, so a version 1 ledger with such a record stays [as evidence](reference/cli.md#a-v1-ledger-with-a-revocation-that-does-not-authenticate) and work goes on from a copy that verifies or in a new ledger. No command repairs the record: `handfest repair-checkpoint` completes a checkpoint and checks no revocation signature.
  * Authentication cannot show that a record was removed, or that the whole history was replaced. That needs a retained witness checkpoint.
  * A genuine signature does not give its signer authority. The gate still decides whether the signer may revoke.

  See [authentication of stored revocations](reference/revocation-authentication.md).
* **No OS sandboxing of upstream tools:** PEPs launch or forward to upstream servers/binaries without OS containerization; OS permissions must keep upstream processes away from the ledger file and private keys.
* **Lexical `ON` glob matching (no filesystem canonicalization):** Because `handfest-core` is `#![no_std]` with zero I/O, `ON` resource globs (`glob_matches`) are evaluated purely lexically without `..` path normalization or symlink `realpath` / `O_NOFOLLOW` confinement. A wildcard such as `ON path "/dir/*"` matches lexical traversal strings (e.g. `/dir/../etc/passwd`) and symlinks unless the enforcement layer below it confines filesystem access. Even an **exact literal** path grant without `*` (such as `ON path "/home/you/handfest-staging/notes.txt"` in Claude Code's `PreToolUse` `Write` hook) relies on a **trusted-filesystem assumption**: a symlink at `notes.txt` itself or in any of its parent directories can still redirect the permitted write outside the intended directory if an untrusted process or unsandboxed agent tool (e.g. same-UID `Bash`) can plant or swap symlinks along that path. For untrusted filesystems or directory-wide write grants, enforce the boundary below Handfest using a confined MCP server (such as `@modelcontextprotocol/server-filesystem` confined to the target directory) or an OS sandbox/container.
* **Root-key pinning & minimum assurance policy:** With a [trust policy](reference/trust-policy.md) the gate refuses a chain whose root signer is not a listed owner of the resource, for one or several tenants, and an action can require verified evidence. No requirement over `AssuranceLevel` labels is enforced. Running with `--unpinned`, and the library entry points that take no policy, check neither owner nor evidence, so the operator must then supply only trusted `--chain` files. Who really owns a resource stays the operator's statement.
* **Dynamic runtime fact brokers:** `static_facts` are operator-pinned constants and `arg_facts` come from the request itself. Dynamic external facts (such as live CI status) must be fetched and attested by a trusted broker outside the model.
* **Facts from an embedding server (HF-202).** An embedder can decide on a profiled grant with facts from its own source, and no shipped command enforces one: `handfest check`, `handfest request`, the approver and the three proxies refuse every profiled grant. The [decision call](guides/embedding-facts.md) records no receipt, charges nothing and does not hold the resource still, so its permit is not an enforced permit. Enforcement goes through the resource gate (next item). It refuses facts that are absent, unknown, stale, future-dated or conflicting, and facts about another resource or definition. It cannot show that a source told the truth, that a clock was right, that the source was asked, or that a source name belongs to whoever supplied the value. Observed values stay out of receipts and messages, except that a receipt publishes the amount of every summed field. For unprofiled grants, no type separates server facts from tool arguments.
* **Enforcement in an embedding server (HF-203).** The [resource gate](guides/embedding-facts.md#9-enforce-on-your-own-resource) enforces a profiled grant on a resource that the server owns. It judges the caller's tenant, the grants, revocations, the signed `ALLOW` and `ON` terms and the trust policy before the resource is opened. It then commits the receipt and its charges in one ledger transaction, and runs the server's use only after a permit is known to be committed. A failed use keeps its charge. The gate trusts the server that embeds it: that the chain it is given was verified, that the view holds the resource still, that the server does exactly what was decided, that its authentication names the right caller, and that no other path reaches the resource. None of this is checked. The server's clock, the revocation authenticator and the witness run inside the transaction and must never wait for the resource or the ledger. No shipped enforcement point uses the gate.
* **Waits, streams and queued effects (HF-208).** The [wait gate](guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects) decides every event of an open registration anew through the resource gate and judges once more between the commit and the use. A revocation that is in effect and recorded before the committing transaction refuses the event. No use starts on a reading of the revocations older than the configured maximum, which is one second unless the server sets more. The wall clock counts whole seconds, so an age can be understated by less than one second. A revocation recorded after that transaction does not stop that use, and nothing takes back what was disclosed or sent. An idle registration ends at the next check, so a server that does not check leaves idle callers waiting, though it discloses nothing to them without a decision. A withheld permit keeps its charge, and the ledger does not tell it from a used one. The wait gate trusts the server as the resource gate does, and in addition its monotonic clock, its revocation source and its choice of the registration for an event. None of this is checked. No shipped enforcement point uses the wait gate.
* **Authenticator flags and qualification (HF-107).** On grants and revocations, `fido2-ed25519` and both `ssh-sk-*` schemes verify user presence and report optional signed user verification as `ClaimedOnly` when set. `webauthn-p256` requires and verifies both flags under its default or pinned RP and origin policy. Software fixtures can sign both flags without a gesture. Hardware enrollment, local helpers and honest presentation remain external assumptions. No shipping verifier establishes identity, a human signature or an organizational seal. The [eIDAS definition](https://eur-lex.europa.eu/eli/reg/2014/910) requires an advanced electronic signature, a qualified signature creation device and a qualified certificate for electronic signatures. The [verified evidence reference](reference/verified-evidence.md) lists the separate checks and external assumptions for each act.
* **Legal weight & presentation provenance:** A signed `HANDFEST v1` envelope provides deterministic cryptographic evidence of the exact canonical text that was signed; WYSIWYS human presentation assurance relies on the approval path (`handfest-approver` popup/TTY confirmation or human-reviewed `handfest fmt` prior to `handfest sign`, rather than direct `handfest sign` on an unreviewed file). Handfest makes no jurisdiction-specific legal claim that a mandate constitutes a binding Power of Attorney; legal weight depends on the trust anchor (e.g., future eIDAS QES) and forum.

### Decision records and replay

With `--capture`, `check` and the three proxies keep the inputs of each evaluated decision in a private directory, and [`handfest replay`](reference/decision-replay.md) repeats them offline.

* **What it gives.** A changed input that the decision consulted, a changed order, amount or reason, and a record without its entry are reported as mismatches. The auditor states which trust choices they accept, and a record of any other choice reproduces nothing. Where two accepted choices admit the same permit, the report names the one that the record states, which no receipt confirms.
* **What it does not give.** An editor of the ledger alone can remove a stored revocation, or cut off latest decisions that have no record, and replay does not notice. An editor of both the ledger and the records can cut off the latest decisions or write another history. Only a checkpoint out of their reach shows that. A receipt commits no trust choice, and replay says nothing about whether a fact was true.
* **What it costs.** A permit whose record fails is withheld and stays charged. Records are confidential, grow without a limit, and are the operator's to keep and delete.

### Ledger history and checkpoints

**What an audit proves.** On a ledger that began in the v2 format, every call and sum total equals the charges of its permits (`history: "complete"`). On a transitioned ledger the v1 rows, their hashes and the counters at the transition are bound in one boundary entry. Call totals are still reconstructed from the receipts. Carried sums are not: nothing shows that they were right before the transition. A v1 ledger takes no write until `handfest transition-ledger` has run, and there is no downgrade.

**What a checkpoint covers.** A checkpoint of a v2 ledger commits to the last receipt, the last revocation and the ledger tip, which links every entry and the boundary. Witnessed permits and revocations write checkpoints. Denials and the transition write none, so later denials are outside external coverage, and nothing external covers the boundary until a later witnessed permit or revocation is retained. Under `SyncStrict` a ledger that holds a permit or revocation that its log does not cover gains no later checkpoint; a `BatchEvery` ledger within its policy does.

**Restored copies.** Restoring an older copy of a ledger restores its spent budget and loses its later revocations. Only a checkpoint log kept with the ledger, or a pin given with `--expected-checkpoint`, can show it. A writer that dies before it marks its write as committed leaves a record that an operator can set aside on a ledger restored to just before that write, which removes the only live check on it.

**Interrupted witnessed writes.** An interrupted witnessed write stops every later witnessed write until someone runs `handfest repair-checkpoint`. Audit reports the record and changes nothing. Whoever can write the ledger's directory can delete the record. Hosts that do not witness are not affected.

**Lost saved records.** Handfest keeps a copy beside the log of each published record that is the first to cover a revocation and of each record that repair publishes. A log that lacks such a record refuses every witnessed write and witnessed audit until it is [investigated](reference/cli.md#lost-saved-checkpoint-record). The following stays unprotected:

* Deleting or renaming the copies removes the protection, as does restoring the whole directory or moving the ledger and log without them.
* A revocation that no record covered, because no witness was used or a batch had not reached it.
* A permit record published by its own writer that covers no new revocation.
* A revocation published before this change whose log was moved aside or deleted before the transition, or was not the log that the transition was given, as when the command runs although a host keeps its log elsewhere.
* An unmarked record that an operator sets aside on a ledger restored to just before its write, and an entry written after a restore at the position before an unmarked record's own, which satisfies that record.
* A revocation that only an unreadable unpublished file committed to, once that file is moved by its documented step. It is held again only once it is recorded again.
* Earlier programs, which read neither the copies nor an unpublished record.
* Storage that reports a flush it did not make, and platforms without directory sync.

**Access.** The files beside the log take its mode. They are owner-only where an access list on the log or the new file is not ruled out, on macOS, on NFSv4 where the server keeps lists and on filesystems that cannot answer. No command widens access to get past a file that it cannot read. An access list that applies apart from the mode bits is neither limited nor removed, and can give access that the log does not give. macOS, NFSv4, CIFS, FUSE, ZFS, other network or stacked filesystems and mandatory access control labels were not exercised, and a filesystem that enforces a list without reporting it is not detected. Run witnessed writes, repair and the transition as [the account that owns the log](reference/cli.md#lost-saved-checkpoint-record).
