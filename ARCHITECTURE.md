# Handfest Engineering Architecture

Engineering overview of the 9-crate Rust workspace at `ef40b08`, with the `profile-preflight` command that HF-201 added, the list gate that HF-204 added and the identified operations that HF-207 added. The [product brief](docs/product-brief.md) lists supported capabilities, open limits and planned work. See [`specs/grammar.ebnf`](specs/grammar.ebnf) for the formal EBNF grammar, [`docs/paper/handfest-ricardian-mandates.pdf`](docs/paper/handfest-ricardian-mandates.pdf) for formal theorems and proofs, and [`docs/security-model.md`](docs/security-model.md) for the threat model.

---

## From signed text to a decision

Adapted from Figure 3 of [*Executable Ricardian Mandates*](docs/paper/handfest-ricardian-mandates.pdf) for the nine-crate workspace.

```mermaid
flowchart LR
    subgraph WYSIWYS["1. Ricardian Bow-Tie (1:1 Bijection)"]
        H["Human Reading: Canonical HANDFEST v1 English"]
        M["Machine Reading: Typed Lattice HandfestAst"]
        K{"MandateId = SHA-256(canonical text)"}
        H -- "parse (strict)" --> M
        M -- "render (unique)" --> H
        H -- "SHA-256" --> K
    end

    subgraph SIGN["2. Out-of-Band Signing & Attenuation"]
        APP["handfest-approver (auto: desktop / tmux, explicit: tty)"]
        ANC["handfest-anchors (7 schemes to VerifiedAnchorProof)"]
        LAT["Monotonic Narrowing (subsumes M0 >= M1, O((n_P + n_C)^2), no SMT)"]
        APP --> ANC --> LAT
    end

    subgraph ENFORCE["3. Deterministic Enforcement (Outside Model)"]
        PEP["3 PEPs via handfest-pep (mcp / exec / http)"]
        LED["handfest-ledger (exclusive transaction: load quotas & revocations)"]
        CORE["handfest-core::authorize, then the configured trust policy (no_std, zero I/O, zero unsafe)"]
        COMMIT["Commit receipt + ancestor quotas"]
        UP["Dispatch to upstream ONLY on Permit"]
        WIT["Optional CLI CheckpointWitness (AnchoredLedger + witness-ots)"]
        PEP --> LED --> CORE --> COMMIT --> UP
        COMMIT -. "CLI --witness ots" .-> WIT
    end

    H --> APP
    LAT --> PEP
```

## Workspace Overview (9 Crates, 5 Binaries)

| Crate | Type | Binary | Responsibility |
| --- | --- | --- | --- |
| [`crates/handfest-core`](crates/handfest-core) | `#![no_std]` lib | — | Mandate & revocation AST, 1:1 CNL parser/renderer, lossless `ExactJson` & `Decimal`, meet-semilattice narrowing (`subsumes`), pure `authorize()` gate, profile-aware evaluators, `screen_resource()` / `authorize_resource()` for the resource gate, `screen_list()` / `authorize_list()` for the list gate, `ToolPolicyMap` schema |
| [`crates/handfest-anchors`](crates/handfest-anchors) | lib | — | `AnchorVerifier`, `AnchorRegistry`, `MandateSigner`, domain-separated envelope & revocation signing/verification across 7 schemes |
| [`crates/handfest-ledger`](crates/handfest-ledger) | lib | — | `ReceiptLedger` trait, `ResourceLedger` trait for the resource gate, `ListLedger` trait for the list gate, `StoredRevocationReader` for the check of a wait gate, `SqliteLedger` (atomic quotas in an exclusive transaction + hash-chained receipts + revocations + offline audit), `CheckpointWitness`, `AnchoredLedger<L, W>`, optional `witness-ots`, `DecisionReadsLedger` (a ruling with what it read) and the audited replay snapshot |
| [`crates/handfest-pep`](crates/handfest-pep) | lib | — | Shared transport-agnostic PEP runtime: `GateEngine`, `Clock` (`SystemClock`/`FixedClock`/`RuntimeClock`), chain/revocation loaders, `CredentialSource` & `SecretString`, decision records, `Capture` and offline replay. For embedding servers `FactProvider`, `decide_profiled` and `ResourceGate`, and `ListGate` for lists and searches, and `WaitGate` with `MonotonicClock` for waits, streams and queued effects |
| [`crates/handfest-mcp`](crates/handfest-mcp) | lib + bin | `handfest-mcp` | Drop-in MCP stdio JSON-RPC 2.0 proxy with `tools/list` filtering, wire hardening, and fail-closed fd-bound `ChainReloader` hot-reload |
| [`crates/handfest-exec`](crates/handfest-exec) | lib + bin | `handfest-exec` | Shell-free CLI wrapper (spawns executable directly with `.env_clear()`, buffers output until exit) with allowlisted `--flag` parsing (`CliPolicyMap`) and `Permit`-only credential injection |
| [`crates/handfest-http`](crates/handfest-http) | lib + bin | `handfest-http` | Loopback-only HTTP/1.1 REST proxy (`HttpPolicyMap`), lossless fact extraction, `UpstreamAuth` injection, and TCP/`curl` TLS transport |
| [`crates/handfest-approver`](crates/handfest-approver) | lib + bin | `handfest-approver` | Out-of-band Unix-socket WYSIWYS signing daemon (`auto`/`desktop`/`tmux`/`tty`), `WysiwysPromptView`, and verifying client |
| [`crates/handfest-cli`](crates/handfest-cli) | bin | `handfest` | Reference CLI (`fmt`, `keygen`, `keyid`, `init`, `sign`, `request`, `revoke`, `preview-revocation`, `verify`, `profile-preflight`, `check`, `audit`, `transition-ledger`, `upgrade-ledger`, `repair-checkpoint`, `replay`) |

Workspace invariants enforced by [`Cargo.toml`](Cargo.toml), [`clippy.toml`](clippy.toml), and [`deny.toml`](deny.toml): `#![forbid(unsafe_code)]`, function length `<= 100` lines, nesting `<= 5`, parameters `<= 7`, permissive-only dependencies, and `[bans]` wrappers in `deny.toml` on the 3 core internal crates (`handfest-core`, `handfest-anchors`, `handfest-ledger`).

---

## Current Workspace Dependency Graph

Current 9-crate workspace dependency graph flowing toward `#![no_std]` `handfest-core`; `deny.toml` enforces `[bans]` wrappers on the 3 core internal crates (`handfest-core`, `handfest-anchors`, `handfest-ledger`).

```mermaid
flowchart TD
    subgraph FRONT["Front-Ends & PEPs"]
        CLI["handfest-cli"]
        MCP["handfest-mcp"]
        EXEC["handfest-exec"]
        HTTP["handfest-http"]
    end

    subgraph RUNTIME["Shared PEP & Out-of-Band Approval"]
        PEP["handfest-pep"]
        APP["handfest-approver"]
    end

    subgraph ADAPTERS["I/O & Cryptographic Seams"]
        ANC["handfest-anchors"]
        LED["handfest-ledger"]
    end

    subgraph PURE["Pure Functional Core (no_std)"]
        CORE["handfest-core"]
    end

    CLI --> PEP
    CLI --> APP
    CLI --> ANC
    CLI --> LED
    CLI --> CORE

    MCP --> PEP
    MCP --> ANC
    MCP --> LED
    MCP --> CORE

    EXEC --> PEP
    EXEC --> ANC
    EXEC --> LED
    EXEC --> CORE

    HTTP --> PEP
    HTTP --> ANC
    HTTP --> LED
    HTTP --> CORE

    PEP --> ANC
    PEP --> LED
    PEP --> CORE

    APP --> ANC
    APP --> CORE

    ANC --> CORE
    LED --> CORE
```

---

## 1. Pure Functional Core (`handfest-core`)

`handfest-core` is strictly `#![no_std]` + `alloc` (only `sha2` and `serde`), with zero I/O, zero wall clock, zero RNG, and zero network access. Given the original inputs, every authorization ruling replays byte-for-byte offline. A stored receipt does not contain those inputs. With `--capture`, Handfest keeps the inputs of each evaluated decision, and `handfest replay` repeats it offline. Nothing is kept unless capture is on. See the [replay reference](docs/reference/decision-replay.md).

* **Canonical WYSIWYS bijection (`src/ast/`, `src/cnl.rs`, `src/revocation.rs`):** `HandfestAst` and `RevocationAst` encapsulate all fields behind validating constructors that forbid control characters, invalid identifiers, duplicate attributes, out-of-range timestamps, and negative quotas. Strict parsing (`parse_canonical`) accepts text iff `try_render_canonical(&ast) == input` byte-for-byte. `MandateId = SHA-256(render(ast))` locks both human and machine readings with zero second-preimage injection paths.
* **Exact numbers & JSON (`src/ast/decimal.rs`, `src/json_num.rs`, `src/exact_json.rs`):** Fixed-scale 28-fractional-digit decimal arithmetic prevents IEEE 754 float rounding bypasses. `ExactJson` preserves raw number tokens, rejects duplicate object keys at every depth, and caps nesting at `DEFAULT_MAX_JSON_DEPTH = 128`.
* **Solver-free lattice narrowing (`src/lattice/`):** `subsumes(parent, child)` proves $[\![\text{child}]\!] \subseteq [\![\text{parent}]\!]$ in $O((n_P + n_C)^2)$ pure Rust without an SMT solver (where $n_P$ and $n_C$ are the parent and child canonical text lengths, covering child predicate normalization as well as parent comparisons per Proposition 3): parent digest & `child.from.key == parent.to.key`, strict hop decrement (`child.max_hops <= parent.max_hops - 1`), action pattern coverage, `*`-only resource glob coverage, per-field predicate domain implication, and equal-or-tighter quotas.
* **Pure gate & cascading revocations (`src/gate.rs`):** `authorize()` validates every anchor proof window (`valid_from <= now < valid_until`; proofs expire at `valid_until`), `subsumes` on every hop, cascading `RevocationSnapshot` checks (`MandateRevoked` / `KeyRevoked` where `effective_at <= now` and `rev.proof.valid_from <= now` by an authorized revoker for the affected hop), conjunction of all chain policies, and chain-wide quota room across every ancestor. `TrustBinding::authorize` (`src/trust.rs`) runs this gate first and then applies an operator [trust policy](docs/reference/trust-policy.md), which can only turn a permit into a denial. `authorize()` and the other evaluators in `src/gate.rs` take no policy and establish no owner binding and no evidence requirement.
* **Resource judgment (`src/gate/resource.rs`):** `screen_resource()` and `authorize_resource()` judge a call on a grant that pins a [domain profile](docs/guides/domain-profiles.md), for a server that owns the resource. Here the trust policy is asked after the signed `ALLOW` and `ON` terms of every grant and before any observation, condition or limit. It still only refuses. Each refusal is a typed `ResourceRefusal` from the judgment that sealed its receipt.
* **List judgment (`src/gate/list.rs`, `src/gate/list/`):** `screen_list()` judges a list or search as one call on its collection, and `authorize_list()` judges it again with every candidate row. A row is visible only if the grants, the definition and the trust policy admit the action of each field that the call reads, and if every condition holds on the facts of each judged action. Match, order, cursor position and page follow in this order, on visible rows alone. The limits are applied to the totals of the returned rows. Nothing about a row that is left out reaches the page, the reason or a public member of the receipt. The cursor is authenticated with HMAC-SHA-256 under the server's key.

---

## 2. Trust Anchor Normalization (`handfest-anchors`)

`handfest-anchors` separates cryptography and hardware-token I/O behind `AnchorVerifier`, `AnchorRegistry`, `MandateSigner`, and `CommandRunner`. Every verifier produces the same normalized `VerifiedAnchorProof { anchor_id, assurance, actor_kind, signer_key, valid_from, valid_until }`.

Signatures cover length-prefixed envelope metadata plus canonical text under strictly disjoint domain separators (`#[serde(deny_unknown_fields)]` on envelopes):
* Mandates: `SIGNING_DOMAIN_PREFIX = b"handfest-v1-envelope\0"`
* Revocations: `REVOCATION_SIGNING_DOMAIN_PREFIX = b"handfest-v1-revoke\0"`

| `KeyId` Scheme | Default `anchor_id` | `AssuranceLevel` | Mechanism |
| --- | --- | --- | --- |
| `ed25519` | `local-ed25519` | `LocalKey` | Pure-Rust `ed25519-dalek` (`RFC 8032`) |
| `ssh-sk-ed25519` | `yubikey-ssh-sk` | `Passkey` | OpenSSH `SSHSIG` (`sk-ssh-ed25519@openssh.com`), checks `UP` flag |
| `ssh-sk-p256` | `yubikey-ssh-sk` | `Passkey` | Pure-Rust P-256 ECDSA (`p256.rs`) over `SSHSIG` (`sk-ecdsa-sha2-nistp256@openssh.com`), checks `UP` flag |
| `fido2-ed25519` | `yubikey-fido2` | `Passkey` | Direct FIDO2/CTAP2 Ed25519 (`COSE alg = -8`), checks `UP` flag |
| `openpgp-ed25519` | `yubikey-openpgp` | `Passkey` | OpenPGP smartcard (`gpg`) signing + pure-Rust Ed25519 verification |
| `piv-ed25519` | `yubikey-piv` | `Passkey` | PKCS#11 PIV slot (default `02` / slot 9c) Ed25519 SPKI PEM signing + pure-Rust verification |
| `webauthn-p256` | `biometric-webauthn` | `Passkey` | Pure-Rust WebAuthn NIST P-256 (`p256.rs`) verification with `UP` + `UV` flags and strict `clientDataJSON` binding. Signing goes through macOS Secure Enclave / Windows Hello bridges that run an operator-supplied helper. No helper ships, and the bridges are tested with a mocked helper only |

---

## 3. Atomic SQLite Ledger & Optional Witnessing (`handfest-ledger`)

* **`SqliteLedger` (exclusive transactions):** Each decision of the `evaluate_and_record` calls runs in one exclusive SQLite transaction. It loads persisted revocations and chain-wide quota usage, derives the usage of each [limit over a period](docs/reference/windowed-limits.md) from its own receipts, runs `handfest_core::gate::authorize_v2_with_reason()`, appends the hash-chained `ReceiptV2` frame with its denial reason, and strictly on `Permit` applies the receipt's own charges: it increments `quota_calls` for **every** `MandateId` in the chain and updates `quota_sums` for each chain mandate's declared `sum(...)` limits (anti-splitting). An [identified call](docs/reference/operations.md) (`src/write_operation.rs`) also verifies the whole ledger and looks its identity up inside that transaction, and stores the identity beside the entry. A replay of it and a check for fresh authority append nothing. A verified revocation insert and each pre-gate denial use their own exclusive transactions. A pre-gate denial records a receipt without touching quotas. `evaluate_and_record_with_trust` rules under a trust policy inside the same transaction: a refusal by the policy is a v2 denial with the code `TrustPolicy` and no charges. The `evaluate_and_record` methods without a policy establish no owner binding and no evidence requirement. A v1 ledger is read-only until `handfest transition-ledger` (`src/transition.rs`) rebuilds its layout around the unchanged v1 rows and a boundary entry that carries the counters. `handfest upgrade-ledger` (`src/upgrade.rs`) adds the table of operation identities to a v2 ledger.
* **Write path of the resource gate (`src/resource.rs`, `src/write_resource.rs`):** `ResourceLedger` is a write path of its own, on the same tables. The choice among several chains (`src/write_select.rs`) is another. All of them append and charge through one function of `src/write.rs`. A screening transaction judges with `screen_resource()` and appends only a refusal. If nothing refuses, it writes nothing. After the server has observed its resource, a commit transaction authenticates the stored revocations, reads the counters, the previous entry, the clock and then the usage of each limit over a period, judges from the start with `authorize_resource()`, appends the receipt with its reason and applies its charges, all or nothing. A resource that could not be opened and an envelope that did not verify are recorded by two more methods. The ledger judges itself, and no caller hands it a receipt. `AnchoredLedger` implements the same trait (`src/anchored_resource.rs`): every appended row runs the check against the checkpoints first, and a permit is checkpointed under the same policy as any other.
* **Read for a check of waits (`src/revocation_read.rs`):** `StoredRevocationReader` reads and authenticates every stored revocation in one read transaction, which takes no exclusive lock. Every `ReceiptLedger` has it. A wait gate uses it to find the registrations to end and never to permit; the denial itself goes through `ResourceLedger`.
* **Write path of the list gate (`src/list.rs`, `src/write_list.rs`):** `ListLedger` records a list call as the resource gate's path records an operation. A screening transaction appends only a refusal. A commit transaction reads revocations, the counters, the previous entry, the clock and then the usage of each limit over a period, judges from the start with `authorize_list()` and appends one receipt with its charges, all or nothing. The page leaves the transaction only with a committed permit. No match, order or field code of the server runs inside. `AnchoredLedger` implements the same trait (`src/anchored_list.rs`).
* **Hardening (`src/preflight.rs`, `src/audit.rs`):** Enforces `DELETE` rollback-journal mode via pre-open header inspection (with a per-process `(dev, ino)` registry so closing duplicate Unix fds never drops SQLite POSIX locks), compares whitespace-normalized `sqlite_master` DDL against the expected schema to block planted triggers or altered collations, runs full `PRAGMA integrity_check`, checks `sqlite_sequence` against receipt count (catching tail truncation), verifies receipt and revocation hash chains, reconciles `quota_calls` and `quota_sums` with the carried counters and the charges of every v2 `Permit` (`src/reconcile.rs`), verifies that each operation identity belongs to one decision of its actor, and returns an `AuditSnapshot` containing `stored_revocations` and the number of `identified_operations`. The CLI audit layer (`handfest-cli`, which depends on `handfest-anchors`) then cryptographically re-verifies every stored revocation signature.
* **External checkpoint witnessing (`src/witness.rs`, `src/anchored.rs`, `src/ots.rs`):**
  * `LedgerCheckpoint` contains strictly public digest/sequence metadata (`receipt_seq`, `receipt_hash`, `revocation_seq`, `revocation_tip_hash`, `timestamp`, and `ledger_tip_hash` on a v2 ledger). The digest is hashed under `b"handfest-v2-checkpoint\0"` when the checkpoint carries `ledger_tip_hash` and under `b"handfest-v1-checkpoint\0"` when it does not — zero private receipt or mandate fields leave the host.
  * `AnchoredLedger<L, W>` wraps any `TransactionalLedger` and a `CheckpointWitness`. Under `WitnessPolicy::Disabled` (default), zero witness calls or sidecar I/O happen. When enabled, a checkpoint is staged beside `<canonical_ledger_path>.checkpoints.jsonl` before the commit and appended to it afterwards, under the same write lock. A write interrupted in between stops later witnessed writes, witnessed replays and witnessed checks for fresh authority until `handfest repair-checkpoint` (`src/repair.rs`) has run. Each record that first covers a revocation keeps a copy beside the log, and a log that lacks one refuses the same and witnessed audit.
  * Feature `--features witness-ots` compiles `OtsWitness` (OpenTimestamps CLI) and registers it in `WitnessRegistry::with_defaults()`. An unpinned `handfest audit --verify-witness` verifies all sidecar proofs and checks consistency between the SQLite ledger and its `.checkpoints.jsonl` sidecar (catching ledger-only rollback or truncation); defending against joint rollback or replacement of **both** the database and sidecar requires passing an independently retained `--expected-checkpoint <sha256:...>` pin.

---

## 4. Shared PEP Runtime (`handfest-pep`)

`handfest-pep` provides one audited enforcement kernel shared by all three PEPs, and beside it three gates for servers that embed Handfest, one for single calls, one for lists and searches and one for waits, streams and queued effects:
* **`GateEngine<C, L>`:** Owns verified chain, revocations, `Clock`, and `ReceiptLedger`; supports atomic `authorize` / `authorize_at`, `record_pre_gate_denial`, `record_chain_unavailable_denial`, and `replace_verified_chain`. `with_trust_policy` installs a trust policy, which then rules on every decision, also after a chain replacement. An engine without one establishes no owner binding and no evidence requirement.
* **`authorize_operation` & `check_fresh_authority`:** Library calls for a host that may have to ask twice. The first decides an [operation](docs/reference/operations.md) once and returns the recorded decision to every identical retry. The second says whether a recorded permit still allows the action. They pass the clock to the ledger, which reads it under the write lock. No PEP uses them.
* **`ResourceGate<L, C>` (`src/resource.rs`):** Enforces profiled grants in a server that owns the resource, under one definition and one trust policy. It screens the call, opens the server's view, observes the facts through that view, commits the decision through `ResourceLedger`, and runs the server's use on the same view only after a permit is committed. It holds no ledger lock while server code opens, observes or uses the resource. **No shipped enforcement point uses it:** `handfest-mcp`, `handfest-exec`, `handfest-http` and `handfest check` have no profile definitions and refuse profiled grants. The [guide](docs/guides/embedding-facts.md#9-enforce-on-your-own-resource) lists the duties of the server.
* **`ListGate<L, C>` (`src/list.rs`, `src/list/record.rs`):** Lists and searches the rows of a server that owns them. It screens the call, opens the server's `ListView`, asks for the facts of each judged action of each admitted row, matches, orders and pages the visible rows, commits the decision through `ListLedger`, and returns the page only after a committed permit. **No shipped enforcement point uses it.**
* **`WaitGate<L, C, M>` (`src/wait/`):** Holds registrations of callers who wait, in memory, and owns one `ResourceGate`. A registration permits nothing. Each delivery and each handoff runs the whole order of the resource gate for one event, with its own receipt and charge, and then judges once more in memory, on what the committing transaction read and at the present time, before the use runs. A check reads the stored revocations once, ends the registrations that the gate would now refuse and records only those denials. `MonotonicClock` stands beside `Clock`, and every age is the greater of the two elapsed times. The table of registrations has its own lock, which is never held while the ledger, a clock or server code runs, so that a `Canceller` waits for none of them. **No shipped enforcement point uses it.** The [guide](docs/guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects) has the order, the limits and the further duties.
* **`Clock` (`SystemClock`, `FixedClock`, `RuntimeClock`):** Supplies host UTC `context.time` that model inputs cannot spoof.
* **`CredentialSource` & `SecretString`:** Fail-closed secret loading from environment variables or restricted absolute regular files (`O_NONBLOCK`, redacted `Debug`), resolved strictly on `Permit`.

---

## 5. The Three Policy Enforcement Points

* **`handfest-mcp` (MCP stdio JSON-RPC 2.0 proxy):**
  * Filters `tools/list` candidates using policy information available before a call (active/unrevoked chain, mapped action, resource kind / optional `static_resource_id`, `WHERE` predicates decidable from `static_facts` and current time, and the trust policy when one is configured; a listed tool can still be denied at `tools/call` time based on call-time arguments, dynamic facts, or exhausted call/sum quotas). Intercepts `tools/call` via `ToolPolicyMap` (operator `static_facts` override `arg_facts`), commits receipts before forwarding to the prestarted upstream, and denies with `-32001` (`receipt_hash`) without touching upstream.
  * **Fail-closed hot-reload (`ChainReloader`, `src/reloader.rs`):** Checks fd-bound fingerprints (`dev/ino/mode/uid/gid/len/mtime/ctime` on Unix; SHA-256 content digest on non-Unix) before `tools/list` and `tools/call`. Zero reads on unchanged files; on change, opens with `O_NONBLOCK`, verifies regular file `<= 4 MiB`, checks against symlink swaps before and after cryptographic verification, and checks leaf `TO == actor_key`. Any failure clears `last_fingerprint` and fails closed — never falling back to a stale chain.
  * **Wire hardening:** Rejects stray `\r`, frames `> 1 MiB`, duplicate JSON keys, non-ASCII or case-colliding tool argument keys, responses with both/neither `result`/`error`, and floods beyond 1,024 queued/canceled/interleaved messages.
* **`handfest-exec` (Shell-free CLI PEP):**
  * Parses allowlisted caller flags after `--` via `CliPolicyMap`, evaluates through `GateEngine`, injects `CredentialSource` env vars strictly on `Permit`, and spawns an absolute executable directly via `std::process::Command` with `.env_clear()` (zero shell), buffering `stdout`/`stderr` until child exit and relaying them verbatim with the child's exit code (`0..=255` directly, Unix signal termination as `128 + signal` such as `SIGTERM` → `143`, or fallback exit code `1` if the child exit status is unavailable or unrepresentable).
* **`handfest-http` (Loopback HTTP/1.1 REST PEP):**
  * Enforces loopback-only `--bind`, maps routes via `HttpPolicyMap` (path, query, and lossless JSON body extraction), injects `UpstreamAuth` only after `Permit` commits, forwards over `AutoUpstreamTransport` (TCP HTTP/1.1 or `curl` TLS with bounded timeout), and returns HTTP `403` JSON with `receipt_hash` on `Deny`.

---

## 6. Out-of-Band Approver Daemon (`handfest-approver`)

`handfest-approver` runs outside the agent harness on a restricted Unix domain socket (`0600` owner-only default, or `0660` group-controlled):

```mermaid
sequenceDiagram
    participant Client as handfest request
    participant Daemon as handfest-approver (Unix socket)
    participant Prompt as Prompt (Auto: desktop / tmux, or explicit tty)
    participant Signer as Hardware / Local Signer

    Client->>Daemon: SignRequest (draft text, valid_from, valid_until)
    Daemon->>Daemon: Parse + render canonical text + MandateId, reject control & Bidi chars
    Daemon->>Prompt: WysiwysPromptView
    Prompt-->>Daemon: ApprovalOutcome
    alt Approved
        Daemon->>Signer: Sign domain-separated envelope
        Signer-->>Daemon: SignedMandate
        Daemon-->>Client: SignedMandate JSON
        Client->>Client: Independently re-verify signature & text
    else Denied / Timeout
        Daemon-->>Client: Typed error (fail closed)
    end
```

* **`WysiwysPromptView`:** Recomputed inside the daemon; blocks control characters and Unicode Bidi overrides.
* **Prompt modes (`--prompt`):** `auto` (default: on Linux checks `DISPLAY`/`WAYLAND_DISPLAY` per request -> `zenity --question --no-markup`, else finds an attached `tmux` client -> `tmux display-popup` invoking `handfest-approver --internal-popup-prompt` with a private `0700` temp directory and `0600` display/result files, else fails closed; on macOS `auto` always selects `desktop` (`osascript`) even over SSH and fails closed if no GUI session is reachable — pass `--prompt tmux` or `--prompt tty` explicitly over SSH into macOS), plus explicit `desktop`, `tmux`, and `tty` (`/dev/tty`). The `tmux` popup approves only on one clear answer and denies ambiguous input. A popup that is closed from outside, or that cannot be confirmed closed, keeps its place: after two of them the process refuses further `tmux` prompts until it is restarted. The standalone terminal prompt (`--prompt tty`) approves only on one exact `yes` line that it reads for the request on screen, and it refuses extra input. Wait for its complete question; what you type is not shown ([terminal prompt](docs/reference/cli.md#terminal-prompt)).
