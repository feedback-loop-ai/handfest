# Handfest product brief

**Edition 3.** Product claims were checked against the evidence revision `7b965c1c7561bcbaf4f2e2adf1f3ec942542483d`, a commit of the HF-111 delivery. It holds every story that was merged before it. The edition number is independent of crate versions and release tags.

Handfest lets a principal sign a bounded permission for an AI agent and checks each request routed through it against that permission before the request reaches a tool. This brief says what works at the evidence revision, what you have to trust, what is missing and what is planned.

| If you are | You decide | Start with | Then read |
| --- | --- | --- | --- |
| A principal who grants authority | Whether your approval controls what the agent can do | [One request from grant to receipt](#one-request-from-grant-to-receipt) and [Open limits](#open-limits) | [Quickstart](guides/quickstart.md) |
| An integrator who puts the gate in front of a tool | Where enforcement happens and which parts you supply | [Capabilities and gaps](#capabilities-and-gaps) and [Milestones](#milestones) | [CLI reference](reference/cli.md) |
| An auditor who reviews decisions | What a ledger proves and what it leaves out | [Trust boundaries](#trust-boundaries) and [Evidence for this brief](#evidence-for-this-brief) | [Security model](security-model.md) |

## One request from grant to receipt

A synthetic grant lets one agent merge pull requests and has one call left. The agent sends the same eligible request twice, as JSON-RPC requests 2 and 3, through the MCP gate to a stub upstream. Both are decided against one SQLite ledger.

| Step | Who acts | What happens | Where it is shown |
| --- | --- | --- | --- |
| 1 | Principal | Reviews the canonical mandate text and approves it. The signer runs once and the client verifies the returned envelope. | [Approver fixture](../crates/handfest-approver/tests/daemon_tests.rs#L142) `happy_path_canonicalizes_non_canonical_draft_prompts_and_returns_verified_mandate` |
| 2 | Gate | Permits request 2, commits the receipt and the used call, then forwards it. The stub upstream receives it and replies `merged: true`. | [MCP fixture](../crates/handfest-mcp/tests/session_transport_tests.rs#L1853-L1903) `upstream_eof_before_tools_call_returns_32603_without_consuming_quota`, upstream side |
| 3 | Gate | Refuses request 3 before dispatch. The client receives a policy denial, error `-32001`. The upstream sees end of input and no second request. | The same fixture, client and upstream sides |
| 4 | Auditor | Verifies two receipts and counts two decisions for the actor, one permit and one denial. | The same fixture, ledger projection |

The MCP fixture shows a policy denial and does not assert its reason. A separate [CLI fixture](../crates/handfest-cli/tests/cli_tests.rs#L214-L246) runs `handfest check --unpinned` twice on a grant with a one-call limit and finds `call quota exhausted` in the second reply. It then runs the read-only `handfest audit` command and reads the same counts, one permit and one denial. The approval, transport and CLI fixtures use separate keys and ledgers. Together they cover the path, and no single test runs all four steps.

The **principal** approves, by confirming the canonical text on a path the agent cannot reach. The **gate** enforces, inside the program the integrator deploys. The **auditor** checks the ledger afterwards. A receipt records the authorization decision. It does not show that the upstream finished the work. Only evidence from the upstream can.

## Trust boundaries

**Not trusted.** The agent, its harness and everything they send: draft mandates, tool arguments and protocol frames. The upstream tool is not trusted to frame its messages correctly, and its replies are not scrubbed for secrets.

**Trusted.**

- **The approval path.** The approver's prompt and the signing key or device. If the agent runs under the same OS identity as the principal's software key, it can read that key and sign for the principal. That setup guards against mistakes and offers no hard approval boundary. Use a separate OS user or container for the agent, or run the approver and key on another machine. [Deployment topologies](security-model.md#deployment-topology-trust-boundaries)
- **The answer you give at the prompt.** The `tmux` popup approves only on one clear answer. The terminal prompt (`--prompt tty`) approves only on one exact `yes` line that it reads for the request on screen, and it refuses extra input. Wait for the complete question. [Terminal prompt](reference/cli.md#terminal-prompt)
- **What the operator supplies.** The mandate chain, the [trust policy](reference/trust-policy.md) or the choice to run unpinned, the actor key, the policy map, the clock, the ledger path and any upstream credentials. The gate evaluates against these and cannot tell that an operator chose the wrong ones.
- **Who may grant authority.** A trust policy names the keys that may start a chain for a resource and the evidence that its grants must carry. It can only turn a permit into a denial, and that a listed key belongs to the owner is the operator's statement. With `--unpinned` neither is established: a chain that starts with any key is accepted if its own terms allow the request.
- **OS isolation.** Handfest does not sandbox the agent or the upstream. File permissions and process separation must keep both away from the keys, the approver socket and the ledger.

**What the gate sees.** It decides only on requests routed through it. In MCP sessions `tools/call` needs a committed permit. Six other messages go to the upstream without one: `initialize`, `ping`, `tools/list` (its reply is filtered), `notifications/initialized`, `notifications/roots/list_changed` and a cancellation of the active request. Other requests are refused and other notifications are dropped. [Forwarded requests](../crates/handfest-mcp/src/session.rs#L446-L475) · [Forwarded notifications](../crates/handfest-mcp/src/session.rs#L759-L781)

`handfest-exec` gates the command it starts and `handfest-http` gates the operations its policy maps. An agent with another route to the same tool is outside the gate.

**One ledger.** Quotas are counted in one SQLite file. Two hosts with separate files have separate counts. Within one file a decision (with its receipt and any quota update), a verified revocation insert and each pre-gate denial commit in their own exclusive transaction. On an upgraded ledger an [identified operation](reference/operations.md) is decided and charged once in one such transaction. A ledger from before version 2 takes no write until `handfest transition-ledger` has run. [Decision](../crates/handfest-ledger/src/write.rs#L88-L145) · [Revocation](../crates/handfest-ledger/src/write.rs#L180-L213) · [Pre-gate denial](../crates/handfest-ledger/src/write.rs#L217-L232) · [Denial with revocations](../crates/handfest-ledger/src/write.rs#L149-L174) · [Their transaction](../crates/handfest-ledger/src/write.rs#L254-L284)

**What an audit proves.** `handfest audit` verifies the receipt and revocation hash chains, reconciles call and sum counters with the charges in the permits and authenticates every stored revocation before it reports success. A refusal by a trust policy is recorded without a charge. The policy's identity and its cause are in the reason that the ledger stores beside the receipt, and no receipt names the policy. On a transitioned ledger the sums from before the transition are carried, not reconstructed, and the audit reports partial history. On an upgraded ledger it shows that each operation identity belongs to one decision of its actor. For an actor key it adds decision, permit and denial counts, the number of distinct leaf mandates and the earliest and latest recorded decision times. [Audit command](../crates/handfest-cli/src/witness.rs#L414-L510)

**What a retained checkpoint adds.** Someone who restores an older database together with its checkpoint file can pass an unpinned check. An auditor who kept the latest checkpoint digest elsewhere can detect that with `--expected-checkpoint`. A checkpoint covers the receipt and revocation tips, their sequence numbers, a timestamp and the ledger tip, which commits to every charge recorded since the version 2 start and to the counters carried into it. Later denials and a transition write no checkpoint. A checkpoint says nothing about whether the upstream completed. [Checkpoint fields](../crates/handfest-ledger/src/witness.rs#L37-L53) · [Joint rollback fixture](../crates/handfest-cli/tests/witness_cli_tests.rs#L709)

### Revocation and witnessing

OpenTimestamps witnessing is optional. It needs a CLI built with the `witness-ots` feature and a configured `ots` executable, and it covers `handfest check` and `handfest revoke` only. The MCP, exec and HTTP programs write directly to SQLite and attach no witness proof. HF-301 proposes that.

| Command | Effect | Checkpoint |
| --- | --- | --- |
| `handfest revoke` | Signs and emits the revocation. Nothing is recorded. | None |
| `handfest revoke --ledger <path>` | Signs, verifies and records it in SQLite. | None |
| `handfest revoke --ledger <path> --witness ots` | Records a new revocation together with its witness proof. Recording the identical envelope again in the same valid ledger succeeds with the original ID, no further witness call and no further checkpoint. | One for each new revocation |
| `handfest revoke --witness ots` | Refused with `--witness requires --ledger`, before any signing. | None |

Witnessed writes stage their checkpoint before the commit. An interrupted one stops every later witnessed write, witnessed replay of an identified call and witnessed check for fresh authority until `handfest repair-checkpoint` has run. If the checkpoint log lacks a record that first covered a revocation or that repair published, the same three and every witnessed audit are refused until someone [investigates](reference/cli.md#lost-saved-checkpoint-record).

Running the command twice can sign two different envelopes. A different envelope under a recorded revocation ID is a ledger integrity error. [Revocation command](../crates/handfest-cli/src/revoke.rs#L51-L165) · [CLI reference](reference/cli.md)

## Open limits

These are open at the evidence revision.

| Limit | What it means for you | Tracked as |
| --- | --- | --- |
| A slow disk can end a ledger call with a lock error | A writer or reader waits about 5 seconds for the lock and then fails without a permit. Test runs that keep temporary files in memory show nothing about slow disks. | [HF-910 plan](../specs/133-hf-910/plan.md) and the [measured stalls](reference/test-determinism-delivery.md) |
| No independent party has reviewed the P-256 verifier | Its results are internal tests. The recorded decision keeps it for v0.1. | [Review packet](reference/p256-review-packet.md) |
| Owners and evidence are checked only under a trust policy | With `--unpinned` a gate pins no root and requires no evidence. No shipped verifier establishes identity, a human or qualified signature or a seal, so a rule that requires one denies every request it applies to. | HF-401 to HF-408, deferred |
| Amounts from before a transition are not reconstructed | Version 1 receipts record no amounts. Audit carries those sums and cannot recompute them. | None |
| A version 1 ledger takes no write until it is transitioned | Every agent on it stops until someone runs `handfest transition-ledger`. There is no downgrade. | None |
| An interrupted witnessed write stops witnessed writes, and witnessed replays and checks of identified calls | Nothing recovers on its own. Someone has to run `handfest repair-checkpoint`. | None |
| A checkpoint log that lacks a saved record is refused | Witnessed writes, audits, replays and checks for fresh authority stop until someone investigates. No command restores the record. | None |
| The saved copies protect only while they are kept | Whoever can write the ledger's directory can delete the copies or restore the whole directory. A pin kept elsewhere can show that. | [What stays unprotected](security-model.md#ledger-history-and-checkpoints) |
| No shipped program enforces a profiled grant | Domain profiles, lists, waits and identified operations are library features. `check`, the approver and the three programs refuse profiled grants. | None |
| `v0.1.0` is published and no channel is verified | APT and DNF are not offered in the v0.1 releases. | [Release checklist](reference/release-checklist.md) |

## Non-goals

Handfest does not contain the upstream tool, judge whether a request is wise, protect a tool that can be reached another way or keep counts across independent ledgers. Resource patterns are matched as text, so symlinks and `..` need a control below the gate. Handfest makes no claim about the legal effect of a mandate. [Remaining assumptions](security-model.md#4-explicit-non-goals--remaining-assumptions)

## Milestones

The roadmap has five milestones and 61 stories. v0.1 and v0.2 are the [tracked backlog](../backlog/README.md), with scope and completion criteria. v0.3 to v0.5 are deferred proposals. No milestone has a release date, and publishing a release needs a separate decision.

- **Delivered** means that the evidence revision holds the code and tests. Each such row says what it does not establish.
- **Proposed** means planned work with no delivered result. A planned specification directory or an open issue does not change that.
- **Commitments.** The project records v0.1 and v0.2 as active backlog and nothing further. A commitment by another project would need a cited decision from that project, and none is recorded here.

### Proposed demonstrations

Each milestone has one measurable end-to-end outcome. The stories named here run them. The offline install of v0.1 is part of the [release matrix](../scripts/release-matrix.py). No other row has been run as a milestone demonstration.

| Milestone | Input | Observable result | Pass condition |
| --- | --- | --- | --- |
| v0.1, by HF-111 | A synthetic release tarball and its SHA-256 checksum | The offline installer verifies the checksum and installs into a disposable directory | Exit 0, and `handfest`, `handfest-approver`, `handfest-mcp`, `handfest-exec` and `handfest-http` have mode `0755` and match the fixtures byte for byte. Channel sign-offs are listed separately. |
| v0.2, by HF-209 | One allowed restricted mailbox read and one forbidden read, against local REST and MCP fixtures | Visible fields, and the denial reason in the operator's record | Both expose exactly the allowed fields and record the expected denial reason. The [conformance suite](reference/mail-conformance.md) holds such cases. Acceptance by Swarmail stays unverified. |
| v0.3, by HF-305 | Two hosts, one authoritative ledger and one shared call. In a second case, one unused call and one disconnected host | Which requests reach the upstream | With both hosts connected the second call is refused. The disconnected host refuses with zero dispatches. After it reconnects, the call is used exactly once. |
| v0.4, by HF-410 | A fixture validation report with its identity, authorization basis and verification snapshot | The result of an offline check of the report | A case without required evidence never passes as qualified. Indeterminate cases are recorded. |
| v0.5, by HF-512 | The same fixtures for Rust and one reference client in another language | Canonical bytes, decisions and receipt hashes | All three are identical in both. |

The packaging suite already has a [fixture for the offline install](../scripts/test-install-release.sh#L29-L42). The release matrix of HF-111 runs it.

## v0.1 · Release readiness and trust policy

Give operators a reproducible way to verify who can authorize an action, what it costs and how Handfest is distributed. [Completion criteria](../backlog/milestones/v0.1.md)

| Story | Scope | State | Evidence and limit |
| --- | --- | --- | --- |
| [HF-101](../backlog/stories/HF-101.md) | Product brief and delivery milestones | Delivered | Edition 1 of this document, with its [correction record](../specs/063-hf-101/research.md#recheck-against-the-evidence-revision). **Limit:** each later edition needs its own check. |
| [HF-102](../backlog/stories/HF-102.md) | One revocation rule for verification and enforcement | Delivered | `verify`, gate evaluation and early denial apply the earliest eligible cutoff among copies of one revocation. [Tests](../crates/handfest-core/tests/revocation_tests.rs) · [Spec](../specs/064-hf-102/spec.md). **Limit:** a cutoff is as good as the clock of the enforcement point. |
| [HF-103](../backlog/stories/HF-103.md) | Deterministic approval deadline and HTTP startup tests | Delivered | Repaired tests wait for events and not for elapsed time. [Record](reference/test-determinism-delivery.md) · [Spec](../specs/065-hf-103/spec.md). **Limit:** some tests still fail far above the declared load ([list](status.md#7-tests-that-depend-on-load-or-time)). |
| [HF-104](../backlog/stories/HF-104.md) | Bounded interval checks and decimal counting in delegation | Delivered | Delegation refuses a wide interval against a finite set without enumerating it. [Source](../crates/handfest-core/src/lattice/domain.rs) · [Tests](../crates/handfest-core/tests/lattice_tests.rs) · [Spec](../specs/066-hf-104/spec.md). **Limit:** no general exact count across decimal bands. |
| [HF-105](../backlog/stories/HF-105.md) | Standard P-256 conformance fixtures | Delivered | Offline NIST and Wycheproof verification cases, with SSH-SK and WebAuthn adapter cases. [Record](reference/p256-conformance.md) · [Tests](../crates/handfest-anchors/tests/p256_conformance.rs). **Limit:** no CAVP or CMVP validation, no side-channel, signing or device evidence, and no independent review (HF-106). |
| [HF-106](../backlog/stories/HF-106.md) | Cryptographic dependency decision and independent review packet | Delivered | A [decision record](reference/p256-dependency-decision.md) and a [review packet](reference/p256-review-packet.md). The recorded owner decision keeps the current P-256 verifier for v0.1. **Limit:** the verifier is not independently reviewed, and the evaluation of a library in a disposable copy is open. The packet was reissued for the evidence revision and still asks for a first review. |
| [HF-107](../backlog/stories/HF-107.md) | Separate identity, signature, seal and authenticator evidence | Delivered | The libraries report six kinds of evidence for each signed grant or revocation. SSH-SK and FIDO2 verify user presence and report signed user verification only as a claim. WebAuthn verifies both. [Reference](reference/verified-evidence.md) · [Tests](../crates/handfest-anchors/tests/verified_evidence_tests.rs). **Limit:** no shipped verifier establishes identity, a human or qualified signature or a seal, a gate requires evidence only where a trust policy asks for it (HF-108) and reopened stored rows carry none. |
| [HF-108](../backlog/stories/HF-108.md) | Trusted roots per resource and required evidence per action | Delivered | `handfest check` and the three enforcement programs refuse to run without a trust policy or an explicit `--unpinned`. A policy pins owner keys for each resource, action and tenant and requires evidence of chosen grants. [Reference](reference/trust-policy.md) · [Rule](../crates/handfest-core/src/trust.rs) · [Tests](../crates/handfest-core/tests/trust_gate_tests.rs) · [Spec](../specs/070-hf-108/spec.md). **Limit:** ownership is the operator's statement, and running unpinned establishes no owner and no evidence. |
| [HF-109](../backlog/stories/HF-109.md) | Versioned decision receipts with exact quota charges | Delivered | A version 2 codec and evaluator in `handfest-core`, with exact call and sum charges for each mandate, closed refusal codes and one evidence digest. Mixed version 1 and 2 chains verify. [Reference](reference/decision-receipts.md) · [Codec](../crates/handfest-core/src/receipt/codec.rs) · [Tests](../crates/handfest-ledger/tests/receipt_version_compatibility_tests.rs). **Limit:** a receipt does not hold the inputs of its decision (HF-212). HF-110 records these receipts in every shipped program. |
| [HF-110](../backlog/stories/HF-110.md) | Persisted charges and totals that audit can recompute | Delivered | The SQLite writers record version 2 receipts, audit reconciles calls and sums, and checkpoints cover both. A refusal by a trust policy has its own code, its reason and no charge. [Reconciliation tests](../crates/handfest-ledger/tests/reconciliation_tests.rs) · [Transition tests](../crates/handfest-ledger/tests/transition_boundary_tests.rs) · [Evidence](research/hf-110-evidence.md). **Limit:** amounts from before a transition are not reconstructed, and an interrupted witnessed write needs a repair command. |
| [HF-111](../backlog/stories/HF-111.md) | Local release rehearsal and operator checklist | Delivered, this change | A [release matrix](../scripts/release-matrix.py), a [checklist](reference/release-checklist.md), the [release notes](releases/v0.1.0.md) and a dependency check in CI. See [Release rehearsal](#release-rehearsal). **Limit:** local evidence only. It publishes nothing and verifies no channel. |

## v0.2 · Embedded authorization and pilots

Let application owners enforce delegated authority on their own resources and explain each decision. [Completion criteria](../backlog/milestones/v0.2.md)

All twelve stories are merged at the evidence revision. Most are library features or examples, and no shipped enforcement program uses them unless the row says so.

| Story | Scope | State |
| --- | --- | --- |
| [HF-201](../backlog/stories/HF-201.md) | Versioned domain vocabulary bound to signed grants | Delivered. [Domain profiles](guides/domain-profiles.md) name a vocabulary by ID and digest inside the signed grant. **Limit:** they work in `fmt`, `sign`, `verify` and `profile-preflight`. Every shipped enforcement point refuses profiled grants. |
| [HF-202](../backlog/stories/HF-202.md) | Trusted resource facts and evidence provenance | Delivered. An embedding server can [decide on a profiled grant](guides/embedding-facts.md) from its own facts. **Limit:** library only. That call records and charges nothing. |
| [HF-203](../backlog/stories/HF-203.md) | Authorization contract for an embedded resource server | Delivered. `ResourceGate` decides, records and charges before the server uses its resource. [Record](reference/resource-gate-delivery.md). **Limit:** library only, and nothing checks the server's duties. |
| [HF-204](../backlog/stories/HF-204.md) | List and search authorization with per-row filtering | Delivered. `ListGate` returns only rows whose fields the caller may read. [Record](reference/list-gate-delivery.md). **Limit:** library only, with at most 1,000 candidates for each call. |
| [HF-205](../backlog/stories/HF-205.md) | Deterministic choice of one eligible grant | Delivered. `handfest check --candidate` and the library charge the first eligible chain. [Record](reference/grant-selection-delivery.md). **Limit:** the three enforcement programs take one chain. |
| [HF-206](../backlog/stories/HF-206.md) | Call and spend quotas over time windows | Delivered. Limits such as `LIMIT 5 calls in any 1 hour`. [Reference](reference/windowed-limits.md). **Limit:** no bound on the total over an unlimited time. |
| [HF-207](../backlog/stories/HF-207.md) | Idempotent authorization and durable operation receipts | Delivered. One decision and one charge for each identity. [Reference](reference/operations.md). **Limit:** library only, and no claim of exactly-once delivery. |
| [HF-208](../backlog/stories/HF-208.md) | Revocation rechecks for waits, streams and final handoff | Delivered. `WaitGate` decides each event anew. [Record](reference/wait-gate-delivery.md). **Limit:** library only. No receipt shows a delivery. |
| [HF-209](../backlog/stories/HF-209.md) | Read and wait conformance suite for Swarmail | Delivered. [196 cases as data](reference/mail-conformance.md), run through two adapters over one synthetic server. **Limit:** no mail project has agreed the profile, and no Swarmail build was run. |
| [HF-210](../backlog/stories/HF-210.md) | Exact-draft approval and send-intent semantics | Delivered. A local example that hands off one approved draft. [Guide](guides/exact-draft-approval.md). **Limit:** example only. It sends no mail. |
| [HF-211](../backlog/stories/HF-211.md) | Brokkr capability broker integration | Delivered. An example of a run broker decided on grants. [Guide](guides/run-broker.md). **Limit:** no such server exists, and Brokkr does not support it. |
| [HF-212](../backlog/stories/HF-212.md) | Offline replay of recorded decisions | Delivered. `--capture` keeps the inputs of each evaluated decision and `handfest replay` repeats them. [Reference](reference/decision-replay.md). **Limit:** off by default, and the Claude Code hook does not capture. |

## v0.3 · Storage, witnessing and integrations

A deferred proposal: shared ledgers, witnessing at every enforcement point, supported signing in browsers and on native platforms, and wallet grants. HF-305 also builds on the exact-draft fixture of HF-210, which is delivered in v0.2.

| Story | Scope | State |
| --- | --- | --- |
| HF-301 | Checkpoint witnessing on MCP, exec and HTTP | Proposed, deferred |
| HF-302 | Retained checkpoint pins and upgrades of pending proofs | Proposed, deferred |
| HF-303 | Portable ledger conformance suite | Proposed, deferred |
| HF-304 | PostgreSQL ledger adapter | Proposed, deferred |
| HF-305 | One authoritative ledger across enforcement hosts | Proposed, deferred |
| HF-306 | Decision on the JSONL receipt ledger | Proposed, deferred |
| HF-307 | Evaluation of a writable JSONL backend against the ledger guarantees | Proposed, deferred |
| HF-308 | Browser-mediated WebAuthn enrollment and signing | Proposed, deferred |
| HF-309 | Supported native biometric helper | Proposed, deferred |
| HF-310 | Native Windows approval transport | Proposed, deferred |
| HF-311 | Windows Hello and WSL helper integration | Proposed, deferred |
| HF-312 | Interoperability evidence from real devices | Proposed, deferred |
| HF-313 | EIP-191 wallet grants and revocations | Proposed, deferred |
| HF-314 | EIP-712 typed wallet signing | Proposed, deferred |
| HF-315 | Prototype of a Cedar policy bridge | Proposed, deferred |
| HF-316 | OpenPGP support for RSA-4096 | Proposed, deferred |

## v0.4 · EU identity and qualified evidence

A deferred proposal: accept European identity wallets, qualified signatures and seals as separate, verifiable evidence. HF-410 also builds on the replay work of HF-212, which is delivered in v0.2.

| Story | Scope | State |
| --- | --- | --- |
| HF-401 | EU relying-party profile and identity binding | Proposed, deferred |
| HF-402 | Versioned EU trusted-list snapshots | Proposed, deferred |
| HF-403 | EUDI SD-JWT VC presentations | Proposed, deferred |
| HF-404 | EUDI mdoc presentations | Proposed, deferred |
| HF-405 | Wallet presentation connected to resource authorization | Proposed, deferred |
| HF-406 | JAdES qualified electronic signatures | Proposed, deferred |
| HF-407 | Qualified organizational seals, validated separately | Proposed, deferred |
| HF-408 | Remote qualified signing through a provider adapter | Proposed, deferred |
| HF-409 | Qualified timestamps and preservation evidence | Proposed, deferred |
| HF-410 | EU assurance policy and an exported validation report | Proposed, deferred |

## v0.5 · Lifecycle, organizations and interoperability

A deferred proposal: manage mandates over time, support teams and joint approval, and let other implementations verify Handfest evidence.

| Story | Scope | State |
| --- | --- | --- |
| HF-501 | Mandate inventory with explained status | Proposed, deferred |
| HF-502 | Renewal, replacement and retirement of a mandate | Proposed, deferred |
| HF-503 | Temporary suspension without reversing revocation | Proposed, deferred |
| HF-504 | Key rotation and explicit recovery policies | Proposed, deferred |
| HF-505 | Teams, roles and representation rights | Proposed, deferred |
| HF-506 | Threshold and joint approval | Proposed, deferred |
| HF-507 | Grant simulation and comparison of proposed changes | Proposed, deferred |
| HF-508 | Portable, independently verifiable decision bundles | Proposed, deferred |
| HF-509 | EU validation in the portable evidence format | Proposed, deferred |
| HF-510 | Authority federated across organizations | Proposed, deferred |
| HF-511 | Stable embedding API and language-neutral fixtures | Proposed, deferred |
| HF-512 | Reference language binding and interoperability runner | Proposed, deferred |

## Corrections outside the milestone counts

These items support the milestones and add nothing to the 61 stories. The backlog lists the ones with a story file under v0.1 for planning.

| Correction | What it does | State | Effect on planned work and input required |
| --- | --- | --- | --- |
| [HF-901](../backlog/stories/HF-901.md) | Closes evidence gaps in the SSH-SK Ed25519 fixtures | Delivered. [Record](research/hf-901-ssh-sk-ed25519-fixture-evidence.md). **Limit:** no real security key was used. | HF-105 includes it. HF-106, HF-308 and HF-309 need the same verified revision, and HF-111 gets it through HF-106. |
| [HF-902](../backlog/stories/HF-902.md) | One canonical encoding for signed and stored revocation fields | Delivered. [Reference](reference/revocation-field-encoding.md) | HF-903 waited for it. |
| [HF-903](../backlog/stories/HF-903.md) | Authenticates stored revocations at enforcement | Delivered. Every recorded decision authenticates every stored row in its own transaction. [Reference](reference/revocation-authentication.md). **Limit:** library audits and `handfest repair-checkpoint` stay structural. | HF-111, HF-203, HF-205, HF-212 and HF-501 needed its verified revision. |
| [HF-904](../backlog/stories/HF-904.md) | Keeps installed guidance aligned with the selected Handfest home | Delivered. [Test](../plugins/tests/test-installed-guidance.py) | HF-111 needed its verified revision. |
| [HF-905](../backlog/stories/HF-905.md) | Tests that revocation denials leave quotas untouched before a rewind | Delivered. [Tests](../crates/handfest-ledger/tests/revocation_tests.rs). **Limit:** no product behavior changed. | HF-110, HF-501 and HF-903 required it first. |
| [HF-906](../backlog/stories/HF-906.md) | Completes the review chief's example of a clean result | Delivered. [Contract check](../scripts/test-spec-delivery.py). **Limit:** it corrects the delivery process and adds no product capability. | None on indexed stories |
| [HF-907](../backlog/stories/HF-907.md) | Requires an unambiguous popup confirmation | Delivered. [Spec](../specs/130-hf-907/spec.md) | HF-911 and HF-103 followed it. |

Four further items were recorded after those seven.

| Item | What it does | State | Effect on planned work and input required |
| --- | --- | --- | --- |
| [HF-908](../backlog/stories/HF-908.md) | Runs the HF-104 wide-interval test together with the HF-107 evidence code, and fails if a mandate it submits carries authenticated evidence | Delivered. [Test](../crates/handfest-core/tests/gate_tests.rs#L1764) `gate_wide_integer_interval_attenuation` · [Spec](../specs/131-hf-908/spec.md). **Limit:** no product behavior changed. No case uses mandates that carry evidence, and the comparison of proof values ran on disposable copies. | HF-111 and HF-206 require it. |
| [HF-909](../backlog/stories/HF-909.md) | Tests that a security-key signature with an altered counter is refused for grants and revocations, also through the anchor registry, together with HF-107 evidence | Delivered. Tests [`ssh_sk_revocation_propagates_strict_verification_errors`](../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1747) and [`ssh_sk_registry_propagates_strict_verification_errors`](../crates/handfest-anchors/tests/ssh_sk_tests.rs#L1800) · [Record](research/hf-909-ssh-sk-strict-verification-evidence.md). **Limit:** no product behavior changed. The keys are synthetic, and a registry branch that no fixture uses would go unnoticed. | HF-111 requires it. |
| HF-910 | Keeps ledger opening, writing and auditing correct beside other users of the file. It has no story file. | Delivered. [Spec](../specs/133-hf-910/spec.md). **Limit:** a lock wait still ends after about 5 seconds, which a stalled disk can exceed. | None on indexed stories |
| HF-911 | Requires one unambiguous answer at the standalone terminal prompt. It belongs to v0.1 and has no story file. | Delivered. [Record](reference/terminal-prompt-delivery.md). **Limit:** the trial at a real terminal passed in tmux with typed answers from an agent, and no person has done it. | HF-103 and HF-111 followed it. |

## Release rehearsal

HF-111 is the local release matrix for the five programs, with an operator checklist that records which channel and platform sign-offs are outstanding. As recorded on 13 December 2026 at 19:03 EET, it requires these inputs.

| Requirement on 13 December | Items | Status at the evidence revision |
| --- | --- | --- |
| Six clean shipments | HF-101, HF-103, HF-104, HF-106, HF-108 and HF-110 | All six are merged. |
| Four verified integrations | HF-903, HF-904, HF-908 and HF-909 | All four are merged. |

The [tracked index](../backlog/index.md) lists the same ten prerequisites.

A later decision adds to that record. On 23 December 2026 the operator placed HF-911 before HF-103 and HF-111. All three followed that order.

The rehearsal uses no real tag, signature or publication. Checking a real channel or platform is external work. It needs separate operator authorization and its own evidence for each channel and target.

## Decisions and external checks

| Question | Owner | Status | What closes it |
| --- | --- | --- | --- |
| How does a receipt commit to the evidence behind a decision? | Operator | Decided on 12 December 2026: one digest for the complete evaluated evidence set. Reproducing it needs that whole set. A refusal before evaluation has no digest, and the receipt gives no item count or item references. The HF-109 codec implements this. | Settled. HF-110 stores the digest in the ledger. HF-202 delivered provenance and HF-212 replay. |
| Who owns the correction of the standalone terminal prompt, and when is it made? | Operator | Decided on 23 December 2026: HF-911, in v0.1. | Settled. HF-911 is delivered. |
| Is JSONL an export format or a writable ledger? | HF-306 | Open. SQLite is the only decision ledger today. The checkpoint file is a separate record. | A recorded decision |
| Does the P-256 verifier stay in the project or move to a maintained library, and who reviews it independently? | Project owner, prepared by HF-106 | Decided for v0.1 on 23 December 2026: keep the current verifier ([record](reference/p256-dependency-decision.md#status)). It is not independently reviewed. [Issue 19](https://github.com/feedback-loop-ai/handfest/issues/19) | A completed independent review and the evaluation of a library in a disposable copy |
| What contract does an embedded resource server get? | HF-203, with HF-108, HF-201, HF-202, HF-204, HF-205, HF-206, HF-208 and HF-209 | The contract and its fixtures are delivered in the [guide](guides/embedding-facts.md). No external server has adopted it. [Issue 20](https://github.com/feedback-loop-ai/handfest/issues/20) | An adoption outside this repository |
| When is a release published? | Operator | Open. No date is promised. | A separate decision after HF-111 |

Everything below happens outside this repository and is **unverified**. Local evidence does not stand in for it.

| External check | Local evidence | What closes it | Responsible story |
| --- | --- | --- | --- |
| Six release channels | Checked-in definitions and offline fixtures | For each channel, its publication and an installation from it on a compatible target. See [Distribution](#distribution). | HF-111 checklist |
| Swarmail pilot | The [conformance suite](reference/mail-conformance.md) of HF-209 on a synthetic server | Acceptance by the Swarmail project | HF-209 |
| Brokkr as a capability broker | The [example](guides/run-broker.md) of HF-211 with a synthetic store | An observed integration on the Brokkr side | HF-211 |
| Touch ID, Face ID, Windows Hello and YubiKey Bio | Offline verifier tests and mocked helpers | Recorded runs on real devices | HF-312 |
| OpenTimestamps confirmation | A local stub in place of the `ots` program | A proof upgraded and verified against the public service | HF-302 |
| EU wallets and qualified evidence | None yet | Validation by a relying party, after the conformance fixtures | HF-401 to HF-410 |

## Capabilities and gaps

One row for each of the nine workspace crates. "Supported" is what the cited source and tests show at the evidence revision.

| Member | Supported | Missing or undecided | Sources |
| --- | --- | --- | --- |
| `handfest-core` | Parses and renders canonical mandates and revocations, checks that delegation only narrows, and decides a request deterministically from verified inputs. It performs no I/O. It also holds the HF-107 evidence types, the HF-108 trust policy rule, the HF-109 version 2 receipts, which every shipped program records, domain profiles, limits over a period of time (HF-206) and the choice of one chain among several (HF-205). | A receipt does not hold the inputs needed to repeat the decision. They are kept only with `--capture`. | [Gate](../crates/handfest-core/src/gate.rs#L372-L392) · [Receipt fields](../crates/handfest-core/src/receipt/mod.rs#L396-L408) · [Codec](../crates/handfest-core/src/receipt/codec.rs) · [Gate tests](../crates/handfest-core/tests/gate_tests.rs) · [HF-110](../backlog/stories/HF-110.md) · [HF-212](../backlog/stories/HF-212.md) |
| `handfest-anchors` | Verifies seven signature schemes through the default registry: `ed25519`, `ssh-sk-ed25519`, `ssh-sk-p256`, `fido2-ed25519`, `openpgp-ed25519`, `piv-ed25519` and `webauthn-p256`. Reports evidence for each signed act. | Crypto wallets (HF-313, HF-314), EUDI wallets and eIDAS qualified signatures (v0.4) have no verifier. The current P-256 verifier stays for v0.1. Its independent review and the evaluation of a library are open (HF-106). See [WebAuthn](#webauthn). | [Default registry](../crates/handfest-anchors/src/lib.rs#L303-L313) · [Envelope tests](../crates/handfest-anchors/tests/anchors_tests.rs) · [Evidence tests](../crates/handfest-anchors/tests/verified_evidence_tests.rs) · [Evidence reference](reference/verified-evidence.md) · [Decision record](reference/p256-dependency-decision.md) · [HF-106](../backlog/stories/HF-106.md) |
| `handfest-ledger` | Stores hash-chained version 2 receipts, quota counters and revocations in SQLite and audits them read-only, sums included. Transitions a version 1 ledger. Authenticates every stored revocation before it decides (HF-903). Derives limits over a period of time from its receipts (HF-206), and after an upgrade it keeps one decision for each operation identity (HF-207). Checkpoint witnessing is optional, with a repair for an interrupted write. | Amounts from before a transition are not reconstructed. A shared or PostgreSQL ledger is proposed (HF-304, HF-305) and writable JSONL is undecided (HF-306). A stalled disk can end a call with a lock error. | [SQLite ledger](../crates/handfest-ledger/src/sqlite.rs) · [Audit](../crates/handfest-ledger/src/audit.rs) · [Ledger tests](../crates/handfest-ledger/tests/ledger_tests.rs) · [Recorded failures](reference/p256-conformance.md#failed-attempts) |
| `handfest-pep` | Shared gate runtime for the three enforcement programs, with the clock, chain loading, credential loading and the operator's trust policy. It also holds the library calls of v0.2 for embedding servers: decisions on own facts, the resource, list and wait gates, the choice among several chains and identified operations. | With `--unpinned` it pins no root and requires no evidence (HF-108). No shipped program uses the three gates or identified operations. | [Gate engine](../crates/handfest-pep/src/engine.rs#L254) · [Tests](../crates/handfest-pep/tests/pep_tests.rs) · [HF-108](../backlog/stories/HF-108.md) |
| `handfest-exec` | Starts one allowlisted program without a shell after a committed permit, and adds credentials only then. | It does not confine the process it starts. The operator must. | [Executor](../crates/handfest-exec/src/executor.rs#L81-L99) · [Tests](../crates/handfest-exec/tests/exec_proxy_and_cli_tests.rs) · [Assumptions](security-model.md#4-explicit-non-goals--remaining-assumptions) |
| `handfest-mcp` | Gates `tools/call` on an MCP stdio session, filters `tools/list` and reloads the chain, refusing calls if a reload fails. | No witness proofs (HF-301). It refuses profiled grants. | [Call gate](../crates/handfest-mcp/src/proxy.rs#L239) · [Forwarded requests](../crates/handfest-mcp/src/session.rs#L446-L475) · [Forwarded notifications](../crates/handfest-mcp/src/session.rs#L759-L781) · [Reload tests](../crates/handfest-mcp/tests/hot_reload_tests.rs) · [HF-211](../backlog/stories/HF-211.md) |
| `handfest-http` | Gates mapped HTTP operations on a loopback address and adds credentials after a permit. | No witness proofs (HF-301). It refuses profiled grants and filters no lists. Embedding servers use the library for that (HF-203, HF-204). | [Proxy](../crates/handfest-http/src/proxy.rs#L225) · [Tests](../crates/handfest-http/tests/proxy_e2e_tests.rs) · [HF-203](../backlog/stories/HF-203.md) · [HF-204](../backlog/stories/HF-204.md) |
| `handfest-approver` | Takes signing requests on a restricted Unix socket, shows the canonical text and signs only after approval. | No person has performed the terminal trial of the [checklist](reference/release-checklist.md). Native Windows transport is proposed (HF-310). | [Daemon](../crates/handfest-approver/src/daemon.rs#L185) · [Tests](../crates/handfest-approver/tests/daemon_tests.rs) · [HF-907](../backlog/stories/HF-907.md) |
| `handfest-cli` | Signs, requests, verifies, checks, revokes, audits, transitions and upgrades a ledger, replays captured decisions and repairs a checkpoint from the command line. OpenTimestamps witnessing is optional for `check` and `revoke`. | Retained pins with proof upgrades (HF-302) are proposed. | [Commands](../crates/handfest-cli/src/main.rs#L61) · [Audit command](../crates/handfest-cli/src/witness.rs#L414-L510) · [Tests](../crates/handfest-cli/tests/cli_tests.rs) · [HF-212](../backlog/stories/HF-212.md) |

### Gaps that cross crates

| Topic | Supported | Missing or undecided | Sources |
| --- | --- | --- | --- |
| Storage | SQLite is the only decision ledger. | Shared hosts (HF-305), PostgreSQL (HF-304) and the JSONL decision (HF-306) | [SQLite ledger](../crates/handfest-ledger/src/sqlite.rs) · [Status](status.md#4-revocation-ledger--external-witnessing) |
| Repeating a decision offline | The core gives the same ruling for the same inputs. Audit verifies the stored chains and counts. | A receipt alone lacks the inputs. With `--capture` they are kept beside the ledger, and `handfest replay` repeats the decision (HF-212). Replay does not show that both the ledger and the records were replaced. | [Core gate](../crates/handfest-core/src/gate.rs#L275) · [HF-212](../backlog/stories/HF-212.md) |
| Embedded resource authorization | Three separate enforcement programs, and library gates for a server's own resources, lists and waits (HF-203, HF-204, HF-208) | A pilot in an external server | [Issue 20](https://github.com/feedback-loop-ai/handfest/issues/20) · [HF-203](../backlog/stories/HF-203.md) |
| Cryptographic review | Offline conformance cases for the P-256 verifier | Independent review and the evaluation of a library. The [decision for v0.1](reference/p256-dependency-decision.md#status) keeps the current verifier. | [Issue 19](https://github.com/feedback-loop-ai/handfest/issues/19) · [Conformance record](reference/p256-conformance.md#limits) |
| Harness setup | Configuration for Antigravity, Claude Code, Codex and `dsh`, and for generic stdio MCP clients. The operator supplies the chain, policy and upstream. | No dedicated Qoder directory. The generic MCP setup applies. | [Plugins](../plugins/README.md) · [HF-904](../backlog/stories/HF-904.md) |

### WebAuthn

- **Scheme.** `webauthn-p256`. The canonical KeyId is the scheme, a colon and 130 lowercase hexadecimal digits, which encode an uncompressed SEC1 public key.
- **Envelope anchor ID.** `biometric-webauthn` by default. It is a separate label in the signed envelope and does not identify the key. [Signer defaults](../crates/handfest-approver/src/signer.rs#L18-L29)
- **Verification** works offline and requires both the user presence and user verification flags. [Verifier](../crates/handfest-anchors/src/webauthn_p256.rs) · [Tests](../crates/handfest-anchors/tests/webauthn_p256_tests.rs)
- **Signing** needs a helper program that the operator supplies. None ships. Handfest verifies what the helper returns. If a helper builds the authenticator data itself, the biometric check rests on the access policy of its key. [Signer](../crates/handfest-anchors/src/webauthn_p256_signer.rs)
- **Tests** of the signing and refusal paths in the CLI and approver use a mocked helper. They say nothing about a real device. For this edition these six cases ran and passed on Linux:
  - Approver: `daemon_signs_with_the_biometric_bridge_only_after_operator_approval`, `daemon_fails_closed_when_the_biometric_bridge_refuses_or_skips_verification` and `signer_resolution_fails_closed_on_bad_credentials_and_unsupported_hosts`. [Source](../crates/handfest-approver/tests/webauthn_p256_tests.rs)
  - CLI: `cli_webauthn_p256_end_to_end_sign_delegate_check_revoke_and_audit`, `cli_refuses_touch_only_assertions_replays_and_helper_failures` and `cli_touch_id_bridge_fails_closed_off_macos_before_running_any_helper`. [Source](../crates/handfest-cli/tests/webauthn_p256_cli_tests.rs)
- **Remaining work.** Browser enrollment (HF-308), a supported native helper (HF-309), Windows Hello (HF-311) and real devices (HF-312).

### Distribution

You can build from source: the checkout holds the locked workspace and the [instructions](guides/quickstart.md#1-install-binaries). The six channels below have checked-in definitions. Neither publication nor an installation from a published channel has been verified for any of them, so all six are **unverified**. APT and DNF are not offered in the v0.1 releases.

| Channel | Publication evidence needed | Installation evidence needed | Definition |
| --- | --- | --- | --- |
| Tarballs | A published asset for the platform and its `SHA256SUMS` entry | Checksum verified and five programs installed on a compatible target | [Release workflow](../.github/workflows/release.yml) |
| APT (not offered in v0.1) | Deployed packages and signed Release metadata | Authenticated install on a compatible Debian or Ubuntu target | [Builder](../packaging/apt/build-repo.sh) |
| DNF (not offered in v0.1) | Deployed packages and a signed `repomd.xml` | Authenticated install on a compatible RPM target | [Builder](../packaging/rpm/build-repo.sh) |
| Nix | A published flake revision with the real digests of the published assets | Install from that revision on a supported target | [Flake](../flake.nix) |
| Homebrew | A published tap formula with real asset digests | Install from that tap on a supported target | [Formula](../packaging/homebrew/handfest.rb) |
| AUR | A published `handfest-bin` package with real asset digests | Build and install on a compatible Arch target | [Package](../packaging/aur/PKGBUILD) |

A tag, a rendered manifest or a passing local installer test alone shows none of this. [Packaging runbook](../packaging/README.md)

## Evidence for this brief

Each row names what the evidence shows and stops there. "Test" means a fixture that observes the behavior. "Source" means that reading the code establishes it.

| Claim | Evidence | Kind and scope |
| --- | --- | --- |
| Approval signs the canonical text once and the client verifies it | [Approver fixture](../crates/handfest-approver/tests/daemon_tests.rs#L142) | Test with a recorded prompt and a software key. It does not exercise a real prompt or device. |
| One call is forwarded and the repeat is refused before dispatch | [MCP fixture](../crates/handfest-mcp/tests/session_transport_tests.rs#L369) and its [follow-up](../crates/handfest-mcp/tests/session_transport_tests.rs#L1853-L1903) | Test with a stub upstream, an in-memory SQLite ledger and a fixed clock |
| The refusal reason is quota exhaustion | [CLI fixture](../crates/handfest-cli/tests/cli_tests.rs#L214-L229) | Test of `handfest check` with a file ledger, separate from the MCP fixture |
| Decisions, revocations and pre-gate denials use separate exclusive transactions | [Decision](../crates/handfest-ledger/src/write.rs#L88-L145) · [Revocation](../crates/handfest-ledger/src/write.rs#L180-L213) · [Pre-gate denial](../crates/handfest-ledger/src/write.rs#L217-L232) · [Denial with revocations](../crates/handfest-ledger/src/write.rs#L149-L174) | Source. A [lock fixture](../crates/handfest-ledger/tests/witness_rollback_tests.rs#L393) sees a writer make no progress for 80 ms while a reader holds the file. That alone does not show which lock was requested. |
| A recorded revocation takes effect at its time and uses no quota | [Ledger fixture](../crates/handfest-ledger/tests/revocation_tests.rs#L97-L171) | Test with a file ledger |
| Default `revoke` works with and without a ledger | [With a ledger](../crates/handfest-cli/tests/revocation_cli_tests.rs#L153) · [Without](../crates/handfest-cli/tests/revocation_cli_tests.rs#L335) | Test. That neither path writes a checkpoint comes from the [source](../crates/handfest-cli/src/witness.rs#L343-L369). |
| `revoke --witness ots` without a ledger is refused | [CLI fixture](../crates/handfest-cli/tests/witness_cli_tests.rs#L96) | Test of the failed exit and its message. That the check comes before signing is read from the [source](../crates/handfest-cli/src/revoke.rs#L51-L57). |
| A refusal by a trust policy is recorded with its reason and no charge | [Ledger fixture](../crates/handfest-ledger/tests/trust_ledger_tests.rs) `policy_refusal_round_trips_as_a_v2_record` | Test with a file ledger |
| `handfest check` without a trust choice is refused before it opens a ledger | [CLI fixture](../crates/handfest-cli/tests/transition_cli_tests.rs) `trust_choice_comes_before_the_layout_refusal` | Test of the refusal and of unchanged files |
| An identical witnessed retry adds no witness call and no checkpoint | [Ledger fixture](../crates/handfest-ledger/tests/witness_tests.rs#L931-L953) | Test with a recording witness |
| A witnessed ledger and its rollback check work from the CLI | [CLI fixture](../crates/handfest-cli/tests/witness_cli_tests.rs#L244) | Test on Unix with the `witness-ots` feature and a stub `ots` program. No public timestamp is involved. |
| Audit refuses a forged stored revocation | [CLI fixture](../crates/handfest-cli/tests/witness_cli_tests.rs#L1267) | Test of the witnessed audit. For the plain audit it is read from the [source](../crates/handfest-cli/src/witness.rs#L485-L491). |
| The offline installer installs five matching programs | [Installer case 8b](../scripts/test-install-release.sh#L29-L42) | Test with a synthetic tarball. It checks mode `0755` and equal bytes. |
| The installer refuses a wrong checksum | [Installer case 8h](../scripts/test-install-release.sh#L186-L203) | Test of the message and of both destinations being absent at exit. That the refusal comes before extraction is read from the [installer](../packaging/install-release.sh#L447-L450). |

### Acceptance criteria

| Criterion of HF-101 | Where it is met | How to check it |
| --- | --- | --- |
| A measurable outcome for each milestone | [Proposed demonstrations](#proposed-demonstrations) | Compare each with its story. Running them is later work. |
| Explicit trust boundaries and non-goals | [Trust boundaries](#trust-boundaries), [Open limits](#open-limits) and [Non-goals](#non-goals) | Read the linked sources and the fixtures above. |
| Links to issues 19 and 20 | [Decisions and external checks](#decisions-and-external-checks) | The URLs. The issue pages were not opened for this edition. |
| A source-linked gap matrix | [Capabilities and gaps](#capabilities-and-gaps) | The [document check](../specs/063-hf-101/quickstart.md#document-check) requires one row and one tracked source file for each workspace crate. A reviewer reads whether each source supports its claim. |
| Current release and adapter claims | [Distribution](#distribution) and the pages linked from this brief | The [correction record](../specs/063-hf-101/research.md#recheck-against-the-evidence-revision) describes edition 1. For edition 2 see the [HF-110 evidence record](research/hf-110-evidence.md) and for edition 3 the [release rehearsal record](reference/release-rehearsal.md). |
| Papers stay historical, no release dates | [History](#history) and [Milestones](#milestones) | The change edits no paper. |

### Assumptions

- The workspace manifest names everything Handfest contains, and tests establish only the behavior and environment they exercise.
- Software keys, mocked helpers and stubs stand in for devices and services in every fixture above.
- Open operator decisions and unverified external checks are listed [above](#decisions-and-external-checks) with what would close them.
- When a story merges, recheck the claims that depend on it and move the evidence revision. The [recheck list](../specs/063-hf-101/spec.md#integration-rechecks) names them.

## History

The early four-slice plan in the [architecture](../specs/architecture.md#roadmap) is historical. The five milestones above replace it. The two papers describe the revisions they studied, `344df89` and `33e9605`, and make no claim about the current workspace. [First paper](paper/README.md) · [Companion paper](paper2/README.md)
