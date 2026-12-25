# Handfest Status Matrix

This inventory covers the nine-crate workspace at `ef40b08`, with domain profiles (HF-201), decisions from a server's own facts (HF-202), enforcement on a server's own resource (HF-203), lists and searches filtered by row (HF-204), the choice of one grant among several chains (HF-205), limits over a period of time (HF-206), identified operations (HF-207), a conformance suite for mail reads and waits (HF-209), an example of a run broker (HF-211), decision records with offline replay (HF-212), an example of exact-draft approval (HF-210) and the recheck of waits, streams and queued effects (HF-208) added since. It was checked again at `7b965c1c`, which holds every merged story of v0.1 and v0.2. The [product brief](product-brief.md) puts it in context with open limits, gaps and milestones. The [first manuscript](paper/handfest-ricardian-mandates.pdf) describes the earlier five-crate milestone at `344df89`. See [Research](../README.md#research) for both manuscripts and their arXiv status.

---

## 1. Workspace Crates & Binaries

| Component | Status | Notes |
| --- | --- | --- |
| `handfest-core` (`#![no_std]`) | **Working today** | Mandate & revocation AST, 1:1 CNL bijection, `ExactJson`, 28-decimal `Decimal`, $O((n_P + n_C)^2)$ `subsumes`, pure `authorize()`, `ToolPolicyMap`, operator [trust policy](reference/trust-policy.md) (owner keys, tenants and evidence requirements) |
| `handfest-anchors` | **Working today** | `AnchorVerifier`, `AnchorRegistry`, `MandateSigner`, 7 verified schemes |
| `handfest-ledger` | **Working today** | `SqliteLedger` (atomic quotas in an exclusive transaction + hash chain + revocations + audit), `CheckpointWitness`, `AnchoredLedger<L, W>`, optional `--features witness-ots` |
| `handfest-pep` | **Working today** | Shared `GateEngine`, `Clock`, chain/revocation loaders, `CredentialSource` / `SecretString`. For embedding servers, `FactProvider` and `decide_profiled` [decide on profiled grants](guides/embedding-facts.md); `decide_profiled` alone enforces nothing. `ResourceGate` [enforces them](guides/embedding-facts.md#9-enforce-on-your-own-resource) on a resource of the server, and `ListGate` [on lists and searches](guides/embedding-facts.md#11-list-and-search-your-own-resources), and `WaitGate` [rechecks them](guides/embedding-facts.md#10-recheck-waits-streams-and-queued-effects) for waits, streams and queued effects |
| `handfest` (`handfest-cli`) | **Working today** | `fmt`, `keygen`, `keyid`, `init`, `sign`, `request`, `revoke`, `verify`, `profile-preflight`, `check`, `audit`, `transition-ledger`, `upgrade-ledger`, `repair-checkpoint`, `replay`. [Domain profiles](guides/domain-profiles.md) work in `fmt`, `sign`, `verify` and `profile-preflight`; `check`, the approver and all PEPs refuse profiled grants. `check` and the three proxies need `--trust-policy` or `--unpinned`, which establishes no owner binding and no evidence requirement |
| `handfest-approver` | **Working today** | Out-of-band Unix-socket WYSIWYS signing daemon (`auto`, `desktop`, `tmux`, `tty`) |
| `handfest-mcp` | **Working today** | MCP stdio JSON-RPC 2.0 proxy, `tools/list` filtering, wire hardening, fail-closed fd-bound `ChainReloader` hot-reload |
| `handfest-exec` | **Working today** | Shell-free CLI PEP (spawns executable directly with `.env_clear()`, buffers and relays output verbatim) with `CliPolicyMap` and `Permit`-only credential injection |
| `handfest-http` | **Working today** | Loopback-only HTTP/1.1 REST PEP with `HttpPolicyMap`, `UpstreamAuth` injection, TCP & `curl` TLS upstream |

---

## 2. Trust Anchor Schemes

| Scheme (`KeyId` prefix) | CLI Flag | `AssuranceLevel` | Status |
| --- | --- | --- | --- |
| `ed25519` (`local-ed25519`) | `--key` | `LocalKey` | **Working today** |
| `ssh-sk-ed25519` (YubiKey / OpenSSH FIDO2) | `--ssh-key` | `Passkey` | **Working today** |
| `ssh-sk-p256` (YubiKey / OpenSSH FIDO2 P-256) | `--ssh-key` | `Passkey` | **Working today** |
| `fido2-ed25519` (Direct FIDO2 / CTAP2) | `--fido2-cred` | `Passkey` | **Working today** |
| `openpgp-ed25519` (OpenPGP smartcard / GPG, **Ed25519 only**; RSA-4096 not yet supported) | `--gpg-key` | `Passkey` | **Working today** |
| `piv-ed25519` (PIV slot 9c PKCS#11) | `--piv-pubkey` | `Passkey` | **Working today** |
| `webauthn-p256` (biometric platform authenticators: Touch ID / Secure Enclave, Windows Hello) | `--webauthn-p256` (alias `--biometric-key`) | `Passkey` | **Verifier working today** (pure Rust, every platform; requires `UP` + `UV`). Signer bridges run an operator-supplied helper program (none ships) and are tested against a mocked helper only — **no live Touch ID, Face ID, Windows Hello, or YubiKey Bio run yet** |
| Browser-mediated WebAuthn passkeys (no signer bridge; assertions verify under `webauthn-p256`) | — | `Passkey` | Proposed (HF-308). No signer installed |
| EIP-191 / EIP-712 crypto wallets | — | `CryptoWallet` | Proposed (HF-313, HF-314). No verifier installed |
| EUDI Wallet `SD-JWT VC` / `mdoc` | — | `SubstantialEidas` | Proposed (HF-403, HF-404). No verifier installed |
| eIDAS QES / QSeal (ETSI TS 119 612 EU LOTL) | — | `QualifiedQes` | Proposed (HF-402, HF-406, HF-407). No verifier installed |

---

## 3. Out-of-Band Approver & Prompt Backends

| Feature | Status | Notes |
| --- | --- | --- |
| Unix domain socket (`0600` / `0660`) | **Working today** | Linux & macOS (Unix-only) |
| `--prompt auto` (default) | **Working today** | On Linux, detects `DISPLAY`/`WAYLAND_DISPLAY` (`desktop`) per request and falls back to an attached `tmux` client (`tmux`), failing closed if neither exists; on **macOS**, `auto` always selects `desktop` (`osascript`) even over SSH (failing closed if no GUI session is reachable — pass `--prompt tmux` or `--prompt tty` over SSH into macOS) |
| `--prompt desktop` | **Working today** | `zenity --question --no-markup` (Linux), `osascript` (macOS) |
| `--prompt tmux` | **Working today** | `tmux display-popup` invoking `handfest-approver --internal-popup-prompt`. It approves only on one clear answer. After two popups that cannot be confirmed closed, the process refuses further `tmux` prompts until it is restarted |
| `--prompt tty` | **Working today** | Direct `/dev/tty` WYSIWYS confirmation. The standalone terminal prompt (`--prompt tty`) approves only on one exact `yes` line that it reads for the request on screen, and it refuses extra input. Wait for its complete question; what you type is not shown ([terminal prompt](reference/cli.md#terminal-prompt)). |
| `systemd --user` service template | **Working today** | [`plugins/systemd/handfest-approver.service.example`](../plugins/systemd/handfest-approver.service.example) |
| Windows WSL2 (Linux binaries + `usbipd-win`) | **Working today (via WSL2)** | Run Linux binaries inside WSL2 with `usbipd-win` YubiKey passthrough and `tmux` or WSLg (`zenity`) prompts |
| Native Windows named-pipe approver | Not implemented | `handfest-approver` and `handfest request` require Unix domain sockets (use WSL2 on Windows) |

---

## 4. Revocation, Ledger & External Witnessing

| Capability | Status | Notes |
| --- | --- | --- |
| Stored revocations authenticated at enforcement (HF-903) | **Working today** | Every recorded decision, with or without a trust policy, every early denial, `load_revocations`, every replay of an identified call and every check for fresh authority authenticates every stored row in its own transaction. The shipped programs use the default registry. Library callers attach a verifier, or the ledger refuses. `handfest transition-ledger` and `handfest upgrade-ledger` authenticate every row before they change a ledger. `list_stored_revocations`, `find_operation`, library audits and `handfest repair-checkpoint` stay structural. [Reference](reference/revocation-authentication.md) |
| `HANDFEST REVOKE v1` (mandate & key kill switch) | **Working today** | Canonical WYSIWYS grammar, `handfest-v1-revoke\0` domain separation, cascading evaluation |
| SQLite atomic quotas & hash chain | **Working today** | A decision, a verified revocation insert, each pre-gate denial and the ledger upgrade commit in separate exclusive transactions. A check for fresh authority takes one too and writes nothing. New receipts are version 2, with exact call and sum charges. A version 1 ledger takes no write until `handfest transition-ledger` has run, and amounts recorded before that are carried, not reconstructed. `DELETE` rollback journal, normalized DDL check, `PRAGMA integrity_check`, `sqlite_sequence` guard |
| `CheckpointWitness` & `AnchoredLedger<L, W>` | **Working today** | Opt-in privacy-preserving public digest checkpoints (`<ledger>.checkpoints.jsonl`). An interrupted witnessed write stops later witnessed writes, witnessed replays and witnessed checks for fresh authority until `handfest repair-checkpoint` has run. A log that lacks a saved record refuses the same and witnessed audit until [investigated](reference/cli.md#lost-saved-checkpoint-record) |
| OpenTimestamps adapter (`--features witness-ots`) | **Working today** | `--witness ots` on `check`/`revoke`; `handfest audit --verify-witness [--expected-checkpoint ...]` |
| Distributed / Postgres ledger backend | Proposed (HF-304, HF-305) | No adapter installed. `SqliteLedger` is the only decision ledger |
| Writable JSONL ledger | Undecided (HF-306) | The checkpoint sidecar is JSONL and stores no decisions |
| Verified evidence for each signed act (HF-107) | **Working today** | Reports identity, signature, seal, user presence and user verification separately. No shipped verifier establishes identity, a human or qualified signature or a seal. A gate requires evidence only where the operator's [trust policy](reference/trust-policy.md) asks for it ([HF-108](../backlog/stories/HF-108.md)). Reopened stored rows carry none. [Reference](reference/verified-evidence.md) |
| Version 2 decision receipts with exact call and sum charges (HF-109) | **Working today** | Evaluator, codec and mixed version 1 and 2 verification in `handfest-core`. The SQLite writers record version 2, and audit reads both. [Reference](reference/decision-receipts.md) |
| Decisions on profiled grants from a server's own facts (HF-202) | **Working today (library only)** | An embedder can decide on a profiled grant and gets a version 2 receipt whose digest covers the observations. No shipped command enforces a profiled grant. The call records and charges nothing. [Guide](guides/embedding-facts.md) |
| Decision records and offline replay (HF-212) | **Working today** | With `--capture`, `check` and the three proxies keep the inputs of each evaluated decision, and `handfest replay` repeats them against the ledger. Off by default. The Claude Code hook does not capture. Replay does not show that both the ledger and the records were replaced. [Reference](reference/decision-replay.md) |
| Enforcement of profiled grants on a server's own resource (HF-203) | **Working today (library only)** | `ResourceGate` decides before the server opens its resource, records and charges the decision in one ledger transaction, and runs the server's use only after a committed permit. It always has a trust policy. The server owes [the duties in the guide](guides/embedding-facts.md#your-duties-to-the-gate), and nothing checks them. No shipped enforcement point uses it |
| Lists and searches of a server's own rows under profiled grants (HF-204) | **Working today (library only)** | `ListGate` returns only rows whose fields the caller may read, filtered before match, order and page, and records and charges one decision for each call. At most 1,000 candidates and 100 returned rows for each call. The server owes [the duties in the guide](guides/embedding-facts.md#your-duties-to-the-list-gate), and nothing checks them. [Limits](security-model.md#4-explicit-non-goals--remaining-assumptions). No shipped enforcement point uses it |
| Recheck of waits, streams and queued effects (HF-208) | **Working today (library only)** | `WaitGate` decides, records and charges each event anew through a `ResourceGate`, judges once more after the commit and withholds the use if a reading of the revocations is older than the configured maximum, one second by default. A check ends idle registrations that the gate would now refuse. A queued effect is attempted at most once. A withheld permit keeps its charge, and no receipt shows a delivery. The server owes [further duties](guides/embedding-facts.md#your-duties-to-the-wait-gate), and nothing checks them. No shipped enforcement point uses it |
| Mail conformance suite (HF-209) | **Example and test only** | [196 cases as data](reference/mail-conformance.md) for reads, lists, searches and waits on mail under a proposed profile, run through a REST-shaped and an MCP-shaped adapter over one synthetic server in memory. No shipped binary uses it. No mail project has agreed the profile, and [no Swarmail build was run](reference/mail-conformance-mapping.md) |
| Choice of one grant among several chains (HF-205) | **Working today (`check` and library)** | [`handfest check --candidate`](reference/cli.md#several-candidate-chains) and `handfest_pep::authorize_candidates` take at most 16 chains and 64 mandates and charge the first eligible chain in the order of the mandate IDs. Each `--candidate` is one chain. No eligible chain gives one uncharged denial that lists every candidate. The candidate set is not recorded. The three proxies, `request`, `verify` and the approver take one chain. [Limits](security-model.md#4-explicit-non-goals--remaining-assumptions) |
| Limits on calls and spending within a period of time (HF-206) | **Working today** | `LIMIT 5 calls in any 1 hour` holds in every stretch of that length, in decision times. It bounds no total over an unlimited time, and it is as good as the clock of the enforcement point. The ledger derives the usage from its receipts, so a decision under such a limit grows with the ledger. [Reference](reference/windowed-limits.md) |
| Identified operations: one decision and one charge for each identity (HF-207) | **Working today (library only)** | On a ledger that `handfest upgrade-ledger` has upgraded, `handfest_pep::authorize_operation` answers an identical retry with the recorded decision, and `check_fresh_authority` says whether a recorded permit still allows the action. Handfest calls no provider and does not claim exactly-once delivery. Each call verifies the whole ledger, so its time grows with the history. No proxy, hook or command takes an identity. [Reference](reference/operations.md) |
| Run broker decided on grants (HF-211) | **Example of a proposed server** | [`examples/run_broker`](../crates/handfest-pep/examples/run_broker/main.rs) decides claims, appends, views and cancels of a synthetic store through `ResourceGate`. No such server exists, and Brokkr does not support it. [Guide](guides/run-broker.md), [proposed contract](reference/run-broker-contract.md) and [evidence](reference/run-broker-delivery.md) |
| Approval of one exact draft, handed off at most once for each claim (HF-210) | **Example only** | A local example of `handfest-pep` on Unix, with a provider in memory. A person signs a one-use mandate that names the digest of one draft, and the host keeps one intent, decides once through an identified call, claims, checks again and compares the bytes before the handoff. It sends no mail, its draft format is not stable, and it does not claim exactly-once delivery. No proxy, hook or command uses it. [Guide](guides/exact-draft-approval.md) |
| Persisted sum-charge commitments (HF-110) | **Working today** | Audit reconciles every call and sum charged since the ledger's version 2 start. Amounts carried over a transition are bound to its boundary but not proven, and denials, the transition and the upgrade write no checkpoint. [Boundary](security-model.md#4-explicit-non-goals--remaining-assumptions) |

---

## 5. Harness Integrations (`plugins/`)

These are configuration for the shared gate. The operator supplies the signed chain, the policy map, the ledger path and the upstream.

| Harness / Client | Status | Integration Surface |
| --- | --- | --- |
| Antigravity (`agy`) | **Working today** | [`plugins/agy/SKILL.md`](../plugins/agy/SKILL.md) + [`plugins/agy/mcp.example.json`](../plugins/agy/mcp.example.json) (`handfest-mcp` with hot-reload) |
| Claude Code | **Working today** | [`plugins/claude-code/SKILL.md`](../plugins/claude-code/SKILL.md), [`mcp.example.json`](../plugins/claude-code/mcp.example.json), and deterministic [`pre-tool-use.sh`](../plugins/claude-code/hooks/pre-tool-use.sh) hook |
| Codex | **Working today** | [`plugins/codex/README.md`](../plugins/codex/README.md) + [`config.example.toml`](../plugins/codex/config.example.toml) |
| `dsh` | **Working today** | [`plugins/dsh/README.md`](../plugins/dsh/README.md) + [`mcp.example.json`](../plugins/dsh/mcp.example.json) |
| Qoder & other stdio MCP clients | **Working today (generic MCP)** | Compatible via standard `mcpServers` stdio JSON wrapping `handfest-mcp` (no dedicated `plugins/qoder/` directory yet) |

---

## 6. Distribution & Packaging Channels

| Channel | Status | Reference |
| --- | --- | --- |
| Build from source (`cargo build` / `cargo install --path`) | **Working today** | Rust 1.89+, Linux & macOS. [`scripts/bootstrap-bench.sh`](../scripts/bootstrap-bench.sh) runs a disposable local setup |
| Release tarballs + `SHA256SUMS` | *Checked-in definition. Publication and installation unverified* | [Release workflow](../.github/workflows/release.yml) & [evidence needed](../packaging/README.md#channel-status) |
| Homebrew, Nix, AUR | *Checked-in definition. Publication and installation unverified, for each of the three* | [Evidence needed for each channel](../packaging/README.md#channel-status) |
| APT, DNF | *Not offered in `v0.1.0`. Checked-in definition, unverified.* The `.deb` and `.rpm` files attached to a release come from no signed repository | [How they are switched on](../packaging/README.md#switching-apt-and-dnf-on) |

A channel counts as available once its publication and an installation from it on a compatible target are both recorded. The [release checklist](reference/release-checklist.md) says who shows what, and the [release rehearsal record](reference/release-rehearsal.md) says what was shown locally.

---

## 7. Tests that depend on load or time

This is the one list of tests that can fail because of the machine and not because of the code. A failure of a test that is not listed here is a defect until it is explained. A listed failure is recorded as failed and is not repeated until it passes. The figures come from the [record of HF-103](reference/test-determinism-delivery.md), which gives the load, the runs and the commands of each series.

| Test or item | When it can fail | Answer |
| --- | --- | --- |
| `killed_writer_journal_with_zeroed_magic_follows_what_the_reader_can_prove`, `blocked_handles_take_the_lock_soon_after_it_is_free` | Many ledger programs at once. Together they failed in 4 of 50 runs beside ten such programs | Kept. A waiting reader reads `/proc/locks` often, and that delays every file lock of the machine. No read was accepted wrongly |
| `hardlink_open_read_only_preserves_writer_lock_and_limit_one_across_processes` | A child reports a locked database after its whole wait of 5 seconds. Seen in 1 of 25 runs of the ledger library under load | Kept. The lock wait ended as documented. HF-103 did not change this test |
| Any test that writes a ledger on disk | A single sync of the disk takes about 5 seconds or more, or every sync about 60 ms beside 32 busy processes | Kept. The ledger waits about 5 seconds for a lock and then refuses. Put `TMPDIR` in memory to tell a slow disk from a defect |
| `tmux` tests of the approver with real processes | A load far above the declared one. One test met its bound of 60 seconds in 1 of 50 runs at a load average of 144, and its rows have a process each since | Kept with their bounds. The declared load is eight busy loops and one sync writer on eight CPUs |
| `output_failure_on_a_closed_pipe_exits_one` of the CLI | A child that a neighbouring test is just starting still holds a copy of the closed end of the pipe. The write then succeeds and the program exits 0 | Kept, and open. Seen in the [release rehearsal](reference/release-rehearsal.md#findings). The program refuses a pipe that is really closed |
| `scripts/test-install-release.sh`, `--check-only missing`, a part of the packaging suite | `grep -q` ends at its first match while the shell still writes, and the broken pipe counts as a failure | Kept, and open. Seen in the [release rehearsal](reference/release-rehearsal.md#findings). The text that it reports as missing was there |
| `plugins/tests/test-operator-handoffs.py`, the interrupt cases | The caller ignores SIGINT, as a shell does for a background job | The release matrix restores the default. Run the script in the foreground otherwise |

The other items of that record were repaired there and wait for events now. To repeat the whole set on one revision, run `python3 scripts/release-matrix.py --tmpdir /dev/shm --tmpdir /tmp`.
