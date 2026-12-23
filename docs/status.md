# Handfest Status Matrix

This inventory covers the nine-crate workspace at `38cb248`. The [first manuscript](paper/handfest-ricardian-mandates.pdf) describes the earlier five-crate milestone at `344df89`. See [Research](../README.md#research) for both manuscripts and their arXiv status.

---

## 1. Workspace Crates & Binaries

| Component | Status | Notes |
| --- | --- | --- |
| `handfest-core` (`#![no_std]`) | **Working today** | Mandate & revocation AST, 1:1 CNL bijection, `ExactJson`, 28-decimal `Decimal`, $O((n_P + n_C)^2)$ `subsumes`, pure `authorize()`, `ToolPolicyMap`, operator [trust policy](reference/trust-policy.md) (owner keys, tenants and evidence requirements) |
| `handfest-anchors` | **Working today** | `AnchorVerifier`, `AnchorRegistry`, `MandateSigner`, 7 verified schemes |
| `handfest-ledger` | **Working today** | `SqliteLedger` (`BEGIN IMMEDIATE` atomic quotas + hash chain + revocations + audit), `CheckpointWitness`, `AnchoredLedger<L, W>`, optional `--features witness-ots` |
| `handfest-pep` | **Working today** | Shared `GateEngine`, `Clock`, chain/revocation loaders, `CredentialSource` / `SecretString` |
| `handfest` (`handfest-cli`) | **Working today** | `fmt`, `keygen`, `keyid`, `init`, `sign`, `request`, `revoke`, `verify`, `check`, `audit`. `check` and the three proxies need `--trust-policy` or `--unpinned`, which establishes no owner binding and no evidence requirement |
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
| Browser-mediated WebAuthn passkeys (no signer bridge; assertions verify under `webauthn-p256`) | — | `Passkey` | Planned (trait seam ready) |
| EIP-191 / EIP-712 crypto wallets | — | `CryptoWallet` | Planned (trait seam ready) |
| EUDI Wallet `SD-JWT VC` / `mdoc` | — | `SubstantialEidas` | Planned (trait seam ready) |
| eIDAS QES / QSeal (ETSI TS 119 612 EU LOTL) | — | `QualifiedQes` | Planned (trait seam ready) |

---

## 3. Out-of-Band Approver & Prompt Backends

| Feature | Status | Notes |
| --- | --- | --- |
| Unix domain socket (`0600` / `0660`) | **Working today** | Linux & macOS (Unix-only) |
| `--prompt auto` (default) | **Working today** | On Linux, detects `DISPLAY`/`WAYLAND_DISPLAY` (`desktop`) per request and falls back to an attached `tmux` client (`tmux`), failing closed if neither exists; on **macOS**, `auto` always selects `desktop` (`osascript`) even over SSH (failing closed if no GUI session is reachable — pass `--prompt tmux` or `--prompt tty` over SSH into macOS) |
| `--prompt desktop` | **Working today** | `zenity --question --no-markup` (Linux), `osascript` (macOS) |
| `--prompt tmux` | **Working today** | `tmux display-popup` invoking `handfest-approver --internal-popup-prompt` |
| `--prompt tty` | **Working today** | Direct `/dev/tty` WYSIWYS confirmation |
| `systemd --user` service template | **Working today** | [`plugins/systemd/handfest-approver.service.example`](../plugins/systemd/handfest-approver.service.example) |
| Windows WSL2 (Linux binaries + `usbipd-win`) | **Working today (via WSL2)** | Run Linux binaries inside WSL2 with `usbipd-win` YubiKey passthrough and `tmux` or WSLg (`zenity`) prompts |
| Native Windows named-pipe approver | Not implemented | `handfest-approver` and `handfest request` require Unix domain sockets (use WSL2 on Windows) |

---

## 4. Revocation, Ledger & External Witnessing

| Capability | Status | Notes |
| --- | --- | --- |
| `HANDFEST REVOKE v1` (mandate & key kill switch) | **Working today** | Canonical WYSIWYS grammar, `handfest-v1-revoke\0` domain separation, cascading evaluation |
| SQLite `BEGIN IMMEDIATE` atomic quotas & hash chain | **Working today** | `DELETE` rollback journal, normalized DDL check, `PRAGMA integrity_check`, `sqlite_sequence` guard |
| `CheckpointWitness` & `AnchoredLedger<L, W>` | **Working today** | Opt-in privacy-preserving public digest checkpoints (`<ledger>.checkpoints.jsonl`) |
| OpenTimestamps adapter (`--features witness-ots`) | **Working today** | `--witness ots` on `check`/`revoke`; `handfest audit --verify-witness [--expected-checkpoint ...]` |
| Distributed / Postgres ledger backend | Planned | `ReceiptLedger` trait seam ready |
| Per-receipt sum-charge commitments | Planned | Tracked in [`docs/security-model.md`](security-model.md#4-explicit-non-goals--remaining-assumptions) |

---

## 5. Harness Integrations (`plugins/`)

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
| Build from source (`cargo build` / `cargo install --path`) | **Working today** | Rust 1.89+, Linux & macOS |
| Release tarballs + `SHA256SUMS` | *Wired at the bench — ready for first tagged release* | [`packaging/README.md`](../packaging/README.md) & [`scripts/bootstrap-bench.sh`](../scripts/bootstrap-bench.sh) |
| Homebrew, APT (`.deb`), DNF (`.rpm`), Nix, AUR | *Wired at the bench — ready for first tagged release* | [`packaging/README.md`](../packaging/README.md) (lands from sibling packaging PR) |
