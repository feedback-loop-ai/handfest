# 60-Second Quickstart

This guide walks from a fresh checkout on `main` to an out-of-band WYSIWYS approval daemon, hardware-backed signing, fail-closed MCP enforcement with hot-reload, revocation, and tamper-evident audit.

---

## 1. Install Binaries

Building from source works today on Linux and macOS (and inside Windows WSL2). Prerequisites: Rust 1.89+, `jq` and `python3` (Python 3.10+, standard library only — used for safe mandate string escaping and the Claude Code `PreToolUse` hook) on `PATH`, and `npx` for the live MCP server step in Section 5.

Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. [Back up the ledger first](../reference/cli.md#handfest-transition-ledger---ledger-path), and record revocations signed meanwhile before work resumes.

```bash
# Install all 5 binaries into ~/.cargo/bin (omit --features witness-ots if you do not need OpenTimestamps)
cargo install --path crates/handfest-cli --locked --features witness-ots
cargo install --path crates/handfest-approver --locked
cargo install --path crates/handfest-mcp --locked
cargo install --path crates/handfest-exec --locked
cargo install --path crates/handfest-http --locked
```

> [!NOTE]
> Build from source. The repository also holds definitions for release tarballs, Homebrew, APT, DNF, Nix, and AUR, but neither publication nor an installation from a published channel has been verified for any of them. See the [evidence needed for each channel](../../packaging/README.md#channel-status). [`scripts/bootstrap-bench.sh`](../../scripts/bootstrap-bench.sh) runs a disposable local setup from this checkout.

---

## 2. Choose a Trust Anchor & Run `handfest init`

`handfest init` bootstraps an outside-workspace `0700` directory (`~/.handfest` by default, or `$HANDFEST_HOME`), initializes `~/.handfest/state/handfest-ledger.sqlite` without resetting existing quotas, generates or reuses a `0600` agent key (`~/.handfest/agent.key.json`), and writes a **public-only** `0644` `~/.handfest/profile.json` (`schema: "handfest.profile/v1"`).

First derive your public `KeyId` with `handfest keyid` (optional sanity check — never reads private hardware material), then run `handfest init` using one of the 6 signer interfaces:

### Option A: Local Software Ed25519 Key (`ed25519:...`)
Guard `handfest keygen --out` so rerunning setup never overwrites an existing principal key (overwriting `human.key.json` would prevent revoking existing grants):
```bash
mkdir -p ~/.handfest
[[ -f ~/.handfest/human.key.json ]] || handfest keygen --out ~/.handfest/human.key.json
handfest keyid --key ~/.handfest/human.key.json
handfest init --principal-name "Valentin" --key ~/.handfest/human.key.json
```

### Option B: YubiKey OpenSSH FIDO2 (`ssh-sk-ed25519:...` or `ssh-sk-p256:...`)
Supports both `sk-ssh-ed25519@openssh.com` (`ssh-keygen -t ed25519-sk`) and `sk-ecdsa-sha2-nistp256@openssh.com` (`ssh-keygen -t ecdsa-sk`) handles/public keys. On **macOS**, Apple's stock `/usr/bin/ssh-keygen` lacks FIDO2 (`libfido2`) security-key support — install a FIDO2-capable OpenSSH (e.g. `brew install openssh`) and place it ahead of `/usr/bin` on `PATH` for both enrollment and runtime signing:
```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh

# Choose one OpenSSH FIDO2 key type (Ed25519 default, or uncomment P-256; if you choose
# P-256, add `export SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk"` to ~/.bashrc or ~/.zshrc so
# every fresh signer terminal carries the selected handle):
export SSH_SK_TYPE="ed25519-sk"
export SSH_SK_HANDLE="$HOME/.ssh/id_ed25519_sk"
# export SSH_SK_TYPE="ecdsa-sk"
# export SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk"

# Generate once if you don't already have this OpenSSH FIDO2 key handle
# (add -N "" for an unencrypted hardware-backed handle if running under systemd --user without ssh-agent):
[[ -f "${SSH_SK_HANDLE}" ]] || ssh-keygen -t "${SSH_SK_TYPE}" -f "${SSH_SK_HANDLE}"

handfest keyid --ssh-key "${SSH_SK_HANDLE}.pub"
handfest init --principal-name "Valentin" --ssh-key "${SSH_SK_HANDLE}.pub"
```

### Option C: YubiKey Direct FIDO2 / CTAP2 Ed25519 (`fido2-ed25519:...`)
Uses a JSON credential metadata file (`rp_id`, `credential_id_b64`, `key_id`) and `fido2-assert` (HID device auto-discovered via `fido2-token -L`, or pass `--fido2-device /dev/hidraw0` at sign/approver time):
```bash
handfest keyid --fido2-cred ~/.handfest/yk.fido2.json
handfest init --principal-name "Valentin" --fido2-cred ~/.handfest/yk.fido2.json
```

### Option D: YubiKey OpenPGP Smartcard Ed25519 (`openpgp-ed25519:...`)
Currently supports **Ed25519** OpenPGP keys only (RSA-4096 OpenPGP keys are not supported yet). Accepts a 16- or 40-hex fingerprint (with optional trailing `!`):
```bash
GPG_FPR="0123456789ABCDEF0123456789ABCDEF01234567" # replace with your 16- or 40-hex fingerprint
handfest keyid --gpg-key "$GPG_FPR"
handfest init --principal-name "Valentin" --gpg-key "$GPG_FPR"
```

### Option E: YubiKey PIV Slot 9c Ed25519 (`piv-ed25519:...`)
Uses an exported RFC 8410 Ed25519 SPKI PEM public key (`--piv-id` defaults to PKCS#11 ID `02` for slot `9c`, and `--piv-module` defaults to Debian/Ubuntu x86_64 `/usr/lib/x86_64-linux-gnu/libykcs11.so`). On other platforms (such as macOS `/opt/homebrew/lib/libykcs11.dylib` or `/usr/local/lib/libykcs11.dylib`, Linux ARM64 `/usr/lib/aarch64-linux-gnu/libykcs11.so`, or Fedora/RHEL `/usr/lib64/libykcs11.so`), pass `--piv-module <PATH>` to `handfest sign`, `handfest revoke`, and `handfest-approver`. By default `pkcs11-tool --login` prompts interactively for the PIV PIN; for unattended/daemon login, export non-empty UTF-8 `HANDFEST_PIV_PIN` (passed via `--pin env:HANDFEST_PIV_PIN`, never on argv) and configure slot `9c` with on-card touch policy `always`:
```bash
handfest keyid --piv-pubkey ~/.handfest/yk-9c.pem
handfest init --principal-name "Valentin" --piv-pubkey ~/.handfest/yk-9c.pem
```

### Option F: Biometric Platform Authenticator (`webauthn-p256:...`)
Touch ID / Secure Enclave on macOS, or Windows Hello on Windows and WSL2, through a WebAuthn P-256 credential. Handfest refuses any assertion that lacks user verification (`UV`): a touch without a biometric or PIN check never signs a mandate or a revocation.

> **Status — read before choosing this option.** Verification of `webauthn-p256` signatures is pure Rust and works on every platform. Signing needs a platform **helper program that Handfest does not ship**: you supply one that implements the [helper protocol](../reference/cli.md#biometric-platform-authenticators---webauthn-p256----biometric-key). The signer bridges are tested offline against a mocked helper only; **no live Touch ID, Face ID, Windows Hello, or YubiKey Bio run has been performed.**

Describe the enrolled credential in a public-only JSON file. `key_id` is the credential's uncompressed P-256 public key (`04 || X || Y`, 130 lowercase hex digits):

```bash
# macOS (Touch ID / Secure Enclave): runs `handfest-touchid-helper` from PATH,
# or the program named by an optional "helper" field.
cat > ~/.handfest/biometric.json <<'EOF'
{
  "bridge": "macos-secure-enclave",
  "rp_id": "handfest.local",
  "credential_id_b64": "<base64 credential ID or key reference from your helper>",
  "key_id": "webauthn-p256:04<128 more lowercase hex digits>"
}
EOF

# Windows or WSL2 (Windows Hello): runs
# `powershell.exe -NoProfile -NonInteractive -File <helper>`; "helper" is required
# and is the script path as powershell.exe sees it.
#   "bridge": "windows-hello",
#   "helper": "C:\\handfest\\webauthn-helper.ps1"

handfest keyid --webauthn-p256 ~/.handfest/biometric.json
handfest init --principal-name "Valentin" --webauthn-p256 ~/.handfest/biometric.json
```

`--biometric-key` is an alias for `--webauthn-p256`. `handfest keyid` and `handfest init` read only this file and work on any host; `handfest sign`, `handfest revoke`, and `handfest-approver` run the helper, and the `macos-secure-enclave` bridge fails closed on a non-macOS host. Face ID and other passkey assertions verify under the same scheme, but there is no signer bridge for iOS.

Inspect the public-only profile created by `handfest init`:

```bash
cat ~/.handfest/profile.json
```

---

## 3. Start `handfest-approver` (Manual or `systemd --user`)

`handfest-approver` keeps your signing key / hardware token strictly outside the agent harness behind a `0600` Unix domain socket.

### Prompt Modes (`--prompt`)
* **`auto` (default):** On Linux, checks `DISPLAY`/`WAYLAND_DISPLAY` per request (`zenity`), falling back to an attached `tmux` client (`tmux display-popup`) when headless (such as over SSH), and failing closed if neither is available. On **macOS**, `auto` always selects `desktop` (`osascript`) even over SSH (failing closed if no GUI session is reachable) — macOS SSH users must pass `--prompt tmux` or `--prompt tty` explicitly.
* **`desktop`:** Always uses the native desktop modal (`zenity` / `osascript`).
* **`tmux`:** Always uses `tmux display-popup` on the most recently active eligible attached `tmux` client (excluding read-only and control-mode clients; with multiple attached clients, this can differ from the requester's pane).
* **`tty`:** Prompts directly on `/dev/tty`.

> [!WARNING]
> The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`. The standalone terminal prompt (`--prompt tty`) has an open input-handling defect (HF-911); give exactly one answer to each request and do not paste or type ahead.

### Run in the Foreground

The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`.

`handfest init` sets `~/.handfest` to `0700`, but with a typical umask (`022`) creates `~/.handfest/state` as `0755`. Set `~/.handfest/state` to `0700` before starting `handfest-approver` (its default `--socket-mode 0600` refuses to bind inside a group/world-accessible directory), and match the signer flag (`--key`, `--ssh-key`, `--fido2-cred`, `--gpg-key`, `--piv-pubkey`, or `--webauthn-p256`) to your chosen anchor:

```bash
# Carry SSH_SK_HANDLE into each signer terminal (defaults from ~/.handfest/profile.json if unset):
if [ -z "${SSH_SK_HANDLE:-}" ]; then
  _hint="$(jq -r '.signer_hint // empty' ~/.handfest/profile.json 2>/dev/null || true)"
  _hint="${_hint%.pub}"
  if [ -n "${_hint}" ]; then
    SSH_SK_HANDLE="${_hint}"
  else
    case "$(jq -r .principal_key_id ~/.handfest/profile.json 2>/dev/null || true)" in
      ssh-sk-p256:*) SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk" ;;
      *)             SSH_SK_HANDLE="$HOME/.ssh/id_ed25519_sk" ;;
    esac
  fi
fi
chmod 700 ~/.handfest/state
handfest-approver \
  --socket ~/.handfest/state/approver.sock \
  --ssh-key "${SSH_SK_HANDLE}" \
  --prompt auto
```

### Run as a `systemd --user` Background Service (Linux)
A reference unit template ships in [`plugins/systemd/handfest-approver.service.example`](../../plugins/systemd/handfest-approver.service.example). First run `./plugins/install.sh` to render the localized template into `~/.handfest/templates/handfest-approver.service`, then copy and edit `ExecStart` to point at `%h/.cargo/bin/handfest-approver` (matching Section 1's `cargo install` path instead of the template's default `%h/.local/bin/handfest-approver`) and match your chosen signer flag (`--key`, `--ssh-key`, `--fido2-cred`, `--gpg-key`, `--piv-pubkey`, or `--webauthn-p256`):

```bash
chmod 700 ~/.handfest/state
./plugins/install.sh
mkdir -p ~/.config/systemd/user
cp ~/.handfest/templates/handfest-approver.service ~/.config/systemd/user/handfest-approver.service
# Edit ExecStart in ~/.config/systemd/user/handfest-approver.service:
#   - change %h/.local/bin/handfest-approver to %h/.cargo/bin/handfest-approver
#   - match the signer flag (--key / --ssh-key / --fido2-cred / --gpg-key / --piv-pubkey / --webauthn-p256) to Section 2
systemctl --user daemon-reload
# On a Linux desktop session, import display variables BEFORE starting the service
# so handfest-approver inherits DISPLAY / WAYLAND_DISPLAY (skip on headless SSH-only hosts
# that rely on an attached tmux session):
systemctl --user import-environment DISPLAY WAYLAND_DISPLAY
# If using a passphrase-encrypted SSH-SK key handle, unlock it in ssh-agent and import
# SSH_AUTH_SOCK (e.g. `ssh-add "${SSH_SK_HANDLE}" && systemctl --user import-environment SSH_AUTH_SOCK`),
# or share a fixed ssh-agent.service socket with both ssh-add and handfest-approver.service (see note below).
systemctl --user enable --now handfest-approver.service
systemctl --user status handfest-approver.service
```

> [!NOTE]
> * **Display environment:** If the service is already running when your desktop session starts (or after re-running `systemctl --user import-environment DISPLAY WAYLAND_DISPLAY`), run `systemctl --user restart handfest-approver.service` so the daemon picks up the updated environment. On a headless SSH host without `DISPLAY`/`WAYLAND_DISPLAY`, `--prompt auto` automatically uses an attached `tmux` client and fails closed if neither GUI nor `tmux` is available. The popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)).
> * **Unlocking SSH-SK handles under `systemd --user`:** A background `systemd --user` service has no interactive terminal to prompt for an SSH key passphrase. For a passphrase-encrypted SSH-SK handle, either: (1) unlock it in your session's `ssh-agent` (`ssh-add "${SSH_SK_HANDLE}"`), run `systemctl --user import-environment SSH_AUTH_SOCK`, and restart `handfest-approver.service`; or (2) run a dedicated user `ssh-agent.service` listening on a fixed socket (for example `ExecStart=/usr/bin/ssh-agent -D -a %t/ssh-agent.socket`), configure **`handfest-approver.service`** with `After=ssh-agent.service` and `Environment=SSH_AUTH_SOCK=%t/ssh-agent.socket` (setting `Environment=` in `ssh-agent.service` alone does not configure the approver), and unlock the handle against that same socket (`SSH_AUTH_SOCK="${XDG_RUNTIME_DIR}/ssh-agent.socket" ssh-add "${SSH_SK_HANDLE}"`). Alternatively, enroll an unencrypted hardware-backed FIDO2 key handle (`ssh-keygen -t ed25519-sk -N "" -f ~/.ssh/id_ed25519_sk`, or `-t ecdsa-sk -N "" -f ~/.ssh/id_ecdsa_sk`), where signing security rests on physical YubiKey touch (and optional FIDO2 user-verification PIN) rather than a key-file passphrase.

---

## 4. Request, Verify, Enforce, Revoke, and Audit

### 4.1 Draft & Canonicalize (`handfest fmt`)
This section walks through signing, checking, and revoking a deterministic practice mandate (`demo-root.signed.json`) on a fixed timestamp; Section 5 mints a separate, fresh live mandate with current UTC windows for live harness calls.

Generate `draft.handfest` directly from your `~/.handfest/profile.json` so it carries the complete `principal_key_id` (matching whichever anchor Option A–E you chose in Section 2) and complete `agent_key_id`:

```bash
# Escape principal_name and agent_name with json.dumps(..., ensure_ascii=False) so quotes,
# backslashes, and UTF-8 characters emit valid grammar.ebnf double-quoted literals
PRINCIPAL_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["principal_name"], ensure_ascii=False))')"
AGENT_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["agent_name"], ensure_ascii=False))')"

cat > draft.handfest <<EOF
HANDFEST v1
FROM human ${PRINCIPAL_Q} (key: $(jq -r .principal_key_id ~/.handfest/profile.json))
TO agent ${AGENT_Q} (key: $(jq -r .agent_key_id ~/.handfest/profile.json))
DELEGATION max 0 hops
ALLOW git.pr.merge
ON repo "feedback-loop-ai/*"
WHERE context.time >= 2026-11-28T08:00:00Z
  AND context.time < 2026-11-28T16:00:00Z
  AND resource.environment == "staging"
LIMIT 5 calls
EOF

# Verify canonical formatting
handfest fmt draft.handfest
```

### 4.2 Request Out-of-Band Approval (`handfest request`) or Sign Directly (`handfest sign`)
Request signing through the running `handfest-approver` daemon (your desktop dialog or `tmux` popup displays the canonical text, `MandateId`, and validity window for confirmation; the client independently re-verifies the returned signature). The daemon must be started with the signer flag matching your profile's `principal_key_id`. The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)):

```bash
handfest request \
  --socket ~/.handfest/state/approver.sock \
  --mandate draft.handfest \
  --valid-from 2026-11-28T08:00:00Z \
  --valid-until 2026-11-28T16:00:00Z \
  --out ~/.handfest/mandates/demo-root.signed.json
```

Or sign directly in your own out-of-band terminal with `handfest sign` (substitute `--key ~/.handfest/human.key.json`, `--fido2-cred`, `--gpg-key "$GPG_FPR"`, `--piv-pubkey`, or `--webauthn-p256` if you selected another anchor in Section 2):

```bash
case "$(jq -r .principal_key_id ~/.handfest/profile.json 2>/dev/null || true)" in
  ssh-sk-p256:*) SSH_SK_HANDLE="${SSH_SK_HANDLE:-$HOME/.ssh/id_ecdsa_sk}" ;;
  *)             SSH_SK_HANDLE="${SSH_SK_HANDLE:-$HOME/.ssh/id_ed25519_sk}" ;;
esac
handfest sign \
  --mandate draft.handfest \
  --ssh-key "${SSH_SK_HANDLE}" \
  --valid-from 2026-11-28T08:00:00Z \
  --valid-until 2026-11-28T16:00:00Z \
  --out ~/.handfest/mandates/demo-root.signed.json
```

### 4.3 Verify & Run a Deterministic Gate Check
`handfest check` needs a trust choice. The practice mandate here uses `--unpinned`, which establishes no owner binding and no evidence requirement: a chain signed by any key is accepted. [Section 5](#write-a-trust-policy) writes a [trust policy](../reference/trust-policy.md) for live use.

```bash
# Verify signatures, canonical bijection, lattice narrowing, and revocations
handfest verify ~/.handfest/mandates/demo-root.signed.json \
  --ledger ~/.handfest/state/handfest-ledger.sqlite

# Evaluate a single action against the chain and record a hash-chained receipt
handfest check \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --chain ~/.handfest/mandates/demo-root.signed.json \
  --actor-key "$(jq -r .agent_key_id ~/.handfest/profile.json)" \
  --action git.pr.merge \
  --resource-kind repo \
  --resource-id feedback-loop-ai/handfest \
  --facts '{"resource.environment":"staging"}' \
  --now 2026-11-28T09:00:00Z \
  --unpinned
```

### 4.4 Revoke Immediately (`handfest revoke`)
Sign a canonical `HANDFEST REVOKE v1` kill switch using the same principal signer from Section 2 (replace `--ssh-key "${SSH_SK_HANDLE}"` with your chosen signer flag if different) and persist it directly into the SQLite ledger so every PEP refuses subsequent calls immediately:

```bash
case "$(jq -r .principal_key_id ~/.handfest/profile.json 2>/dev/null || true)" in
  ssh-sk-p256:*) SSH_SK_HANDLE="${SSH_SK_HANDLE:-$HOME/.ssh/id_ecdsa_sk}" ;;
  *)             SSH_SK_HANDLE="${SSH_SK_HANDLE:-$HOME/.ssh/id_ed25519_sk}" ;;
esac
handfest revoke \
  --mandate ~/.handfest/mandates/demo-root.signed.json \
  --effective now \
  --reason "Session completed" \
  --ssh-key "${SSH_SK_HANDLE}" \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --out ~/.handfest/mandates/demo-root.revoked.json
```

You can also target a specific digest with `--target-mandate "sha256:<64-hex>"` or an actor key with `--target-key "<scheme>:<hex>"`. A key revocation applies to any chain containing that key where the revoking signer is either that key itself (self-revocation) or an upstream principal (`FROM`) at or above the affected hop; unauthorized third-party revocations are ignored.

### 4.5 Audit and Optional External Witnessing
Run a read-only full integrity audit (schema DDL check, `PRAGMA integrity_check`, `sqlite_sequence` truncation guard, hash-chain replay, revocation signature verification, and `quota_calls` reconciliation):

```bash
handfest audit \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --actor-key "$(jq -r .agent_key_id ~/.handfest/profile.json)"
```

To anchor ledger tips externally against rollback or whole-file replacement using OpenTimestamps (requires `handfest` built with `--features witness-ots` and `ots` on `PATH`):

> [!IMPORTANT]
> **Strict witnessing prerequisite & Bitcoin confirmation timing:**
> 1. Strict witnessing (`--witness ots`) requires witnessing from a ledger's **first** `Permit` or revocation onward. Because `~/.handfest/state/handfest-ledger.sqlite` already recorded an unwitnessed `Permit` in §4.3 (and an unwitnessed revocation in §4.4), passing `--witness ots` against it refuses the missing checkpoint sidecar. Start a fresh witnessed ledger (below), or pass `--witness ots` from the very first `Permit`/revocation on a new ledger.
> 2. `ots stamp` initially returns a **pending** calendar attestation. `handfest audit --verify-witness` invokes `ots verify -f <digest> <ots_file>`, which requires both a **confirmed Bitcoin block attestation** (typically 1–2 hours after stamping, once the commitment is mined and upgraded) and a **configured Bitcoin verification backend** for `ots` (e.g., local Bitcoin Core RPC or a configured block-header/Electrum verifier). Running `--verify-witness` immediately on a pending proof fails closed until confirmation completes.

```bash
# 1. Start a fresh witnessed ledger and witness its very first Permit (or revocation)
#    to create ~/.handfest/state/witnessed-ledger.sqlite.checkpoints.jsonl
WITNESSED_LEDGER=~/.handfest/state/witnessed-ledger.sqlite

handfest check \
  --ledger "${WITNESSED_LEDGER}" \
  --chain ~/.handfest/mandates/demo-root.signed.json \
  --actor-key "$(jq -r .agent_key_id ~/.handfest/profile.json)" \
  --action git.pr.merge \
  --resource-kind repo \
  --resource-id feedback-loop-ai/handfest \
  --facts '{"resource.environment":"staging"}' \
  --now 2026-11-28T09:05:00Z \
  --unpinned \
  --witness ots

# 2. Extract the latest checkpoint head digest and retain PINNED_HEAD independently
#    (e.g., off-host, in a password manager, or in an external immutable log)
PINNED_HEAD="$(tail -n 1 "${WITNESSED_LEDGER}.checkpoints.jsonl" | jq -r .record_hash)"
printf 'Retain off-host: %s\n' "$PINNED_HEAD"

# 3. Once the OpenTimestamps attestation is confirmed on Bitcoin and ots has a
#    working Bitcoin verification backend, verify all persisted witness checkpoints
#    against one atomic ledger snapshot and assert the pinned head matches:
handfest audit \
  --ledger "${WITNESSED_LEDGER}" \
  --verify-witness \
  --expected-checkpoint "$PINNED_HEAD"
```

---

## 5. Wire `handfest-mcp` Across AI Harnesses

Because `demo-root.signed.json` from §4 used a fixed date and was revoked in §4.4, first mint a **fresh, distinct live mandate** (`live-fs.signed.json`) with current UTC policy and proof windows paired with a demonstrably staging-only upstream (`@modelcontextprotocol/server-filesystem` confined to `STAGING_DIR`):

```bash
STAGING_DIR="$HOME/handfest-staging"
mkdir -p "${STAGING_DIR}" && chmod 700 "${STAGING_DIR}"
# Preserve existing fixture contents on reruns
[[ -f "${STAGING_DIR}/notes.txt" ]] || printf 'handfest staging smoke fixture\n' > "${STAGING_DIR}/notes.txt"

# Write a dedicated staging policy map instead of overwriting ~/.handfest/policy-map.json
# (which preserves any existing GitHub merge_pull_request mapping).
# static_facts labels targets "staging" ONLY because the upstream server below can access
# STAGING_DIR alone.
cat > ~/.handfest/staging-fs-policy-map.json <<'JSON'
{
  "tools": {
    "read_file": {
      "action": "fs.file.read",
      "resource_kind": "path",
      "resource_id_arg": "path",
      "static_facts": {
        "resource.environment": { "str": "staging" }
      }
    }
  }
}
JSON

# Portable live 8-hour UTC window (GNU date on Linux, BSD date on macOS)
VALID_FROM="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VALID_UNTIL="$(date -u -d '+8 hours' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+8H +%Y-%m-%dT%H:%M:%SZ)"

PRINCIPAL_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["principal_name"], ensure_ascii=False))')"
AGENT_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["agent_name"], ensure_ascii=False))')"

cat > live-fs.handfest <<EOF
HANDFEST v1
FROM human ${PRINCIPAL_Q} (key: $(jq -r .principal_key_id ~/.handfest/profile.json))
TO agent ${AGENT_Q} (key: $(jq -r .agent_key_id ~/.handfest/profile.json))
DELEGATION max 0 hops
ALLOW fs.file.read
ON path "${STAGING_DIR}/*"
WHERE context.time >= ${VALID_FROM}
  AND context.time < ${VALID_UNTIL}
  AND resource.environment == "staging"
LIMIT 5 calls
EOF

handfest request \
  --socket ~/.handfest/state/approver.sock \
  --mandate live-fs.handfest \
  --valid-from "${VALID_FROM}" \
  --valid-until "${VALID_UNTIL}" \
  --out ~/.handfest/mandates/live-fs.signed.json
```

### Write a Trust Policy

A signed grant shows who signed it, not who owns the resource. The [trust policy](../reference/trust-policy.md) says whose signature counts for each resource. The installed MCP templates name `~/.handfest/trust-policy.json` and refuse to start until you create it. This one names your principal key for the staging folder and, if you use the GitHub mandate below, for that repository:

```bash
[[ -f ~/.handfest/trust-policy.json ]] || jq -n \
  --arg owner "$(jq -r .principal_key_id ~/.handfest/profile.json)" \
  --arg folder "${STAGING_DIR}/*" \
  '{
    schema: "handfest.trust-policy/v1",
    tenancy: "single",
    rules: [
      {
        resource_kind: "path",
        resource_pattern: $folder,
        actions: ["fs.file.read", "fs.file.write"],
        owners: [$owner],
        require: []
      },
      {
        resource_kind: "repo",
        resource_pattern: "handfest-staging",
        actions: ["git.pr.merge"],
        owners: [$owner],
        require: []
      }
    ]
  }' > ~/.handfest/trust-policy.json
```

An action or resource that no rule covers is denied. If your key is a security key, you can also require `{ "evidence": "user_presence", "hop": "root" }`. Restart a running `handfest-mcp` after you edit the file.

Then run the zero-dependency declarative plugin installer:

```bash
./plugins/install.sh
```

This installs `/handfest` `SKILL.md` for `agy`, Claude Code, and Codex, installs `~/.handfest/hooks/pre-tool-use.sh` (`0755`), seeds `~/.handfest/policy-map.json` if absent, and renders localized templates and an example trust policy into `~/.handfest/templates/`. It never writes `~/.handfest/trust-policy.json`.

> [!NOTE]
> **Adapting the bundled `plugins/` templates for live calls:** The templates rendered by `./plugins/install.sh` default to `--chain .../root.signed.json`, `--policy-map .../policy-map.json`, and `npx -y @modelcontextprotocol/server-github`. Before launching a live harness session:
> 1. **Staging filesystem path (recommended for initial smoke tests):** Point `--chain` at `~/.handfest/mandates/live-fs.signed.json`, `--policy-map` at `~/.handfest/staging-fs-policy-map.json`, and the upstream command at `npx -y @modelcontextprotocol/server-filesystem /home/you/handfest-staging` (as shown in the Qoder example below).
> 2. **GitHub `merge_pull_request` alternative:** Do **not** reuse the `fs.file.read` grant (`live-fs.signed.json`). Instead, sign the dedicated `git.pr.merge` mandate below matching stock `~/.handfest/policy-map.json` (`owner`, bare `repo`, `pullNumber`, and `static_facts` `resource.environment: "staging"`) to `~/.handfest/mandates/github-merge.signed.json`, point `--chain` at `~/.handfest/mandates/github-merge.signed.json` alongside `--policy-map ~/.handfest/policy-map.json`, and supply the staging PAT as `GITHUB_PERSONAL_ACCESS_TOKEN` in the GitHub upstream's launch environment (see below).
>    * **How stock `handfest-mcp` supplies `resource.environment`:** Stock `handfest-mcp` does **not** query an external broker — it supplies facts solely from `static_facts` and `arg_facts` in `policy-map.json` (plus host `context.time`). Keep `"resource.environment": {"str": "staging"}` in `~/.handfest/policy-map.json` **only** when `@modelcontextprotocol/server-github` uses a fine-grained GitHub PAT strictly confined to staging repositories such as `${GH_ORG}/${GH_STAGING_REPO}`.
>    * **Non-staging tokens or dynamic checks:** If your upstream GitHub token can reach non-staging repositories, remove `"resource.environment"` from `static_facts` in `~/.handfest/policy-map.json` **and** remove `AND resource.environment == "staging"` from `github-merge.handfest`, relying on exact `ON repo` + `resource.owner` allowlisting while tightening the PAT (removing `static_facts` alone without editing the mandate fails closed because stock `handfest-mcp` has no other source for `resource.environment`). Dynamic per-repository environment labels or live CI checks (e.g., `resource.ci_status == "passing"`) require a custom broker or wrapper outside the model.

#### Optional: Dedicated Live GitHub `merge_pull_request` Mandate

When wrapping a staging-confined `@modelcontextprotocol/server-github` (using a fine-grained PAT restricted solely to `${GH_ORG}/${GH_STAGING_REPO}`) with stock `~/.handfest/policy-map.json` (which maps `resource_id_arg: "repo"`, `arg_facts` `owner -> resource.owner` and `pullNumber -> resource.pr`, and `static_facts` `resource.environment: "staging"`), mint and sign a dedicated `git.pr.merge` grant to its own file and configure your harness template with `--chain ~/.handfest/mandates/github-merge.signed.json`, `--policy-map ~/.handfest/policy-map.json`, and `GITHUB_PERSONAL_ACCESS_TOKEN` in the upstream's launch environment:

```bash
GH_ORG="feedback-loop-ai"
GH_STAGING_REPO="handfest-staging"
VALID_FROM="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VALID_UNTIL="$(date -u -d '+8 hours' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+8H +%Y-%m-%dT%H:%M:%SZ)"
PRINCIPAL_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["principal_name"], ensure_ascii=False))')"
AGENT_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["agent_name"], ensure_ascii=False))')"
GH_ORG_Q="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1], ensure_ascii=False))' "$GH_ORG")"
GH_REPO_Q="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1], ensure_ascii=False))' "$GH_STAGING_REPO")"

cat > github-merge.handfest <<EOF
HANDFEST v1
FROM human ${PRINCIPAL_Q} (key: $(jq -r .principal_key_id ~/.handfest/profile.json))
TO agent ${AGENT_Q} (key: $(jq -r .agent_key_id ~/.handfest/profile.json))
DELEGATION max 0 hops
ALLOW git.pr.merge
ON repo ${GH_REPO_Q}
WHERE context.time >= ${VALID_FROM}
  AND context.time < ${VALID_UNTIL}
  AND resource.environment == "staging"
  AND resource.owner == ${GH_ORG_Q}
  AND resource.pr >= 1
LIMIT 5 calls
EOF

handfest request \
  --socket ~/.handfest/state/approver.sock \
  --mandate github-merge.handfest \
  --valid-from "${VALID_FROM}" \
  --valid-until "${VALID_UNTIL}" \
  --out ~/.handfest/mandates/github-merge.signed.json
```

`handfest-mcp` inherits its process environment into the spawned `@modelcontextprotocol/server-github` child, so supply your staging-only fine-grained PAT as `GITHUB_PERSONAL_ACCESS_TOKEN` when launching the MCP server:

* **Standard `mcpServers` JSON** (Antigravity `agy`, Claude Code, `dsh`, Qoder) — replace `/home/you` and `"ed25519:<agent-public-key-hex>"` as above and set `"env"` on the `github-handfest` server entry (keep any file holding a PAT `chmod 600`, uncommitted, and outside any directory readable by the agent — e.g. in your user-level MCP config, or inherit `GITHUB_PERSONAL_ACCESS_TOKEN` from your launching shell / secret manager):

```json
{
  "mcpServers": {
    "github-handfest": {
      "command": "handfest-mcp",
      "args": [
        "--chain", "/home/you/.handfest/mandates/github-merge.signed.json",
        "--ledger", "/home/you/.handfest/state/handfest-ledger.sqlite",
        "--actor-key", "ed25519:<agent-public-key-hex>",
        "--policy-map", "/home/you/.handfest/policy-map.json",
        "--trust-policy", "/home/you/.handfest/trust-policy.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-github"
      ],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "<staging-fine-grained-pat>"
      }
    }
  }
}
```

* **Codex (`~/.codex/config.toml`) or direct CLI launch** — export `GITHUB_PERSONAL_ACCESS_TOKEN` in your launching shell so no plaintext PAT is stored in `config.toml`, and forward it to the MCP server with `env_vars`:

```toml
[mcp_servers.github_handfest]
command = "handfest-mcp"
args = [
  "--chain", "/home/you/.handfest/mandates/github-merge.signed.json",
  "--ledger", "/home/you/.handfest/state/handfest-ledger.sqlite",
  "--actor-key", "ed25519:<agent-public-key-hex>",
  "--policy-map", "/home/you/.handfest/policy-map.json",
  "--trust-policy", "/home/you/.handfest/trust-policy.json",
  "--",
  "npx", "-y", "@modelcontextprotocol/server-github"
]
env_vars = ["GITHUB_PERSONAL_ACCESS_TOKEN"]
```

```bash
export GITHUB_PERSONAL_ACCESS_TOKEN="<staging-fine-grained-pat>"
```

> [!IMPORTANT]
> **Upstream credential isolation:** An unsandboxed agent shell running under the **same OS UID** that inherits `GITHUB_PERSONAL_ACCESS_TOKEN` or can read a `0600` user config file can call GitHub directly and bypass `handfest-mcp` (and its merge quota). For a hard boundary, keep the PAT outside the agent's UID — e.g. run `handfest-mcp` and the upstream server under a dedicated service user/container or load the PAT via a root/service-owned secret file or credential helper that the agent process cannot read.

> [!TIP]
> **Fail-closed automatic chain hot-reload:** Long-lived `handfest-mcp` sessions watch their `--chain` files on disk via fd-bound metadata fingerprints (`ChainReloader`). Because `handfest request --out` writes directly to its destination path, publish updates to a live proxy by writing to a same-directory temporary file and renaming it into place (e.g., `handfest request ... --out ~/.handfest/mandates/.live-fs.signed.json.tmp && mv ~/.handfest/mandates/.live-fs.signed.json.tmp ~/.handfest/mandates/live-fs.signed.json`) so the proxy never observes partial JSON during reload. On the very next `tools/list` or `tools/call`, the running MCP proxy picks up the new chain — **no harness restart required**. If a chain file is deleted, corrupted, swapped to a non-regular file, or mismatched to `--actor-key`, the proxy fails closed instead of falling back to a stale mandate.

### Antigravity (`agy`)
Copy `~/.handfest/templates/agy-mcp.json` (from [`plugins/agy/mcp.example.json`](../../plugins/agy/mcp.example.json)) into your Antigravity MCP server config, replace the entire `"ed25519:<agent-public-key-hex>"` placeholder value with `agent_key_id` from `~/.handfest/profile.json` (`agent_key_id` already includes the `ed25519:` prefix), and apply the live `--chain` / `--policy-map` / upstream updates noted above.

### Claude Code
* **MCP tools:** Copy `~/.handfest/templates/claude-mcp.json` (from [`plugins/claude-code/mcp.example.json`](../../plugins/claude-code/mcp.example.json)) into `.mcp.json`, replace `"ed25519:<agent-public-key-hex>"` with `agent_key_id` from `~/.handfest/profile.json`, and apply the live `--chain` / `--policy-map` / upstream updates noted above.
* **Non-MCP tools (`PreToolUse` hook):**
  * **Prerequisite:** `python3` (**Python 3.10+**, standard library only) must be on `PATH` (invoked by `~/.handfest/hooks/pre-tool-use.sh` in isolated mode `python3 -I`).
  * Create a narrow policy map matching the real Claude Code tool you want to gate (e.g. `Write`, whose tool input carries `file_path` — avoiding blanket `static_facts` so paths outside `STAGING_DIR` are never mislabeled), sign a matching `fs.file.write` mandate, export the hook env vars, and merge `~/.handfest/templates/claude-settings.json` into `.claude/settings.json`. **Update `"matcher"` in `.claude/settings.json` from the template's `"Bash|Write|Edit"` to `"Write"`** for this map — otherwise `Bash` and `Edit` calls reach `pre-tool-use.sh` and fail closed as unmapped until you add matching entries for them to both the policy map and the signed mandate (and keep `matcher` scoped to non-MCP tools so MCP tools already gated by `handfest-mcp` are not double-charged).
  * **Important path-confinement & trusted-filesystem note:** `handfest-core` evaluates `ON` globs purely lexically without `..` normalization or symlink `realpath` / `O_NOFOLLOW` confinement (see [`docs/security-model.md`](../security-model.md#4-explicit-non-goals--remaining-assumptions)). Because Claude Code's built-in `Write` tool writes directly to the host filesystem, the example below resolves `STAGING_DIR` via `os.path.realpath` and rejects relative paths, root aliases (such as `/./`, `/tmp/..`, or symlinks to `/`), `*`, and control characters **before** `mkdir`/`chmod`, CNL-escapes the full target path literal, and scopes `ON path` to an **exact literal file path without `*`** (`notes.txt` inside the resolved `STAGING_DIR`). **Trusted-filesystem assumption:** even for this exact literal grant, a symlink at `notes.txt` or in any of its parent directories can still redirect the permitted write outside `STAGING_DIR` — this hook assumes neither the agent (e.g. via an unsandboxed `Bash` tool) nor an untrusted same-UID process can plant or swap symlinks along that path. For untrusted filesystems or directory-wide write grants, enforce the boundary below Handfest with `@modelcontextprotocol/server-filesystem` confined to `STAGING_DIR` or an OS sandbox/container:

```bash
# Resolve STAGING_DIR and reject relative paths, root aliases (/./, /tmp/.., symlinks to /),
# '*', and Unicode control characters BEFORE running mkdir or chmod 700:
STAGING_DIR="$(python3 - "${STAGING_DIR:-$HOME/handfest-staging}" <<'PY'
import os, sys, unicodedata
raw = sys.argv[1]
if not os.path.isabs(raw):
    sys.exit("STAGING_DIR must be an absolute path")
resolved = os.path.realpath(raw)
if not resolved.rstrip("/"):
    sys.exit("STAGING_DIR must not resolve to /")
if "*" in resolved or any(unicodedata.category(ch) == "Cc" for ch in resolved):
    sys.exit("STAGING_DIR must not contain '*' or control characters")
print(resolved)
PY
)" || exit 1
mkdir -p "${STAGING_DIR}" && chmod 700 "${STAGING_DIR}" || exit 1

# Encode the full target path as a HANDFEST v1 CNL double-quoted literal (escaping \ and ")
# so paths containing quotes or backslashes cannot alter the parsed path or invalidate the mandate:
TARGET_PATH_Q="$(python3 -c 'import os, sys; p = os.path.join(sys.argv[1], "notes.txt"); print("\"" + p.replace("\\", "\\\\").replace("\"", "\\\"") + "\"")' "${STAGING_DIR}")"

cat > ~/.handfest/claude-write-policy-map.json <<'JSON'
{
  "tools": {
    "Write": {
      "action": "fs.file.write",
      "resource_kind": "path",
      "resource_id_arg": "file_path"
    }
  }
}
JSON

VALID_FROM="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VALID_UNTIL="$(date -u -d '+8 hours' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+8H +%Y-%m-%dT%H:%M:%SZ)"
PRINCIPAL_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["principal_name"], ensure_ascii=False))')"
AGENT_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["agent_name"], ensure_ascii=False))')"

cat > claude-write.handfest <<EOF
HANDFEST v1
FROM human ${PRINCIPAL_Q} (key: $(jq -r .principal_key_id ~/.handfest/profile.json))
TO agent ${AGENT_Q} (key: $(jq -r .agent_key_id ~/.handfest/profile.json))
DELEGATION max 0 hops
ALLOW fs.file.write
ON path ${TARGET_PATH_Q}
WHERE context.time >= ${VALID_FROM}
  AND context.time < ${VALID_UNTIL}
LIMIT 5 calls
EOF

handfest request \
  --socket ~/.handfest/state/approver.sock \
  --mandate claude-write.handfest \
  --valid-from "${VALID_FROM}" \
  --valid-until "${VALID_UNTIL}" \
  --out ~/.handfest/mandates/claude-write.signed.json || exit 1

export HANDFEST_POLICY_MAP="$HOME/.handfest/claude-write-policy-map.json"
export HANDFEST_LEDGER="$HOME/.handfest/state/handfest-ledger.sqlite"
export HANDFEST_CHAIN="$HOME/.handfest/mandates/claude-write.signed.json"
export HANDFEST_ACTOR_KEY="$(jq -r .agent_key_id ~/.handfest/profile.json)"
export HANDFEST_TRUST_POLICY="$HOME/.handfest/trust-policy.json"
```

Without `HANDFEST_TRUST_POLICY`, or the explicit choice `HANDFEST_UNPINNED=1`, the hook blocks every call. The policy's folder rule must cover the resolved path that Claude Code writes to. If `STAGING_DIR` resolved to a different path than the one in your policy, edit that rule.

### Codex
Merge `~/.handfest/templates/codex-config.toml` (from [`plugins/codex/config.example.toml`](../../plugins/codex/config.example.toml)) into `~/.codex/config.toml` or `.codex/config.toml`, replace `"ed25519:<agent-public-key-hex>"` with `agent_key_id`, and apply the live `--chain` / `--policy-map` / upstream updates noted above. See [`plugins/codex/README.md`](../../plugins/codex/README.md).

### `dsh`
Copy `~/.handfest/templates/dsh-mcp.json` (from [`plugins/dsh/mcp.example.json`](../../plugins/dsh/mcp.example.json)) into your `dsh` MCP configuration, replace `"ed25519:<agent-public-key-hex>"` with `agent_key_id`, and apply the live `--chain` / `--policy-map` / upstream updates noted above. See [`plugins/dsh/README.md`](../../plugins/dsh/README.md).

### Qoder & Other Standard Stdio MCP Clients
`handfest-mcp` speaks standard MCP stdio JSON-RPC 2.0 and needs zero harness-specific Rust code. For Qoder (or any other MCP client supporting standard `mcpServers` JSON), point an MCP server entry at `handfest-mcp` using your fresh live mandate, staging-only policy map, and matching staging-only upstream (replacing `/home/you` with your `$HOME` and `"ed25519:<agent-public-key-hex>"` with `agent_key_id` from `~/.handfest/profile.json`):

```json
{
  "mcpServers": {
    "staging-fs-handfest": {
      "command": "handfest-mcp",
      "args": [
        "--chain", "/home/you/.handfest/mandates/live-fs.signed.json",
        "--ledger", "/home/you/.handfest/state/handfest-ledger.sqlite",
        "--actor-key", "ed25519:<agent-public-key-hex>",
        "--policy-map", "/home/you/.handfest/staging-fs-policy-map.json",
        "--trust-policy", "/home/you/.handfest/trust-policy.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/you/handfest-staging"
      ]
    }
  }
}
```

---

## 6. YubiKey & Deployment Topologies

Choose the deployment topology that matches where your AI agent runs and where your physical YubiKey and display live. For the security trust-boundary comparison between same-UID `tmux`, physical YubiKey touch, SSH `RemoteForward`, and container/UID isolation, see [`docs/security-model.md`](../security-model.md#deployment-topology-trust-boundaries).

### 6.1 Physical YubiKey on macOS

Supported hardware anchors on macOS:
* `ssh-sk-ed25519` (`ssh-keygen -t ed25519-sk -f ~/.ssh/id_ed25519_sk`) and `ssh-sk-p256` (`ssh-keygen -t ecdsa-sk -f ~/.ssh/id_ecdsa_sk`) — requires a **FIDO2-capable OpenSSH** on macOS (e.g. `brew install openssh` placed ahead of `/usr/bin` on `PATH`, since Apple's stock `/usr/bin/ssh-keygen` lacks FIDO2 security-key support)
* `fido2-ed25519` (via `libfido2` `fido2-assert` / `fido2-token`)
* `openpgp-ed25519` (`gpg` smartcard — **Ed25519 keys only**; RSA-4096 OpenPGP keys are not supported yet; configure on-card OpenPGP `sig` touch policy `on`/`fixed` — see [`docs/security-model.md`](../security-model.md#deployment-topology-trust-boundaries))
* `piv-ed25519` (PKCS#11 PIV slot, default `--piv-id 02` for slot `9c`, and default `--piv-module /usr/lib/x86_64-linux-gnu/libykcs11.so` for Debian/Ubuntu x86_64 — on macOS, pass `--piv-module /opt/homebrew/lib/libykcs11.dylib` on Apple Silicon or `/usr/local/lib/libykcs11.dylib` on Intel; on other Linux distros/arches, pass e.g. `/usr/lib/aarch64-linux-gnu/libykcs11.so` or `/usr/lib64/libykcs11.so`. By default `pkcs11-tool --login` prompts interactively for the PIV PIN; for unattended/daemon login, export non-empty UTF-8 `HANDFEST_PIV_PIN` — passed via `--pin env:HANDFEST_PIV_PIN`, never on argv — and require on-card `--touch-policy always` on slot `9c`)

Run `handfest-approver` locally with `--prompt auto` (or `--prompt desktop`) for a native macOS `osascript` confirmation modal followed by physical YubiKey touch:

```bash
# Carry SSH_SK_HANDLE into each signer terminal (defaults from ~/.handfest/profile.json if unset):
if [ -z "${SSH_SK_HANDLE:-}" ]; then
  _hint="$(jq -r '.signer_hint // empty' ~/.handfest/profile.json 2>/dev/null || true)"
  _hint="${_hint%.pub}"
  if [ -n "${_hint}" ]; then
    SSH_SK_HANDLE="${_hint}"
  else
    case "$(jq -r .principal_key_id ~/.handfest/profile.json 2>/dev/null || true)" in
      ssh-sk-p256:*) SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk" ;;
      *)             SSH_SK_HANDLE="$HOME/.ssh/id_ed25519_sk" ;;
    esac
  fi
fi
chmod 700 ~/.handfest/state
handfest-approver \
  --socket ~/.handfest/state/approver.sock \
  --ssh-key "${SSH_SK_HANDLE}" \
  --prompt auto
```

> [!NOTE]
> On macOS, `--prompt auto` always selects `desktop` (`osascript`) even over SSH and fails closed if no GUI session is reachable. If you SSH *into* a macOS machine, pass `--prompt tmux` or `--prompt tty` explicitly. The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). The standalone terminal prompt (`--prompt tty`) has an open input-handling defect (HF-911); give exactly one answer to each request and do not paste or type ahead.

### 6.2 Physical YubiKey on Linux Desktop

The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`.

Use `systemd --user` with `--prompt auto` and import `DISPLAY`/`WAYLAND_DISPLAY` **before** enabling and starting the service so `handfest-approver` displays native `zenity` modals followed by physical YubiKey touch:

```bash
chmod 700 ~/.handfest/state
./plugins/install.sh
mkdir -p ~/.config/systemd/user
cp ~/.handfest/templates/handfest-approver.service ~/.config/systemd/user/handfest-approver.service
# In ~/.config/systemd/user/handfest-approver.service, set ExecStart to your installed
# handfest-approver path and YubiKey flag (e.g. --ssh-key %h/.ssh/id_ed25519_sk or
# %h/.ssh/id_ecdsa_sk with --prompt auto; for piv-ed25519 on non-Debian-x86_64 add
# --piv-module <PATH>, and set HANDFEST_PIV_PIN via a 0600 systemd EnvironmentFile
# for unattended PIN login alongside --touch-policy always).
# For a passphrase-encrypted SSH-SK handle, also unlock it with ssh-add and import
# SSH_AUTH_SOCK (or use an unencrypted -N "" hardware-backed handle; see Section 3).
systemctl --user daemon-reload
systemctl --user import-environment DISPLAY WAYLAND_DISPLAY
# systemctl --user import-environment SSH_AUTH_SOCK  # uncomment if SSH-SK handle is passphrase-encrypted
systemctl --user enable --now handfest-approver.service
```

### 6.3 Remote Linux Dev Box over SSH

#### Mode 3a — SSH + `tmux` Popup (Approver on Remote Host)

> [!WARNING]
> This mode confirms in a `tmux` popup, and that confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)).

When running harnesses (`agy`, Claude Code, Codex, Qoder, `dsh`) inside a `tmux` session on a remote Linux dev box, run `handfest-approver --prompt auto` under `systemd --user` on the remote host (without `DISPLAY`/`WAYLAND_DISPLAY`). First complete the remote prerequisites — install the Handfest binaries (Section 1), initialize `~/.handfest` with your remote principal signer (`handfest init`, Section 2), run `./plugins/install.sh` to render `~/.handfest/templates/handfest-approver.service`, copy that unit into `~/.config/systemd/user/handfest-approver.service`, and edit its `ExecStart` binary path and signer flag to match your remote `handfest init` signer (importing `SSH_AUTH_SOCK` if using a passphrase-encrypted SSH-SK handle, as noted in Section 3). On each `handfest request`, the daemon queries `tmux list-clients` (ignoring read-only and control-mode clients) and floats a `tmux display-popup` confirmation dialog on the **most recently active eligible attached `tmux` client** — note that when multiple `tmux` clients are attached simultaneously, that client can differ from the pane that invoked `handfest request`:

```bash
# 1. On the remote Linux host (after installing binaries from Section 1 and running
#    `handfest init` from Section 2), render and install the systemd --user unit:
./plugins/install.sh
chmod 700 ~/.handfest/state
mkdir -p ~/.config/systemd/user
cp ~/.handfest/templates/handfest-approver.service ~/.config/systemd/user/handfest-approver.service
# Edit ExecStart in ~/.config/systemd/user/handfest-approver.service:
#   - point to your installed handfest-approver binary (e.g. %h/.cargo/bin/handfest-approver)
#   - match the signer flag (--key / --ssh-key / --fido2-cred / --gpg-key / --piv-pubkey / --webauthn-p256) to `handfest init`
#   - keep --prompt auto (do NOT import DISPLAY/WAYLAND_DISPLAY on a headless host)
#   - if using a passphrase-encrypted SSH-SK handle, import SSH_AUTH_SOCK (see Section 3)

# 2. Reload and enable the background approver daemon:
systemctl --user daemon-reload
systemctl --user enable --now handfest-approver.service

# 3. Start or attach to tmux over SSH:
tmux new-session -A -s dev
```

> [!IMPORTANT]
> Running an unsandboxed agent under the **same** Linux UID as your `tmux` server and a software `human.key.json` is a convenience guardrail, not a hard adversarial boundary (same-UID processes can reach the `tmux` socket). For a hard boundary against a compromised remote agent shell, use **Mode 3b** below (laptop YubiKey over SSH `RemoteForward`) and/or OS UID / container isolation.

#### Mode 3b — SSH `RemoteForward` to Laptop YubiKey (Principal Signing Key Off-Host)

Keep your physical YubiKey, principal signing-key handle, and WYSIWYS approval modal strictly on your **local laptop**, and forward only the Unix socket to the remote Linux dev box:

1. **Prepare the remote host once before connecting with `RemoteForward`** (so the remote `0700` socket directory exists before `sshd` binds `approver.sock`, copy **only** your laptop's public key, and initialize the remote `~/.handfest` profile; also set `StreamLocalBindUnlink yes` in the remote host's `/etc/ssh/sshd_config` or remove any stale `~/.handfest/state/approver.sock` before reconnecting). If you enrolled `ssh-sk-p256` (`$HOME/.ssh/id_ecdsa_sk`), export that same `SSH_SK_HANDLE` in **both** this setup terminal and the laptop approver terminal in Step 2 (or persist `export SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk"` in `~/.bashrc` / `~/.zshrc`):
   ```bash
   # From your local laptop — select the same handle you enrolled (uncomment P-256 if using ssh-sk-p256):
   if [ -z "${SSH_SK_HANDLE:-}" ]; then
     _hint="$(jq -r '.signer_hint // empty' ~/.handfest/profile.json 2>/dev/null || true)"
     _hint="${_hint%.pub}"
     if [ -n "${_hint}" ]; then
       export SSH_SK_HANDLE="${_hint}"
     else
       case "$(jq -r .principal_key_id ~/.handfest/profile.json 2>/dev/null || true)" in
         ssh-sk-p256:*) export SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk" ;;
         *)             export SSH_SK_HANDLE="$HOME/.ssh/id_ed25519_sk" ;;
       esac
     fi
   fi
   # export SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk"
   REMOTE_HOST="you@devbox.example.com"
   ssh "${REMOTE_HOST}" 'mkdir -p ~/.handfest/state ~/.ssh && chmod 700 ~/.handfest ~/.handfest/state ~/.ssh'
   scp -- "${SSH_SK_HANDLE}.pub" "${REMOTE_HOST}:.ssh/handfest-principal.pub"
   ssh "${REMOTE_HOST}" 'PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH" handfest init --principal-name "Valentin" --ssh-key "$HOME/.ssh/handfest-principal.pub" && chmod 700 ~/.handfest/state'
   ```
2. **On your local laptop** (macOS or Linux desktop with physical YubiKey attached), carry the same `SSH_SK_HANDLE` into your laptop approver terminal, start `handfest-approver`, configure `RemoteForward` in `~/.ssh/config`, and open the SSH session:
   ```bash
   # Terminal 1 on your local laptop — carry the same SSH_SK_HANDLE from Step 1
   # (if you opened a fresh terminal without a local ~/.handfest/profile.json and enrolled
   # ssh-sk-p256, uncomment the id_ecdsa_sk export below or persist it in ~/.bashrc / ~/.zshrc):
   if [ -z "${SSH_SK_HANDLE:-}" ]; then
     _hint="$(jq -r '.signer_hint // empty' ~/.handfest/profile.json 2>/dev/null || true)"
     _hint="${_hint%.pub}"
     if [ -n "${_hint}" ]; then
       SSH_SK_HANDLE="${_hint}"
     else
       case "$(jq -r .principal_key_id ~/.handfest/profile.json 2>/dev/null || true)" in
         ssh-sk-p256:*) SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk" ;;
         *)             SSH_SK_HANDLE="$HOME/.ssh/id_ed25519_sk" ;;
       esac
     fi
   fi
   # export SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk"
   mkdir -p ~/.handfest/state && chmod 700 ~/.handfest/state
   handfest-approver \
     --socket ~/.handfest/state/approver.sock \
     --ssh-key "${SSH_SK_HANDLE}" \
     --prompt desktop
   ```
   In `~/.ssh/config` on your laptop:
   ```sshconfig
   Host devbox
     HostName devbox.example.com
     User <remote-user>
     RemoteForward /home/<remote-user>/.handfest/state/approver.sock /Users/<local-user>/.handfest/state/approver.sock
   ```
   *(On a Linux laptop, replace `/Users/<local-user>/...` with `/home/<local-user>/.handfest/state/approver.sock`.)* Then connect from Terminal 2 with `ssh devbox`.
3. **On the remote Linux dev box** (inside that forwarded `ssh devbox` session), generate a live mandate draft and UTC validity window from the remote `~/.handfest/profile.json` and request a signature over the forwarded socket:
   ```bash
   STAGING_DIR="$HOME/handfest-staging"
   mkdir -p "${STAGING_DIR}" && chmod 700 "${STAGING_DIR}"
   VALID_FROM="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
   VALID_UNTIL="$(date -u -d '+8 hours' +%Y-%m-%dT%H:%M:%SZ)"
   PRINCIPAL_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["principal_name"], ensure_ascii=False))')"
   AGENT_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["agent_name"], ensure_ascii=False))')"

   cat > live-fs.handfest <<EOF
   HANDFEST v1
   FROM human ${PRINCIPAL_Q} (key: $(jq -r .principal_key_id ~/.handfest/profile.json))
   TO agent ${AGENT_Q} (key: $(jq -r .agent_key_id ~/.handfest/profile.json))
   DELEGATION max 0 hops
   ALLOW fs.file.read
   ON path "${STAGING_DIR}/*"
   WHERE context.time >= ${VALID_FROM}
     AND context.time < ${VALID_UNTIL}
     AND resource.environment == "staging"
   LIMIT 5 calls
   EOF

   handfest request \
     --socket ~/.handfest/state/approver.sock \
     --mandate live-fs.handfest \
     --valid-from "${VALID_FROM}" \
     --valid-until "${VALID_UNTIL}" \
     --out ~/.handfest/mandates/live-fs.signed.json
   ```
   Your laptop pops up the native WYSIWYS modal and requires a physical YubiKey touch — **zero principal signing-key material ever lives on the remote host** (remote `handfest init` creates only the local `0600` delegate `~/.handfest/agent.key.json`, which cannot sign root mandates or revocations for your principal).

### 6.4 Windows via WSL2

Run Handfest's Linux binaries inside WSL2. Build them from source and install them into `~/.local/bin` as shown below. The Linux package channels are unverified. Use one only when both of its conditions are recorded:

| Channel | Published | Installed on a compatible WSL2 target |
| --- | --- | --- |
| Tarball | The Linux asset for your platform and its `SHA256SUMS` entry | Checksum verified and all five binaries installed |
| APT | Deployed packages and signed Release metadata | Repository authenticated and package installed |
| DNF | Deployed packages and a signed `repomd.xml` | Repository authenticated and package installed |
| Nix | A flake revision with the real digests of the published assets | Installed from that revision |

1. **Build and install Handfest's Linux binaries inside WSL2** (from the Handfest repository root; add `export PATH="$HOME/.local/bin:$PATH"` to `~/.bashrc` / `~/.zshrc` so new WSL2 terminals find the binaries automatically):
   ```bash
   cargo build --release --workspace --locked --all-features --bins
   mkdir -p ~/.local/bin
   install -m 0755 \
     target/release/handfest \
     target/release/handfest-approver \
     target/release/handfest-mcp \
     target/release/handfest-exec \
     target/release/handfest-http \
     ~/.local/bin/
   export PATH="$HOME/.local/bin:$PATH"
   ```
2. **Attach your physical YubiKey into WSL2 using [`usbipd-win`](https://github.com/dorssel/usbipd-win)** (from an elevated Windows PowerShell):
   ```powershell
   usbipd list
   # Locate your YubiKey's BUSID (e.g. 2-4), then bind once and attach to WSL2:
   usbipd bind --busid <BUSID>
   usbipd attach --wsl --busid <BUSID>
   ```
3. **Inside WSL2 — verify USB/HID device access and initialize your signer:**
   * Ensure your WSL2 user can access the attached device: for FIDO2/SSH-SK, add a Yubico `udev` rule (vendor `1050`, e.g. `TAG+="uaccess"` / `GROUP="plugdev"`, or ensure `/dev/hidraw*` is readable/writable by your user) and confirm `fido2-token -L` lists the YubiKey; for OpenPGP/PIV, start `pcscd` (`sudo service pcscd start`) and confirm `gpg --card-status` or `pkcs11-tool --module /usr/lib/x86_64-linux-gnu/libykcs11.so -L` sees the card. (`ssh-sk-ed25519`, `ssh-sk-p256`, `fido2-ed25519`, `openpgp-ed25519` *(Ed25519 only)*, and `piv-ed25519` all work directly once attached.)
   * Enroll (or reuse) your YubiKey SSH-SK key handle and bootstrap `~/.handfest`:
     ```bash
     mkdir -p ~/.ssh && chmod 700 ~/.ssh

     # Choose Ed25519 (default) or uncomment P-256 (ssh-sk-p256; if you choose P-256,
     # also add `export SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk"` to ~/.bashrc / ~/.zshrc
     # so every fresh WSL2 signer terminal carries the selected handle):
     export SSH_SK_TYPE="ed25519-sk"
     export SSH_SK_HANDLE="$HOME/.ssh/id_ed25519_sk"
     # export SSH_SK_TYPE="ecdsa-sk"
     # export SSH_SK_HANDLE="$HOME/.ssh/id_ecdsa_sk"

     [[ -f "${SSH_SK_HANDLE}" ]] || ssh-keygen -t "${SSH_SK_TYPE}" -f "${SSH_SK_HANDLE}"
     handfest init --principal-name "Valentin" --ssh-key "${SSH_SK_HANDLE}.pub"
     chmod 700 ~/.handfest/state
     ```
4. **Start `handfest-approver` inside WSL2** with the required `--socket` and signer flags (each block below carries `SSH_SK_HANDLE` from your environment or derives it from `~/.handfest/profile.json` so a fresh WSL2 terminal after P-256 enrollment uses `$HOME/.ssh/id_ecdsa_sk` rather than falling back to Ed25519):
   * **Inside an attached `tmux` session on stock Windows 11 WSL2** (WSLg sets `DISPLAY`/`WAYLAND_DISPLAY` even when `zenity` is not installed, so `--prompt auto` attempts `zenity` and fails closed instead of falling back to `tmux`; pass `--prompt tmux` explicitly). The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)):
     ```bash
     # WSL2 Terminal 1 (inside or alongside an attached tmux session):
     export PATH="$HOME/.local/bin:$PATH"
     case "$(jq -r .principal_key_id ~/.handfest/profile.json 2>/dev/null || true)" in
       ssh-sk-p256:*) SSH_SK_HANDLE="${SSH_SK_HANDLE:-$HOME/.ssh/id_ecdsa_sk}" ;;
       *)             SSH_SK_HANDLE="${SSH_SK_HANDLE:-$HOME/.ssh/id_ed25519_sk}" ;;
     esac
     handfest-approver \
       --socket ~/.handfest/state/approver.sock \
       --ssh-key "${SSH_SK_HANDLE}" \
       --prompt tmux
     ```
   * **With the WSLg desktop modal** (requires `zenity` installed inside WSL2 via `sudo apt install zenity`):
     ```bash
     # WSL2 Terminal 1 (WSLg with zenity installed):
     export PATH="$HOME/.local/bin:$PATH"
     case "$(jq -r .principal_key_id ~/.handfest/profile.json 2>/dev/null || true)" in
       ssh-sk-p256:*) SSH_SK_HANDLE="${SSH_SK_HANDLE:-$HOME/.ssh/id_ecdsa_sk}" ;;
       *)             SSH_SK_HANDLE="${SSH_SK_HANDLE:-$HOME/.ssh/id_ed25519_sk}" ;;
     esac
     handfest-approver \
       --socket ~/.handfest/state/approver.sock \
       --ssh-key "${SSH_SK_HANDLE}" \
       --prompt auto
     ```
5. **Complete one approval from a second WSL2 terminal** (generate a live draft from `~/.handfest/profile.json`, send `handfest request`, approve in the WSLg `zenity` modal or `tmux` popup, and touch the YubiKey):
   ```bash
   # WSL2 Terminal 2:
   export PATH="$HOME/.local/bin:$PATH"
   STAGING_DIR="$HOME/handfest-staging"
   mkdir -p "${STAGING_DIR}" && chmod 700 "${STAGING_DIR}"
   VALID_FROM="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
   VALID_UNTIL="$(date -u -d '+8 hours' +%Y-%m-%dT%H:%M:%SZ)"
   PRINCIPAL_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["principal_name"], ensure_ascii=False))')"
   AGENT_Q="$(python3 -c 'import json, os; print(json.dumps(json.load(open(os.path.expanduser("~/.handfest/profile.json")))["agent_name"], ensure_ascii=False))')"

   cat > wsl-fs.handfest <<EOF
   HANDFEST v1
   FROM human ${PRINCIPAL_Q} (key: $(jq -r .principal_key_id ~/.handfest/profile.json))
   TO agent ${AGENT_Q} (key: $(jq -r .agent_key_id ~/.handfest/profile.json))
   DELEGATION max 0 hops
   ALLOW fs.file.read
   ON path "${STAGING_DIR}/*"
   WHERE context.time >= ${VALID_FROM}
     AND context.time < ${VALID_UNTIL}
     AND resource.environment == "staging"
   LIMIT 5 calls
   EOF

   handfest request \
     --socket ~/.handfest/state/approver.sock \
     --mandate wsl-fs.handfest \
     --valid-from "${VALID_FROM}" \
     --valid-until "${VALID_UNTIL}" \
     --out ~/.handfest/mandates/wsl-fs.signed.json
   ```
