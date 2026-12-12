# Handfest

[![license: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![clippy: -D warnings](https://img.shields.io/badge/clippy--D%20warnings-brightgreen)](Cargo.toml)
[![unsafe: forbidden](https://img.shields.io/badge/unsafe-forbidden-brightgreen)](Cargo.toml)
[![deps: permissive-only](https://img.shields.io/badge/deps-permissive--only-blue)](deny.toml)
[![platforms: linux & macOS](https://img.shields.io/badge/platforms-linux%20%26%20macOS-informational)](docs/status.md)
[![rust: 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](Cargo.toml)
[![paper: arXiv v2](https://img.shields.io/badge/paper-arXiv%20v2-b31b1b)](docs/paper/handfest-ricardian-mandates.pdf)

**Executable Ricardian mandates for humans, organizations, and autonomous AI agents.**

From Old Norse *handfæstning* — the written charter a ruler signed before taking office, fixing in plain words the exact bounds of granted power.

`handfest` replaces ambient API tokens, unreplayable `[y/N]` prompts, and prompt-level guardrails with a single signed **Controlled-English** charter (`HANDFEST v1`). The exact text a human principal reads and signs on a hardware key compiles **1:1** into a typed meet-semilattice AST (`render(parse(text)) == text`), narrows monotonically offline without an SMT solver, executes outside the language model in deterministic Policy Enforcement Points (`handfest-mcp`, `handfest-exec`, `handfest-http`), and commits every `Permit` and `Deny` ruling to a tamper-evident SQLite hash chain with optional external checkpoint witnessing.

---

## Install

| Channel | Platforms | Status | Command / Reference |
| --- | --- | --- | --- |
| **Build from source** | Linux, macOS | **Working today** | `cargo build --release --workspace --locked` (add `target/release` to `PATH`) or the 5 `cargo install` commands below |
| **Release tarball + `SHA256SUMS`** | Linux (`x86_64`, `aarch64`), macOS (`arm64`, `x86_64`) | *Wired at the bench — ready for first tagged release* | See [`packaging/README.md`](packaging/README.md) & [`scripts/bootstrap-bench.sh`](scripts/bootstrap-bench.sh) |
| **Homebrew** | macOS, Linux | *Wired at the bench — ready for first tagged release* | Formula wired in [`packaging/README.md`](packaging/README.md) |
| **APT (`.deb`)** | Debian, Ubuntu | *Wired at the bench — ready for first tagged release* | Packaging wired in [`packaging/README.md`](packaging/README.md) |
| **DNF / RPM (`.rpm`)** | Fedora, RHEL | *Wired at the bench — ready for first tagged release* | Spec wired in [`packaging/README.md`](packaging/README.md) |
| **Nix (`flake.nix`)** | Linux, macOS | *Wired at the bench — ready for first tagged release* | Flake wired in [`packaging/README.md`](packaging/README.md) |
| **AUR** | Arch Linux | *Wired at the bench — ready for first tagged release* | `PKGBUILD` wired in [`packaging/README.md`](packaging/README.md) |

> [!NOTE]
> `packaging/README.md` and `scripts/bootstrap-bench.sh` land from the sibling packaging PR. Today, `cargo build --release --workspace --locked` (Rust 1.88+) leaves all 5 executables (`handfest`, `handfest-approver`, `handfest-mcp`, `handfest-exec`, `handfest-http`) in `target/release/`. Add `$(pwd)/target/release` to `PATH`, or install all 5 into `~/.cargo/bin` before running the bootstrap below. Pass `--features witness-ots` to `handfest-cli` to enable OpenTimestamps witnessing.

```bash
# Option 1: Build all 5 workspace binaries into target/release and add to PATH (Rust 1.88+)
cargo build --release --workspace --locked
export PATH="$(pwd)/target/release:$PATH"

# Option 2: Install all 5 binaries into ~/.cargo/bin (ensure ~/.cargo/bin is on PATH;
# add --features witness-ots to handfest-cli for OpenTimestamps)
cargo install --path crates/handfest-cli --locked
cargo install --path crates/handfest-approver --locked
cargo install --path crates/handfest-mcp --locked
cargo install --path crates/handfest-exec --locked
cargo install --path crates/handfest-http --locked
```

---

## 60-Second Bootstrap

```mermaid
flowchart LR
    A["1. Install binaries (source build)"] --> B["2. handfest init (~/.handfest)"]
    B --> C["3. handfest-approver (--prompt auto)"]
    C --> D["4. handfest request (WYSIWYS sign)"]
    D --> E["5. Enforce (mcp / exec / http)"]
    E --> F["6. handfest audit (optional --verify-witness)"]
```

Prerequisites: Rust 1.88+ (to build from source), `jq` and `python3` on `PATH`, and `npx` for the live MCP server step.

1. **Bootstrap `~/.handfest` out-of-band** (creates the `0700` config dir, SQLite ledger, `0600` agent key, public-only `profile.json`, a dedicated `staging-fs-policy-map.json` that preserves any existing `policy-map.json`, a sample `notes.txt` fixture, and a matching `draft.handfest` with a live 8-hour UTC validity window):

```bash
# Create ~/.handfest and a dedicated staging-only directory first, then generate a local key
# (or pass --ssh-key, --fido2-cred, --gpg-key, or --piv-pubkey for YubiKey,
#  or --webauthn-p256 for a biometric platform authenticator)
STAGING_DIR="$HOME/handfest-staging"
mkdir -p ~/.handfest "${STAGING_DIR}" && chmod 700 ~/.handfest "${STAGING_DIR}"
# Preserve existing fixture contents on reruns
[[ -f "${STAGING_DIR}/notes.txt" ]] || printf 'handfest staging smoke fixture\n' > "${STAGING_DIR}/notes.txt"
# Guard keygen so rerunning setup never overwrites an existing principal key
# (overwriting human.key.json would prevent revoking existing grants)
[[ -f ~/.handfest/human.key.json ]] || handfest keygen --out ~/.handfest/human.key.json
handfest init --principal-name "Valentin" --key ~/.handfest/human.key.json
chmod 700 ~/.handfest/state

# Map @modelcontextprotocol/server-filesystem's read_file(path) tool into a dedicated
# staging policy map so any existing ~/.handfest/policy-map.json (e.g. GitHub) is preserved.
# static_facts labels targets "staging" ONLY because the upstream server below is
# strictly confined to STAGING_DIR; never attach a blanket "staging" static fact to
# an unscoped production upstream.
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

# Portable UTC validity window (GNU date on Linux, BSD date on macOS)
VALID_FROM="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VALID_UNTIL="$(date -u -d '+8 hours' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+8H +%Y-%m-%dT%H:%M:%SZ)"
cat > ./draft.handfest <<EOF
HANDFEST v1
FROM human "Valentin" (key: $(jq -r .principal_key_id ~/.handfest/profile.json))
TO agent "agent" (key: $(jq -r .agent_key_id ~/.handfest/profile.json))
DELEGATION max 0 hops
ALLOW fs.file.read
ON path "${STAGING_DIR}/*"
WHERE context.time >= ${VALID_FROM}
  AND context.time < ${VALID_UNTIL}
  AND resource.environment == "staging"
LIMIT 5 calls
EOF
```

2. **Start the out-of-band WYSIWYS approver daemon in a separate human terminal** (on Linux, `--prompt auto` opens a native `zenity` modal when `DISPLAY`/`WAYLAND_DISPLAY` is set or falls back to a `tmux` popup on an attached `tmux` client; on macOS, `--prompt auto` always selects `desktop` (`osascript`) even over SSH, so pass `--prompt tmux` or `--prompt tty` over SSH into macOS or in a headless terminal without `tmux`):

```bash
# Run in your separate out-of-band human terminal from the Handfest repository root.
# If you used Option 1 (source build), add $(pwd)/target/release to PATH in this shell too;
# omit this export if you installed into ~/.cargo/bin (or ~/.local/bin) already on PATH.
export PATH="$(pwd)/target/release:$PATH"

# With umask 022, handfest init creates state/ as 0755; --socket-mode 0600 requires 0700.
chmod 700 ~/.handfest/state

handfest-approver \
  --socket ~/.handfest/state/approver.sock \
  --key ~/.handfest/human.key.json \
  --prompt auto
```

3. **In your working terminal, request approval, verify the chain, evaluate tool calls, audit the ledger, and wrap the staging-only MCP server**:

```bash
# Request an out-of-band signature over the Unix socket using the live validity window
handfest request \
  --socket ~/.handfest/state/approver.sock \
  --mandate ./draft.handfest \
  --valid-from "${VALID_FROM}" \
  --valid-until "${VALID_UNTIL}" \
  --out ~/.handfest/mandates/root.signed.json

# Verify signatures, canonical bijection, lattice narrowing, and revocations
handfest verify ~/.handfest/mandates/root.signed.json \
  --ledger ~/.handfest/state/handfest-ledger.sqlite

# Evaluate one permitted call and one out-of-scope call against ~/.handfest/staging-fs-policy-map.json
AGENT_KEY="$(jq -r .agent_key_id ~/.handfest/profile.json)"
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

handfest check \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --chain ~/.handfest/mandates/root.signed.json \
  --actor-key "${AGENT_KEY}" \
  --policy-map ~/.handfest/staging-fs-policy-map.json \
  --tool-name read_file \
  --tool-input "{\"path\":\"${STAGING_DIR}/notes.txt\"}" \
  --now "${NOW}"

handfest check \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --chain ~/.handfest/mandates/root.signed.json \
  --actor-key "${AGENT_KEY}" \
  --policy-map ~/.handfest/staging-fs-policy-map.json \
  --tool-name read_file \
  --tool-input '{"path":"/etc/hosts"}' \
  --now "${NOW}" || true

# Read-only tamper-evident audit (use --verify-witness only on ledgers witnessed with
# --witness ots starting from their first Permit or revocation; see quickstart §4.5)
handfest audit \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --actor-key "${AGENT_KEY}"

# Enforce live in an MCP stdio proxy wrapping the staging-only filesystem server
# (host UTC clock is inside [VALID_FROM, VALID_UNTIL); hot-reloads chain files fail-closed
# on atomic disk updates). handfest-mcp speaks newline-delimited JSON-RPC 2.0 on stdin/stdout
# and waits for an MCP client — wire it into a harness (see quickstart §5) or verify one
# live upstream read_file call with a minimal stdio client (using explicit checks that
# survive PYTHONOPTIMIZE=1 and recording the upstream exit status separately, since
# handfest-mcp itself discards child exit codes on shutdown):
python3 - "${AGENT_KEY}" "${STAGING_DIR}" <<'PY'
import json, os, select, subprocess, sys, tempfile
agent_key, staging_dir = sys.argv[1], sys.argv[2]
home = os.path.expanduser("~")
def require(cond, msg):
    if not cond:
        raise SystemExit(f"smoke check failed: {msg}")
def is_int_id(val, expected):
    return type(val) is int and val == expected
with open(f"{staging_dir}/notes.txt", encoding="utf-8", newline="") as fh:
    expected_text = fh.read()
require(bool(expected_text), "expected non-empty staging fixture")
with tempfile.TemporaryDirectory() as tmpdir:
    upstream_rc_path = os.path.join(tmpdir, "upstream.rc")
    proc = subprocess.Popen(
        [
            "handfest-mcp",
            "--chain", f"{home}/.handfest/mandates/root.signed.json",
            "--ledger", f"{home}/.handfest/state/handfest-ledger.sqlite",
            "--actor-key", agent_key,
            "--policy-map", f"{home}/.handfest/staging-fs-policy-map.json",
            "--", "sh", "-c",
            'npx -y @modelcontextprotocol/server-filesystem "$1"; rc=$?; printf "%s" "$rc" > "$2"; exit "$rc"',
            "sh", staging_dir, upstream_rc_path,
        ],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    def send(msg):
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()
    def recv(timeout=15.0):
        ready, _, _ = select.select([proc.stdout], [], [], timeout)
        require(bool(ready), f"handfest-mcp did not respond within {timeout}s")
        line = proc.stdout.readline()
        require(bool(line), "handfest-mcp closed stdout before responding")
        return json.loads(line)
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "handfest-smoke", "version": "0.1.0"},
        }})
        init_resp = recv()
        init_result = init_resp.get("result") if isinstance(init_resp, dict) else None
        require(
            isinstance(init_resp, dict) and is_int_id(init_resp.get("id"), 1)
            and "error" not in init_resp
            and isinstance(init_result, dict)
            and isinstance(init_result.get("protocolVersion"), str)
            and isinstance(init_result.get("capabilities"), dict)
            and isinstance(init_result.get("serverInfo"), dict),
            f"unexpected initialize response: {init_resp!r}",
        )
        send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "read_file", "arguments": {"path": f"{staging_dir}/notes.txt"},
        }})
        call_resp = recv()
        print(json.dumps(call_resp, separators=(",", ":")))  # read_file fixture response
        require(
            isinstance(call_resp, dict) and is_int_id(call_resp.get("id"), 2)
            and "result" in call_resp and "error" not in call_resp,
            f"unexpected tools/call response: {call_resp!r}",
        )
        result = call_resp["result"]
        require(isinstance(result, dict) and not result.get("isError"), f"tool error: {call_resp!r}")
        content = result.get("content", [])
        require(isinstance(content, list), f"unexpected content shape: {call_resp!r}")
        texts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"]
        require(any(isinstance(t, str) and expected_text in t for t in texts), f"missing fixture text: {call_resp!r}")
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        try:
            rc = proc.wait(timeout=15.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                rc = proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                rc = proc.wait()
    require(rc == 0, f"handfest-mcp exited with status {rc}")
    require(os.path.exists(upstream_rc_path), "upstream did not exit cleanly before proxy shutdown")
    with open(upstream_rc_path, encoding="utf-8") as fh:
        upstream_rc = fh.read().strip()
    require(upstream_rc == "0", f"upstream exited with status {upstream_rc!r}")
PY
```

Expected `read_file` response from the staging-only upstream (exact optional metadata fields vary by `@modelcontextprotocol/server-filesystem` version):

```json
{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"handfest staging smoke fixture\n"}]}}
```

Captured `handfest verify` output from the documented run (digests, keys, and timestamps vary per run):

```json
{
  "chain_ids": [
    "sha256:b61fbec5ec219c524c37d53252d008cb835644040c9ed604b498dab9e8af8612"
  ],
  "hops": 1,
  "status": "verified"
}
```

Captured `handfest audit --actor-key "${AGENT_KEY}"` output after the two `handfest check` decisions at the same `NOW` (1 permit, 1 deny):

```json
{
  "status": "ok",
  "track_record": {
    "actor_key": "ed25519:f755a67c4f189062266e516349927ada86044c40b0a7b648d362c81a3c84726a",
    "denies": 1,
    "distinct_mandates": 1,
    "first_timestamp": 1795851249,
    "last_timestamp": 1795851249,
    "permits": 1,
    "total_decisions": 2
  },
  "verified_receipts": 2
}
```

See [docs/guides/quickstart.md](docs/guides/quickstart.md) for all 4 YubiKey interfaces, `systemd --user` setup, `handfest revoke`, and harness wiring.

---

## YubiKey & Deployment Topologies

Handfest supports hardware-backed YubiKey signing across **4 interfaces** (`ssh-sk-ed25519` via `ssh-keygen -t ed25519-sk` and `ssh-sk-p256` via `ssh-keygen -t ecdsa-sk` — on macOS, use a FIDO2-capable OpenSSH such as Homebrew `openssh` ahead of `/usr/bin` on `PATH` because Apple's stock `/usr/bin/ssh-keygen` lacks FIDO2 security-key support; `fido2-ed25519`; `openpgp-ed25519` *(Ed25519 keys only; RSA-4096 OpenPGP is not yet supported)*; and `piv-ed25519`) in four real-world operator setups. A further hardware anchor, `webauthn-p256` (`--webauthn-p256`, alias `--biometric-key`), covers biometric platform authenticators (Touch ID / Secure Enclave on macOS, Windows Hello on Windows and WSL2): its verifier is pure Rust and refuses any assertion without both user presence (`UP`) and user verification (`UV`), and its signer bridges are tested against a mocked helper only — **no helper program ships and no live biometric hardware run has been performed yet**:

| Topology | Approver & Prompt Path | Hardware Anchor / Transport | Notes |
| --- | --- | --- | --- |
| **macOS desktop** | `handfest-approver --prompt auto` (or `--prompt desktop`) → native `osascript` modal | Physical YubiKey (`ssh-sk-*` with FIDO2-capable OpenSSH, `fido2-ed25519`, `openpgp-ed25519`, `piv-ed25519`) + physical touch | Over SSH *into* macOS, pass `--prompt tmux` or `--prompt tty` explicitly (`auto` always selects `osascript` on macOS); for `piv-ed25519`, pass `--piv-module` for macOS `libykcs11.dylib` |
| **Linux desktop** | `systemd --user` (`handfest-approver.service`) with `--prompt auto` → native `zenity` modal | Physical YubiKey + physical touch | Import `DISPLAY`/`WAYLAND_DISPLAY` into `systemd --user` **before** enabling/starting the service |
| **Remote Linux over SSH — Mode 3a (`tmux` popup)** | `handfest-approver --prompt auto` via `systemd --user` on the remote host → `tmux display-popup` on the most recently active eligible attached `tmux` client | Remote software key or attached hardware token | Harness-agnostic across `agy`, Claude Code, Codex, Qoder, `dsh`; with multiple attached clients the popup targets the most recently active eligible client (which can differ from the requester's pane); same-UID `tmux` + software key is a guardrail, not a hard boundary |
| **Remote Linux over SSH — Mode 3b (`RemoteForward` to laptop YubiKey)** | `handfest-approver --prompt desktop --ssh-key ...` on your **local laptop** → native laptop modal + physical YubiKey touch | SSH `RemoteForward /home/<user>/.handfest/state/approver.sock /Users/<user>/.handfest/state/approver.sock` | **Zero principal signing-key material on the remote host** (remote `handfest init` creates only the local delegate `agent.key.json`); compromised remote agents cannot spoof the laptop prompt or touch the YubiKey |
| **Windows via WSL2** | Linux binaries/packages inside WSL2 with `--prompt auto` (WSLg `zenity`, when installed) or explicit `--prompt tmux` | Attach physical YubiKey via `usbipd-win` (`usbipd bind` + `usbipd attach --wsl`) | Full SSH-SK, FIDO2, OpenPGP (Ed25519), and PIV access inside WSL2; stock Windows 11 WSLg sets `DISPLAY`/`WAYLAND_DISPLAY` even without `zenity`, so pass `--prompt tmux` inside `tmux` or install `zenity` |
| **Biometric platform authenticator (macOS, Windows, WSL2)** | `handfest-approver --webauthn-p256 ~/.handfest/biometric.json` with any prompt path above, followed by the platform's own biometric prompt | `webauthn-p256` credential (Touch ID / Secure Enclave, or Windows Hello) driven through an operator-supplied helper program | Pure-Rust verifier works on every platform; the signer bridges are tested against a mocked helper only — **no helper ships and no live Touch ID, Face ID, Windows Hello, or YubiKey Bio run has been performed yet** (see [CLI Reference](docs/reference/cli.md#biometric-platform-authenticators---webauthn-p256----biometric-key)) |

See [Quickstart § 6 (YubiKey & Deployment Topologies)](docs/guides/quickstart.md#6-yubikey--deployment-topologies) for complete copy-paste commands and [Security Model (Deployment Topology Trust Boundaries)](docs/security-model.md#deployment-topology-trust-boundaries) for the honest same-UID vs. YubiKey/container boundary analysis.

---

## Architecture & Ricardian Bow-Tie

### 1. The Ricardian Mandate Bow-Tie

Adapted from Figure 3 of [*Executable Ricardian Mandates*](docs/paper/handfest-ricardian-mandates.pdf) and extended to the 9-crate architecture on `main`:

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
        LED["handfest-ledger (BEGIN IMMEDIATE: load quotas & revocations)"]
        CORE["handfest-core::authorize (no_std, zero I/O, zero unsafe)"]
        COMMIT["Commit receipt + ancestor quotas"]
        UP["Dispatch to upstream ONLY on Permit"]
        WIT["Optional CLI CheckpointWitness (AnchoredLedger + witness-ots)"]
        PEP --> LED --> CORE --> COMMIT --> UP
        COMMIT -. "CLI --witness ots" .-> WIT
    end

    H --> APP
    LAT --> PEP
```

### 2. Current Workspace Dependency Graph (9 Crates)

The current 9-crate workspace dependency graph flows one-way toward the `#![no_std]` pure core; `deny.toml` enforces `[bans]` wrappers on the 3 core internal crates (`handfest-core`, `handfest-anchors`, `handfest-ledger`) alongside permissive-only licenses:

```mermaid
flowchart TD
    CLI["handfest-cli (binary: handfest)"]
    MCP["handfest-mcp (binary: handfest-mcp)"]
    EXEC["handfest-exec (binary: handfest-exec)"]
    HTTP["handfest-http (binary: handfest-http)"]
    APP["handfest-approver (binary: handfest-approver)"]
    PEP["handfest-pep (GateEngine, Clock, Secrets)"]
    ANC["handfest-anchors (7 trust-anchor schemes)"]
    LED["handfest-ledger (SQLite + CheckpointWitness)"]
    CORE["handfest-core (no_std, zero I/O, zero unsafe)"]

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

## What a Handfest Looks Like

### Canonical `HANDFEST v1` Mandate

Complete, signable canonical `HANDFEST v1` charter (verified with `handfest fmt` and `handfest sign`; its `MandateId` is `sha256:86e8d2d0ccf2e1dfe0a1e8647c52bb0ac67ab5b351f2a42e62da91b198fa46bd`):

```text
HANDFEST v1
FROM human "valentin" (key: ed25519:20878a2280cb1c42f1f68a3d8e03e82f077101ea40598d9db31f40af9129ffec)
TO agent "brokkr:dispatcher" (key: ed25519:30895b578c396ce8b2d642325df51159875e1c8270cf2194bf8ebbc5a85a11c1)
DELEGATION max 1 hop
ALLOW git.pr.merge
ON repo "feedback-loop-ai/*"
WHERE context.time >= 2026-11-28T08:00:00Z
  AND context.time < 2026-11-28T16:00:00Z
  AND resource.author == "valentin"
  AND resource.ci_status == "passing"
LIMIT 5 calls
```

### Canonical `HANDFEST REVOKE v1` Kill Switch

Complete, signable revocation targeting the exact `MandateId` above under a strictly disjoint domain separator (`handfest-v1-revoke\0`) so a revocation can never collide with a mandate signature:

```text
HANDFEST REVOKE v1
BY human "valentin" (key: ed25519:20878a2280cb1c42f1f68a3d8e03e82f077101ea40598d9db31f40af9129ffec)
TARGET mandate sha256:86e8d2d0ccf2e1dfe0a1e8647c52bb0ac67ab5b351f2a42e62da91b198fa46bd
EFFECTIVE 2026-11-28T09:15:00Z
REASON "Agent session ended early"
```

* **One document, two readings (WYSIWYS):** `render(parse(text)) == text` byte-for-byte. No hidden bytecode or policy template exists beside the signed words.
* **Pure monotonic attenuation:** A delegate can narrow an 8-hour root mandate into a 3-minute, single-PR, `DELEGATION max 0 hops` child mandate (`PARENT sha256:...`). Containment is decided in $O((n_P + n_C)^2)$ pure Rust without an SMT solver, and quotas are charged atomically to every ancestor in the chain.
* **Pluggable trust anchors:** 7 schemes ship today (`ed25519` / `local-ed25519`, `ssh-sk-ed25519`, `ssh-sk-p256`, `fido2-ed25519`, `openpgp-ed25519`, `piv-ed25519`, and `webauthn-p256` — pure-Rust verifier, with signer bridges tested against a mocked helper only and no live biometric hardware run yet), all normalizing into one `VerifiedAnchorProof` before reaching `handfest-core`.
* **Fail-closed PEPs & zero credentials in LLM context:** `handfest-mcp` (with fd-bound fail-closed chain hot-reload, forwarding permitted calls to its prestarted upstream), `handfest-exec` (no shell), and `handfest-http` (loopback REST proxy) run outside the model; `handfest-exec` and `handfest-http` inject operator-held `CredentialSource` secrets strictly on `Permit`.

---

## Read Next

* **Guides:** [`docs/guides/README.md`](docs/guides/README.md) — task map, and [`docs/guides/quickstart.md`](docs/guides/quickstart.md) — full 60-second setup (YubiKey, `handfest-approver` `systemd --user` service, revocation, witnessing, and harness wiring)
* **CLI Reference:** [`docs/reference/cli.md`](docs/reference/cli.md) — all 5 binaries, subcommands, flags, JSON contracts, and exit codes
* **Architecture:** [`ARCHITECTURE.md`](ARCHITECTURE.md) — complete engineering deep dive across all 9 crates
* **Security Model:** [`docs/security-model.md`](docs/security-model.md) — threat model, trust boundaries, hardening table, and non-goals
* **Status Matrix:** [`docs/status.md`](docs/status.md) — honest capability inventory of what works today on `main`
* **Research & Prior Art:** [`docs/research/README.md`](docs/research/README.md) — scholarly literature registry and comparisons
* **Academic Paper (v2):** [`docs/paper/handfest-ricardian-mandates.pdf`](docs/paper/handfest-ricardian-mandates.pdf) (source in [`docs/paper/handfest-ricardian-mandates.tex`](docs/paper/handfest-ricardian-mandates.tex))
* [**Capability specifications**](specs/README.md) with acceptance criteria, contracts, implementation history and [test evidence](specs/assurance.md)
* [Formal grammar](specs/grammar.ebnf) and [architecture notes](specs/architecture.md)
* **Harness Plugins:** [`plugins/README.md`](plugins/README.md) (`agy`, Claude Code, Codex, `dsh`, `PreToolUse` hook, `systemd --user`)
* **Engineering Standards:** [`docs/house-rules.md`](docs/house-rules.md)

---

## Academic Paper & References

Handfest's formal model — the canonical WYSIWYS bijection (Theorem 1), sound solver-free narrowing (Theorem 2 & Proposition 3), chain-wide quota soundness (Proposition 4), and wire/ledger hardening — is presented in:

> Valentin Yanakiev, *Executable Ricardian Mandates: Deterministic Delegation of Authority to Autonomous AI Agents* (November 2026), [`docs/paper/handfest-ricardian-mandates.pdf`](docs/paper/handfest-ricardian-mandates.pdf).

Handfest builds directly on Ian Grigg's *The Ricardian Contract* (IEEE WEC 2004), Landrock & Pedersen's *WYSIWYS?* (1998), Terbu et al.'s *ERC-5573 ReCaps* (EIP-5573, SpruceID), *Macaroons* (NDSS 2014), *Eclipse Biscuit*, *UCAN*, *AWS Cedar* (OOPSLA 2024), *Attempto Controlled English*, *Schneier & Kelsey* (1999), *Certificate Transparency* (RFC 6962), and *OpenTimestamps*. See [`docs/research/README.md`](docs/research/README.md) and [`docs/paper/references.bib`](docs/paper/references.bib) for the complete bibliography.

---

## License

Dual-licensed under either of:

* Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE))
* MIT License ([`LICENSE-MIT`](LICENSE-MIT))

at your option.
