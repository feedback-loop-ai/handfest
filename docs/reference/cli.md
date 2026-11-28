# Handfest CLI Reference

Verified against the `clap` definitions in `crates/*/src/` on `main` (`38cb248`). All 5 binaries fail closed with deterministic exit codes:

* **`handfest` and `handfest-approver`:** Clap CLI argument/usage errors print plain-text usage diagnostics to `stderr` and exit **`2`** (`--help` / `--version` exit `0`). Runtime errors print plain-text `error: <message>` to `stderr` and exit **`1`**, except command-specific structured JSON errors (`handfest check --policy-map` mapping failures, `handfest check --require-existing-ledger`, and `handfest audit --verify-witness`). `handfest` emits structured JSON on `stdout` for `init`, `verify`, `check`, `audit`, `revoke`, and `keygen`/`sign`/`request` (without `--out`), and plain text for `fmt`, `keyid`, and `keygen`/`sign`/`request` with `--out`.
* **`handfest-mcp`, `handfest-exec`, and `handfest-http`:** Intercept CLI parse failures as well as runtime/startup errors, emitting single-line structured JSON (`startup_failed` / `exec_error`) on `stderr` and exiting **`1`** (`--help` / `--version` exit `0`).

---

## Binaries Overview

| Binary | Crate | Purpose |
| --- | --- | --- |
| `handfest` | `handfest-cli` | Format, keygen, keyid, init, sign, request, revoke, verify, check, and audit mandates |
| `handfest-approver` | `handfest-approver` | Out-of-band Unix-socket WYSIWYS signing daemon (`auto`/`desktop`/`tmux`/`tty`) |
| `handfest-mcp` | `handfest-mcp` | Fail-closed MCP stdio JSON-RPC 2.0 proxy with chain hot-reload |
| `handfest-exec` | `handfest-exec` | Shell-free CLI wrapper (direct child spawn, buffered output) with credential injection |
| `handfest-http` | `handfest-http` | Loopback-only HTTP/1.1 REST proxy with credential injection |

---

## Shared Signer Flags (`handfest sign`, `handfest revoke`, `handfest-approver`)

Specify **exactly one** signer interface (mutually exclusive):

| Flag | Anchor Scheme | Default `anchor_id` | Notes |
| --- | --- | --- | --- |
| `--key <PATH>` | `ed25519` | `local-ed25519` | Ed25519 secret key JSON created by `handfest keygen` |
| `--ssh-key <PATH>` | `ssh-sk-ed25519` / `ssh-sk-p256` | `yubikey-ssh-sk` | OpenSSH FIDO2 key handle or `.pub` (`ssh-keygen -t ed25519-sk` for `sk-ssh-ed25519@openssh.com` or `-t ecdsa-sk` for `sk-ecdsa-sha2-nistp256@openssh.com`; on macOS, requires FIDO2-capable OpenSSH such as Homebrew `openssh` ahead of `/usr/bin` on `PATH`). `handfest keyid` and `handfest init` only need the `.pub` file (or companion `<PATH>.pub`); `handfest sign`, `handfest revoke`, and `handfest-approver` invoke `ssh-keygen -Y sign -f <PATH>` and therefore require either the private key handle file (with companion `<PATH>.pub`), or—when passing `<stem>.pub`—the corresponding identity loaded in `ssh-agent` (`SSH_AUTH_SOCK`) or the companion private key handle `<stem>` alongside `<stem>.pub` |
| `--fido2-cred <PATH>` | `fido2-ed25519` | `yubikey-fido2` | FIDO2 Ed25519 credential JSON (`rp_id`, `credential_id_b64`, `key_id`); optional `--fido2-device <DEV>` (auto-discovered via `fido2-token -L` if omitted) |
| `--gpg-key <FPR>` | `openpgp-ed25519` | `yubikey-openpgp` | OpenPGP / GPG smartcard **Ed25519** fingerprint (16 or 40 hex digits with optional trailing `!`, accepted by the shared parser across all signer commands; 64-hex strings are rejected; RSA-4096 OpenPGP keys are not supported yet) |
| `--piv-pubkey <PATH>` | `piv-ed25519` | `yubikey-piv` | PEM-encoded RFC 8410 Ed25519 SPKI exported from a PIV slot; optional `--piv-module <PATH>` (default Debian/Ubuntu x86_64 `/usr/lib/x86_64-linux-gnu/libykcs11.so`; override on macOS/other Linux distros) and `--piv-id <HEX>` (default `02` for slot 9c); optional non-empty UTF-8 `HANDFEST_PIV_PIN` env var for unattended `--pin env:HANDFEST_PIV_PIN` login |

---

## 1. `handfest`

```text
handfest <SUBCOMMAND>
```

*Note: For every `handfest` subcommand, Clap argument/usage errors print plain-text diagnostics to `stderr` and exit `2`, while runtime errors print `error: ...` (or the subcommand's structured JSON error where noted below) and exit `1`.*

### `handfest fmt <FILE>`
Parses a `HANDFEST v1` mandate file and prints its unique canonical text to `stdout`.
* **Exit codes:** `0` on valid mandate; `1` on read/parse/render error (`error: ...` on `stderr`).

### `handfest keygen [--out <PATH>]`
Generates a fresh local Ed25519 keypair.
* `--out <PATH>`: Writes `0600` secret key JSON to `<PATH>` (**overwrites any existing file at `<PATH>`**) and prints `ed25519:<hex>` to `stdout`. Guard with `[[ -f <PATH> ]] || handfest keygen --out <PATH>` if you do not want to clobber an existing principal key needed to revoke prior grants. If omitted, prints the JSON key file to `stdout`.
* **Exit codes:** `0` on success; `1` on I/O error.

### `handfest keyid <SIGNER_FLAG>`
Derives and prints the canonical `KeyId` (`<scheme>:<hex>`) for an existing key or YubiKey interface without reading private hardware material.
* Accepts exactly one of `--key`, `--ssh-key`, `--fido2-cred`, `--gpg-key`, or `--piv-pubkey`.
* **Exit codes:** `0` on success; `1` on invalid key or missing backend tool.

### `handfest init --principal-name <NAME> <SIGNER_FLAG> [OPTIONS]`
Bootstraps an outside-workspace `0700` config directory (`~/.handfest` or `$HANDFEST_HOME`), initializes (or verifies without resetting quotas) `state/handfest-ledger.sqlite`, creates or reuses `0600` `agent.key.json`, and writes public-only `0644` `profile.json` (`schema: "handfest.profile/v1"`). Prints JSON summary to `stdout`.
* `--dir <PATH>` — override config directory (default: `$HANDFEST_HOME` or `~/.handfest`).
* `--principal-name <NAME>` — required human principal display name.
* `--agent-name <NAME>` — agent display name (default: `"agent"`).
* `--agent-key <PATH>` — reuse an existing agent Ed25519 key JSON file instead of `<dir>/agent.key.json`.
* `--allow-in-repo` — allow initializing inside a git working tree (default: `false`; unsafe for production agent workspaces).
* Exactly one principal key flag: `--key`, `--ssh-key`, `--fido2-cred`, `--gpg-key`, or `--piv-pubkey`.
* **Exit codes:** `0` on success; `1` on error (including refusal to initialize inside a git repository without `--allow-in-repo`).

### `handfest sign --mandate <FILE> <SIGNER_FLAG> --valid-from <TS> --valid-until <TS> [OPTIONS]`
Canonicalizes and signs a `HANDFEST v1` mandate into a `SignedMandate` JSON envelope.
* `--mandate <PATH>` — input mandate text file.
* `<SIGNER_FLAG>` — one of `--key`, `--ssh-key`, `--fido2-cred` (+ optional `--fido2-device`), `--gpg-key`, or `--piv-pubkey` (+ optional `--piv-module`, `--piv-id`).
* `--valid-from <TS>` / `--valid-until <TS>` — RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) or Unix seconds.
* `--anchor-id <ID>` — override default trust anchor identifier.
* `--out <PATH>` — write `SignedMandate` JSON to `<PATH>` and print `MandateId` (`sha256:...`) to `stdout`; prints full JSON to `stdout` if omitted.
* **Exit codes:** `0` on success; `1` on parse/signing/I/O error.

### `handfest request --socket <PATH> --mandate <FILE> --valid-from <TS> --valid-until <TS> [OPTIONS]`
Submits a draft mandate to an out-of-band `handfest-approver` Unix socket daemon, waits for human confirmation, and independently re-verifies the returned `SignedMandate` before printing or saving it. (Unix platforms only.)
* `--socket <PATH>` — path to `handfest-approver` Unix domain socket.
* `--mandate <PATH>` — draft `HANDFEST v1` mandate file.
* `--valid-from <TS>` / `--valid-until <TS>` — RFC 3339 UTC or Unix seconds.
* `--anchor-id <ID>` — optional anchor ID override requested from daemon.
* `--timeout-secs <N>` — client wait timeout in seconds (default: `120`).
* `--out <PATH>` — write verified `SignedMandate` JSON to `<PATH>` and print `MandateId`; prints JSON to `stdout` if omitted.
* **Exit codes:** `0` on approved & verified signature; `1` on denial, timeout, socket error, or verification failure.

### `handfest revoke <TARGET_FLAG> --effective <TS> <SIGNER_FLAG> [OPTIONS]`
Signs a canonical `HANDFEST REVOKE v1` statement and optionally records it in a SQLite ledger.
* Target (specify **exactly one**):
  * `--mandate <PATH>` — `SignedMandate` JSON file whose `MandateId` is revoked.
  * `--target-mandate <DIGEST>` — `sha256:<64-lowercase-hex>`.
  * `--target-key <KEY_ID>` — `<scheme>:<value>`.
* `--effective <TS>` — RFC 3339 UTC, Unix seconds, or literal `now`.
* `--reason <TEXT>` — optional non-empty revocation reason.
* `--by-kind <KIND>` — `human`, `org`, `agent`, or `service` (inferred from `--mandate` or defaults to `human`).
* `--by-name <NAME>` — revoking actor display name (inferred or defaults to signer `KeyId`).
* `<SIGNER_FLAG>` — one of the 5 shared signer interfaces.
* `--valid-from <TS>` (default: `--effective`), `--valid-until <TS>` (default: `9999-12-31T23:59:59Z`), `--anchor-id <ID>`.
* `--ledger <PATH>` — immediately persist the revocation into the SQLite ledger.
* `--out <PATH>` — write `SignedRevocation` JSON to `<PATH>` (refuses to overwrite ledger or sidecar files).
* `--witness <none|ots>` — external checkpoint witness backend (default: `none`; `ots` requires `--ledger` and `--features witness-ots`).
* **Stdout:** With `--out`, prints a JSON recording summary (`{"recorded_in_ledger":true|false,"revocation_id":"sha256:...","status":"revoked"}`); without `--out`, prints the full `SignedRevocation` JSON envelope.
* **Exit codes:** `0` on success; `1` on error.

### `handfest verify <SIGNED>... [OPTIONS]`
Verifies 1+ signed mandates (root first, leaf last) for cryptographic signatures, canonical bijection, monotonic lattice narrowing, and revocations. Prints `{"status":"verified","hops":N,"chain_ids":[...]}` to `stdout`.
* `<SIGNED>...` — ordered `SignedMandate` JSON files (at least one).
* `--revocation <PATH>` — optional signed revocation JSON file (repeatable).
* `--ledger <PATH>` — optional SQLite ledger whose persisted revocations are also checked (opened read-only).
* `--now <TS>` — optional UTC timestamp used strictly to evaluate revocation timing (`effective_at <= now` and revocation proof `valid_from <= now`; defaults to current UTC time when revocations are present). Because `verify` does not check whether `now` falls inside each mandate's `[valid_from, valid_until)` proof window or `WHERE context.time` predicates, it can report `verified` for an expired envelope; use `handfest check` (or a PEP) to evaluate current authorization.
* **Exit codes:** `0` if structurally valid, narrowed, and unrevoked at `--now`; `1` on any signature, narrowing, or revocation failure.

### `handfest check --ledger <PATH> --chain <FILE>... --actor-key <KEY_ID> --now <TS> (<DIRECT> | <POLICY_MAP>) [OPTIONS]`
Evaluates a single request against a mandate chain, records a hash-chained receipt (and updates chain-wide quotas on `Permit`), and prints `{"verdict":"permit"|"deny", ..., "receipt_hash":"sha256:..."}`.
* `--ledger <PATH>` — SQLite ledger path.
* `--chain <FILE>...` — ordered signed mandate JSON files (root first, leaf last).
* `--actor-key <KEY_ID>` — concrete requesting actor key.
* `--now <TS>` — explicit RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
* **Direct mode** (mutually exclusive with `--policy-map`): `--action <ACTION>`, `--resource-kind <KIND>`, `--resource-id <ID>`, optional `--facts <JSON_OR_FILE>` (default `"{}"`).
* **Policy-map mode** (shared schema with `handfest-mcp`): `--policy-map <PATH>`, `--tool-name <NAME>`, optional `--tool-input <JSON_OR_MINUS>` (`"-"` reads raw UTF-8 JSON from `stdin`; default `"{}"`).
* `--require-existing-ledger` — fail closed with structured JSON (`{"error":"ledger_open_failed","code":...}`) if the ledger does not already exist and have a valid schema.
* `--revocation <PATH>` — extra signed revocation file (repeatable).
* `--witness <none|ots>` — external checkpoint witness (default: `none`; `ots` requires `--features witness-ots`).
* **Exit codes:** `0` on `Verdict::Permit`; `1` on `Verdict::Deny` or any input/ledger/verification error.

### `handfest audit --ledger <PATH> [OPTIONS]`
Opens the SQLite ledger strictly read-only, runs full schema/integrity/hash-chain/revocation/quota verification, and prints `{"status":"ok","verified_receipts":N, ...}` to `stdout`.
* `--ledger <PATH>` — SQLite ledger path.
* `--actor-key <KEY_ID>` — also compute and include a `track_record` projection.
* `--verify-witness` — verify all persisted witness proofs in `<canonical_ledger_path>.checkpoints.jsonl` and check consistency between the SQLite ledger and its sidecar against one atomic snapshot (catching ledger-only rollback or truncation; emits structured JSON `{"error":"witness_verification_failed","code":...}` on `stderr` if verification fails).
* `--expected-checkpoint <sha256:...>` — optional independently retained operator checkpoint pin matching the latest `record_hash` or `checkpoint_digest` (requires `--verify-witness`; **required** to defend against joint rollback or whole-file replacement of *both* the SQLite database and its `.checkpoints.jsonl` sidecar).
* **Exit codes:** `0` on clean audit; `1` on tamper, rollback, missing sidecar, or verification error.

---

## 2. `handfest-approver`

Out-of-band WYSIWYS signing daemon listening on a restricted Unix domain socket (Unix platforms only).

```text
handfest-approver --socket <PATH> <SIGNER_FLAG> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--socket <PATH>` | *(required)* | Restricted Unix domain socket path |
| `<SIGNER_FLAG>` | *(required)* | Exactly one of `--key`, `--ssh-key`, `--fido2-cred` (+ `--fido2-device`), `--gpg-key`, `--piv-pubkey` (+ `--piv-module`, `--piv-id`) |
| `--prompt <auto\|tty\|desktop\|tmux>` | `auto` | Human confirmation backend (on Linux, `auto` selects `desktop` (`zenity`) when `DISPLAY`/`WAYLAND_DISPLAY` is set or falls back to a `tmux` popup on the most recently active eligible attached `tmux` client, failing closed if neither exists; on **macOS**, `auto` always selects `desktop` (`osascript`) even over SSH and fails closed without a reachable GUI session — pass `--prompt tmux` or `--prompt tty` explicitly over SSH into macOS) |
| `--timeout-secs <N>` | `60` | Per-request socket and approval timeout in seconds |
| `--anchor-id <ID>` | *(signer default)* | Override default `anchor_id` |
| `--socket-mode <0600\|0660>` | `0600` | Unix socket permission mode (`0600` owner-only or `0660` group-controlled) |

* **Diagnostics & exit codes:** Clap usage/argument errors print plain-text diagnostics to `stderr` and exit `2`; runtime/startup/config/socket errors print plain-text `error: ...` to `stderr` and exit `1` (including on non-Unix platforms); `0` on clean shutdown.

---

## 3. `handfest-mcp`

Drop-in fail-closed MCP stdio JSON-RPC 2.0 proxy with automatic fd-bound chain hot-reload.

```text
handfest-mcp --chain <FILE>... --ledger <PATH> --actor-key <KEY_ID> --policy-map <PATH> [OPTIONS] -- <UPSTREAM_CMD> [ARGS...]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--chain <FILE>...` | *(required)* | Ordered signed mandate JSON files (root first, leaf last); watched for fail-closed hot-reload |
| `--ledger <PATH>` | *(required)* | SQLite receipt & quota ledger path |
| `--actor-key <KEY_ID>` | *(required)* | Concrete requesting actor `KeyId` |
| `--policy-map <PATH>` | *(required)* | `ToolPolicyMap` JSON file |
| `--now <TS>` | *(system UTC clock)* | Optional fixed RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) |
| `--revocation <PATH>` | *(none)* | Extra signed revocation JSON files (repeatable) |
| `-- <UPSTREAM_CMD>...` | *(required)* | Upstream MCP server executable and arguments |

* **Wire errors:** Denied `tools/call` returns JSON-RPC error `-32001` with `receipt_hash`; parse/protocol/internal errors return `-32700`, `-32600`, `-32601`, or `-32603`.
* **Startup/runtime errors:** Single-line JSON on `stderr`: `{"error":"startup_failed","code":"cli_args|chain_io|chain_invalid|policy_io|policy_invalid|ledger_open|upstream_spawn|runtime_error","message":"..."}`.
* **Exit codes:** `0` on clean session EOF; `1` on startup or fatal runtime/transport error.

---

## 4. `handfest-exec`

Fail-closed, shell-free CLI Policy Enforcement Point spawning allowlisted binaries directly via `std::process::Command` with `.env_clear()` (no shell) and buffering output until child exit.

```text
handfest-exec --chain <FILE>... --ledger <PATH> --actor-key <KEY_ID> --policy-map <PATH> --command <NAME> [OPTIONS] -- [CALLER_ARGS...]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--chain <FILE>...` | *(required)* | Ordered signed mandate JSON files |
| `--ledger <PATH>` | *(required)* | SQLite receipt & quota ledger path |
| `--actor-key <KEY_ID>` | *(required)* | Concrete requesting actor `KeyId` |
| `--policy-map <PATH>` | *(required)* | `CliPolicyMap` JSON file |
| `--command <NAME>` | *(required)* | Logical command name defined in `CliPolicyMap` |
| `--now <TS>` | *(system UTC clock)* | Optional fixed RFC 3339 UTC timestamp |
| `--revocation <PATH>` | *(none)* | Extra signed revocation JSON files (repeatable) |
| `-- [CALLER_ARGS...]` | *(empty)* | Caller flags passed strictly after `--` |

* **Outputs & exit codes:**
  * On `Permit`: buffers child `stdout`/`stderr` until the wrapped binary exits, relays them verbatim, and exits with the wrapped binary's exit code (`0..=255` directly; Unix signal termination mapped to `128 + signal`, e.g. `SIGTERM` → `143`; fallback exit code `1` if the child exit status is unavailable or unrepresentable as a `u8`).
  * On `Deny`: writes structured denial JSON (`reason`, `receipt_hash`) to `stderr` without executing the target binary and exits `1`.
  * On startup/config/secret/exec error: writes single-line JSON `{"error":"exec_error","code":"cli_args|chain_io|chain_invalid|policy_io|policy_invalid|ledger_open|secret_load|exec_failed|runtime_error","message":"..."}` to `stderr` and exits `1`.

---

## 5. `handfest-http`

Fail-closed, loopback-only HTTP/1.1 REST proxy with typed fact extraction and credential injection.

```text
handfest-http --ledger <PATH> --chain <FILE>... --actor-key <KEY_ID> --policy-map <PATH> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--bind <ADDR:PORT>` | `127.0.0.1:8080` | Loopback socket address (non-loopback addresses are rejected at startup) |
| `--ledger <PATH>` | *(required)* | SQLite receipt & quota ledger path |
| `--chain <FILE>...` | *(required)* | Ordered signed mandate JSON files |
| `--actor-key <KEY_ID>` | *(required)* | Concrete requesting actor `KeyId` |
| `--policy-map <PATH>` | *(required)* | `HttpPolicyMap` JSON file |
| `--revocation <PATH>` | *(none)* | Extra signed revocation JSON files (repeatable) |
| `--timeout-secs <N>` | `30` | Upstream connect/request timeout in seconds (must be `>= 1`) |
| `--now <TS>` | *(system UTC clock)* | Optional fixed RFC 3339 UTC timestamp |

* **HTTP responses:** `Permit` relays the upstream response; `Deny` returns HTTP `403` JSON with `reason` and `receipt_hash` without contacting upstream; HTTP/1.1 framing, method, size, and version refusals return `400` (Bad Request), `405` (Method Not Allowed), `413` (Payload Too Large), `431` (Request Header Fields Too Large), or `505` (HTTP Version Not Supported); credential/ledger/internal proxy errors return `500`; upstream transport failures return `502`.
* **Startup/runtime errors:** Single-line JSON on `stderr`: `{"error":"startup_failed","code":"cli_args|chain_io|chain_invalid|policy_io|policy_invalid|ledger_open|bind_failed|runtime_error","message":"..."}`.
* **Exit codes:** `0` on clean exit; `1` on startup or fatal listener error.
