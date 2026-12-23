# Handfest CLI Reference

Verified against the `clap` definitions in `crates/*/src/` on `main` (`0be4a67`), with the trust policy options (`--trust-policy`, `--tenant`, `--unpinned`) added since by HF-108 and the domain profile options by HF-201, and except the [`handfest preview-revocation`](#handfest-preview-revocation) entry, which was also added later and is compared with the built command by `crates/handfest-cli/tests/revoke_preview_tests.rs`. All 5 binaries fail closed with deterministic exit codes:

* **`handfest` and `handfest-approver`:** Clap CLI argument/usage errors print plain-text usage diagnostics to `stderr` and exit **`2`** (`--help` / `--version` exit `0`). Runtime errors print plain-text `error: <message>` to `stderr` and exit **`1`**, except command-specific structured JSON errors (`handfest check` trust choice and policy failures (`trust_config_failed`), `handfest check --policy-map` mapping failures, `handfest verify`, `sign`, `fmt` and `profile-preflight` profile failures and suppressed unsafe messages, `handfest check --require-existing-ledger`, and `handfest audit --verify-witness`). `handfest` emits structured JSON on `stdout` for `init`, `verify`, `check`, `audit`, `revoke`, the `preview-revocation` rendering, and `keygen`/`sign`/`request` (without `--out`), and plain text for `fmt`, `keyid`, the `preview-revocation` timestamp check, and `keygen`/`sign`/`request` with `--out`.
* **`handfest-mcp`, `handfest-exec`, and `handfest-http`:** Intercept CLI parse failures as well as runtime/startup errors, emitting single-line structured JSON (`startup_failed` / `exec_error`) on `stderr` and exiting **`1`** (`--help` / `--version` exit `0`).

---

## Binaries Overview

| Binary | Crate | Purpose |
| --- | --- | --- |
| `handfest` | `handfest-cli` | Format, keygen, keyid, init, sign, request, revoke, preview-revocation, verify, check, and audit mandates |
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
| `--webauthn-p256 <PATH>` (alias `--biometric-key`) | `webauthn-p256` | `biometric-webauthn` | WebAuthn P-256 biometric credential JSON (`bridge`, `rp_id`, `credential_id_b64`, `key_id`, optional `helper`) for Touch ID / Secure Enclave or Windows Hello. `handfest keyid` and `handfest init` read only this public file on any host; `handfest sign`, `handfest revoke`, and `handfest-approver` run the operator-supplied platform helper it names (none ships) and refuse any assertion without both `UP` and `UV`. See [Biometric Platform Authenticators](#biometric-platform-authenticators---webauthn-p256----biometric-key) |

### Biometric Platform Authenticators (`--webauthn-p256` / `--biometric-key`)

`webauthn-p256:<130-lowercase-hex>` identifies a WebAuthn NIST P-256 (`ES256`) credential by its uncompressed SEC1 public key (`04 || X || Y`, the same encoding as `ssh-sk-p256`). Compressed, uppercase, or off-curve keys are rejected. Its assurance level is `passkey`.

**Verification (pure Rust, every platform).** `handfest verify`, `handfest check`, `handfest-mcp`, `handfest-http`, and `handfest-exec` (which all use the default anchor registry) accept a `webauthn-p256` signature only if all of the following hold:

* `authenticatorData` is at least 37 bytes, its `rpIdHash` equals `SHA-256(rp_id)`, and **both** the `UP` (`0x01`, user present) and `UV` (`0x04`, user verified by biometric or PIN) flags are set. A touch-only assertion (`UP` without `UV`) is refused.
* `clientDataJSON` parses as strict RFC 8259 JSON with no duplicate keys, has `"type": "webauthn.get"`, `"origin": "https://<rp_id>"`, no `"crossOrigin": true`, and a `"challenge"` equal to unpadded base64url of `SHA-256(prefix || signing payload)`. The prefix is `handfest-mandate-v1:` for mandates and `handfest-revoke-v1:` for revocations, so neither can be replayed as the other, and the signing payload binds `anchor_id`, assurance, actor kind, signer key, validity window, and canonical text.
* The signature is a canonical ASN.1 DER ECDSA P-256 signature (short-form lengths, minimal positive integers, no trailing bytes, non-zero `r` and `s`) in low-S form over `authenticatorData || SHA-256(clientDataJSON)`.

Library consumers whose origin is not `https://<rp_id>` can pin one relying party and its exact origin with `WebauthnP256Verifier::pinned`; the CLI uses the default rule above.

**Credential file.** Public data only, closed schema (unknown fields are rejected):

```json
{
  "bridge": "macos-secure-enclave",
  "rp_id": "handfest.local",
  "credential_id_b64": "<standard base64 credential ID or key reference>",
  "key_id": "webauthn-p256:04...",
  "helper": "/usr/local/bin/handfest-touchid-helper"
}
```

| `bridge` | Host | How the helper is run | `helper` |
| --- | --- | --- | --- |
| `macos-secure-enclave` | macOS only; any other host fails closed with `signer refused (unsupported_host)` before a helper runs | `<helper>` with no arguments | Optional; defaults to `handfest-touchid-helper` on `PATH` |
| `windows-hello` | Windows, or Linux under WSL2 with Windows interop; macOS fails closed with `unsupported_host`, and a missing `powershell.exe` fails closed with `signer refused (bridge_unavailable)` | `powershell.exe -NoProfile -NonInteractive -File <helper>` | Required: path of the helper script as `powershell.exe` sees it (a Windows path under WSL2) |

**Helper protocol (version 1).** Handfest writes one JSON object to the helper's stdin and reads one from its stdout:

```json
{"version":1,"rp_id":"handfest.local","credential_id_b64":"...","challenge_b64url":"...","origin":"https://handfest.local","user_verification":"required"}
```
```json
{"version":1,"authenticator_data_b64":"...","client_data_json_b64":"...","signature_b64":"..."}
```

The helper must obtain an assertion with user verification required, return the exact `clientDataJSON` that was signed, and return the authenticator's DER signature (standard base64). It exits `0` on success, `2` when the user cancels the prompt (`signer refused (user_cancelled)`), `3` when biometric verification is unavailable (`signer refused (biometry_unavailable)`), and any other status on failure. Handfest trusts nothing the helper returns: it re-runs the full verification above against the enrolled public key, converts a high-S signature to its low-S form, and releases nothing if any check fails. The helper never receives the mandate text and Handfest never handles private key material.

**What is and is not tested.**

* The verifier and both signer bridges are covered by deterministic offline tests on Linux, using a software P-256 test key and a mocked helper (including `handfest sign` / `revoke` / `handfest-approver` end to end against a fake `powershell.exe`).
* **No helper program ships with Handfest.** You must supply a helper that implements the protocol above (for example a Swift `Security.framework` / `LocalAuthentication` tool on macOS, or a PowerShell script calling the Windows WebAuthn API).
* **No live hardware run has been performed** with Touch ID, Face ID, Windows Hello, or a YubiKey Bio, on macOS, Windows, or WSL2.
* A WebAuthn authenticator (Windows Hello, a YubiKey Bio, an iPhone or Mac passkey) sets `UV` itself and signs over it. A helper that signs with a raw Secure Enclave key assembles `authenticatorData` itself, so there the `UV` flag is the helper's claim, and the biometric requirement rests on the access-control policy the key was created with. Handfest cannot tell the two apart from the signature.
* Face ID and other passkey assertions verify like any other `webauthn-p256` signature, but Handfest has no signer bridge for iOS or for browser-mediated passkeys. A YubiKey Bio P-256 credential can sign only through a helper (for example via the Windows bridge); `--fido2-cred` remains Ed25519-only.

---

## 1. `handfest`

```text
handfest <SUBCOMMAND>
```

*Note: For every `handfest` subcommand, Clap argument/usage errors print plain-text diagnostics to `stderr` and exit `2`, while runtime errors print `error: ...` (or the subcommand's structured JSON error where noted below) and exit `1`.*

### `handfest fmt <FILE>`
Parses a `HANDFEST v1` mandate file and prints its unique canonical text to `stdout`.
* A mandate with a `PROFILE` clause is refused with structured JSON if its text is unsafe to review.
* **Exit codes:** `0` on valid mandate; `1` on read/parse/render error (`error: ...` on `stderr`).

### `handfest keygen [--out <PATH>]`
Generates a fresh local Ed25519 keypair.
* `--out <PATH>`: Writes `0600` secret key JSON to `<PATH>` (**overwrites any existing file at `<PATH>`**) and prints `ed25519:<hex>` to `stdout`. Guard with `[[ -f <PATH> ]] || handfest keygen --out <PATH>` if you do not want to clobber an existing principal key needed to revoke prior grants. If omitted, prints the JSON key file to `stdout`.
* **Exit codes:** `0` on success; `1` on I/O error.

### `handfest keyid <SIGNER_FLAG>`
Derives and prints the canonical `KeyId` (`<scheme>:<hex>`) for an existing key or YubiKey interface without reading private hardware material.
* Accepts exactly one of `--key`, `--ssh-key`, `--fido2-cred`, `--gpg-key`, `--piv-pubkey`, or `--webauthn-p256` (alias `--biometric-key`).
* **Exit codes:** `0` on success; `1` on invalid key or missing backend tool.

### `handfest init --principal-name <NAME> <SIGNER_FLAG> [OPTIONS]`
Bootstraps an outside-workspace `0700` config directory (`~/.handfest` or `$HANDFEST_HOME`), initializes (or verifies without resetting quotas) `state/handfest-ledger.sqlite`, creates or reuses `0600` `agent.key.json`, and writes public-only `0644` `profile.json` (`schema: "handfest.profile/v1"`). Prints JSON summary to `stdout`.
* `--dir <PATH>` — override config directory (default: `$HANDFEST_HOME` or `~/.handfest`).
* `--principal-name <NAME>` — required human principal display name.
* `--agent-name <NAME>` — agent display name (default: `"agent"`).
* `--agent-key <PATH>` — reuse an existing agent Ed25519 key JSON file instead of `<dir>/agent.key.json`.
* `--allow-in-repo` — allow initializing inside a git working tree (default: `false`; unsafe for production agent workspaces).
* Exactly one principal key flag: `--key`, `--ssh-key`, `--fido2-cred`, `--gpg-key`, `--piv-pubkey`, or `--webauthn-p256` (alias `--biometric-key`).
* **Exit codes:** `0` on success; `1` on error (including refusal to initialize inside a git repository without `--allow-in-repo`).

### `handfest sign --mandate <FILE> <SIGNER_FLAG> --valid-from <TS> --valid-until <TS> [OPTIONS]`
Canonicalizes and signs a `HANDFEST v1` mandate into a `SignedMandate` JSON envelope.
* `--mandate <PATH>` — input mandate text file.
* `<SIGNER_FLAG>` — one of `--key`, `--ssh-key`, `--fido2-cred` (+ optional `--fido2-device`), `--gpg-key`, `--piv-pubkey` (+ optional `--piv-module`, `--piv-id`), or `--webauthn-p256` (alias `--biometric-key`).
* `--valid-from <TS>` / `--valid-until <TS>` — RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`) or Unix seconds.
* `--anchor-id <ID>` — override default trust anchor identifier.
* `--profile <ID>@sha256:<DIGEST>=<PATH>` — trusted local [domain profile](../guides/domain-profiles.md) definition (repeatable). Required for a mandate with a `PROFILE` clause, which is checked before the signer is opened. Definitions are not read for other mandates, but a malformed operand is always an error.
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

| Mode | Without `--ledger` | With `--ledger <PATH>` |
| --- | --- | --- |
| Default (`--witness none`) | Signs and emits the envelope. Records nothing. | Signs the envelope, verifies it and records it in SQLite. Appends no witness checkpoint. |
| `--witness ots` | Fails with `--witness requires --ledger`. The check runs before witness mode validation, signer resolution and signing. | Records a new revocation together with one OpenTimestamps checkpoint. If the witness fails, the ledger does not record the revocation. |

**Order with `--ledger`.** Without `--out`, the command records the revocation first and prints the envelope only after recording succeeds. If recording fails, it prints no envelope. With `--out`, it writes that file before it opens the ledger and prints the summary after recording succeeds. Only the `--out` file is written before the ledger, so the file alone does not show that the revocation was recorded.

**Recording the same envelope again.** If the ledger already holds an identical envelope (same canonical text, proof metadata and signature), recording it succeeds with the original revocation ID and adds no entry. In witnessed mode it also makes no further witness call and appends no further checkpoint, provided the existing checkpoint state is valid. Each run of the command signs again, so two runs can produce different envelopes. A different envelope under the same revocation ID is refused as a ledger integrity error.

* Target (specify **exactly one**):
  * `--mandate <PATH>` — `SignedMandate` JSON file whose `MandateId` is revoked.
  * `--target-mandate <DIGEST>` — `sha256:<64-lowercase-hex>`.
  * `--target-key <KEY_ID>` — `<scheme>:<value>`.
* `--effective <TS>` — RFC 3339 UTC, Unix seconds, or literal `now`.
* `--reason <TEXT>` — optional non-empty revocation reason.
* `--by-kind <KIND>` — `human`, `org`, `agent`, or `service` (inferred from `--mandate` or defaults to `human`).
* `--by-name <NAME>` — revoking actor display name (inferred or defaults to signer `KeyId`).
* `<SIGNER_FLAG>` — one of the 6 shared signer interfaces.
* `--valid-from <TS>` (default: `--effective`), `--valid-until <TS>` (default: `9999-12-31T23:59:59Z`), `--anchor-id <ID>`.
* `--ledger <PATH>` — immediately persist the revocation into the SQLite ledger. Records already stored are not authenticated.
* `--out <PATH>` — write `SignedRevocation` JSON to `<PATH>` (refuses to overwrite ledger or sidecar files).
* `--witness <none|ots>` — external checkpoint witness backend (default: `none`; `ots` requires `--ledger` and `--features witness-ots`).
* **Stdout:** With `--out`, prints a JSON recording summary (`{"recorded_in_ledger":true|false,"revocation_id":"sha256:...","status":"revoked"}`); without `--out`, prints the full `SignedRevocation` JSON envelope.
* **Exit codes:** `0` on success; `1` on error.

#### A ledger refused because of a stored revocation

`handfest check`, `handfest-mcp`, `handfest-http` and `handfest-exec` authenticate every stored revocation with the default registry before each decision and early denial, and before a tool listing that offers any tool. They have no flag to choose another verifier or to skip one. If a record fails, nothing is decided, recorded or charged, whether or not the record concerns the request. The refusal names the record:

```text
error: ledger evaluation failed: ledger integrity error: stored revocation sha256:<id> at seq <n> failed authentication: <reason>
```

`handfest verify --ledger`, `handfest audit` and `handfest init` refuse the same ledger as `stored revocation sha256:<id> failed cryptographic verification: <reason>`. The structural reads of the library still work on it. See [authentication of stored revocations](revocation-authentication.md).

`handfest revoke --ledger` checks its own new signature, but it does not authenticate the records already stored. Recording another revocation therefore succeeds and does not unblock the ledger. A denial recorded because no mandate chain is available reads no stored revocation, so it still appends a receipt.

**What an operator can do, in this order:**

1. Keep the database and the signed files as evidence. `handfest audit` refuses the ledger and names the record.
2. If the cause is a wrong or missing verifier, or a key scheme that the installed version lacks, run a version with the right one. Nothing in the ledger needs to change.
3. Otherwise restore a copy that verifies, and compare it with an independently retained checkpoint where one exists. Then record again every genuine revocation issued since.
4. Or start a new ledger. **This resets every quota counter and loses every revocation that is not recorded again.** Record them all again, and consider revoking and reissuing the affected grants.

There is no command that repairs a record or deletes it.

**A running host.** `handfest-mcp` and `handfest-http` answer the first request that meets the record with an error (`-32603`, or `500` with `ledger_error`) and then exit with a failure. A restart succeeds, and the program exits again at the next enforcing request, until the ledger or the verifier is changed. One bad record therefore stops the whole host, for every grant and every caller. `handfest-exec` runs once per command and refuses each one.

### `handfest preview-revocation`

Shows the exact canonical text a revocation would carry, or resolves one timestamp, without signing anything. The two operations are mutually exclusive, take only the options listed here and accept each option once. The command takes no shared signer flag.

**Rendering** builds the canonical `HANDFEST REVOKE v1` text from public values and prints its UTF-8 bytes, including the final LF, as a JSON array of octets.

* `--by-kind <KIND>` — required; `human`, `org`, `agent`, or `service`.
* `--by-name <NAME>` — required; revoking actor display name.
* `--by-key <KEY_ID>` — required; reviewed public `KeyId` of the revoking actor. It selects no signer.
* `--effective <UTC>` — required; `YYYY-MM-DDTHH:MM:SSZ` only. Unix seconds and `now` are refused.
* Target (specify **exactly one**): `--target-key <KEY_ID>` (`<scheme>:<value>`) or `--target-mandate <DIGEST>` (`sha256:<64-lowercase-hex>`).
* `--reason <TEXT>` — optional non-empty revocation reason.

**Timestamp check** prints the Unix second of one operand, using the same parser as the validity options of `sign`, `request` and `revoke`.

* `--timestamp-only <TS>` — required for this operation and excludes every rendering option; RFC 3339 UTC or Unix seconds.

Write a value that starts with a minus sign as one argument with an equals sign, for example `--timestamp-only=-4` or `--reason=-text`.

| Case | Exit status | Output |
| --- | --- | --- |
| Rendering success | 0 | One LF-terminated line on stdout holding a JSON array of integer octets. Empty stderr. |
| `--timestamp-only` success | 0 | One LF-terminated canonical decimal integer on stdout. Empty stderr. |
| `--help` | 0 | Plain-text usage on stdout. |
| Usage error: unknown or duplicate flag, missing flag value, mixed operations, missing rendering option, both or neither target, non-UTF-8 value | 2 | Plain-text diagnostic on stderr. Empty stdout. |
| Refused value: timestamp (an explicit empty value included), actor kind, name, KeyId, mandate ID, reason or rendering | 1 | `error: <message>` on stderr. Empty stdout. |
| Output write or flush failure | 1 | `error: <message>` on stderr where it can still be written. No success status. |

The command only reads its arguments. It opens no home, input file, stdin, ledger, socket, signer, key material or device. A successful preview is neither a grant nor a verified signature. Timestamps cover the core domain from year 0000 through 9999.

### `handfest verify <SIGNED>... [OPTIONS]`
Verifies 1+ signed mandates (root first, leaf last) for cryptographic signatures, canonical bijection, monotonic lattice narrowing, and revocations. Prints `{"status":"verified","hops":N,"chain_ids":[...]}` to `stdout`.
* `<SIGNED>...` — ordered `SignedMandate` JSON files (at least one).
* `--revocation <PATH>` — optional signed revocation JSON file (repeatable).
* `--ledger <PATH>` — optional SQLite ledger whose persisted revocations are also checked (opened read-only).
* `--now <TS>` — optional UTC timestamp used strictly to evaluate revocation timing (`effective_at <= now` and revocation proof `valid_from <= now`; defaults to current UTC time when revocations are present). Because `verify` does not check whether `now` falls inside each mandate's `[valid_from, valid_until)` proof window or `WHERE context.time` predicates, it can report `verified` for an expired envelope; use `handfest check` (or a PEP) to evaluate current authorization.
* `--profile <ID>@sha256:<DIGEST>=<PATH>` — trusted local domain profile definition (repeatable). Required for a profiled chain, whose result gains `"profile":{"id":...,"digest":...}`. Profile failures print `{"code":...,"message":...}` with a `hop` where one mandate is at fault. A profiled chain without its definition is refused before any revocation file or ledger is read.
* **Unsafe error text:** an error message that holds a line feed, another control character or a character that can disguise text is not shown, with or without a profile. `stderr` then has one line, `{"code":"...","message":"Unsafe diagnostic suppressed"}`, with a `hop` where one mandate is at fault. For example, a signed mandate whose `actor_kind` holds a line feed gives the code `signature_verification_failed`, and a `--revocation` file gives `revocation_verification_failed`. If this hides the ID of a stored revocation, `check` and `audit` still name it. The exit code stays `1`.
* **Exit codes:** `0` if structurally valid, narrowed, and unrevoked at `--now`; `1` on any signature, narrowing, or revocation failure.

### `handfest profile-preflight --profile <ID>@sha256:<DIGEST>=<PATH> -- <DRAFT>...`
Checks unsigned mandates (root first, leaf last) as one chain against their [domain profile](../guides/domain-profiles.md) and prints `{"draft_ids":[...]}` to `stdout`. It opens no signer, ledger or clock, and its result is not a verification.
* `<DRAFT>...` — ordered draft files in exact canonical text (at least one), each with the same `PROFILE` clause.
* `--profile <ID>@sha256:<DIGEST>=<PATH>` — trusted local definition (repeatable).
* **Exit codes:** `0` if every draft is valid; `1` with `{"code":...,"message":...}` on `stderr` on any failure.

### `handfest check --ledger <PATH> --chain <FILE>... --actor-key <KEY_ID> --now <TS> (<DIRECT> | <POLICY_MAP>) (--trust-policy <PATH> [--tenant <ID>] | --unpinned) [OPTIONS]`
Evaluates a single request against a mandate chain, records a hash-chained receipt (and updates chain-wide quotas on `Permit`), and prints `{"verdict":"permit"|"deny", ..., "receipt_hash":"sha256:..."}`.
* `--ledger <PATH>` — SQLite ledger path.
* `--chain <FILE>...` — ordered signed mandate JSON files (root first, leaf last).
* `--actor-key <KEY_ID>` — concrete requesting actor key.
* `--now <TS>` — explicit RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
* **Direct mode** (mutually exclusive with `--policy-map`): `--action <ACTION>`, `--resource-kind <KIND>`, `--resource-id <ID>`, optional `--facts <JSON_OR_FILE>` (default `"{}"`).
* **Policy-map mode** (shared schema with `handfest-mcp`): `--policy-map <PATH>`, `--tool-name <NAME>`, optional `--tool-input <JSON_OR_MINUS>` (`"-"` reads raw UTF-8 JSON from `stdin`; default `"{}"`).
* Trust choice, **exactly one** required:
  * `--trust-policy <PATH>` — apply the [trust policy](trust-policy.md) in this JSON file, with `--tenant <ID>` if it is multi-tenant.
  * `--unpinned` — run without one: no owner binding and no evidence requirement.
  * Neither, both or an unusable policy prints `{"error":"trust_config_failed","code":"...","message":"..."}` on `stderr` before the ledger is opened. See the [startup codes](trust-policy.md#startup-codes).
* `--require-existing-ledger` — fail closed with structured JSON (`{"error":"ledger_open_failed","code":...}`) if the ledger does not already exist and have a valid schema.
* `--revocation <PATH>` — extra signed revocation file (repeatable).
* `--witness <none|ots>` — external checkpoint witness (default: `none`; `ots` requires `--features witness-ots`).
* A chain in which every mandate has the same `PROFILE` clause is denied with `profile_context_required`. If only some have one, or two differ, the reason is `hop N -> M: attenuation check failed: profile mismatch: ...`. A stored revocation that does not authenticate stops the command before either, and a genuine one that applies to a sound chain is the reason given first. A mandate outside its time window and an actor key that is not the last mandate's actor are also reported before `profile_context_required`.
* **Exit codes:** `0` on `Verdict::Permit`; `1` on `Verdict::Deny` or any input/ledger/verification error.

### `handfest audit --ledger <PATH> [OPTIONS]`
Opens the SQLite ledger strictly read-only, runs full schema/integrity/hash-chain/revocation/quota verification, and prints `{"status":"ok","verified_receipts":N, ...}` to `stdout`.
* `--ledger <PATH>` — SQLite ledger path.
* `--actor-key <KEY_ID>` — also compute and include a `track_record` projection.
* `--verify-witness` — verify all persisted witness proofs in `<canonical_ledger_path>.checkpoints.jsonl` and check consistency between the SQLite ledger and its sidecar against one atomic snapshot (catching ledger-only rollback or truncation; emits structured JSON `{"error":"witness_verification_failed","code":...}` on `stderr` if verification fails).
* `--expected-checkpoint <sha256:...>` — optional independently retained operator checkpoint pin matching the latest `record_hash` or `checkpoint_digest` (requires `--verify-witness`; **required** to defend against joint rollback or whole-file replacement of *both* the SQLite database and its `.checkpoints.jsonl` sidecar).
* **Exit codes:** `0` on clean audit; `1` on tamper, rollback, missing sidecar, or verification error.
* **Beside a writer:** a read waits about 5 seconds for a busy ledger and then reports it as busy. A slow disk can make a single file operation, and so the command, take longer. A ledger whose writer crashed before it finished is refused as needing recovery.
* **Known limit:** if a writer crashes after the audit has opened the ledger, the audit looks for that writer in the system's lock table for half a second. The table can omit entries, and on a stalled disk or a very busy ledger the audit may look only twice. If both looks miss the audit's own lock, it reads the last committed and verified data and does not report that recovery is needed. It never reads uncommitted data. Decisions do not use this path.
* **Where the lock table proves nothing:** this holds in most containers (any process ID namespace but the system's first one), on systems other than Linux, and on Linux filesystems for which the table names another device than the file does, such as btrfs subvolumes and some overlay mounts. The table then cannot show that a writer is gone. A leftover journal that holds data but no valid header, because the header never reached the disk, then gets a different answer. An empty or all-zero journal is no obstacle anywhere.
  * a new audit waits 5 seconds for the journal to clear and then fails with a storage error that starts `writer not established:` and says that the journal may need recovery;
  * an audit that has already opened the ledger returns the last committed and verified data at once, without the half second of looks, and does not report the journal.

  A leftover journal whose header did reach the disk is refused as needing recovery everywhere.

---

## 2. `handfest-approver`

Out-of-band WYSIWYS signing daemon listening on a restricted Unix domain socket (Unix platforms only).

```text
handfest-approver --socket <PATH> <SIGNER_FLAG> [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--socket <PATH>` | *(required)* | Restricted Unix domain socket path |
| `<SIGNER_FLAG>` | *(required)* | Exactly one of `--key`, `--ssh-key`, `--fido2-cred` (+ `--fido2-device`), `--gpg-key`, `--piv-pubkey` (+ `--piv-module`, `--piv-id`), `--webauthn-p256` (alias `--biometric-key`) |
| `--prompt <auto\|tty\|desktop\|tmux>` | `auto` | Human confirmation backend (on Linux, `auto` selects `desktop` (`zenity`) when `DISPLAY`/`WAYLAND_DISPLAY` is set or falls back to a `tmux` popup on the most recently active eligible attached `tmux` client, failing closed if neither exists; on **macOS**, `auto` always selects `desktop` (`osascript`) even over SSH and fails closed without a reachable GUI session — pass `--prompt tmux` or `--prompt tty` explicitly over SSH into macOS). The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). The standalone terminal prompt (`--prompt tty`) has an open input-handling defect (HF-911); give exactly one answer to each request and do not paste or type ahead. |
| `--timeout-secs <N>` | `60` | Per-request socket and approval timeout in seconds |
| `--anchor-id <ID>` | *(signer default)* | Override default `anchor_id` |
| `--socket-mode <0600\|0660>` | `0600` | Unix socket permission mode (`0600` owner-only or `0660` group-controlled) |

* **Diagnostics & exit codes:** Clap usage/argument errors print plain-text diagnostics to `stderr` and exit `2`; runtime/startup/config/socket errors print plain-text `error: ...` to `stderr` and exit `1` (including on non-Unix platforms); `0` on clean shutdown.

---

## 3. `handfest-mcp`

Drop-in fail-closed MCP stdio JSON-RPC 2.0 proxy with automatic fd-bound chain hot-reload.

```text
handfest-mcp --chain <FILE>... --ledger <PATH> --actor-key <KEY_ID> --policy-map <PATH> (--trust-policy <PATH> [--tenant <ID>] | --unpinned) [OPTIONS] -- <UPSTREAM_CMD> [ARGS...]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--chain <FILE>...` | *(required)* | Ordered signed mandate JSON files (root first, leaf last); watched for fail-closed hot-reload |
| `--ledger <PATH>` | *(required)* | SQLite receipt & quota ledger path |
| `--actor-key <KEY_ID>` | *(required)* | Concrete requesting actor `KeyId` |
| `--policy-map <PATH>` | *(required)* | `ToolPolicyMap` JSON file |
| `--trust-policy <PATH>` | *(one of these two is required)* | [Trust policy](trust-policy.md) JSON file applied to every decision |
| `--unpinned` | *(one of these two is required)* | Run without a trust policy: no owner binding and no evidence requirement |
| `--tenant <ID>` | *(none)* | Tenant to apply a multi-tenant trust policy for |
| `--now <TS>` | *(system UTC clock)* | Optional fixed RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) |
| `--revocation <PATH>` | *(none)* | Extra signed revocation JSON files (repeatable) |
| `-- <UPSTREAM_CMD>...` | *(required)* | Upstream MCP server executable and arguments |

* **Wire errors:** Denied `tools/call` returns JSON-RPC error `-32001` with `receipt_hash`; parse/protocol/internal errors return `-32700`, `-32600`, `-32601`, or `-32603`.
* **Startup/runtime errors:** Single-line JSON on `stderr`: `{"error":"startup_failed","code":"cli_args|trust_choice_missing|trust_choice_conflict|trust_tenant_forbidden|trust_tenant_invalid|trust_policy_unreadable|trust_policy_too_large|trust_policy_version|trust_policy_invalid|trust_tenant_required|chain_io|chain_invalid|policy_io|policy_invalid|ledger_open|upstream_spawn|runtime_error","message":"..."}`.
* **Exit codes:** `0` on clean session EOF; `1` on startup or fatal runtime/transport error.

---

## 4. `handfest-exec`

Fail-closed, shell-free CLI Policy Enforcement Point spawning allowlisted binaries directly via `std::process::Command` with `.env_clear()` (no shell) and buffering output until child exit.

```text
handfest-exec --chain <FILE>... --ledger <PATH> --actor-key <KEY_ID> --policy-map <PATH> --command <NAME> (--trust-policy <PATH> [--tenant <ID>] | --unpinned) [OPTIONS] -- [CALLER_ARGS...]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--chain <FILE>...` | *(required)* | Ordered signed mandate JSON files |
| `--ledger <PATH>` | *(required)* | SQLite receipt & quota ledger path |
| `--actor-key <KEY_ID>` | *(required)* | Concrete requesting actor `KeyId` |
| `--policy-map <PATH>` | *(required)* | `CliPolicyMap` JSON file |
| `--command <NAME>` | *(required)* | Logical command name defined in `CliPolicyMap` |
| `--trust-policy <PATH>` | *(one of these two is required)* | [Trust policy](trust-policy.md) JSON file applied to every decision |
| `--unpinned` | *(one of these two is required)* | Run without a trust policy: no owner binding and no evidence requirement |
| `--tenant <ID>` | *(none)* | Tenant to apply a multi-tenant trust policy for |
| `--now <TS>` | *(system UTC clock)* | Optional fixed RFC 3339 UTC timestamp |
| `--revocation <PATH>` | *(none)* | Extra signed revocation JSON files (repeatable) |
| `-- [CALLER_ARGS...]` | *(empty)* | Caller flags passed strictly after `--` |

* **Outputs & exit codes:**
  * On `Permit`: buffers child `stdout`/`stderr` until the wrapped binary exits, relays them verbatim, and exits with the wrapped binary's exit code (`0..=255` directly; Unix signal termination mapped to `128 + signal`, e.g. `SIGTERM` → `143`; fallback exit code `1` if the child exit status is unavailable or unrepresentable as a `u8`).
  * On `Deny`: writes structured denial JSON (`reason`, `receipt_hash`) to `stderr` without executing the target binary and exits `1`.
  * On startup/config/secret/exec error: writes single-line JSON `{"error":"exec_error","code":"cli_args|trust_choice_missing|trust_choice_conflict|trust_tenant_forbidden|trust_tenant_invalid|trust_policy_unreadable|trust_policy_too_large|trust_policy_version|trust_policy_invalid|trust_tenant_required|chain_io|chain_invalid|policy_io|policy_invalid|ledger_open|secret_load|exec_failed|runtime_error","message":"..."}` to `stderr` and exits `1`.

---

## 5. `handfest-http`

Fail-closed, loopback-only HTTP/1.1 REST proxy with typed fact extraction and credential injection.

```text
handfest-http --ledger <PATH> --chain <FILE>... --actor-key <KEY_ID> --policy-map <PATH> (--trust-policy <PATH> [--tenant <ID>] | --unpinned) [OPTIONS]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--bind <ADDR:PORT>` | `127.0.0.1:8080` | Loopback socket address (non-loopback addresses are rejected at startup) |
| `--ledger <PATH>` | *(required)* | SQLite receipt & quota ledger path |
| `--chain <FILE>...` | *(required)* | Ordered signed mandate JSON files |
| `--actor-key <KEY_ID>` | *(required)* | Concrete requesting actor `KeyId` |
| `--policy-map <PATH>` | *(required)* | `HttpPolicyMap` JSON file |
| `--trust-policy <PATH>` | *(one of these two is required)* | [Trust policy](trust-policy.md) JSON file applied to every decision |
| `--unpinned` | *(one of these two is required)* | Run without a trust policy: no owner binding and no evidence requirement |
| `--tenant <ID>` | *(none)* | Tenant to apply a multi-tenant trust policy for |
| `--revocation <PATH>` | *(none)* | Extra signed revocation JSON files (repeatable) |
| `--timeout-secs <N>` | `30` | Upstream connect/request timeout in seconds (must be `>= 1`) |
| `--now <TS>` | *(system UTC clock)* | Optional fixed RFC 3339 UTC timestamp |

* **HTTP responses:** `Permit` relays the upstream response; `Deny` returns HTTP `403` JSON with `reason` and `receipt_hash` without contacting upstream; HTTP/1.1 framing, method, size, and version refusals return `400` (Bad Request), `405` (Method Not Allowed), `413` (Payload Too Large), `431` (Request Header Fields Too Large), or `505` (HTTP Version Not Supported); credential/ledger/internal proxy errors return `500`; upstream transport failures return `502`.
* **Startup/runtime errors:** Single-line JSON on `stderr`: `{"error":"startup_failed","code":"cli_args|trust_choice_missing|trust_choice_conflict|trust_tenant_forbidden|trust_tenant_invalid|trust_policy_unreadable|trust_policy_too_large|trust_policy_version|trust_policy_invalid|trust_tenant_required|chain_io|chain_invalid|policy_io|policy_invalid|ledger_open|bind_failed|runtime_error","message":"..."}`.
* **Exit codes:** `0` on clean exit; `1` on startup or fatal listener error.
