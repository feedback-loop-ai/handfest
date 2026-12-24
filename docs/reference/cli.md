# Handfest CLI Reference

Verified against the `clap` definitions in `crates/*/src/` at `ef40b08`, with the domain profile options added since by HF-201, the `--candidate` option of `handfest check` added since by HF-205 and the [`handfest upgrade-ledger`](#handfest-upgrade-ledger---ledger-path) command added since by HF-207, and except the [`handfest preview-revocation`](#handfest-preview-revocation) entry, which was also added later and is compared with the built command by `crates/handfest-cli/tests/revoke_preview_tests.rs`. All 5 binaries fail closed with deterministic exit codes:

* **`handfest` and `handfest-approver`:** Clap CLI argument/usage errors print plain-text usage diagnostics to `stderr` and exit **`2`** (`--help` / `--version` exit `0`). Runtime errors print plain-text `error: <message>` to `stderr` and exit **`1`**, except command-specific structured JSON errors (`handfest check` trust choice and policy failures (`trust_config_failed`), `handfest check --policy-map` mapping failures, `handfest verify`, `sign`, `fmt` and `profile-preflight` profile failures and suppressed unsafe messages, `handfest check --require-existing-ledger`, `handfest audit --verify-witness`, `handfest transition-ledger`, `handfest upgrade-ledger`, `handfest repair-checkpoint`, `handfest check --capture` and the trust files of `handfest replay`). `handfest replay` exits **`0`** only where every decision is reproduced and **`10`** to **`14`** for its [other results](decision-replay.md#results). `handfest` emits structured JSON on `stdout` for `init`, `verify`, `check`, `audit`, `transition-ledger`, `upgrade-ledger`, `repair-checkpoint`, `replay`, `revoke`, the `preview-revocation` rendering, and `keygen`/`sign`/`request` (without `--out`), and plain text for `fmt`, `keyid`, the `preview-revocation` timestamp check, and `keygen`/`sign`/`request` with `--out`.
* **`handfest-mcp`, `handfest-exec`, and `handfest-http`:** Intercept CLI parse failures as well as runtime/startup errors, emitting single-line structured JSON (`startup_failed` / `exec_error`) on `stderr` and exiting **`1`** (`--help` / `--version` exit `0`).

---

## Binaries Overview

| Binary | Crate | Purpose |
| --- | --- | --- |
| `handfest` | `handfest-cli` | Format, keygen, keyid, init, sign, request, revoke, preview-revocation, verify, check and audit mandates, transition a v1 ledger (`transition-ledger`), let a v2 ledger record operation identities (`upgrade-ledger`), repair an unpublished checkpoint (`repair-checkpoint`) and replay recorded decisions (`replay`) |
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

**A ledger that does not open.** A ledger of an earlier layout is refused in one line, with the path quoted. Other failures to open a ledger print the path as given, so a path with a line break splits that message. This applies to `check`, `init`, `revoke`, `audit`, `verify`, `transition-ledger`, `upgrade-ledger` and `repair-checkpoint`, and to `handfest-mcp`, `handfest-exec` and `handfest-http`. Where the message is a JSON string, the line break is escaped.

### `handfest fmt <FILE>`
Parses a `HANDFEST v1` mandate file and prints its unique canonical text to `stdout`. A draft may state a [limit over a period](windowed-limits.md) in any unit, and the canonical text uses the largest that fits.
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
* An existing v1 ledger is refused with the `transition-ledger` command. The ledger stays unchanged and no profile is written, but directories and the agent key may already have been created.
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

**Order with `--ledger`.** The command first opens the ledger. One that cannot be opened, a v1 ledger included, stops it before the signing key or device is touched and before `--out` is written. It then signs. With `--out`, it writes that file before it records the revocation and prints the summary after recording succeeds, so the file alone does not show that the revocation was recorded. Without `--out`, it records first and prints the envelope only after recording succeeds. If recording fails, it prints no envelope.

**Before a transition.** A revocation that arrives while a v1 ledger waits for its transition can still be signed: run `revoke` with `--out` and without `--ledger`. `verify --revocation` accepts the file, and nothing is permitted from the ledger meanwhile. No command imports a signed file. After the transition, and before work resumes, run `revoke --ledger` with the same target, `--effective` time and signer.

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
* `--out <PATH>` — write `SignedRevocation` JSON to `<PATH>`. With `--ledger`, it refuses the ledger, its SQLite sidecars, the checkpoint log and every staged, copied, retained or set-aside checkpoint file beside it, given directly, through a symbolic link or as a hard link, and it refuses when the log's directory cannot be listed.
* `--witness <none|ots>` — external checkpoint witness backend (default: `none`; `ots` requires `--ledger` and `--features witness-ots`).
* **Stdout:** With `--out`, prints a JSON recording summary (`{"recorded_in_ledger":true|false,"revocation_id":"sha256:...","status":"revoked"}`); without `--out`, prints the full `SignedRevocation` JSON envelope.
* **Exit codes:** `0` on success; `1` on error.

#### A ledger refused because of a stored revocation

`handfest check`, `handfest-mcp`, `handfest-http` and `handfest-exec` authenticate every stored revocation with the default registry before each decision and early denial, and before a tool listing that offers any tool. They have no flag to choose another verifier or to skip one. If a record fails, nothing is decided, recorded or charged, whether or not the record concerns the request. The refusal names the record:

```text
error: ledger evaluation failed: ledger integrity error: stored revocation sha256:<id> at seq <n> failed authentication: <reason>
```

`handfest verify --ledger`, `handfest audit` and `handfest init` refuse the same ledger as `stored revocation sha256:<id> failed cryptographic verification: <reason>`. `handfest upgrade-ledger`, and `handfest transition-ledger` on a v1 ledger, refuse it with the code `revocation_rejected`. The structural reads of the library still work on it. See [authentication of stored revocations](revocation-authentication.md).

`handfest revoke --ledger` checks its own new signature, but it does not authenticate the records already stored. Recording another revocation therefore succeeds and does not unblock the ledger. A denial recorded because no mandate chain is available reads no stored revocation, so it still appends a receipt.

**What an operator can do, in this order:**

1. Keep the database and the signed files as evidence. `handfest audit` refuses the ledger and names the record.
2. If the cause is a wrong or missing verifier, or a key scheme that the installed version lacks, run a version with the right one. Nothing in the ledger needs to change.
3. Otherwise restore a copy that verifies, and compare it with an independently retained checkpoint where one exists. Then record again every genuine revocation issued since. A restored copy also has the older quota counters, so budget that was spent since is available again. It has also forgotten the [operation identities](operations.md#retention-restored-copies-and-new-ledgers) recorded since, so a host with an outbox must compare it with the ledger before any retry.
4. Or start a new ledger. **This resets every quota counter and loses every revocation that is not recorded again.** It also forgets every operation identity, with the same duty for the host. Record all revocations again, and consider revoking and reissuing the affected grants.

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
* **Unsafe error text:** an error message that holds a line feed, another control character or a character that can disguise text is not shown, with or without a profile. `stderr` then has one line, `{"code":"...","message":"Unsafe diagnostic suppressed"}`, with a `hop` where one mandate is at fault. For example, a signed mandate whose `actor_kind` holds a line feed gives the code `signature_verification_failed`, and a `--revocation` file gives `revocation_verification_failed`. If this hides the ID of a stored revocation, `audit` still names it, and so does `check` on a version 2 ledger. The exit code stays `1`.
* **Exit codes:** `0` if structurally valid, narrowed, and unrevoked at `--now`; `1` on any signature, narrowing, or revocation failure.

### `handfest profile-preflight --profile <ID>@sha256:<DIGEST>=<PATH> -- <DRAFT>...`
Checks unsigned mandates (root first, leaf last) as one chain against their [domain profile](../guides/domain-profiles.md) and prints `{"draft_ids":[...]}` to `stdout`. It opens no signer, ledger or clock, and its result is not a verification.
* `<DRAFT>...` — ordered draft files in exact canonical text (at least one), each with the same `PROFILE` clause.
* `--profile <ID>@sha256:<DIGEST>=<PATH>` — trusted local definition (repeatable).
* **Exit codes:** `0` if every draft is valid; `1` with `{"code":...,"message":...}` on `stderr` on any failure.

### `handfest check --ledger <PATH> (--chain <FILE>... | (--candidate <FILE>...)...) --actor-key <KEY_ID> --now <TS> (<DIRECT> | <POLICY_MAP>) (--trust-policy <PATH> [--tenant <ID>] | --unpinned) [OPTIONS]`
Evaluates a single request against a mandate chain, records a hash-chained receipt (and updates chain-wide quotas on `Permit`), and prints `{"verdict":"permit"|"deny", ..., "receipt_hash":"sha256:..."}`.
* `--ledger <PATH>` — SQLite ledger path.
* `--chain <FILE>...` — ordered signed mandate JSON files (root first, leaf last). A repeated `--chain` extends the same chain.
* `--candidate <FILE>...` — instead of `--chain`: one of several chains, of which the command charges one. See [several candidate chains](#several-candidate-chains). Exactly one of the two options is required. Both or neither is a usage error (exit `2`).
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
* `--capture <DIR>` — keep a [record](decision-replay.md) of the decision in this private directory. A permit whose record fails is not printed, and exits `1` with `capture_failed` on `stderr`; its charges stay. With `--candidate` it is a usage error (exit `2`), because a record holds one chain.
* `--witness <none|ots>` — external checkpoint witness (default: `none`; `ots` requires `--features witness-ots`).
* A chain in which every mandate has the same `PROFILE` clause is denied with `profile_context_required`. If only some have one, or two differ, the reason is `hop N -> M: attenuation check failed: profile mismatch: ...`. A stored revocation that does not authenticate stops the command before either, and a genuine one that applies to a sound chain is the reason given first. A mandate outside its time window and an actor key that is not the last mandate's actor are also reported before `profile_context_required`.
* **Exit codes:** `0` on `Verdict::Permit`; `1` on `Verdict::Deny` or any input/ledger/verification error.

#### Several candidate chains

An actor who holds several independent chains can offer them together. **Each `--candidate` is one chain**, root first, so `--candidate a.json b.json --candidate c.json` offers a chain of two mandates and a chain of one. Every other option works as with `--chain`, except that `--capture` is refused. Chains are never combined: one whole chain permits the request, or none does.

```bash
handfest check --ledger ledger.sqlite --actor-key "$ACTOR" --now 2026-11-24T18:00:00Z --unpinned \
  --action pay.transfer --resource-kind account --resource-id ops-main --facts '{"resource.amount":20.5}' \
  --candidate team-root.json team-child.json \
  --candidate project-root.json
```

**The order.** The chains are compared by their mandate IDs, from the root, as raw bytes. That is the order of the `sha256:` texts that `handfest verify` prints as `chain_ids`. A chain that is the beginning of another comes first. The command charges the first chain in this order that permits the request, whatever the order of the options and the names of the files. The IDs depend only on the signed texts, so you can compute the order before you make a request. It is a fixed order and not a preference: it does not choose the oldest, narrowest or least used grant.

**What the request decides.** A request cannot name the grant that it wants spent. Its content does decide which chains can serve it. Whoever controls an amount or a resource can make an earlier chain ineligible, and a later one is then charged. They cannot pass over a chain that is eligible.

**Skipped chains.** A chain is skipped, and charged nothing, when the gate or the trust policy denies the request on that chain alone: it is expired, not yet valid or revoked, it ends at another actor, its action, resource or conditions do not fit, a limit is used up, the usage of a [limit over a period](windowed-limits.md) is unknown, or the policy does not admit its root or evidence. A revocation stops only the chains that it applies to, so another chain can still permit the request. To stop an actor, revoke every chain, or revoke the actor's key with a signer that has this right on every chain.

**Refused requests.** Every other fault refuses the whole request, whichever chain it is on. Nothing is then decided, recorded or charged, and no other chain is tried:

* there are more than 16 candidates, or more than 64 mandates in all, counted with repeats. The files are counted before one is read;
* two candidates are the same sequence of mandate IDs, as when one file is given twice, or a renewed envelope beside the old one;
* a file cannot be read, or an envelope is malformed or does not verify;
* a chain is unsound: its first mandate has a parent, or a later one widens or does not link. `--chain` records a denial for such a chain, and `--candidate` does not. Two roots in one `--candidate` are refused for the same reason;
* a mandate has a `PROFILE` clause;
* a revocation, trust policy, witness or ledger is unusable, a stored revocation does not authenticate, a counter of any candidate cannot be read, or the history of a grant with a [limit over a period](windowed-limits.md#errors-that-decide-nothing) contradicts its counters or cannot be decoded;
* the chosen chain cannot be recorded or charged.

The message names a faulty candidate by its position, from 0, and its first file:

```text
error: candidate 0: attenuation_failed hop=1 (first file 'team-root.json')
```

**Output.**

| Decision | `stdout` | Exit |
| --- | --- | ---: |
| Permit | `{"verdict":"permit","receipt_hash":"sha256:...","chain_ids":[...]}`, with the IDs of the charged chain | `0` |
| No chain permits, two or more offered | `{"verdict":"deny","reason":"no_eligible_grant [...]","receipt_hash":"sha256:...","candidates":[{"chain_ids":[...],"code":"PredicateFailed"},...]}` | `1` |
| Denial, one offered | What `--chain` prints | `1` |
| Refused request | Nothing. The message is on `stderr` | `1` |

`candidates` lists every chain in the order above with the name of its [refusal code](decision-receipts.md#closed-refusal-code-table). A `TrustPolicy` entry also has `denial`, the policy's own text. No entry quotes a fact or a condition. The list therefore shows the caller why each offered chain was refused. A permit shows that every offered chain before the charged one was ineligible, but not why. See [what the ledger records](decision-receipts.md#decisions-over-several-candidate-chains).

**Who chooses the candidates.** Take the files from a place that the requesting actor cannot write. Offering a chain offers its whole authority: a parent offered beside its narrower child permits what the child does not.

**Only `check` has this option.** `handfest-mcp`, `handfest-exec`, `handfest-http`, `handfest request`, `handfest verify` and the approver take one chain. An earlier `handfest` refuses `--candidate` as an unknown option. A server can use `authorize_candidates` of `handfest-pep`, which makes and records the same choice, or [`authorize_operation`](operations.md), which does so once for an operation identity.

### `handfest audit --ledger <PATH> [OPTIONS]`
Opens the SQLite ledger strictly read-only, runs full schema/integrity/hash-chain/revocation/quota verification, with the [operation identities](operations.md#what-an-audit-shows) of an upgraded ledger, and prints `{"status":"ok","verified_receipts":N, ...}` to `stdout`. It compares the counters with the receipts and judges no limit, neither over a lifetime nor [over a period](windowed-limits.md).
* `--ledger <PATH>` — SQLite ledger path.
* `--actor-key <KEY_ID>` — also compute and include a `track_record` projection.
* `--verify-witness` — verify all persisted witness proofs in `<canonical_ledger_path>.checkpoints.jsonl` and check consistency between the SQLite ledger and its sidecar against one atomic snapshot (catching ledger-only rollback or truncation; emits structured JSON `{"error":"witness_verification_failed","code":...}` on `stderr` if verification fails).
* `--expected-checkpoint <sha256:...>` — optional independently retained operator checkpoint pin matching the latest `record_hash` or `checkpoint_digest` (requires `--verify-witness`; **required** to defend against joint rollback or whole-file replacement of *both* the SQLite database and its `.checkpoints.jsonl` sidecar).
  * **Recomputing `checkpoint_digest`.** It is the SHA-256 of a prefix followed by the fields of the record's `checkpoint`: `receipt_seq`, `receipt_hash`, `revocation_seq`, one byte `00` without a `revocation_tip_hash` or `01` and that hash with one, and `timestamp`. A checkpoint that has a `ledger_tip_hash`, as every checkpoint of a v2 ledger does, uses the prefix `handfest-v2-checkpoint\0` and ends with that hash. One without it, from a v1 ledger, uses `handfest-v1-checkpoint\0`. Numbers are eight bytes, big-endian, and hashes are 32 raw bytes. Both kinds can stand in one log.
* **Exit codes:** `0` on clean audit; `1` on tamper, rollback, missing sidecar, an unpublished or lost checkpoint record with `--verify-witness`, or verification error.
* **Beside a writer:** a read waits about 5 seconds for a busy ledger and then reports it as busy. A slow disk can make a single file operation, and so the command, take longer. A ledger whose writer crashed before it finished is refused as needing recovery.
* **Beside a witnessed write, a transition, an upgrade, an identified call or a repair:** each holds the ledger's lock to its end, so an audit waits and then reads all of its result or none of it. After about 5 seconds the audit reports the ledger as busy. A witnessed write holds the lock until its checkpoint is in the log. An audit that is open during a transition (`transition-ledger`) or an upgrade (`upgrade-ledger`) reads the changed ledger afterwards. A ledger in write-ahead-log mode cannot be audited. Its transition ends that mode, and on a v2 ledger any `handfest check` does.
* **After an interrupted write:** a program killed before its commit can leave a journal that SQLite itself reads past. Audit then refuses the ledger, as above, and so does `verify --ledger`, until the next write is recorded in it. Opening the ledger or running `repair-checkpoint` does not clear such a journal. One killed after its commit leaves a journal that hides nothing, and audit reads the ledger with the write in it.
* **Known limit:** if a writer crashes after the audit has opened the ledger, the audit looks for that writer in the system's lock table for half a second. The table can omit entries, and on a stalled disk or a very busy ledger the audit may look only twice. If both looks miss the audit's own lock, it reads the last committed and verified data and does not report that recovery is needed. It never reads uncommitted data. Decisions do not use this path.
* **Where the lock table proves nothing:** this holds in most containers (any process ID namespace but the system's first one), on systems other than Linux, and on Linux filesystems for which the table names another device than the file does, such as btrfs subvolumes and some overlay mounts. The table then cannot show that a writer is gone. A leftover journal that holds data but no valid header, because the header never reached the disk, then gets a different answer. An empty or all-zero journal is no obstacle anywhere.
  * a new audit waits 5 seconds for the journal to clear and then fails with a storage error that starts `writer not established:` and says that the journal may need recovery;
  * an audit that has already opened the ledger returns the last committed and verified data at once, without the half second of looks, and does not report the journal.

  A leftover journal whose header did reach the disk is refused as needing recovery everywhere.

Audit changes no file. Beside `status`, `verified_receipts` and the other fields it reports:

| Field | Meaning |
| --- | --- |
| `coverage.format`, `coverage.history` | `v1` or `v2`, and `complete` or `partial`. Only `complete` means that every charge was reconciled with a receipt. `status: "ok"` means that the checks passed, not that history is whole. |
| `coverage.boundary` | Position and hash of the last v1 receipt of a transitioned ledger, or `null` |
| `coverage.calls`, `coverage.sums` | For each counter the `carried` amount from before the transition, the `committed` amount of the v2 receipts and the `stored` total. A sum with v1 history is `carried_not_reconstructed`: v1 receipts do not record amounts, so its carried part is not proven. `null` is not zero. |
| `identified_operations` | The number of decisions with an [operation identity](operations.md). Present only when it is above zero |
| `external_coverage` | With `--verify-witness`, the last receipt (`through_seq`) and revocation (`through_revocation_seq`) that a verified checkpoint covers, and whether one carries the ledger tip (`includes_boundary`), which commits to the boundary of a transitioned ledger. Later denials do not fail the audit; a later permit or revocation does. |
| `unpublished_checkpoint` | `null`, or the staged file found: `staged` is `pending`, `committed`, `partial`, `both` or `unreadable`, and `in_ledger` says whether the ledger holds its write. See `repair-checkpoint` below. |
| `lost_checkpoints` | Every retained copy that fails its check, with its `fault`. `null` where audit cannot check. See [Lost saved checkpoint record](#lost-saved-checkpoint-record). |

Plain `audit` reports an unpublished or lost record and still exits `0` when the ledger checks pass. With `--verify-witness` it exits `1`, with code `unpublished_checkpoint` or `published_record_lost` where nothing else fails.

A file name in a JSON field is the exact name. A name that is not UTF-8 is written as one POSIX shell word, and its object then has `"encoding": "shell"`.

### `handfest transition-ledger --ledger <PATH>`

Moves a v1 ledger to the v2 format, in one transaction. Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. There is no automatic transition and no downgrade. Read-only `audit` and `verify --ledger` go on working on a v1 ledger, and every write is refused with one line that ends in the command to run.

**Before the command.** Stop every program that uses the ledger, and copy the ledger with every file beside it. Install all five programs from one release. A ledger that fails its audit is refused, and so is one that holds [a revocation that does not authenticate](#a-v1-ledger-with-a-revocation-that-does-not-authenticate). A checkpoint log that holds OpenTimestamps proofs needs a build with `--features witness-ots`. The log's directory must be writable. Sign revocations that arrive meanwhile with `revoke --out` and without `--ledger`, and record them after the command and before any agent resumes.

**What it does.** Every v1 row, hash, sequence number, revocation and counter is kept. It audits the ledger, authenticates each stored revocation with the default registry, in the same transaction, and verifies the canonical checkpoint log under the strict rule: a permit or revocation later than the last record refuses. It keeps a copy beside the log of each record that is the first to cover a revocation; a refused run leaves none. It writes no checkpoint. Nothing external covers the boundary until a later witnessed permit or revocation is retained, and no command only writes checkpoints. A new ledger starts usage at zero, so do not replace the ledger to avoid the transition. The exception is [a ledger that cannot be upgraded](#a-v1-ledger-with-a-revocation-that-does-not-authenticate).

**Output.** `{"status":"transitioned","coverage":{...}}` and exit `0`, or `{"error":"ledger_transition_failed","code":"...","message":"..."}` on `stderr` and exit `1`, with every row and the log unchanged. A ledger that was in write-ahead-log mode may stay in rollback mode after a refusal.

| Code | Cause |
| --- | --- |
| `missing_ledger` | No file at the path |
| `already_transitioned` | The ledger is in the v2 format, as every new ledger is |
| `pre_revocation_ledger` | The ledger has no revocation history and cannot be transitioned |
| `invalid_ledger` | Unknown layout, failed audit or a checkpoint that disagrees with the ledger |
| `uncovered_checkpoint_tail` | The log leaves a permit or revocation uncovered. The message gives both positions |
| `published_record_lost` | A retained copy is not in the log. See [Lost saved checkpoint record](#lost-saved-checkpoint-record) |
| `unpublished_checkpoint` | A staged checkpoint file is beside the log. The message gives the repair command |
| `checkpoint_name_unavailable` | A needed copy has no room for its name. See [Checkpoint file name limit](#checkpoint-file-name-limit) |
| `revocation_rejected` | A stored revocation does not authenticate. The message names its id and sequence number. See [below](#a-v1-ledger-with-a-revocation-that-does-not-authenticate) |
| `witness_error` | An unsupported, pending or invalid proof, or no verifier for it in this build |
| `storage_error` | A lock, permission or I/O failure. The command waits up to 5 seconds each time it needs a lock, so one that waits twice can take longer. It does not wait to leave write-ahead-log mode while another program has the ledger open |

#### A v1 ledger with a revocation that does not authenticate

Such a ledger cannot be upgraded, nothing else may write to it and no command repairs it. Before the upgrade, `handfest audit` finds the same fault. Keep the ledger and every file beside it unchanged as evidence. Then follow the steps for [a ledger refused because of a stored revocation](#a-ledger-refused-because-of-a-stored-revocation): use a version with the right verifier where that is the cause, or restore a copy that verifies and upgrade that. Otherwise start a new ledger at another path. **A new ledger resets every quota counter and loses every revocation that is not recorded again.** Record them all again before work resumes, and consider revoking and reissuing the affected grants. This is the one case in which a new ledger stands in for the upgrade.

#### Checkpoint logs and library hosts

**A short checkpoint log.** For a strictly witnessed ledger, first establish why the log is short. Then move the log aside together with every `<log>.published-*` file, into one folder, keep them and run the command again, which then claims no coverage. This is never the answer to `published_record_lost`.

**Hosts that use the library.** A host that batches checkpoints under `BatchEvery` has a healthy log that leaves writes uncovered. It must transition through `SqliteLedger::transition` with its own policy and must keep its log. A host whose writers keep their log at another path must also transition through the library and name that log, since the command then claims no coverage and keeps no copy.

### `handfest upgrade-ledger --ledger <PATH>`

Lets a v2 ledger record operation identities, so that a Rust host can make [identified calls](operations.md) on it. The upgrade adds one table in one transaction and keeps every record, hash, counter and checkpoint. A ledger that takes no identified call needs no upgrade, and a new ledger is not upgraded.

**Before the command.** Stop every program that uses the ledger, and copy the ledger with every file beside it. Install all programs from one release: a program from before this command refuses an upgraded ledger whole and writes nothing to it. Start the programs after the command. **There is no way back.** A restored copy forgets every charge and identity made since. A v1 ledger needs `handfest transition-ledger` first.

The command audits the whole ledger and authenticates every stored revocation with the default registry, once before it writes anything and again under the lock of the change. It audits the ledger once more after the change. It reads no checkpoint log and writes no checkpoint.

* **Success:** exit `0` and `{"status":"upgraded","coverage":{...}}` on `stdout`. `coverage` has the fields that `handfest audit` prints.
* **Failure:** exit `1` and `{"error":"ledger_upgrade_failed","code":"...","message":"..."}` on `stderr`. Every record, counter and checkpoint is unchanged. A ledger that these checks refuse also keeps its journal mode. If a lock or a storage failure stops the command after them, a ledger in write-ahead-log mode can be left in rollback mode.

| `code` | Cause |
| --- | --- |
| `missing_ledger` | There is no file at the path |
| `already_upgraded` | The ledger already takes identified calls |
| `transition_required` | A v1 ledger |
| `pre_revocation_ledger` | A ledger from before revocations were stored |
| `invalid_ledger` | An unknown layout, or a ledger that fails its audit |
| `revocation_rejected` | A stored revocation that does not authenticate |
| `storage_error` | A lock, a permission or an I/O failure |

These are errors of the command and not [refusal codes](decision-receipts.md#closed-refusal-code-table) of a receipt. On an upgraded ledger every other command works as before, and `transition-ledger` answers `already_transitioned`.

**Rust hosts:** `SqliteLedger::upgrade` is the same step with your own authenticator. `AuditSnapshot` has the new public field `identified_operations`, so code that builds that struct with a literal must add it.

### `handfest repair-checkpoint --ledger <PATH> [--set-aside-unconfirmed]`

Finishes or sets aside the checkpoint of an interrupted witnessed write. A witnessed write stages its checkpoint beside the log before it commits and publishes it to the log afterwards. If it fails or is killed after its commit, the staged file stays and every later witnessed write is refused until this command has run. So are a witnessed replay of an [identified call](operations.md) and a witnessed check for fresh authority. Nothing recovers on its own, and audit only reports the file. Writes without a witness are not affected.

The refused `check` or `revoke` records nothing, prints nothing on `stdout` and exits `1` with this line:

```text
error: ledger '<path>' has an unpublished checkpoint; witnessed writes are refused until it is repaired; run: handfest repair-checkpoint --ledger '<path>'
```

With `--out`, a refused `revoke` has written the signed file; without it, sign again after the repair. The write that failed after its commit names what is known:

| State | What a caller may conclude |
| --- | --- |
| Committed | The write is recorded. A revocation is stored and needs no new revoke unless the ledger is restored from an older copy |
| Committed, with an error reported | The write is in the ledger and its durability is not confirmed. Audit after repair |
| Committed, not marked | The write is in the ledger. After any restore of the ledger, revoke again |
| Unknown | The ledger could not be read. Audit after repair, and revoke again if the revocation is absent or after any restore |

**Output.** Exit `0` with one object: `status`, `record_hash`, `retained_file`, `through_seq`, `through_revocation_seq` and `uncovered_tail`. The `status` is `published` (the ledger holds the write and its record is now in the log), `already_published` (the log already held it), `set_aside` (the file was moved, not deleted) or `nothing_to_repair`. The command deletes no record: it keeps a copy of each one that it moves. It checks the structure of the ledger and no revocation signature, so its success says nothing about them; every later decision still [authenticates each one](revocation-authentication.md).

A failure exits `1` with `{"error":"checkpoint_repair_failed","code":"...","message":"..."}` on `stderr`.

| Code | What to do |
| --- | --- |
| `missing_ledger`, `invalid_ledger`, `invalid_log` | Restore the file from a copy that passes its audit |
| `invalid_staged_record` | Follow [Unreadable unpublished checkpoint](#unreadable-unpublished-checkpoint) |
| `committed_record_not_in_ledger` | The ledger lacks a write that committed. No option overrides this. Restore a ledger copy that holds the write. A revocation that cannot be restored must be recorded again before work resumes |
| `ledger_restored_or_altered` | The ledger lacks more than the write itself, so it was restored or altered. No option overrides this. Restore a ledger copy that holds the write |
| `unconfirmed_record_not_in_ledger` | The ledger lacks only the unconfirmed write. Establish that the ledger was not restored from an older copy, then use `--set-aside-unconfirmed` |
| `published_record_lost` | Follow [Lost saved checkpoint record](#lost-saved-checkpoint-record) |
| `checkpoint_name_unavailable` | Follow [Checkpoint file name limit](#checkpoint-file-name-limit) |
| `storage_error` | Lock, permission or I/O failure. The staged file keeps its path |

`--set-aside-unconfirmed` is offered only where the ledger lacks nothing but the unconfirmed write's own entry. On a ledger that was restored to just before that write, setting the record aside removes the only live sign that the write is gone. A write that an earlier program interrupted is not covered, and earlier programs ignore an unpublished record. Whoever can write the ledger's directory can delete it.

#### Unreadable unpublished checkpoint

No command clears a staged file that repair cannot read as one record. These steps are manual, keep the file and end only the refusal that it caused.

1. Stop every program that uses the ledger. Copy the ledger, the log and every `<log>.*` file to a safe place. Delete nothing. Where the file cannot be read for want of permission or ownership, correct its mode and owner first, giving no wider access than the log's, and run `repair-checkpoint` again. Go on only if it still refuses once the file can be read.
2. Confirm that `repair-checkpoint` refuses with `invalid_staged_record`. Never do this to a file that repair can read, which audit reports as `pending` or `committed`. Find out how the file was damaged.
3. Move the file, unchanged, into a new folder beside the ledger, such as `<log>.investigated/`, with a note of the reason. Where both staged files exist, move only one that repair cannot read. Where both are readable records, both stay and there is no documented step.
4. Run `repair-checkpoint` again. Before any caller resumes, record again every revocation that the ledger lacks.
5. Confirm with `audit --verify-witness`, then restart the callers.

Where the file was the only record of a committed permit or revocation, strict witnessed writes stay refused because that write is uncovered. So do witnessed replays of identified calls and checks for fresh authority.

#### Lost saved checkpoint record

Handfest keeps a copy, `<log>.published-<sha256>`, of each published record that is the first to cover a revocation, and of each record that repair publishes. Witnessed writers, repair and the transition make them. If the log no longer holds the record of a copy, every witnessed write, witnessed audit, witnessed replay of an identified call and witnessed check for fresh authority is refused with a message that names the copy. The faults are `not_in_log` (the log lacks the record), `malformed` (the copy is damaged or misnamed), `unreadable` (the copy cannot be read) and `not_regular_file`.

The cost is one small file for each such record, and each is read on every witnessed operation. Keep signed revocation files: a copy holds hashes, not the revocation. Whoever moves a log aside must move its copies with it.

No command performs these steps.

1. Stop every program that uses the ledger. Copy the ledger, the log and every `<log>.*` file to a safe place. Delete nothing. Before anything is moved, correct the mode and owner of any file that cannot be read for want of them, giving no wider access than the log's, and run `handfest audit` again. Only a file that still fails once it can be read takes the steps below.
2. Find out why the record is gone: a failed sync, a restored older log or ledger, or an edit. `handfest audit` lists every faulty copy.
3. Put the record back where possible. Restore a ledger and a log that hold it. Or, where the ledger holds the write and the log ends with the record just before the lost one, append the copy's bytes to the log, or the rest of them where the log ends in part of that line, and sync the log. The copy stays. Confirm with `audit --verify-witness`.
4. Only where the record cannot be put back, give the protection up. Move the faulty copy, unchanged, into a new folder beside the ledger, such as `<log>.investigated/`, with a note of the reason. If the kept ledger is still in the v1 format, run `handfest transition-ledger` now, or the library transition naming that log: nothing can be recorded in or permitted from that ledger while the transition refuses it. Then, before any caller resumes, record again every lost revocation with the same target, effective time and signer.
5. Confirm with `audit --verify-witness`, then restart the callers.

**Account and access.** Run witnessed writes, `repair-checkpoint` and `transition-ledger` as the account that owns the log, or as one that may set its owner and group. The first witnessed write of a ledger decides the log's owner. A file written by another account keeps that account as owner and loses the group's access where it cannot take the log's group. Each new file takes the log's mode. It is owner-only, whatever the log's mode, where the log or the new file has an access list (a directory's default list included), on macOS, on NFSv4 where the server keeps lists and on a filesystem that cannot say whether a file has one. A reader of the log that is not the owner is then refused `unreadable` until someone grants access to the new files, no wider than the log's, and again for each new one. The one exception is an access list that applies apart from the mode bits, such as an entry that a directory passes to new files on macOS or one that an NFSv4 server keeps. Handfest neither limits nor removes it, and it can give access that the log does not give. Not exercised: macOS, NFSv4, CIFS, FUSE, ZFS and other network or stacked filesystems, mandatory access control labels, and a filesystem that reports no list while it enforces its own, which is not detected.

#### Checkpoint file name limit

The files beside the log add up to 93 bytes to a ledger's file name and 75 to a log's. Where a file name may have 255 bytes, the limits are 162 bytes for the file name of a witnessed ledger and 180 bytes for the log file name of a host with its own path. A smaller filesystem limit lowers both, and the whole path has its own limit. A ledger named with 163 to 237 bytes, and a host's own log named with 181 to 255 bytes, worked with a witness before this change and are now refused until renamed. Writes without a witness are not refused for a long name.

To rename, stop every program that uses the ledger and copy its files. In the same directory rename the ledger file that `--ledger` resolves to, its `-journal`, `-wal` and `-shm` files where present, the log, and every file and folder whose name starts with the log's name followed by a dot, each keeping what follows the old name. A host with its own log path renames that log and the same set. Then point every caller at the new path, run `handfest audit --verify-witness` and restart. Leave no unpublished record, retained copy or set-aside record under the old name.

### `handfest replay --ledger <PATH> --records <DIR> [--accept-trust-policy <PATH>]... [--tenant <ID>]... [--accept-unpinned] [--receipt <HASH>]`

Repeats the decisions that `--capture` recorded, offline, and compares each one with the ledger. It changes no file. At least one accepted trust choice is required.

* **Output:** one JSON report on `stdout` with `result`, `scope`, `checks`, `entries`, `carried_unreconstructed_sums` and `other_files`.
* **Exit codes:** `0` reproduced, `10` mismatch, `11` incomplete, `12` insufficient commitments, `13` unsupported version, `14` unreadable, `1` for trust files that cannot be used (`replay_config_failed` on `stderr`), `2` for usage errors.

What each result proves and does not prove is in [Decision records and offline replay](decision-replay.md).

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
| `--prompt <auto\|tty\|desktop\|tmux>` | `auto` | Human confirmation backend (on Linux, `auto` selects `desktop` (`zenity`) when `DISPLAY`/`WAYLAND_DISPLAY` is set or falls back to a `tmux` popup on the most recently active eligible attached `tmux` client, failing closed if neither exists; on **macOS**, `auto` always selects `desktop` (`osascript`) even over SSH and fails closed without a reachable GUI session — pass `--prompt tmux` or `--prompt tty` explicitly over SSH into macOS). The `tmux` popup approves only on one clear answer and denies ambiguous input. A popup that is closed from outside, or that cannot be confirmed closed, keeps its place: after two of them the process refuses further `tmux` prompts, and the error says to restart it. The standalone terminal prompt (`--prompt tty`) approves only on one exact `yes` line that it reads for the request on screen, and it refuses extra input. Wait for its complete question; what you type is not shown ([terminal prompt](#terminal-prompt)). |
| `--timeout-secs <N>` | `60` | Per-request socket and approval timeout in seconds |
| `--anchor-id <ID>` | *(signer default)* | Override default `anchor_id` |
| `--socket-mode <0600\|0660>` | `0600` | Unix socket permission mode (`0600` owner-only or `0660` group-controlled) |

* **Diagnostics & exit codes:** Clap usage/argument errors print plain-text diagnostics to `stderr` and exit `2`; runtime/startup/config/socket errors print plain-text `error: ...` to `stderr` and exit `1` (including on non-Unix platforms); `0` on clean shutdown.

### Terminal prompt

`--prompt tty` asks on the approver's own controlling terminal. For each request it takes the terminal, discards what was typed earlier and shows the mandate with this notice:

```text
Typing is not shown. Only one answer is read, and only yes approves.
```

One second later it asks:

```text
Approve and sign this mandate? [yes/N]: 
```

The space at the end appears only when the prompt is listening. Type `yes` and press Enter to approve. The approver then signs only if nothing else arrives for 25 ms, the terminal has its earlier settings back and the accepted line was written in time. It ends with one line:

```text
Accepted. The mandate above is approved for signing.
Not approved: <reason>. Nothing was signed.
```

If the accepted line cannot be completed in time, a not-approved line can follow it. The last line holds. "Accepted" reports your answer; signing can still fail, and the response to the caller says so.

| What happens | Result |
| --- | --- |
| Any input within 25 ms after a `yes` line, or input that still arrives just before the question | Refused as ambiguous |
| `n`, `no`, an empty line or any other line | Refused |
| More than 1024 bytes | Refused |
| Interrupt key or end-of-input key at the question | Refused |
| No answer by the request timeout, or a `yes` whose ending is late | Refused as timed out |
| The approver is in the background, its terminal is in use by another prompt of the process, or its output is stopped (Linux) | Prompt failure. The terminal is left as it was |
| The terminal hangs up, fails, or its settings are changed by someone else | Prompt failure |
| The terminal's settings cannot be restored and confirmed | Prompt failure. The process refuses further terminal prompts until it is restarted |

If you used this prompt before, these things are different:

- Typing is not shown and cannot be corrected.
- Each question appears one second after its mandate, so a request timeout of 1 second can only refuse.
- The interrupt key refuses the request and no longer ends the approver. Before the question it is discarded or refused like other input.
- A missing answer is refused at the request timeout. A late `yes` is a denial and no longer the request-timeout error.
- A hangup is a prompt failure and no longer an end-of-input denial.
- An approver in the background refuses and is no longer stopped. Bring it to the foreground and request again.
- On Linux, a terminal whose output is stopped refuses the request. Resume the output and request again.
- One outcome line follows each exchange that took the terminal.

A script that typed or piped its answer ahead of the question must now wait for the complete question.

Input that had reached the terminal by a request's last clear, after its written question text, never answers that request. The prompt cannot tell who typed an answer, and it does not recognize input that arrives later than that clear as early. The [security model](../security-model.md) lists these limits. If the approver is killed during a request, the terminal can stay without echo, line editing and signal keys; `stty sane` or `reset` recovers it.

Library callers get the same behavior from `TtyPrompt::open_dev_tty`. Its `prompt` has a limit of 60 seconds and `prompt_with_timeout` uses the given one. `TtyPrompt::new` reads the streams that its caller gives it and has no terminal guarantee: no clearing, no window and no deadline.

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
| `--capture <DIR>` | *(off)* | Private directory for a [record](decision-replay.md) of each evaluated decision |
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
| `--capture <DIR>` | *(off)* | Private directory for a [record](decision-replay.md) of each evaluated decision |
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
| `--capture <DIR>` | *(off)* | Private directory for a [record](decision-replay.md) of each evaluated decision |
| `--timeout-secs <N>` | `30` | Upstream connect/request timeout in seconds (must be `>= 1`) |
| `--now <TS>` | *(system UTC clock)* | Optional fixed RFC 3339 UTC timestamp |

* **HTTP responses:** `Permit` relays the upstream response; `Deny` returns HTTP `403` JSON with `reason` and `receipt_hash` without contacting upstream; HTTP/1.1 framing, method, size, and version refusals return `400` (Bad Request), `405` (Method Not Allowed), `413` (Payload Too Large), `431` (Request Header Fields Too Large), or `505` (HTTP Version Not Supported); credential/ledger/internal proxy errors return `500`; upstream transport failures return `502`.
* **Startup/runtime errors:** Single-line JSON on `stderr`: `{"error":"startup_failed","code":"cli_args|trust_choice_missing|trust_choice_conflict|trust_tenant_forbidden|trust_tenant_invalid|trust_policy_unreadable|trust_policy_too_large|trust_policy_version|trust_policy_invalid|trust_tenant_required|chain_io|chain_invalid|policy_io|policy_invalid|ledger_open|bind_failed|runtime_error","message":"..."}`.
* **Exit codes:** `0` on clean exit; `1` on startup or fatal listener error.
