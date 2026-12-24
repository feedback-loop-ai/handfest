# Try Handfest with a folder

Give an assistant permission to read files in a test folder for eight hours, up to five times.
You’ll check one file inside the folder and one outside it, then read the record of both decisions.
The last step connects a file server so you can see an allowed request reach a real tool.

Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. [Back up the ledger first](../reference/cli.md#handfest-transition-ledger---ledger-path), and record revocations signed meanwhile before work resumes.

[Build Handfest](../../README.md#install) first. Use a fresh test account and start in the
repository root. These commands create files in `~/.handfest` and `~/handfest-staging`.
You’ll need Bash, `jq`, Python 3 and two terminals. The live file server also needs `npx`.

## 1. Set up the test folder and permission slip

In the first terminal, run these commands to create a sample file and draft the rules for reading it.

```bash
export PATH="$(pwd)/target/release:$PATH"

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

## 2. Start the approver in a second terminal

On a Linux desktop, `--prompt auto` uses Zenity. Without a display it looks for an attached
tmux client. On macOS it opens a desktop prompt even over SSH. Use `--prompt tty` to
review requests directly in this terminal.

The `tmux` popup approves only on one clear answer and denies ambiguous input. The standalone
terminal prompt (`--prompt tty`) approves only on one exact `yes` line that it reads for the
request on screen, and it refuses extra input. Wait for its complete question; what you type is
not shown ([terminal prompt](../reference/cli.md#terminal-prompt)).

```bash
# Start in the repository root.
export PATH="$(pwd)/target/release:$PATH"

# With umask 022, handfest init creates state/ as 0755; --socket-mode 0600 requires 0700.
chmod 700 ~/.handfest/state

handfest-approver \
  --socket ~/.handfest/state/approver.sock \
  --key ~/.handfest/human.key.json \
  --prompt auto
```

## 3. Check two requests and review the decisions

Return to your first terminal. Review the rules in the second terminal or its approval window
before approving. The check for `notes.txt` should pass. The check for `/etc/hosts` should
fail because it falls outside the test folder. Neither check reads the files.

The commands are joined with `&&`, so a refusal skips the rest. Stop there and find the cause before you
continue.

`--unpinned` tells Handfest that you chose to run without a
[trust policy](../reference/trust-policy.md). It then accepts a permission slip signed by any key
and asks for no evidence about the signature. That is enough for this test folder. For real
work, write a policy that names your key and pass it with `--trust-policy`.

The `tmux` popup approves only on one clear answer and denies ambiguous input. The standalone
terminal prompt (`--prompt tty`) approves only on one exact `yes` line that it reads for the
request on screen, and it refuses extra input. Wait for its complete question; what you type is
not shown ([terminal prompt](../reference/cli.md#terminal-prompt)).

```bash
# Request an out-of-band signature over the Unix socket using the live validity window
handfest request \
  --socket ~/.handfest/state/approver.sock \
  --mandate ./draft.handfest \
  --valid-from "${VALID_FROM}" \
  --valid-until "${VALID_UNTIL}" \
  --out ~/.handfest/mandates/root.signed.json &&

# Verify signatures, canonical bijection, lattice narrowing, and revocations
handfest verify ~/.handfest/mandates/root.signed.json \
  --ledger ~/.handfest/state/handfest-ledger.sqlite &&

# Evaluate one permitted call and one out-of-scope call against ~/.handfest/staging-fs-policy-map.json
AGENT_KEY="$(jq -r .agent_key_id ~/.handfest/profile.json)" &&
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)" &&

handfest check \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --chain ~/.handfest/mandates/root.signed.json \
  --actor-key "${AGENT_KEY}" \
  --policy-map ~/.handfest/staging-fs-policy-map.json \
  --tool-name read_file \
  --tool-input "{\"path\":\"${STAGING_DIR}/notes.txt\"}" \
  --now "${NOW}" \
  --unpinned &&

# The second call must be denied. jq shows the denial and fails on any other result.
{ handfest check \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --chain ~/.handfest/mandates/root.signed.json \
  --actor-key "${AGENT_KEY}" \
  --policy-map ~/.handfest/staging-fs-policy-map.json \
  --tool-name read_file \
  --tool-input '{"path":"/etc/hosts"}' \
  --now "${NOW}" \
  --unpinned || true; } | jq -e 'select(.verdict == "deny")' &&

# Read-only tamper-evident audit (use --verify-witness only on ledgers witnessed with
# --witness ots starting from their first Permit or revocation; see quickstart §4.5)
handfest audit \
  --ledger ~/.handfest/state/handfest-ledger.sqlite \
  --actor-key "${AGENT_KEY}"
```

<details>
<summary>Example verification and audit results</summary>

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
  "coverage": {
    "boundary": null,
    "calls": [
      {
        "carried": 0,
        "committed": 1,
        "mandate_id": "sha256:89daa12a0c7eb2c907331149aa4c6a33d24902d637abbcf2437d7f4747e84f8c",
        "stored": 1
      }
    ],
    "format": "v2",
    "history": "complete",
    "sums": []
  },
  "external_coverage": {
    "includes_boundary": false,
    "through_revocation_seq": 0,
    "through_seq": 0,
    "verified": false
  },
  "lost_checkpoints": [],
  "status": "ok",
  "track_record": {
    "actor_key": "ed25519:2e100f453b368d6968362a0b84c54d6b3ecbd78475d9a2e987adbcb19806a8d0",
    "denies": 1,
    "distinct_mandates": 1,
    "first_timestamp": 1797997736,
    "last_timestamp": 1797997736,
    "permits": 1,
    "total_decisions": 2
  },
  "unpublished_checkpoint": null,
  "verified_receipts": 2
}
```

</details>

## 4. Read the sample file through a connected tool

This optional step runs the filesystem server with access to the staging folder only.

```bash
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
            "--unpinned",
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

See the [quickstart](quickstart.md) for hardware keys, revocation and ways to connect an assistant.
