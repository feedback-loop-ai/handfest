#!/usr/bin/env bash
# Measures and verifies a complete fresh-directory 60-second Handfest bootstrap end-to-end
# using compiled binaries in an isolated temporary HANDFEST_HOME (never touching ~/.handfest).
#
# Steps verified:
#   1. handfest keygen + handfest init (0700 dir, 0600 keys, strict public-only profile.json)
#   2. handfest fmt (canonicalize deliberately non-canonical mandate + idempotency check)
#   3. handfest sign (sign with explicit validity window)
#   4. handfest verify (verify signature chain + ledger)
#   5. handfest check (permit in-scope call #1 + deny out-of-scope call #2)
#   6. handfest audit (verify hash-chained receipts)

set -euo pipefail

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
BUDGET_SECS="${HANDFEST_BENCH_BUDGET_SECS:-60}"

if ! [[ "$BUDGET_SECS" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: HANDFEST_BENCH_BUDGET_SECS must be a positive integer, got: $BUDGET_SECS" >&2
  exit 1
fi

TMP_ROOT="$(mktemp -d)"
cleanup() { rm -rf -- "$TMP_ROOT"; }
trap cleanup EXIT

if [[ -z "${HANDFEST_BIN:-}" ]]; then
  if [[ -n "${HANDFEST_BIN_DIR:-}" ]]; then
    HANDFEST_BIN="${HANDFEST_BIN_DIR}/handfest"
  elif [[ -x "$REPO_ROOT/target/release/handfest" ]]; then
    HANDFEST_BIN="$REPO_ROOT/target/release/handfest"
  elif [[ -x "$REPO_ROOT/target/debug/handfest" ]]; then
    HANDFEST_BIN="$REPO_ROOT/target/debug/handfest"
  else
    CARGO_MESSAGES="$TMP_ROOT/cargo-build.jsonl"
    BUILD_TARGET_DIR="${CARGO_TARGET_DIR:-$TMP_ROOT/cargo-target}"
    (
      cd "$REPO_ROOT"
      CARGO_TARGET_DIR="$BUILD_TARGET_DIR" \
        cargo build --bin handfest --locked --offline --message-format=json-render-diagnostics >"$CARGO_MESSAGES"
    )
    HANDFEST_BIN="$(python3 -I - "$CARGO_MESSAGES" <<'PY_BIN'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        target = msg.get("target") or {}
        if "bin" in (target.get("kind") or []) and target.get("name") == "handfest":
            exe = msg.get("executable")
            if isinstance(exe, str):
                print(exe)
                sys.exit(0)
sys.exit(1)
PY_BIN
)"
  fi
fi

if [[ -z "${HANDFEST_BIN:-}" || ! -x "$HANDFEST_BIN" ]]; then
  echo "ERROR: handfest binary not found or not executable: ${HANDFEST_BIN:-<unset>}" >&2
  exit 1
fi

now_ms() {
  python3 -I -c 'import time; print(int(time.monotonic() * 1000))'
}

file_mode() {
  python3 -I -c 'import os, stat, sys; print(f"{stat.S_IMODE(os.stat(sys.argv[1]).st_mode):04o}")' "$1"
}

export HANDFEST_HOME="$TMP_ROOT/handfest-home"
HUMAN_KEY="$TMP_ROOT/human.key.json"
RAW_MANDATE="$TMP_ROOT/mandate.raw.hf"
CANON_MANDATE="$TMP_ROOT/mandate.canon.hf"
SIGNED_MANDATE="$TMP_ROOT/mandate.signed.json"

VALID_FROM="2026-11-28T00:00:00Z"
VALID_UNTIL="2026-11-29T00:00:00Z"
EVAL_NOW="2026-11-28T12:00:00Z"

TOTAL_START_MS="$(now_ms)"
STEP_NAMES=()
STEP_MS=()

record_step() {
  local name="$1"
  local start_ms="$2"
  local end_ms
  end_ms="$(now_ms)"
  STEP_NAMES+=("$name")
  STEP_MS+=("$((end_ms - start_ms))")
}

# --- Step 1: handfest init (local key bootstrap + mode/profile verification) ---
t0="$(now_ms)"
"$HANDFEST_BIN" keygen --out "$HUMAN_KEY" >/dev/null
"$HANDFEST_BIN" init \
  --principal-name "alice" \
  --agent-name "bench-agent" \
  --key "$HUMAN_KEY" > "$TMP_ROOT/init.json"

HOME_MODE="$(file_mode "$HANDFEST_HOME")"
HUMAN_KEY_MODE="$(file_mode "$HUMAN_KEY")"
AGENT_KEY="$HANDFEST_HOME/agent.key.json"
AGENT_KEY_MODE="$(file_mode "$AGENT_KEY")"
PROFILE_JSON="$HANDFEST_HOME/profile.json"
LEDGER_PATH="$HANDFEST_HOME/state/handfest-ledger.sqlite"

if [[ "$HOME_MODE" != "0700" ]]; then
  echo "FAIL: expected HANDFEST_HOME mode 0700, got $HOME_MODE" >&2
  exit 1
fi
if [[ "$HUMAN_KEY_MODE" != "0600" ]]; then
  echo "FAIL: expected human key mode 0600, got $HUMAN_KEY_MODE" >&2
  exit 1
fi
if [[ "$AGENT_KEY_MODE" != "0600" ]]; then
  echo "FAIL: expected agent key mode 0600, got $AGENT_KEY_MODE" >&2
  exit 1
fi

PROFILE_FIELDS="$(python3 -I - "$PROFILE_JSON" "$HUMAN_KEY" "$AGENT_KEY" <<'PY_PROFILE'
import base64, json, os, re, sys

def reject_duplicate_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            sys.stderr.write("FAIL: profile.json contains duplicate JSON keys\n")
            sys.exit(1)
        obj[k] = v
    return obj

with open(sys.argv[1], "r", encoding="utf-8") as fh:
    raw = fh.read()
try:
    data = json.loads(raw, object_pairs_hook=reject_duplicate_keys)
except json.JSONDecodeError:
    sys.stderr.write("FAIL: profile.json is not valid JSON\n")
    sys.exit(1)

expected_keys = {
    "schema",
    "principal_name",
    "principal_key_id",
    "signer_kind",
    "signer_hint",
    "agent_name",
    "agent_key_id",
    "mandates_dir",
    "ledger_path",
    "policy_map_path",
}
if not isinstance(data, dict):
    sys.stderr.write("FAIL: profile.json root must be a JSON object\n")
    sys.exit(1)

extra_count = len(set(data.keys()) - expected_keys)
missing = sorted(expected_keys - set(data.keys()))
if extra_count > 0 or missing:
    sys.stderr.write(
        f"FAIL: profile.json keys did not match strict allowlist (unexpected_count={extra_count}, missing={missing})\n"
    )
    sys.exit(1)

for k in sorted(expected_keys):
    v = data[k]
    if not isinstance(v, str) or not v:
        sys.stderr.write(f"FAIL: profile.json field '{k}' must be a non-empty string\n")
        sys.exit(1)

if data["schema"] != "handfest.profile/v1":
    sys.stderr.write("FAIL: profile.json field 'schema' did not match expected 'handfest.profile/v1'\n")
    sys.exit(1)

lowered_raw = raw.lower()
decoded_values = list(data.values())
decoded_lower = [v.lower() for v in decoded_values]
for key_path in (sys.argv[2], sys.argv[3]):
    with open(key_path, "r", encoding="utf-8") as kfh:
        key_data = json.load(kfh)
    secret_hex = key_data.get("secret_key_hex", "")
    if not isinstance(secret_hex, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", secret_hex):
        sys.stderr.write(f"FAIL: expected 64-hex secret_key_hex in {os.path.basename(key_path)}\n")
        sys.exit(1)
    secret_lower = secret_hex.lower()
    secret_bytes = bytes.fromhex(secret_lower)
    secret_b64 = base64.b64encode(secret_bytes).decode("ascii")
    secret_b64url = base64.urlsafe_b64encode(secret_bytes).decode("ascii").rstrip("=")
    if (
        secret_lower in lowered_raw
        or any(secret_lower in dv for dv in decoded_lower)
        or secret_b64 in raw
        or any(secret_b64 in dv for dv in decoded_values)
        or secret_b64url in raw
        or any(secret_b64url in dv for dv in decoded_values)
    ):
        sys.stderr.write(f"FAIL: profile.json leaked private key material from {os.path.basename(key_path)}\n")
        sys.exit(1)

key_id_re = re.compile(
    r"^(ed25519|ssh-sk-ed25519|ssh-sk-p256|fido2-ed25519|openpgp-ed25519|piv-ed25519):[0-9a-f]{64}$"
)
pk = data["principal_key_id"]
ak = data["agent_key_id"]
if not key_id_re.fullmatch(pk) or not key_id_re.fullmatch(ak) or pk == ak:
    sys.stderr.write("FAIL: invalid principal_key_id or agent_key_id in profile.json\n")
    sys.exit(1)

print(f"{pk}\t{ak}")
PY_PROFILE
)"
IFS=$'\t' read -r PRINCIPAL_KEY_ID AGENT_KEY_ID <<<"$PROFILE_FIELDS"
record_step "1. handfest init (0700 dir, 0600 keys, public profile)" "$t0"

# --- Step 2: handfest fmt (canonicalize deliberately non-canonical mandate) ---
t0="$(now_ms)"
cat <<MANDATE_EOF > "$RAW_MANDATE"
HANDFEST v1
FROM human "alice" (key: ${PRINCIPAL_KEY_ID})
TO agent "bench-agent" (key: ${AGENT_KEY_ID})
DELEGATION max 0 hops
ALLOW git.pr.merge
ON repo "feedback-loop-ai/*"
WHERE resource.ci_status == "passing"
  AND context.time <  ${VALID_UNTIL}
  AND context.time >= ${VALID_FROM}
LIMIT 5 calls
MANDATE_EOF

"$HANDFEST_BIN" fmt "$RAW_MANDATE" > "$CANON_MANDATE"
if cmp -s "$RAW_MANDATE" "$CANON_MANDATE"; then
  echo "FAIL: handfest fmt output was identical to deliberately non-canonical input" >&2
  exit 1
fi
"$HANDFEST_BIN" fmt "$CANON_MANDATE" > "$TMP_ROOT/mandate.canon2.hf"
if ! cmp -s "$CANON_MANDATE" "$TMP_ROOT/mandate.canon2.hf"; then
  echo "FAIL: handfest fmt output is not idempotent" >&2
  exit 1
fi
record_step "2. handfest fmt (canonicalize mandate)" "$t0"

# --- Step 3: handfest sign (sign with validity window) ---
t0="$(now_ms)"
"$HANDFEST_BIN" sign \
  --mandate "$CANON_MANDATE" \
  --key "$HUMAN_KEY" \
  --valid-from "$VALID_FROM" \
  --valid-until "$VALID_UNTIL" \
  --out "$SIGNED_MANDATE" >/dev/null
if [[ ! -s "$SIGNED_MANDATE" ]]; then
  echo "FAIL: handfest sign produced empty output" >&2
  exit 1
fi
record_step "3. handfest sign (validity window)" "$t0"

# --- Step 4: handfest verify (verify signature + ledger) ---
t0="$(now_ms)"
"$HANDFEST_BIN" verify "$SIGNED_MANDATE" --ledger "$LEDGER_PATH" --now "$EVAL_NOW" >/dev/null
record_step "4. handfest verify (signature + ledger)" "$t0"

# --- Step 5: handfest check (permit #1 + deny out-of-scope #2) ---
t0="$(now_ms)"
PERMIT_OUT="$("$HANDFEST_BIN" check \
  --ledger "$LEDGER_PATH" \
  --chain "$SIGNED_MANDATE" \
  --actor-key "$AGENT_KEY_ID" \
  --action "git.pr.merge" \
  --resource-kind "repo" \
  --resource-id "feedback-loop-ai/handfest" \
  --facts '{"resource.ci_status":"passing"}' \
  --now "$EVAL_NOW" \
  --require-existing-ledger \
  --unpinned)"

python3 -I - "$PERMIT_OUT" <<'PY_PERMIT'
import json, sys
data = json.loads(sys.argv[1])
if data.get("verdict") != "permit":
    sys.stderr.write(f"FAIL: expected permit verdict, got {data}\n")
    sys.exit(1)
PY_PERMIT

set +e
DENY_OUT="$("$HANDFEST_BIN" check \
  --ledger "$LEDGER_PATH" \
  --chain "$SIGNED_MANDATE" \
  --actor-key "$AGENT_KEY_ID" \
  --action "git.pr.merge" \
  --resource-kind "repo" \
  --resource-id "untrusted-org/other-repo" \
  --facts '{"resource.ci_status":"passing"}' \
  --now "$EVAL_NOW" \
  --require-existing-ledger \
  --unpinned)"
DENY_RC=$?
set -e

if [[ "$DENY_RC" -eq 0 ]]; then
  echo "FAIL: out-of-scope handfest check unexpectedly exited 0" >&2
  exit 1
fi

python3 -I - "$DENY_OUT" <<'PY_DENY'
import json, sys
data = json.loads(sys.argv[1])
if data.get("verdict") != "deny":
    sys.stderr.write(f"FAIL: expected deny verdict for out-of-scope call, got {data}\n")
    sys.exit(1)
PY_DENY
record_step "5. handfest check (permit + out-of-scope deny)" "$t0"

# --- Step 6: handfest audit (verify hash-chained receipts) ---
t0="$(now_ms)"
AUDIT_OUT="$("$HANDFEST_BIN" audit --ledger "$LEDGER_PATH" --actor-key "$AGENT_KEY_ID")"
python3 -I - "$AUDIT_OUT" <<'PY_AUDIT'
import json, sys
data = json.loads(sys.argv[1])
if data.get("status") != "ok":
    sys.stderr.write(f"FAIL: expected audit status ok, got {data}\n")
    sys.exit(1)
if data.get("verified_receipts") != 2:
    sys.stderr.write(f"FAIL: expected 2 verified receipts, got {data.get('verified_receipts')}\n")
    sys.exit(1)
PY_AUDIT
record_step "6. handfest audit (hash-chained receipts)" "$t0"

TOTAL_END_MS="$(now_ms)"
TOTAL_MS="$((TOTAL_END_MS - TOTAL_START_MS))"
BUDGET_MS="$((BUDGET_SECS * 1000))"

echo "=== Handfest 60-Second Bootstrap Benchmark ==="
for i in "${!STEP_NAMES[@]}"; do
  printf "  %-54s %6d ms\n" "${STEP_NAMES[$i]}" "${STEP_MS[$i]}"
done
TOTAL_SECS="$(python3 -I -c "print(f'{int($TOTAL_MS)/1000:.3f}')")"
echo "--------------------------------------------------------------"
printf "  %-54s %6s s (budget: %ds)\n" "TOTAL" "$TOTAL_SECS" "$BUDGET_SECS"

if [[ "$TOTAL_MS" -gt "$BUDGET_MS" ]]; then
  echo "FAIL: bootstrap elapsed ${TOTAL_SECS}s exceeded ${BUDGET_SECS}s budget" >&2
  exit 1
fi

echo "PASS: fresh-directory bootstrap verified in ${TOTAL_SECS}s (<= ${BUDGET_SECS}s)"
