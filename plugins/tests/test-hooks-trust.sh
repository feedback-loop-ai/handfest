#!/usr/bin/env bash
# HF-108 trust policy cases of the hook, the templates and the installer.
# Sourced by test-hooks.sh, which provides the keys, the hook settings and the assertions.

TRUST_CALLS="$TMP_DIR/trust-calls"
TRUST_STAND_IN="$TMP_DIR/trust-stand-in"
TRUST_ERROR="$TMP_DIR/trust-error"

# Stands in for `handfest`: it records each call and always permits. The real binary would refuse
# a missing or doubled choice with the hook's own codes, and so hide a hook that does not.
cat <<STAND_IN_EOF >"$TRUST_STAND_IN"
#!/bin/sh
cat >/dev/null
printf '%s\n' "\$*" >>"$TRUST_CALLS"
printf '{"verdict":"permit","receipt_hash":"sha256:%064d"}\n' 0
STAND_IN_EOF

# Stands in for `handfest` when it refuses to start, with the code in TRUST_CODE.
cat <<'ERROR_EOF' >"$TRUST_ERROR"
#!/bin/sh
cat >/dev/null
printf '{"error":"trust_config_failed","code":"%s","message":"told by the binary"}\n' "$TRUST_CODE" >&2
exit 1
ERROR_EOF
chmod +x "$TRUST_STAND_IN" "$TRUST_ERROR"

# trust_hook [VAR=value...]: one hook call with only the given trust variables.
trust_hook() {
  : >"$TRUST_CALLS"
  HOOK_RC=0
  env -u HANDFEST_UNPINNED "$@" "$HOOK" <<<"$VALID_PAYLOAD" \
    >"$TMP_DIR/stdout.txt" 2>"$TMP_DIR/stderr.txt" || HOOK_RC=$?
}

# trust_accepts <label> <argument> [VAR=value...]: one call reaches the stand-in with the argument.
trust_accepts() {
  local label="$1" argument="$2"
  shift 2
  trust_hook HANDFEST_BIN="$TRUST_STAND_IN" "$@"
  assert_eq "$label rc" "$HOOK_RC" "0"
  assert_eq "$label calls" "$(wc -l <"$TRUST_CALLS" | tr -d ' ')" "1"
  local recorded
  recorded="$(tr ' ' '\n' <"$TRUST_CALLS" | grep -E -- '^--(unpinned|trust-policy|tenant)' | paste -sd ' ' -)"
  assert_eq "$label arguments" "$recorded" "$argument"
}

# trust_refuses <label> <code> [VAR=value...]: the hook itself refuses, before any call.
trust_refuses() {
  local label="$1" code="$2"
  shift 2
  trust_hook HANDFEST_BIN="$TRUST_STAND_IN" "$@"
  assert_eq "$label rc" "$HOOK_RC" "2"
  assert_strict_rfc8259_json_line "$label stderr" "$TMP_DIR/stderr.txt" "d['verdict'] == 'deny' and d['code'] == '$code'"
  assert_eq "$label calls" "$(cat "$TRUST_CALLS")" ""
}

TRUST_POLICY="$TMP_DIR/trust-policy.json"
cat <<POLICY_EOF >"$TRUST_POLICY"
{"schema":"handfest.trust-policy/v1","tenancy":"single","rules":[{"resource_kind":"repo","resource_pattern":"*","actions":["git.pr.merge"],"owners":["$HUMAN_KEY"],"require":[]}]}
POLICY_EOF

# hf108 hook choice, over an existing and an absent ledger
trust_accepts "unpinned alone" "--unpinned" HANDFEST_UNPINNED=1
trust_accepts "policy alone" "--trust-policy=$TRUST_POLICY" HANDFEST_TRUST_POLICY="$TRUST_POLICY"
trust_accepts "policy with unpinned 0" "--trust-policy=$TRUST_POLICY" HANDFEST_TRUST_POLICY="$TRUST_POLICY" HANDFEST_UNPINNED=0
trust_accepts "policy with unpinned empty" "--trust-policy=$TRUST_POLICY" HANDFEST_TRUST_POLICY="$TRUST_POLICY" HANDFEST_UNPINNED=
trust_accepts "policy with tenant" "--trust-policy=$TRUST_POLICY --tenant=acme" HANDFEST_TRUST_POLICY="$TRUST_POLICY" HANDFEST_TENANT=acme
cp "$HANDFEST_LEDGER" "$TMP_DIR/trust-ledger-before.sqlite"
TRUST_ABSENT_LEDGER="$TMP_DIR/trust-absent.sqlite"
BOTH_NAMED="'HANDFEST_TRUST_POLICY' in d['reason'] and 'HANDFEST_UNPINNED' in d['reason']"
for trust_ledger in "$HANDFEST_LEDGER" "$TRUST_ABSENT_LEDGER"; do
  for trust_unpinned in "" 0; do
    trust_refuses "neither choice" "trust_choice_missing" HANDFEST_LEDGER="$trust_ledger" HANDFEST_UNPINNED="$trust_unpinned"
    assert_json "neither choice names both" "$(cat "$TMP_DIR/stderr.txt")" "$BOTH_NAMED"
  done
  trust_refuses "no variable" "trust_choice_missing" HANDFEST_LEDGER="$trust_ledger"
  assert_json "no variable names both" "$(cat "$TMP_DIR/stderr.txt")" "$BOTH_NAMED"
  trust_refuses "both choices" "trust_choice_conflict" HANDFEST_LEDGER="$trust_ledger" HANDFEST_UNPINNED=1 HANDFEST_TRUST_POLICY="$TRUST_POLICY"
  assert_json "both choices name both" "$(cat "$TMP_DIR/stderr.txt")" "$BOTH_NAMED"
done
cmp "$TMP_DIR/trust-ledger-before.sqlite" "$HANDFEST_LEDGER"
[[ ! -e "$TRUST_ABSENT_LEDGER" ]] || { echo "FAIL [choice]: created a ledger" >&2; exit 1; }
pass "hf108 hook choice: neither and both refused before any call, each naming both variables"

# hf108 empty variables, and values that are not UTF-8
trust_accepts "tenant control" "--trust-policy=$TRUST_POLICY --tenant=acme" HANDFEST_TRUST_POLICY="$TRUST_POLICY" HANDFEST_TENANT=acme
for trust_value in "" $'\xff'; do
  trust_refuses "unusable policy" "missing_config" HANDFEST_TRUST_POLICY="$trust_value"
  trust_refuses "unusable policy, unpinned" "missing_config" HANDFEST_TRUST_POLICY="$trust_value" HANDFEST_UNPINNED=1
  trust_refuses "unusable tenant" "missing_config" HANDFEST_TRUST_POLICY="$TRUST_POLICY" HANDFEST_TENANT="$trust_value"
  trust_refuses "unusable tenant, unpinned" "missing_config" HANDFEST_TENANT="$trust_value" HANDFEST_UNPINNED=1
done
pass "hf108 empty variables: an unusable policy or tenant variable refused before any call"

# hf108 unpinned value
trust_accepts "unpinned value control" "--unpinned" HANDFEST_UNPINNED=1
for trust_value in true 2 " 1" $'\xff'; do
  trust_refuses "unpinned value" "trust_unpinned_invalid" HANDFEST_UNPINNED="$trust_value"
  trust_refuses "unpinned value, policy" "trust_unpinned_invalid" HANDFEST_UNPINNED="$trust_value" HANDFEST_TRUST_POLICY="$TRUST_POLICY"
  trust_refuses "unpinned value, empty policy" "trust_unpinned_invalid" HANDFEST_UNPINNED="$trust_value" HANDFEST_TRUST_POLICY=
done
pass "hf108 unpinned value: anything but 1, 0 and empty refused before any call"

# hf108 startup codes: from the shipped binary, then every code of the contract
# trust_reports <label> <code> [VAR=value...]
trust_reports() {
  local label="$1" code="$2"
  shift 2
  trust_hook "$@"
  assert_eq "$label rc" "$HOOK_RC" "2"
  assert_strict_rfc8259_json_line "$label stderr" "$TMP_DIR/stderr.txt" "d['verdict'] == 'deny' and d['code'] == '$code'"
}
TRUST_MULTI="$TMP_DIR/trust-multi.json"
sed -e 's/"single"/"multi"/' -e 's/"resource_kind"/"tenant":"acme","resource_kind"/' "$TRUST_POLICY" >"$TRUST_MULTI"
sed -e 's#policy/v1#policy/v2#' "$TRUST_POLICY" >"$TMP_DIR/trust-version.json"
sed -e "s#$HUMAN_KEY#ed25519:*#" "$TRUST_POLICY" >"$TMP_DIR/trust-wildcard.json"
head -c 1048577 /dev/zero | tr '\0' ' ' >"$TMP_DIR/trust-large.json"
trust_reports "absent policy" "trust_policy_unreadable" HANDFEST_TRUST_POLICY="$TMP_DIR/trust-absent.json"
trust_reports "large policy" "trust_policy_too_large" HANDFEST_TRUST_POLICY="$TMP_DIR/trust-large.json"
trust_reports "other schema" "trust_policy_version" HANDFEST_TRUST_POLICY="$TMP_DIR/trust-version.json"
trust_reports "wildcard owner" "trust_policy_invalid" HANDFEST_TRUST_POLICY="$TMP_DIR/trust-wildcard.json"
trust_reports "tenant required" "trust_tenant_required" HANDFEST_TRUST_POLICY="$TRUST_MULTI"
trust_reports "tenant forbidden" "trust_tenant_forbidden" HANDFEST_TRUST_POLICY="$TRUST_POLICY" HANDFEST_TENANT=acme
trust_reports "tenant with unpinned" "trust_tenant_forbidden" HANDFEST_UNPINNED=1 HANDFEST_TENANT=acme
trust_reports "tenant characters" "trust_tenant_invalid" HANDFEST_TRUST_POLICY="$TRUST_MULTI" HANDFEST_TENANT=ac/me
for trust_code in trust_choice_missing trust_choice_conflict trust_tenant_required trust_tenant_forbidden \
  trust_tenant_invalid trust_policy_unreadable trust_policy_too_large trust_policy_version trust_policy_invalid; do
  trust_reports "told $trust_code" "$trust_code" HANDFEST_BIN="$TRUST_ERROR" TRUST_CODE="$trust_code" HANDFEST_UNPINNED=1
  assert_json "told $trust_code reason" "$(cat "$TMP_DIR/stderr.txt")" "d['reason'] == 'told by the binary'"
done
trust_reports "unknown code" "gate_error" HANDFEST_BIN="$TRUST_ERROR" TRUST_CODE=trust_other HANDFEST_UNPINNED=1
pass "hf108 startup codes: each trust_config_failed code reported as its own"

# hf108 template flags, on the installed copies
TRUST_HOME="$TMP_DIR/trust-home"
TRUST_HF_HOME="$TRUST_HOME/handfest config"
mkdir -p "$TRUST_HOME"
HOME="$TRUST_HOME" HANDFEST_HOME="$TRUST_HF_HOME" "$REPO_ROOT/plugins/install.sh" >/dev/null
python3 -I - "$TRUST_HF_HOME" >"$TMP_DIR/trust-policy-path" <<'PY_TRUST_TEMPLATES'
import json, os, sys, tomllib

home = sys.argv[1]
templates = os.path.join(home, "templates")
servers = {}
for name in ("agy-mcp.json", "claude-mcp.json", "dsh-mcp.json"):
    with open(os.path.join(templates, name), encoding="utf-8") as fh:
        servers[name] = json.load(fh)["mcpServers"]["github-handfest"]
with open(os.path.join(templates, "codex-config.toml"), "rb") as fh:
    servers["codex-config.toml"] = tomllib.load(fh)["mcp_servers"]["github_handfest"]
expected = f"{home}/trust-policy.json"
for name, server in servers.items():
    args = server["args"][: server["args"].index("--")]
    assert args.count("--trust-policy") == 1, f"{name} must name one trust policy: {args!r}"
    assert args[args.index("--trust-policy") + 1] == expected, f"{name} names another policy: {args!r}"
    assert not any("unpinned" in arg for arg in args), f"{name} must not run unpinned: {args!r}"
with open(os.path.join(templates, "claude-settings.json"), encoding="utf-8") as fh:
    settings = fh.read()
json.loads(settings)
for choice in ("HANDFEST_TRUST_POLICY", "HANDFEST_UNPINNED", "--trust-policy", "--unpinned"):
    assert choice not in settings, f"claude-settings.json must leave the choice open: {choice}"
print(expected)
PY_TRUST_TEMPLATES
HOOK="$TRUST_HF_HOME/hooks/pre-tool-use.sh" trust_reports "installed hook without a choice" "trust_choice_missing"

# The example policy loads and denies even a grant that covers everything it names.
EXAMPLE_HF="$TMP_DIR/trust-example.hf"
cat <<MANDATE_EOF >"$EXAMPLE_HF"
HANDFEST v1
FROM human "valentin" (key: $HUMAN_KEY)
TO agent "claude:coder" (key: $AGENT_KEY)
DELEGATION max 0 hops
ALLOW git.pr.merge
ON repo "*"
MANDATE_EOF
"$HANDFEST_BIN" fmt "$EXAMPLE_HF" >"$EXAMPLE_HF.canon"
"$HANDFEST_BIN" sign --mandate "$EXAMPLE_HF.canon" --key "$HUMAN_KEY_FILE" --valid-from 2026-11-24T17:00:00Z \
  --valid-until 2026-11-25T01:00:00Z --out "$TMP_DIR/trust-example.signed.json" >/dev/null
trust_check() {
  CHECK_RC=0
  CHECK_OUT="$("$HANDFEST_BIN" check --ledger "$TMP_DIR/trust-example.sqlite" --chain "$TMP_DIR/trust-example.signed.json" \
    --actor-key "$AGENT_KEY" --action git.pr.merge --resource-kind repo --resource-id example-repo --now "$HANDFEST_NOW" "$@")" || CHECK_RC=$?
}
trust_check --unpinned
assert_eq "example control rc" "$CHECK_RC" "0"
trust_check --trust-policy "$TRUST_HF_HOME/templates/trust-policy.example.json"
assert_eq "example policy rc" "$CHECK_RC" "1"
assert_json "example policy decision" "$CHECK_OUT" "d['verdict'] == 'deny' and d['reason'].startswith('trust-policy sha256:') and d['reason'].endswith(' cause=untrusted_owner_root')"
pass "hf108 template flags: every MCP template names the operator's policy, and the example denies"

# hf108 installer keeps policy: absent stays absent, the operator's file stays as it is
TRUST_OPERATOR_POLICY="$(cat "$TMP_DIR/trust-policy-path")"
TRUST_EXAMPLE_COPY="$TRUST_HF_HOME/templates/trust-policy.example.json"
trust_install() {
  rm -f "$TRUST_EXAMPLE_COPY"
  HOME="$TRUST_HOME" HANDFEST_HOME="$TRUST_HF_HOME" "$REPO_ROOT/plugins/install.sh" >/dev/null
  cmp "$REPO_ROOT/plugins/trust-policy.example.json" "$TRUST_EXAMPLE_COPY"
}
for trust_round in 1 2; do
  trust_install
  [[ ! -e "$TRUST_OPERATOR_POLICY" ]] || { echo "FAIL [installer round $trust_round]: wrote the operator's policy" >&2; exit 1; }
done
cp "$TRUST_POLICY" "$TRUST_OPERATOR_POLICY"
chmod 0640 "$TRUST_OPERATOR_POLICY"
for trust_round in 1 2; do
  trust_install
  cmp "$TRUST_POLICY" "$TRUST_OPERATOR_POLICY"
  assert_eq "operator policy mode, round $trust_round" "$(python3 -I -c 'import os, sys; print(oct(os.stat(sys.argv[1]).st_mode & 0o7777))' "$TRUST_OPERATOR_POLICY")" "0o640"
done
pass "hf108 installer keeps policy: two runs from each state left it absent or unchanged"
