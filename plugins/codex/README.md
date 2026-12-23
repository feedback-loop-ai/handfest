# Handfest Plugin for Codex

This plugin configures OpenAI Codex to route MCP tool calls through the direct packaged `handfest-mcp` binary, enforcing signed `HANDFEST v1` mandates and revocations deterministically outside the model.

## Trust Boundary

- **Out-of-band principal:** Bootstraps the selected installation (`handfest init --dir "$handfest_init_dir"`), inspects public KeyIds (`handfest keyid`), reviews canonical text (`handfest fmt`), signs mandates (`handfest sign`), and issues emergency revocations (`handfest revoke`) in an external human terminal. Private signing keys and PINs never enter Codex config, environment, or workspace.
- **Public profile only:** Codex's `/handfest` skill (`~/.codex/skills/handfest/SKILL.md`) reads only the selected installation's public `"$handfest_home/profile.json"` (`0644`) through the profile reader that the human provisioned — never private keys and never a fallback to `~/.handfest/profile.json`.
- **Deterministic gate (`handfest-mcp`):** Intercepts MCP stdio JSON-RPC 2.0 traffic between Codex and the upstream MCP server:
  - Filters `tools/list` so unmapped or ungranted tools are never advertised to the model.
  - Maps `tools/call` payloads through `ToolPolicyMap` (`"$policy_map_path"`) with operator-supplied `static_facts` overriding model arguments and host UTC clock supplying `context.time`.
  - Evaluates the full mandate chain and ledger revocations (`handfest-core`), atomically updates chain-wide quotas, and appends a hash-chained version 2 receipt to `handfest-ledger`.
  - Returns JSON-RPC error `-32001` on `Deny` without invoking the upstream tool.

## Setup (Selected Installation)

Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. [Back up the ledger first](../../docs/reference/cli.md#handfest-transition-ledger---ledger-path), and record revocations signed meanwhile before work resumes.

1. Ensure `handfest` (`crates/handfest-cli`) and `handfest-mcp` (`crates/handfest-mcp`, built with `cargo build --release -p handfest-mcp`) are installed at trusted absolute paths outside every agent-writable directory.
2. **Install, provision and initialize** once as in [Selected-Home Onboarding](../README.md#selected-home-onboarding-refresh--upgrade). From the trusted checkout root:
   ```bash
   ./plugins/install.sh --handfest-home "../custom home"
   # To force the default even with HANDFEST_HOME set, pass --handfest-home "$HOME/.handfest"
   ```
   Give `init` this agent's name. Run it only after `handfest_prepare_init` and `handfest_anchor_file` succeed:
   ```bash
   "$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --agent-name "codex" --ssh-key "$principal_file"
   ```
   The name `profile-reader.v1.confirmed` under the selected home is reserved for your public record. Never place a key or any other file there.
3. **Later sessions** load these again, before steps 4 and 5 and before the kill-switch block below: the two assignments, `plugins/profile-reader.bash` of the trusted checkout, the [checked operator procedure](../../docs/guides/quickstart.md#checked-operator-procedure) and the [adoption checks](../../docs/guides/quickstart.md#adoption-checks). Use `handfest_load_public` for a lookup and `handfest_load_audited` before every adoption. Stop on any refusal. The same onboarding section covers refresh and legacy upgrades.
4. **Draft and sign outside the agent.** Follow [Section 5](../../docs/guides/quickstart.md#shared-live-setup-live-fssignedjson) for a live mandate. `handfest_draft` publishes the canonical draft for the complete `"$agent_key_id"`. `handfest_request` or `handfest_sign` shows the exact command, waits for your confirmation and publishes `"$mandates_dir/root.signed.json"` only when the complete signed file matches:
   ```bash
   handfest_sign root-draft.hf root.signed.json --by-kind human \
     --valid-from="$VALID_FROM" --valid-until="$VALID_UNTIL"
   ```
5. **Adopt the configuration.** Choose either `~/.codex/config.toml` or the project's `.codex/config.toml` and leave the other one unchanged. Start from `"$handfest_home/templates/codex-config.toml"`. Follow [Codex in Section 5](../../docs/guides/quickstart.md#codex) for the isolated `codex mcp list --json` decoding, the comparison before and after publication and the final check of the effective entry.

   Set `writable_roots`, `private_files`, `client_path` and `handfest_mcp_bin` as in [Section 5](../../docs/guides/quickstart.md#shared-pre-adoption-checks-all-six-consumers). The guide states [what staging and placement refuse](../../docs/guides/quickstart.md#what-staging-and-placement-refuse), and that everything else is not checked.

   The reviewed vector for the root-only GitHub example, executable first, is:
   ```bash
   unset expected_proxy
   handfest_check_sources codex &&
   handfest_verified_chain 1 --chain root.signed.json --chain-id "$reviewed_root_id" &&
   handfest_check_placement "${writable_roots[@]}" -- mcp "$client_path" "$handfest_mcp_bin" -- "${private_files[@]}" &&
   expected_proxy=(handfest-mcp --chain "${handfest_published[@]}" --ledger "$ledger_path" --actor-key "$agent_key_id" --policy-map "$policy_map_path" --trust-policy "$handfest_home/trust-policy.json" -- npx -y @modelcontextprotocol/server-github)
   ```
   `"$handfest_home/trust-policy.json"` is your [trust policy](../../docs/reference/trust-policy.md), which names the owner of each resource. [Section 5](../../docs/guides/quickstart.md#write-a-trust-policy) publishes it. `handfest-mcp` refuses to start without it, and the installer never writes it. The alternative, `--unpinned`, checks neither the owner of a resource nor the evidence of a signature.

   Replace the **entire** `"ed25519:<agent-public-key-hex>"` value with `"$agent_key_id"`. Another upstream or a longer chain needs its own reviewed vector, with the chain files in root-to-leaf order and every argument after `--`. The vector is for comparison only. Never run it to test the configuration. When the server needs the GitHub token, forward only its name with `env_vars = ["GITHUB_PERSONAL_ACCESS_TOKEN"]`.

Installed templates are copies. After an update rebuild the binaries, refresh the installation as the onboarding section shows, add the `--trust-policy` lines to a configuration that you saved earlier and adopt it again.

## Out-of-Band Kill Switch & Audit

**Revocation authority at the affected hop:** A key may be revoked by itself (self-revocation) or by an upstream principal (`FROM`) within the affected chain. A mandate may be revoked by its issuer, an upstream principal, or its grantee renouncing it. An unrelated signer has no authority.

`handfest_revoke` previews the exact text for the UTC second you wrote out, audits the ledger, checks that you can write it, asks for your confirmation and repeats the preview. With `--record` it also records the revocation in the ledger. The signed file and that entry are separate outcomes. After a refusal inspect both before you retry.

The two commands are alternatives. Choose one revocation. Copy the first two lines of the block and that one command, without an `&&` at its end. With one, Bash waits for more input and runs nothing. A recorded revocation is permanent: from its effective time this installation refuses the mandate everywhere. After the agent key is retired, no mandate to that key works.

```bash
handfest_load_public &&
revoke_at='2026-11-28T12:00:00Z' &&   # write out your own UTC second

# Revoke one signed mandate:
handfest_revoke root.revoked.json --chain root.signed.json --chain-id "$reviewed_root_id" \
  --by-kind human --by-name-token "$principal_name_q" --by-key "$principal_key_id" \
  --effective "$revoke_at" --reason='operator kill-switch' --record &&

# Revoke the selected agent's complete public KeyId:
handfest_revoke agent.revoked.json --target-key "$agent_key_id" \
  --by-kind human --by-name-token "$principal_name_q" --by-key "$principal_key_id" \
  --effective "$revoke_at" --reason='agent key retired' --record
```

Inspect the agent's record at any time (read-only):

```bash
handfest_load_audited &&
"$handfest_bin" audit \
  --ledger "$ledger_path" \
  --actor-key "$agent_key_id"
```
