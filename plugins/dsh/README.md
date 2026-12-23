# Handfest Plugin for `dsh`

This plugin wraps upstream MCP servers in `dsh` behind the direct packaged `handfest-mcp` binary so every tool call is authorized deterministically against a signed `HANDFEST v1` mandate chain and revocation ledger outside the model.

## Trust Boundary

- **Human principal (out-of-band):** Bootstraps the selected installation (`handfest init --dir "$handfest_init_dir"`), inspects public KeyIds (`handfest keyid`), reviews canonical `HANDFEST v1` text (`handfest fmt`), signs with a YubiKey, biometric authenticator, or local key (`handfest sign`), and issues emergency revocations (`handfest revoke`) outside `dsh`. Private keys and PINs never enter `dsh` config or agent context.
- **Public profile only:** `"$handfest_home/profile.json"` (`0644`) exposes only public `KeyId`s and non-secret paths, read through the profile reader that the human provisioned — never falling back to `~/.handfest/profile.json`.
- **Deterministic proxy (`handfest-mcp`):** Wraps each upstream MCP server over stdio JSON-RPC 2.0, filters ungranted tools from `tools/list`, enforces `ToolPolicyMap` + mandate chain + revocations + atomic quotas on `tools/call`, records every `Permit` and `Deny` in the hash-chained SQLite ledger, and fails closed (`-32001`) on any violation.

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
   "$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --agent-name "dsh" --ssh-key "$principal_file"
   ```
   The name `profile-reader.v1.confirmed` under the selected home is reserved for your public record. Never place a key or any other file there.
3. **Later sessions** load these again, before steps 4 and 5 and before the kill-switch block below: the two assignments, `plugins/profile-reader.bash` of the trusted checkout, the [checked operator procedure](../../docs/guides/quickstart.md#checked-operator-procedure) and the [adoption checks](../../docs/guides/quickstart.md#adoption-checks). Use `handfest_load_public` for a lookup and `handfest_load_audited` before every adoption. Stop on any refusal. The same onboarding section covers refresh and legacy upgrades.
4. **Draft and sign outside the agent.** Follow [Section 5](../../docs/guides/quickstart.md#shared-live-setup-live-fssignedjson) for a live mandate. `handfest_draft` publishes the canonical draft for the complete `"$agent_key_id"`. `handfest_request` or `handfest_sign` shows the exact command, waits for your confirmation and publishes `"$mandates_dir/root.signed.json"` only when the complete signed file matches:
   ```bash
   handfest_sign root-draft.hf root.signed.json --by-kind human \
     --valid-from="$VALID_FROM" --valid-until="$VALID_UNTIL"
   ```
5. **Adopt the configuration.** Start from `"$handfest_home/templates/dsh-mcp.json"` and choose your `dsh` MCP configuration. A user file and a project file are different destinations. Follow the [saving steps in Section 5](../../docs/guides/quickstart.md#saving-a-client-configuration) for the comparison before and after publication.

   Set `writable_roots`, `private_files`, `client_path` and `handfest_mcp_bin` as in [Section 5](../../docs/guides/quickstart.md#shared-pre-adoption-checks-all-six-consumers). The guide states [what staging and placement refuse](../../docs/guides/quickstart.md#what-staging-and-placement-refuse), and that everything else is not checked.

   The reviewed vector for the root-only GitHub example, executable first, is:
   ```bash
   unset expected_proxy
   handfest_check_sources dsh &&
   handfest_verified_chain 1 --chain root.signed.json --chain-id "$reviewed_root_id" &&
   handfest_check_placement "${writable_roots[@]}" -- mcp "$client_path" "$handfest_mcp_bin" -- "${private_files[@]}" &&
   expected_proxy=(handfest-mcp --chain "${handfest_published[@]}" --ledger "$ledger_path" --actor-key "$agent_key_id" --policy-map "$policy_map_path" --trust-policy "$handfest_home/trust-policy.json" -- npx -y @modelcontextprotocol/server-github)
   ```
   `"$handfest_home/trust-policy.json"` is your [trust policy](../../docs/reference/trust-policy.md), which names the owner of each resource. [Section 5](../../docs/guides/quickstart.md#write-a-trust-policy) publishes it. `handfest-mcp` refuses to start without it, and the installer never writes it. The alternative, `--unpinned`, checks neither the owner of a resource nor the evidence of a signature.

   Replace the **entire** `"ed25519:<agent-public-key-hex>"` value with `"$agent_key_id"`. Another upstream or a longer chain needs its own reviewed vector, with the chain files in root-to-leaf order and every argument after `--`. The vector is for comparison only. Never run it to test the configuration. Keep credential values out of project files.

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
