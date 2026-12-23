---
name: handfest
description: Draft canonical HANDFEST v1 mandates using public KeyIds from the selected Handfest installation's profile.json, format them with `handfest fmt` for WYSIWYS human review, hand off out-of-band YubiKey/local signing or `handfest revoke` kill-switch commands, verify delegation chains, and inspect audit trails with `handfest audit`.
---

# `/handfest` — Ricardian Mandate Drafting & Audit Skill (Claude Code)

Use this skill to help a human principal draft, canonicalize, verify, and audit `HANDFEST v1` mandates for the selected Handfest installation.

## Hard Security Boundary (Non-Negotiable)

1. **Never access, read, request, or store private signing keys or PINs.** The principal's signing key (`*.key.json`, SSH private handles, GPG secret keys, PIV PINs) and `agent.key.json` stay strictly outside the agent workspace and conversation context. Never run `handfest sign`, `handfest request`, `handfest revoke`, or any function below that is marked as a human step.
2. **Read public metadata only, and only from the selected installation.** `handfest_load_public` below is the only lookup you run. It checks `"$handfest_home/profile.json"` and returns `principal_name_q`, `principal_key_id`, `signer_kind`, `signer_hint`, `agent_name_q`, `agent_key_id`, `mandates_dir`, `ledger_path`, and `policy_map_path`. Never fall back to another profile or to a default home, and never open `agent.key.json` or any secret key file.
3. **Never make allow/deny rulings in prose.** Tool authorization is enforced deterministically outside the model by `"$handfest_home/hooks/pre-tool-use.sh"` (`handfest check`, configured from `"$handfest_home/templates/claude-settings.json"`) or the `handfest-mcp` stdio proxy (configured from `"$handfest_home/templates/claude-mcp.json"`).
4. **Canonical WYSIWYS first.** Always run `"$handfest_bin" fmt` on every drafted mandate so the human reviews the exact canonical text bound alongside envelope metadata (`anchor_id`, `assurance`, `actor_kind`, `signer_key`, `valid_from`, `valid_until`) into the domain-separated signing payload.

## Selected Installation & Verified Public Profile Lookup

This installation is bound to one directory, by its literal path and by the physical identity stamped at install time. Use only these two assignments and the definitions after them.

```bash
handfest_home='/path/to/handfest-config'
handfest_root_id='INSTALL_ROOT_ID'
# HANDFEST_COMMON_PROFILE_READER
```

Load them in clean Bash. They perform no action until called. Then run `handfest_load_public` and use the nine fields only on success. It needs no terminal and asks nothing. The blocks below are joined with `&&`: the first failure skips the rest of its block and keeps the shell. Stop there.

On any failure stop, show the human the one-line identifier and use no value from an earlier lookup. `reader.confirmation.missing` means that the human has not finished provisioning. `reader.profile.missing` means that this installation has no profile yet, and [setup](#0-one-time-out-of-band-setup-human-terminal-only) is a human step. Any other identifier needs the human to inspect the selected installation. Never provision, set up, repair or select another installation yourself.

**For the human.** The lookup trusts your record `profile-reader.v1.confirmed`, which you create once with `handfest_provision` after confirming the six fields of `handfest_capture_identity` independently. That name directly under the selected home is reserved for this record. Never place a key or any other file there. Before each setup, adoption, signing or refresh, confirm that you have continuously controlled this directory since selection. Retire the record before deletion, recovery, relocation, restoration or an executable upgrade. If continuity is uncertain, stop even when the device and inode match, then select, install and confirm again.

## Workflows

### 0. One-Time Out-of-Band Setup (Human Terminal Only)

Only when the lookup reports `reader.profile.missing` for the verified installation, and you have controlled it continuously:

```bash
# Check the home, worktrees, managed directories, agent file, ledger and access. Add --reuse-agent only to keep an existing default agent on purpose.
handfest_prepare_init &&

# Check the public principal file. Use the kind ssh for --ssh-key and principal for the other file options.
handfest_receive_path principal &&
handfest_anchor_file ssh "$handfest_path" &&

"$handfest_bin" keyid --ssh-key "$handfest_file" &&
"$handfest_bin" init --dir "$handfest_init_dir" --principal-name "<principal>" --ssh-key "$handfest_file"
```

`handfest_init_dir` exists only when every check passed. On a refusal keep these files, offer no `init` command and explicitly select and install an eligible home outside all Git worktrees. A missing database beside an old checkpoint or transaction file is lost history, not a fresh start. Recover it first.

Other signers use `--fido2-cred`, `--piv-pubkey`, `--webauthn-p256` or `--key` with the same checked file, or `--gpg-key` with a fingerprint matching `(?:[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})!?`. Check an explicit agent file with `handfest_anchor_file agent PATH` and pass it as `--agent-key "$handfest_file"`. These checks also refuse every location that reaches the reserved name. The public `.pub` file is enough for `keyid` and `init`, but not for signing.

### 1. Draft a `HANDFEST v1` Mandate

Use `$principal_name_q`, `$principal_key_id`, `$agent_name_q` and `$agent_key_id` exactly as `handfest_load_public` returned them. The name tokens are already quoted. The key values are complete and include their scheme (`ssh-sk-ed25519:`, `ssh-sk-p256:`, `fido2-ed25519:`, `openpgp-ed25519:`, `piv-ed25519:`, `webauthn-p256:` or `ed25519:`), so replace each whole placeholder and never add a second prefix. Before adoption the human compares `"$mandates_dir"`, `"$ledger_path"` and `"$policy_map_path"` with `"$handfest_home/templates/claude-mcp.json"` and `"$handfest_home/templates/claude-settings.json"`. Gather allowed actions, resource globs, time bounds, predicates, hop limit, and quotas, then prepare text like this example:

```text
HANDFEST v1
FROM human "<principal>" (key: ed25519:<principal-pub-hex>)
TO agent "<agent-name>" (key: ed25519:<agent-pub-hex>)
DELEGATION max 0 hops
ALLOW git.pr.merge
ON repo "handfest"
WHERE context.time >= 2026-11-24T17:00:00Z
  AND context.time < 2026-11-25T01:00:00Z
  AND resource.owner == "feedback-loop-ai"
  AND resource.environment == "staging"
  AND resource.pr >= 1
LIMIT 5 calls
```

Dynamic predicates (such as `resource.ci_status`) must be queried and injected by a trusted broker outside the model. Never hardcode dynamic runtime state in `static_facts`.

### 2. Canonicalize for WYSIWYS Review

Pipe your proposed text to the checked formatter and show its exact output to the principal:

```bash
"$handfest_bin" fmt /dev/stdin <<'HANDFEST_TEXT'
<complete draft text>
HANDFEST_TEXT
```

Because `render(parse(text)) == text`, the words displayed are byte-for-byte identical to what will be signed. The human publishes the reviewed text with `handfest_draft` from the [checked operator procedure](#checked-operator-procedure).

### 3. Out-of-Band Human Signing Handoff

Give the principal the draft text, both validity times and the names of the draft and signed files. They run `handfest_draft` and then `handfest_sign` or `handfest_request` from the [checked operator procedure](#checked-operator-procedure) in their own terminal. That procedure uses the stored `$signer_kind` and `$signer_hint` unless the human names another signer, shows the canonical text and exact command, and publishes under `"$mandates_dir"` only after the result matches the approval. For SSH the human must confirm that this exact identity can sign in that terminal. A public file or a daemon confirmation alone does not show that.

### 4. Out-of-Band Kill Switch (`handfest revoke`)

**Who may revoke at the affected hop:**
- **A key (`--target-key "$agent_key_id"`)** may be revoked by itself, or by a principal (`FROM`) upstream of that key within the affected chain.
- **A mandate** may be revoked by its issuer, by an upstream principal, or by its grantee renouncing it.
- An unrelated signer has no authority over that hop.

Name the affected chain, the complete target, the authorized signer, one literal UTC second and the reason. The human then runs `handfest_revoke` from the [checked operator procedure](#checked-operator-procedure). It previews the exact revocation text, requires the selected ledger to pass its audit and, with `--record`, to be writable. The signed file and the ledger entry are separate outcomes. If either is uncertain, the human reconciles both before any retry.

### 5. Verify a Signed Chain & Inspect Receipts (Read-Only)

Name every file of the chain from root to leaf. Check that each is a regular file with one link directly under `"$mandates_dir"`, then run these read-only commands and stop at the first failure:

```bash
handfest_load_audited &&
"$handfest_bin" verify "$mandates_dir/root.signed.json" --ledger "$ledger_path" &&
"$handfest_bin" audit --ledger "$ledger_path" --actor-key "$agent_key_id"
```

A missing or failing ledger is a recovery case for the human. Never create, replace or select another ledger.

<!-- HANDFEST_OPERATOR_PROCEDURE -->
