# Handfest Harness Plugins (`plugins/`)

Thin, declarative, configuration-over-code integrations for vesting bounded `HANDFEST v1` authority into AI harnesses — **Claude Code**, **Codex**, **`dsh`**, and **Antigravity (`agy`)** — with zero harness-specific Rust code in `crates/`.

Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. [Back up the ledger first](../docs/reference/cli.md#handfest-transition-ledger---ledger-path), and record revocations signed meanwhile before work resumes.

> **Prerequisites & binary availability:**
> - The `handfest` CLI (`handfest keygen`, `keyid`, `init`, `fmt`, `sign`, `request`, `revoke`, `preview-revocation`, `verify`, `check`, `audit`, `transition-ledger`, `upgrade-ledger`, `repair-checkpoint`, `replay`) ships in this workspace (`crates/handfest-cli`).
> - The `handfest-mcp` stdio JSON-RPC 2.0 proxy (`crates/handfest-mcp`) ships in this workspace and is built with `cargo build --release -p handfest-mcp`. The `mcp.example.json` and `codex/config.example.toml` templates target its CLI contract directly without any wrapper process.
> - **The installer** needs a complete trusted source checkout, including [`docs/guides/quickstart.md`](../docs/guides/quickstart.md) and `plugins/profile-reader.bash`. It needs Bash and these utilities on `PATH`: `basename`, `cat`, `chmod`, `cmp`, `cp`, `dirname`, `find`, `mkdir`, `mktemp`, `mv`, `od`, `rm`, `sed`, `stat`, `tr` and either `sha256sum` or `shasum`. It checks its sources, and the tools that locate, copy, compare and hash them, before it creates or changes anything in your home directories. Without `cat`, `chmod`, `mv` or `sed` it stops partway with an error and prints no handoff. Add the utility and run it again. It needs no Python.
> - **Python 3.10+** (`python3`, standard library only, invoked via `python3 -I` isolated mode) is required on `PATH` for `pre-tool-use.sh`, the profile reader and the checked operator procedures. **Python 3.11+** (standard library only, including `tomllib`) is required to run the test suites below.

## Selected-Home Onboarding, Refresh & Upgrade

The installer, each installed skill and the printed handoff carry the same two assignments (`handfest_home` and `handfest_root_id`), the same profile reader and the same checked operator procedure. The [quickstart](../docs/guides/quickstart.md#2-select-an-installation-provision-the-reader--run-handfest-init) shows every step. This section gives the order. Each command block is joined with `&&`, so a refusal skips the rest and keeps your terminal open. Stop there and do not start the next block.

**Reserved name.** `profile-reader.v1.confirmed` directly under the selected home belongs to your public record. Never place a key or any other file there. The empty file `profile-reader.v1.published.<device>.<inode>` beside it shows that this installer published a reader which does not open unrelated files at that name. Leave both alone. An installation that was killed while it created that second file can leave it unfinished, and the next run refuses with `installer.reader-name.evidence`. If the file carries your home's own device and inode, is empty and belongs to you, delete that one file and run the installer again.

1. **First installation (from the trusted Handfest checkout root).** Choose a directory outside all Git worktrees. The order of precedence is `--handfest-home <dir>`, a nonempty `HANDFEST_HOME`, then `$HOME/.handfest`. Relative paths start at the invocation directory.
   ```bash
   ./plugins/install.sh --handfest-home "$HOME/.handfest"
   ```
   To use a custom directory, run this instead:
   ```bash
   ./plugins/install.sh --handfest-home "../custom home"
   ```
   This installs the `/handfest` skills into `~/.gemini/config/skills/handfest/SKILL.md` (`agy`), `~/.claude/skills/handfest/SKILL.md` (Claude Code) and `~/.codex/skills/handfest/SKILL.md` (Codex), installs `pre-tool-use.sh` (`0755`), seeds `policy-map.json` only for a first installation, and writes seven localized templates and an example trust policy under `"$handfest_home/templates/"`.

2. **Reader provisioning (human terminal, once).** Load the two assignments and the reader in a clean Bash. Loading performs no action. Follow [printable path transfer and provisioning](../docs/guides/quickstart.md#printable-path-transfer): `handfest_encode_path`, `handfest_receive_path binary`, `handfest_capture_identity`, your own comparison of all six fields, then `handfest_provision`. Keep readers stopped until it succeeds. The skills cannot read the profile before that.

3. **First profile (human terminal, only for `reader.profile.missing`).** Run `handfest_prepare_init`, or `handfest_prepare_init --reuse-agent` to keep an existing agent key after a fresh confirmation. Only success gives you `handfest_init_dir`. Check each key file with `handfest_anchor_file` first. Then read the public identity and initialize with the same option. For a security key through OpenSSH:
   ```bash
   "$handfest_bin" keyid --ssh-key "$principal_file" &&
   "$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --ssh-key "$principal_file"
   ```
   For a software key:
   ```bash
   "$handfest_bin" keyid --key "$principal_file" &&
   "$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --key "$principal_file"
   ```
   Both commands take the same option and operand for the other signers too: `--fido2-cred`, `--piv-pubkey` or `--webauthn-p256` with `"$principal_file"`, or `--gpg-key "$gpg_fpr"`. A failed key ID read stops before `init`.
   Keep the actual location of `agent.key.json` in your private record. The profile does not show it.

4. **Later shells.** Load the same assignments and definitions again and confirm that you have controlled the directory continuously. Then use exactly one of these. Each clears old values first and gives you the nine public fields only on success:
   - `handfest_load_public` for a public lookup.
   - `handfest_load_audited` before every adoption. It audits the existing ledger and never creates one.
   - `handfest_load_writable` before a recording revocation. It also checks that you can write the ledger and its directory.

   Stop on any refusal. A missing ledger or policy in an installation you have used is lost data to recover.

5. **Refresh of a bound installation.** Never run a bare `./plugins/install.sh` over an existing selection. Load the [checked procedures](../docs/guides/quickstart.md#7-checked-procedures) and run `handfest_load_audited`. Then:
   ```bash
   handfest_receive_path checkout &&
   handfest_checkout="$handfest_path" &&
   handfest_refresh
   ```
   This runs `"$handfest_checkout/plugins/install.sh" --handfest-home "$handfest_home"` once, after your confirmation. It stops before the installer if the active policy is missing, and prints the handoff only if that policy is unchanged.
   The two printed assignments must equal your current ones. Your profile, edited policy, public record and ledger stay unchanged.

6. **Legacy upgrade (skills without `handfest_home` and `handfest_root_id`).** Load the definitions from `plugins/profile-reader.bash` of the trusted checkout, then the [checked operator procedure](../docs/guides/quickstart.md#checked-operator-procedure) and the [adoption checks](../docs/guides/quickstart.md#adoption-checks), which define `handfest_refresh`. Receive the previous directory with `handfest_receive_path home` and set `handfest_home="$handfest_path"`. Never guess it from the environment, the working directory or a default. Then run the three commands above and provision the reader.
   If the installer refuses with `installer.reader-name.occupied`, an older installation has a file of yours at the reserved name. It was not opened or changed. Move it to another private location yourself, update your own references to it and run the upgrade again. If it was your signer, give the new location explicitly from then on, as with `handfest_choose_signer --ssh-key "$moved_file"`. Do not edit the profile.

7. **Write your trust policy before live use.** The MCP templates name `"$handfest_home/trust-policy.json"`, and `handfest-mcp` refuses to start without it. The installer never creates or changes that file. [Section 5](../docs/guides/quickstart.md#write-a-trust-policy) publishes one with your complete principal key as the owner. See the [trust policy reference](../docs/reference/trust-policy.md).

`handfest_anchor_file` refuses every route to the reserved name before an agent or signer file is used. It checks at that moment only. If you move files or change links afterwards, check again.

## Architecture & Trust Boundary

```text
  [1. INSIDE THE HARNESS — Untrusted / Stochastic]
    AI Agent + `/handfest` SKILL.md
      - Reads public-only "$handfest_home/profile.json" via verified reader (NEVER private keys)
      - Helps draft HANDFEST v1 text using validated canonical names & complete KeyIds
      - Runs `"$handfest_bin" fmt` (canonical WYSIWYS preview)
      - Runs read-only `"$handfest_bin" verify` / `"$handfest_bin" audit` on selected paths
      - NEVER holds or reads private signing keys or PINs
      - NEVER decides Permit or Deny in prose
                          |
                          v  (canonical text handed to human)
  [2. OUT-OF-BAND PRINCIPAL — WYSIWYS Signing & Kill Switch]
    Human / Org (own terminal + YubiKey SSH-SK / FIDO2 / OpenPGP / PIV / WebAuthn or local key)
      - Confirms terminal SSH availability (when using --ssh-key) and affected chain
      - Signs with `handfest_request` or `handfest_sign`, which publish only a verified complete output
      - Revokes with `handfest_revoke`, which previews the exact text and audits the ledger first
        * Key revocation: key itself (self-revocation) or upstream principal within the affected chain
        * Mandate revocation: issuer, upstream principal, or grantee renunciation (unrelated signers have no authority)
                          |
                          v  (signed chain + public actor KeyId + ToolPolicyMap
                              stored strictly outside all agent-writable roots)
  [3. OUTSIDE THE MODEL — Deterministic Fail-Closed Gate]
    Option A (all 4 harnesses): `handfest-mcp` stdio JSON-RPC 2.0 proxy (packaged direct command)
      - Filters `tools/list` to granted tools
      - Maps `tools/call` via `ToolPolicyMap` + host clock + static facts
      - Evaluates chain + revocations via `handfest-core`, updates atomic quotas &
        hash-chained receipts in `handfest-ledger`, denies with JSON-RPC `-32001`
    Option B (Claude Code non-MCP hooks): `"$handfest_home/hooks/pre-tool-use.sh"`
      - Installed at `"$handfest_home/hooks/pre-tool-use.sh"` (`0755`)
      - Reads Claude Code `PreToolUse` JSON stdin for scoped non-MCP tools
      - Maps via the exact same `ToolPolicyMap` schema (`HANDFEST_POLICY_MAP`)
      - Invokes `"$HANDFEST_BIN" check --require-existing-ledger`; exits `0` ONLY on Permit
        with a valid `sha256:` receipt; fails closed with exit `2` on any Deny or violation
                          |
                          v
  [4. TAMPER-EVIDENT AUDIT]
    `"$handfest_bin" audit --ledger "$ledger_path" [--actor-key "$agent_key_id"]`
```

## Trust Policy or `--unpinned`

Every decision needs an explicit choice. `handfest-mcp` takes `--trust-policy <PATH>` or `--unpinned`, and the Claude Code hook takes `HANDFEST_TRUST_POLICY` or `HANDFEST_UNPINNED=1`. With neither or both, the proxy does not start and the hook blocks the call. `--tenant` and `HANDFEST_TENANT` go with a multi-tenant policy.

The [trust policy](../docs/reference/trust-policy.md) says which keys may give authority over each resource and what evidence their grants must carry. Running unpinned checks neither: a chain rooted in any key is accepted if its own terms allow the call.

**Updating an existing setup.** Installed templates and hooks are copies. After an update, rebuild the binaries and [refresh the installation](#selected-home-onboarding-refresh--upgrade) together, because an old hook gives the new binary no choice and a new hook passes flags that an old binary rejects. Then add `--trust-policy` to each configuration that you saved from a template and adopt it again. `handfest_prepare_hook` sets the hook's variable.

## Shared `ToolPolicyMap` Configuration

Both `handfest-mcp --policy-map` and `pre-tool-use.sh` (`HANDFEST_POLICY_MAP`) consume one canonical, schema-validated JSON format ([`policy-map.example.json`](policy-map.example.json)):

- `tools.<tool_name>.action`: concrete `HANDFEST v1` action (e.g. `git.pr.merge`).
- `tools.<tool_name>.resource_kind`: resource kind identifier (e.g. `repo`).
- Exactly one of `resource_id_arg` (argument name in tool call) or `static_resource_id`.
- `arg_facts`: map from tool argument name to `{"field": "<field.path>", "type": "str|int|decimal|bool|timestamp"}` (or exact PascalCase `Str|Int|Decimal|Bool|Timestamp`).
- `static_facts`: strictly for **genuinely static operator-pinned constants** (`{"str": ...}`, `{"int": ...}`, `{"decimal": "..."}`, `{"bool": ...}`, `{"timestamp": "..."}`), such as `"resource.environment": {"str": "staging"}`. Operator `static_facts` **always override** model-supplied `arg_facts`.
  - For `decimal` facts, `handfest check --policy-map` and `handfest-mcp` validate decimals and tool policies through the shared Rust `handfest-core` codec (`handfest_core::policy` and `handfest_core::json_num`), while `pre-tool-use.sh` preserves raw JSON number tokens losslessly and validates the hook envelope (duplicate-key rejection, strict UTF-8 / no lone surrogates, and `MAX_JSON_DEPTH = 128`).
  - **Never hardcode dynamic runtime facts** (such as `resource.ci_status`) in `static_facts`; dynamic facts must be queried and injected by a trusted broker outside the model.
- `context.time` is always supplied by the host clock and can never be overridden by tool arguments or static facts.

[`policy-map.example.json`](policy-map.example.json) maps `@modelcontextprotocol/server-github`'s `merge_pull_request` tool (`owner`, `repo`, `pullNumber`) to `git.pr.merge` on `repo` with `resource.owner`, `resource.pr`, and operator-pinned `resource.environment: "staging"`.

## Harness Quickstarts (Selected Installation)

One procedure covers all clients: [Shared Pre-Adoption Checks](../docs/guides/quickstart.md#shared-pre-adoption-checks-all-six-consumers) in quickstart Section 5. Before **every** adoption, and before you keep using a saved entry in a later session, it requires in this order:

1. `handfest_check_sources` for the installed template and, for Claude Code hooks, the executable hook.
2. `handfest_verified_chain` for a fresh ledger audit and every signed file of the chain with its reviewed ID. A missing ledger stops adoption. An automatic client restart does not repeat this check.
3. `handfest_check_placement` with every agent-writable root and mount on this host, the kind `hook` or `mcp`, the client's search path and the list of private files. The policy map, ledger, `state` directory, mandates, hook and executables, and every directory entry on the way to your home and to those executables, must all lie outside those roots. An empty list, or a listed file that does not resolve to one single regular file, refuses. The guide states [what staging and placement refuse](../docs/guides/quickstart.md#what-staging-and-placement-refuse), and that everything else is not checked.
4. A private edited copy in which the **entire** `"ed25519:<agent-public-key-hex>"` slot is `"$agent_key_id"`. Never repeat the `ed25519:` prefix.
5. `handfest_check_client`, `handfest_publish_file`, then `handfest_check_client` again on the published file. The direct command, every argument in order and the upstream tail must match. In a JSON client file every other server and every other top-level setting must be unchanged, and a new file may hold only `mcpServers`. For Codex only the server records that `codex mcp list` shows are compared. The guide lists [what is compared and what is not](../docs/guides/quickstart.md#saving-a-client-configuration).

Project files never contain a credential value.

### Claude Code ([`plugins/claude-code/`](claude-code/))

- **Non-MCP Hook (`PreToolUse`):** Requires **Python 3.10+** (`python3 -I`) on `PATH`. Merge `"$handfest_home/templates/claude-settings.json"` into `.claude/settings.json` and keep `matcher` to explicit non-MCP tools such as `"Write"`, never `".*"`. Then follow the [quickstart sequence](../docs/guides/quickstart.md#claude-code). `handfest_prepare_hook` checks the edited private copy before it is published and the published file before the start. It prepares the complete environment and `handfest_start_client claude` starts the client with it:
  - `HANDFEST_BIN`, `HANDFEST_POLICY_MAP`, `HANDFEST_TRUST_POLICY`, `HANDFEST_LEDGER`, `HANDFEST_CHAIN` and `HANDFEST_ACTOR_KEY` come from the checked installation, and `HANDFEST_ALLOW_CREATE_LEDGER` and `HANDFEST_UNPINNED` are `0`.
  - A practice clock (`HANDFEST_NOW`) and a tenant (`HANDFEST_TENANT`) are removed. If one remains, the client does not start.
  - A chain path with a colon is refused because the hook separates files by colons. MCP argument arrays keep such paths.
- **MCP proxy (`.mcp.json`):** Start from `"$handfest_home/templates/claude-mcp.json"` and leave out `GITHUB_PERSONAL_ACCESS_TOKEN`.

### Codex ([`plugins/codex/`](codex/))

- Start from `"$handfest_home/templates/codex-config.toml"`. See the [Codex instructions](codex/README.md).

### `dsh` ([`plugins/dsh/`](dsh/))

- Start from `"$handfest_home/templates/dsh-mcp.json"`. See the [dsh instructions](dsh/README.md).

### Antigravity / `agy` ([`plugins/agy/`](agy/))

- Start from `"$handfest_home/templates/agy-mcp.json"` and save it to your confirmed Antigravity MCP configuration.

## Verification

Run the self-contained, zero-network deterministic suites from the repository root:

```bash
./plugins/tests/test-hooks.sh &&
python3 -I ./plugins/tests/test-installed-guidance.py &&
python3 -I ./plugins/tests/test-installed-reader.py &&
python3 -I ./plugins/tests/test-installer-refusals.py &&
python3 -I ./plugins/tests/test-reserved-record.py &&
python3 -I ./plugins/tests/test-operator-reader.py &&
python3 -I ./plugins/tests/test-operator-handoffs.py &&
python3 -I ./plugins/tests/test-operator-setup.py &&
python3 -I ./plugins/tests/test-operator-adoption.py &&
python3 -I ./plugins/tests/test-operator-placement.py
```

The first command also runs all the others, one after another. They write only to temporary directories, use synthetic keys and start no signer, service or client.
