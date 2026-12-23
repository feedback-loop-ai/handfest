# 60-Second Quickstart

This guide walks from a fresh checkout on `main` to a selected-home Handfest installation, out-of-band WYSIWYS approval daemon, hardware-backed signing, fail-closed MCP and hook enforcement with hot-reload, revocation, and tamper-evident audit.

---

## 1. Install Binaries

Building from source works today on Linux and macOS (and inside Windows WSL2). Prerequisites: Rust 1.89+, `python3` (**Python 3.10+**, standard library only, invoked via `python3 -I` isolated mode for the profile reader, the checked procedures, and the Claude Code `PreToolUse` hook) on `PATH`, and `npx` for the live MCP server step in Section 5.

Upgrading stops every agent that uses a v1 ledger until you run `handfest transition-ledger`. [Back up the ledger first](../reference/cli.md#handfest-transition-ledger---ledger-path), and record revocations signed meanwhile before work resumes.

```bash
# Install all 5 binaries into ~/.cargo/bin (omit --features witness-ots if you do not need OpenTimestamps)
cargo install --path crates/handfest-cli --locked --features witness-ots &&
cargo install --path crates/handfest-approver --locked &&
cargo install --path crates/handfest-mcp --locked &&
cargo install --path crates/handfest-exec --locked &&
cargo install --path crates/handfest-http --locked
```

Choose one trusted absolute `handfest` path per host, for example `~/.cargo/bin/handfest` written out in full, a custom release directory, or `<checkout>/target/release/handfest`. It must have the `preview-revocation` subcommand. You confirm this exact file once in Section 2, and every later step uses only that file.

> [!NOTE]
> Build from source. The repository also holds definitions for release tarballs, Homebrew, APT, DNF, Nix, and AUR, but neither publication nor an installation from a published channel has been verified for any of them. See the [evidence needed for each channel](../../packaging/README.md#channel-status). [`scripts/bootstrap-bench.sh`](../../scripts/bootstrap-bench.sh) runs a disposable local setup from this checkout.

---

## 2. Select an Installation, Provision the Reader & Run `handfest init`

Choose the installation outside every Git worktree. An explicit `--handfest-home` takes precedence. Without it a nonempty `HANDFEST_HOME` wins, then `$HOME/.handfest`. To select that default unconditionally, pass `--handfest-home "$HOME/.handfest"`. Relative paths start at the invocation directory.

Run the installer from a complete trusted checkout, including this guide. It needs Bash and the usual host utilities, among them `find`, `stat`, `tr`, `cmp` and either `sha256sum` or `shasum`. It needs no Python and runs none of the text it installs.

```bash
# First installation from the trusted checkout. Verify that the parent lies outside Git.
./plugins/install.sh --handfest-home "../custom home"
```

The name `profile-reader.v1.confirmed` directly under the selected home is reserved for your public record. Never place a key or any other file there. If an older installation already has a file at that name, the installer refuses with `installer.reader-name.occupied` and changes nothing. Move your own file to another private location yourself, then run it again.

### Printable path transfer

**How to read the blocks.** Each shell block is one sequence joined with `&&`. The first failure skips the rest of that block and keeps your terminal and everything you loaded. A refusal prints a fixed identifier. A plain comparison fails silently, so check `echo "$?"` when a block prints nothing. Go on to the next block only after `0`. Where a block has separate commands under their own comments, choose one.

The installer prints two assignments and the profile reader. Open a clean operator Bash and load exactly that text, either from the installer output or from an installed skill. Loading performs no action. These functions and the ones in [Section 7](#7-checked-procedures) are the only ones this guide uses.

A path never travels as pasted shell text. In the trusted source shell encode it, for example the executable you chose:

```bash
handfest_encode_path "$trusted_program"
```

Start the receiver in the target shell and enter that record: a decimal length, lines of hex and a dot. Check the preview, then type `CONFIRM` when prompted. An answer sent together with the record is discarded. Repeat this for every path with its own role: `home`, `checkout`, `binary`, `principal`, `agent`, `draft` or `destination`.

```bash
handfest_receive_path binary &&
chosen_program="$handfest_path" &&
handfest_capture_identity "$chosen_program" &&
printf '%s\n' "$handfest_captured_id"
```

The record has six fields: the chosen path and its resolved path as hex, device, inode, size and SHA-256. Compare every field with an independent record that you made when you approved this executable. A fresh measurement of whatever is at that path now approves nothing.

### First provisioning or deliberate upgrade

Stop readers first. Enter the approved record yourself. The function creates `profile-reader.v1.confirmed` exclusively with mode 0600 and reads it back. It never replaces an existing entry.

```bash
IFS= read -r confirmed_id </dev/tty &&
[[ "$confirmed_id" == "$handfest_captured_id" ]] &&
handfest_provision "$chosen_program" "$confirmed_id" &&
echo 'Record confirmed'
```

Retire this record yourself before you replace the executable or move, restore or delete the directory. Then select, install and confirm again. The same device and inode after a lost directory prove nothing.

### Existing binding and first initialization

In every later shell load the same two assignments and definitions again. Before each human setup, adoption, signing or refresh, confirm that you have controlled this directory continuously since selection. Then look up the profile:

```bash
handfest_load_public
```

Continue only on success. `reader.profile.missing` means that this installation has no profile yet. Any other identifier is a stop. A missing ledger or policy in an installation you have used is lost data. Recover it from your own records. Never create a replacement.

**Refresh or upgrade.** Load both blocks of [Section 7](#7-checked-procedures) as well. For a bound installation run `handfest_load_audited` first. Receive the trusted checkout and run the refresh:

```bash
handfest_receive_path checkout &&
handfest_checkout="$handfest_path" &&
handfest_refresh
```

It needs the active policy of this installation, shows the exact installer command and waits for your confirmation. Then it checks both again, runs the installer once and prints the new handoff only if the policy is still the same file with the same bytes. A missing policy stops before the installer, because the installer would put the packaged example in its place. The two printed assignments must equal your current ones. Load the new definitions and look up the profile again.

For skills older than this binding there are no assignments yet. Load the definitions from `plugins/profile-reader.bash` of the trusted checkout and both blocks of Section 7. Receive the previous directory and never guess it, then run the block above:

```bash
handfest_receive_path home &&
handfest_home="$handfest_path" &&
unset handfest_root_id
```

A legacy installation then needs the provisioning above. See [`plugins/README.md`](../../plugins/README.md#selected-home-onboarding-refresh--upgrade).

**First initialization.** Only for `reader.profile.missing`, run this in your own terminal:

```bash
handfest_prepare_init
```

It checks the physical home, all Git worktree markers, the managed directories, the default agent file, the ledger with its companion files, and your access. Only then does it set `handfest_init_dir`. To keep an existing `agent.key.json` on purpose, use `handfest_prepare_init --reuse-agent` and confirm. After a refusal there is no init directory. Keep the installed files and select another installation explicitly.

Next check the file you will give to `init`. The kinds are `ssh` for `--ssh-key`, `principal` for the other public or key files, `agent` for an explicit `--agent-key`, and `new` for a name you are about to create. The function resolves the parent directory physically, keeps the final name, finds the SSH `.pub` companion and refuses any route to the reserved name.

```bash
unset principal_file
handfest_receive_path principal &&
handfest_anchor_file ssh "$handfest_path" &&
principal_file="$handfest_file"
```

Use the same steps with the kind `agent` for `--agent-key "$agent_key_file"`. Keep a private record of the agent key's actual location. The profile does not show it, and Section 5 needs it.

Options A and F call functions of [Section 7](#7-checked-procedures). Before you use them, load both blocks from there: the [checked operator procedure](#checked-operator-procedure) and the [adoption checks](#adoption-checks).

Choose one of the 6 trust-anchor interfaces below:

### Option A: Local Software Ed25519 Key (`ed25519:...`)
Keep this key in a private directory of mode 0700, outside the workspace and every shared tree. If the key exists and you want to reuse it, skip the first command. That command works only on an absent absolute name. It lets the CLI write into a fresh private directory and links the result into place without ever replacing a file.

```bash
handfest_new_key "$new_key_path" &&
handfest_anchor_file principal "$new_key_path" &&
principal_file="$handfest_file" &&

"$handfest_bin" keyid --key "$principal_file" &&
"$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --key "$principal_file"
```

### Option B: YubiKey OpenSSH FIDO2 (`ssh-sk-ed25519:...` or `ssh-sk-p256:...`)
Supports both `sk-ssh-ed25519@openssh.com` (`ssh-keygen -t ed25519-sk`) and `sk-ecdsa-sha2-nistp256@openssh.com` (`ssh-keygen -t ecdsa-sk`). On **macOS**, install a FIDO2-capable OpenSSH (`brew install openssh`) ahead of `/usr/bin` on `PATH`.

If the public `.pub` file already exists, reuse it and do not enroll, even when the private handle is elsewhere. A handle without its `.pub` file is a stop. Enroll only when both names are absent and you want a new credential:

```bash
handfest_anchor_file new "$new_handle.pub" && handfest_anchor_file new "$new_handle" &&
ssh-keygen -t ed25519-sk -f "$handfest_file"   # or -t ecdsa-sk; add -N "" for unattended use under systemd
```

Then check it with `handfest_anchor_file ssh` as above. A `.pub` suffix in your path is kept.

```bash
"$handfest_bin" keyid --ssh-key "$principal_file" &&
"$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --ssh-key "$principal_file"
```

### Option C: YubiKey Direct FIDO2 / CTAP2 Ed25519 (`fido2-ed25519:...`)
Uses a JSON credential metadata file (`rp_id`, `credential_id_b64`, `key_id`) and `fido2-assert` (or `--fido2-device /dev/hidraw0` at sign/approver time).

```bash
"$handfest_bin" keyid --fido2-cred "$principal_file" &&
"$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --fido2-cred "$principal_file"
```

### Option D: YubiKey OpenPGP Smartcard Ed25519 (`openpgp-ed25519:...`)
Supports **Ed25519** OpenPGP keys only. The fingerprint has 16 or 40 hex digits and an optional final `!`:

```bash
[[ ${gpg_fpr%'!'} =~ ^([0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})$ ]] &&
"$handfest_bin" keyid --gpg-key "$gpg_fpr" &&
"$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --gpg-key "$gpg_fpr"
```

### Option E: YubiKey PIV Slot 9c Ed25519 (`piv-ed25519:...`)
Uses an exported RFC 8410 Ed25519 SPKI PEM public key (`--piv-id 02` for slot `9c`; pass `--piv-module <PATH>` on non-Debian-x86_64 hosts; use `HANDFEST_PIV_PIN` via `--pin env:HANDFEST_PIV_PIN` and `--touch-policy always` for unattended daemon login).

```bash
"$handfest_bin" keyid --piv-pubkey "$principal_file" &&
"$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --piv-pubkey "$principal_file"
```

### Option F: Biometric Platform Authenticator (`webauthn-p256:...`)
Touch ID / Secure Enclave on macOS, or Windows Hello on Windows and WSL2, through a WebAuthn P-256 credential requiring user verification (`UV`). Signing needs a platform helper implementing the [helper protocol](../reference/cli.md#biometric-platform-authenticators---webauthn-p256----biometric-key) (tested offline against a mocked helper only).

Put the reviewed public descriptor (`bridge`, `rp_id`, `credential_id_b64`, `key_id`, plus `helper` on Windows/WSL2) in `biometric_json`. If `biometric.json` already exists in this installation and you want it, skip the first command and reuse it unchanged.

```bash
handfest_publish_file "$handfest_init_dir" biometric.json new <<<"$biometric_json" &&
handfest_anchor_file principal "$handfest_init_dir/biometric.json" &&
"$handfest_bin" keyid --webauthn-p256 "$handfest_file" &&
"$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --webauthn-p256 "$handfest_file"
```

Finish with `handfest_load_audited`. It reads the new profile and audits the new ledger.

---

## 3. Start `handfest-approver` (Manual or `systemd --user`)

`handfest-approver` keeps your signing key / hardware token strictly outside the agent harness behind a `0600` Unix domain socket.

### Prompt Modes (`--prompt`)
* **`auto` (default):** On Linux, checks `DISPLAY`/`WAYLAND_DISPLAY` per request (`zenity`), falling back to an attached `tmux` client (`tmux display-popup`) when headless, and failing closed if neither is available. On **macOS**, `auto` always selects `desktop` (`osascript`) even over SSH — macOS SSH users must pass `--prompt tmux` or `--prompt tty` explicitly.
* **`desktop`:** Always uses the native desktop modal (`zenity` / `osascript`).
* **`tmux`:** Always uses `tmux display-popup` on the most recently active eligible attached `tmux` client.
* **`tty`:** Prompts directly on `/dev/tty`.

> [!WARNING]
> The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`. The standalone terminal prompt (`--prompt tty`) has an open input-handling defect (HF-911); give exactly one answer to each request and do not paste or type ahead.

### Effective Physical Socket & Signer Selection (Shared Procedure)
In a terminal on the daemon host load your two assignments, the reader, the [checked operator procedure](#checked-operator-procedure) and the [adoption checks](#adoption-checks). Set `handfest_approver_bin` to its trusted absolute path. Then derive the socket and the signer from the selected installation, never from a default home:

```bash
handfest_load_audited &&
handfest_check_socket &&
handfest_choose_signer
```

`handfest_choose_signer` uses the stored signer kind and hint. For another file of the same kind, name it: `handfest_choose_signer --ssh-key "$other_file"`. A relative path starts at this terminal's directory. The flag must fit the stored signer kind, because the approver must sign as this profile's principal.

For SSH confirm separately that this exact identity can sign for the daemon on this host, as the daemon's user. That needs the matching private handle, or an agent identity loaded in the daemon's own environment. A `.pub` file, a socket or your terminal's agent does not show it. Ask again when the user, host, service or operand changes.

### Run in the Foreground

The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`.

```bash
approver_command=("$handfest_approver_bin" --socket "$handfest_socket" "${handfest_signer_args[@]}" --prompt auto) &&
handfest_consent "This signer is available to the approver here. Start it" "${approver_command[@]}" &&
"${approver_command[@]}"
```

### Run as a `systemd --user` Background Service (Linux)

Installation alone does no service work. Use this procedure on the daemon host for each Linux example, including a change to an active service. Plan any interruption.

```bash
unit_source="$handfest_home/templates/handfest-approver.service" &&
unit_destination="$HOME/.config/systemd/user/handfest-approver.service" &&
handfest_check_sources service
```

The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`.

1. **Prepare.** Copy `"$unit_source"` to a private file and edit only that copy, `"$unit_edited"`. Keep one `ExecStart` with the absolute approver, the physical socket, the signer pair and the prompt mode. In a unit file `\\` and `\"` are escapes inside quotes, `%%` is a percent sign and `$$` is a dollar sign. Keep the decoded command separately:

```bash
unit_expected=("$handfest_approver_bin" --socket "$handfest_socket" "${handfest_signer_args[@]}" --prompt auto)
```

2. **Publish.** Create each missing directory of `~/.config/systemd/user` yourself with mode 0700. The function refuses linked directories and files, shows the whole text and replaces exactly the version it showed. Use `replace` for an existing unit.

```bash
handfest_publish_file "$HOME" .config/systemd/user/handfest-approver.service new <"$unit_edited" &&
[[ "$handfest_file" -ef "$unit_destination" ]] &&
echo 'Unit published'
```

3. **Reload.** Import the variables that this host needs. Skip the display import on a headless host.

```bash
systemctl --user daemon-reload &&
systemctl --user import-environment DISPLAY WAYLAND_DISPLAY &&
systemctl --user import-environment SSH_AUTH_SOCK   # only when the daemon uses this SSH agent
```

4. **Compare and act once.** The loaded unit must come from your file, without drop-ins, aliases, start, reload or stop commands of its own or a pending reload, and its command must equal the reviewed one word for word. Exactly one action follows. Every other state is a stop.

```bash
handfest_check_unit "$handfest_file" "${unit_expected[@]}" &&
handfest_consent "This signer is available to the service. Apply it while $handfest_unit_state" "${unit_expected[@]}" &&
handfest_check_unit "$handfest_file" "${unit_expected[@]}" &&
case "$handfest_unit_state" in
  inactive) systemctl --user enable --now handfest-approver.service ;;
  active) systemctl --user restart handfest-approver.service ;;
  *) false ;;
esac
```

A restart keeps the enabled state. Afterwards run `handfest_check_unit` again and require `active`. A process that still runs an earlier command is not updated.

---

## 4. Request, Verify, Enforce, Revoke, and Audit

Continue in a fresh shell on this host. Load the two assignments, the reader and both blocks of [Section 7](#7-checked-procedures). Then:

```bash
handfest_load_public &&
handfest_check_socket
```

### 4.1 Draft & Canonicalize (`handfest fmt`)
This section walks through signing, checking, and revoking a deterministic practice mandate (`demo-root.signed.json`) on a fixed timestamp; Section 5 mints a separate, fresh live mandate with current UTC windows for live harness calls.

The name tokens are already quoted and the keys are complete. The function publishes the draft under `"$mandates_dir"` and stops if it does not format.

```bash
handfest_draft demo-draft.hf demo-root.signed.json <<HANDFEST_DRAFT
HANDFEST v1
FROM human $principal_name_q (key: $principal_key_id)
TO agent $agent_name_q (key: $agent_key_id)
DELEGATION max 0 hops
ALLOW git.pr.merge
ON repo "feedback-loop-ai/*"
WHERE context.time >= 2026-11-28T08:00:00Z
  AND context.time < 2026-11-28T16:00:00Z
  AND resource.environment == "staging"
LIMIT 5 calls
HANDFEST_DRAFT
```

### 4.2 Request Out-of-Band Approval (`handfest request`) or Sign Directly (`handfest sign`)
Use one of these. Both show the canonical text and the exact command, wait for your confirmation and publish only a result that matches it. The [checked operator procedure](#checked-operator-procedure) lists the options. The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)).

```bash
handfest_request demo-draft.hf demo-root.signed.json --by-kind human --socket "$handfest_socket" \
  --valid-from=2026-11-28T08:00:00Z --valid-until=2026-11-28T16:00:00Z
```

```bash
handfest_sign demo-draft.hf demo-root.signed.json --by-kind human \
  --valid-from=2026-11-28T08:00:00Z --valid-until=2026-11-28T16:00:00Z
```

### 4.3 Verify & Run a Deterministic Gate Check
Set `reviewed_root_id` from your own review of the mandate ID. The function audits the ledger, checks the file and verifies the chain. The check runs only after that, and never creates a ledger.

`handfest check` needs a trust choice. This practice mandate uses `--unpinned`, which establishes no owner binding and no evidence requirement: a chain signed by any key is accepted. [Section 5](#write-a-trust-policy) writes a [trust policy](../reference/trust-policy.md) for live use.

```bash
handfest_verified_chain 1 --chain demo-root.signed.json --chain-id "$reviewed_root_id" &&

"$handfest_bin" check \
  --require-existing-ledger \
  --ledger "$ledger_path" \
  --chain "${handfest_published[@]}" \
  --actor-key "$agent_key_id" \
  --action git.pr.merge \
  --resource-kind repo \
  --resource-id feedback-loop-ai/handfest \
  --facts '{"resource.environment":"staging"}' \
  --now 2026-11-28T09:00:00Z \
  --unpinned
```

### 4.4 First Ledger or Policy Outside `init`

Normal setup never needs this. `handfest init` creates the ledger and the installer places the first policy. If either is missing in an installation that has been used, or if you are not sure, recover it. A history you cannot show is a stop, even when the file is absent and an example is at hand.

Only for an installation that you have supervised without a gap and that never had the file:

```bash
handfest_inspect_policy && handfest_publish_first_policy
```

For the ledger, `handfest_inspect_ledger` reports the state. `handfest_first_evaluation ledger "$reviewed_agent_key_id"` then takes the remaining operands of one ordinary `check`: the chain you checked with `"$handfest_bin" verify`, `--actor-key` with the same reviewed key, `--policy-map "$handfest_home/policy-map.json"`, `--tool-name`, `--tool-input`, `--now`, `--trust-policy "$handfest_home/trust-policy.json"` (or `--unpinned`), each `--revocation` and `--witness none`. That evaluation creates the ledger, records a receipt even for a denial and uses up a call on a permit. Whatever it returns, inspect the ledger with `handfest_load_audited` before anything else. Never repeat it automatically.

### 4.5 Audit and Optional External Witnessing
Audit the selected ledger for the complete agent key:

```bash
handfest_load_audited &&
"$handfest_bin" audit \
  --ledger "$ledger_path" \
  --actor-key "$agent_key_id"
```

To anchor ledger tips externally using OpenTimestamps (`--features witness-ots` and `ots` on `PATH`), start a **separate witnessed ledger** in the same state directory. Do this only if your own unbroken record shows that this installation never had one. The history of the ordinary ledger does not show it. If a witnessed ledger, its checkpoint or a transaction file is missing or left over, recover it instead. This is never a repair for a failed audit.

```bash
handfest_verified_chain 1 --chain demo-root.signed.json --chain-id "$reviewed_root_id" &&
demo_chain="${handfest_published[0]}" &&

handfest_first_evaluation witness "$agent_key_id" \
  --chain "$demo_chain" \
  --actor-key "$agent_key_id" \
  --action git.pr.merge \
  --resource-kind repo \
  --resource-id feedback-loop-ai/handfest \
  --facts '{"resource.environment":"staging"}' \
  --now 2026-11-28T09:05:00Z \
  --unpinned \
  --witness ots &&

witnessed_ledger="$handfest_first_path" &&
PINNED_HEAD="$(python3 -I -c 'import json,sys; lines=[l for l in open(sys.argv[1], encoding="utf-8") if l.strip()]; print(json.loads(lines[-1])["record_hash"])' "$witnessed_ledger.checkpoints.jsonl")" &&
printf 'Retain off-host: %s\n' "$PINNED_HEAD" &&

"$handfest_bin" audit \
  --ledger "$witnessed_ledger" \
  --verify-witness \
  --expected-checkpoint "$PINNED_HEAD"
```

<a id="44-revoke-immediately-handfest-revoke"></a>

### 4.6 Revoke Immediately (`handfest revoke`)
Do this last. A recorded revocation is permanent. From its effective time this installation refuses the mandate everywhere, including the witnessed example above.

**Who may revoke at the affected hop:** A mandate may be revoked by its **issuer**, an **upstream principal**, or its **grantee renouncing it**. A key may be revoked by **itself** or by an **upstream principal (`FROM`)** within the affected chain. An unrelated signer has no authority.

Write out one UTC second yourself. The function previews the exact text, requires an audited ledger that you can write and repeats the preview after your confirmation:

```bash
handfest_load_public &&
revoke_at='2026-11-28T12:00:00Z' &&
handfest_revoke demo-root.revoked.json --chain demo-root.signed.json --chain-id "$reviewed_root_id" \
  --by-kind human --by-name-token "$principal_name_q" --by-key "$principal_key_id" \
  --effective "$revoke_at" --reason='Session completed' --record
```

Or revoke the agent's complete public key. This retires the agent. No mandate to that key works afterwards, so skip it if you want to continue with Section 5:

```bash
handfest_load_public &&
handfest_revoke agent.revoked.json --target-key "$agent_key_id" \
  --by-kind human --by-name-token "$principal_name_q" --by-key "$principal_key_id" \
  --effective "$revoke_at" --reason='Agent key retired' --record
```

**One bad stored record stops everything.** Every decision on a mandate chain checks the signature of every revocation in the ledger. If one fails, whatever it concerns, nothing is decided, and the audit refuses too. `handfest_revoke --record` audits first, so it stops as well. Recording another revocation would not unblock the ledger. See [what an operator can do](../reference/cli.md#a-ledger-refused-because-of-a-stored-revocation).

The signed file and the ledger entry are separate outcomes. If the function reports `operator.ledger.unreconciled` or `operator.publication.uncertain`, inspect both before any retry.

---

## 5. Wire `handfest-mcp` Across AI Harnesses

Work in a fresh shell on the host that runs the harness. Load your two assignments, the reader and both blocks of [Section 7](#7-checked-procedures), then run:

```bash
handfest_load_audited &&
handfest_check_socket
```

Never run a bare `./plugins/install.sh` here. For a first installation use Section 2. For a refresh use the confirmed `"$handfest_checkout/plugins/install.sh" --handfest-home "$handfest_home"` of Section 2 and check that both assignments stay the same.

### Shared Live Setup (`live-fs.signed.json`)

Create one directory for the agent to share, outside every Handfest home. List in `private_files` every private key or handle file on this host that your signers use, including the stored signer hint, any other signer you chose and the actual location of `agent.key.json`. List them even when the principal uses hardware. On a public-only host list the agent file. If you do not know a location, stop.

Keep each listed file in a private directory of its own. An empty list, or a listed file that does not resolve to one single regular file, refuses. A key kept directly in a directory above the shared directory or above a writable root, such as `$HOME`, must move into such a private directory first. List its new place, and give a moved signer file explicitly from then on, as with `handfest_choose_signer --ssh-key "$moved_file"`. Do not edit the profile.

[What Staging and Placement Refuse](#what-staging-and-placement-refuse) states what the staging check refuses, and that everything else is not checked.

```bash
mkdir -m 700 -- "$STAGING_DIR" &&   # skip only for an existing directory you want to reuse
handfest_check_staging "$STAGING_DIR" '*' "${private_files[@]}" &&

handfest_publish_file "$handfest_home" staging-fs-policy-map.json new <<'HANDFEST_POLICY' &&
{ "tools": { "read_file": { "action": "fs.file.read", "resource_kind": "path", "resource_id_arg": "path",
    "static_facts": { "resource.environment": { "str": "staging" } } } } }
HANDFEST_POLICY

VALID_FROM="$(date -u +%Y-%m-%dT%H:%M:%SZ)" &&
VALID_UNTIL="$(date -u -d '+8 hours' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+8H +%Y-%m-%dT%H:%M:%SZ)" &&

handfest_draft live-fs-draft.hf live-fs.signed.json <<HANDFEST_DRAFT &&
HANDFEST v1
FROM human $principal_name_q (key: $principal_key_id)
TO agent $agent_name_q (key: $agent_key_id)
DELEGATION max 0 hops
ALLOW fs.file.read
ON path $handfest_resource_q
WHERE context.time >= $VALID_FROM
  AND context.time < $VALID_UNTIL
  AND resource.environment == "staging"
LIMIT 5 calls
HANDFEST_DRAFT

handfest_check_staging "$STAGING_DIR" '*' "${private_files[@]}" &&
handfest_request live-fs-draft.hf live-fs.signed.json --by-kind human --socket "$handfest_socket" \
  --valid-from="$VALID_FROM" --valid-until="$VALID_UNTIL"
```

To renew this mandate later, repeat both commands with `--replace`. Do the same if the draft did not format, because it is already in place. `handfest-mcp` reloads the chain only after the complete new file is in place.

### Write a Trust Policy

A signed grant shows who signed it, not who owns the resource. The [trust policy](../reference/trust-policy.md) says whose signature counts for each resource. The installed MCP templates name `trust-policy.json` in your selected home and refuse to start until you create it. The installer never writes it. This one names your complete principal key for the shared folder and, if you use the GitHub mandate below, for that repository:

```bash
handfest_load_public &&
handfest_check_staging "$STAGING_DIR" '*' "${private_files[@]}" &&

handfest_publish_file "$handfest_home" trust-policy.json new <<HANDFEST_POLICY
{ "schema": "handfest.trust-policy/v1", "tenancy": "single", "rules": [
    { "resource_kind": "path", "resource_pattern": $handfest_resource_q, "actions": ["fs.file.read", "fs.file.write"],
      "owners": ["$principal_key_id"], "require": [] },
    { "resource_kind": "repo", "resource_pattern": "handfest-staging", "actions": ["git.pr.merge"],
      "owners": ["$principal_key_id"], "require": [] } ] }
HANDFEST_POLICY
```

An action or resource that no rule covers is denied. If your key ID starts with `fido2-ed25519`, `ssh-sk-ed25519`, `ssh-sk-p256` or `webauthn-p256`, you can also require `{ "evidence": "user_presence", "hop": "root" }`. No other key can [meet that requirement](../reference/trust-policy.md#evidence-and-the-shipping-schemes), an OpenPGP or PIV key on a YubiKey included, so every call would be denied. To change the policy later, publish the complete new text with `replace` in place of `new`, then restart a running `handfest-mcp`. These steps use a single-tenant policy. A multi-tenant one needs its own reviewed vectors with `--tenant`.

#### Optional: Dedicated Live GitHub `merge_pull_request` Mandate

For a staging-confined `@modelcontextprotocol/server-github` with your active `"$policy_map_path"`, mint a separate mandate. Take `VALID_FROM` and `VALID_UNTIL` as above.

```bash
GH_ORG_Q="$(python3 -I -c 'import json,sys; print(json.dumps(sys.argv[1], ensure_ascii=False))' "feedback-loop-ai")" &&
GH_REPO_Q="$(python3 -I -c 'import json,sys; print(json.dumps(sys.argv[1], ensure_ascii=False))' "handfest-staging")" &&

handfest_draft github-draft.hf github-merge.signed.json <<HANDFEST_DRAFT &&
HANDFEST v1
FROM human $principal_name_q (key: $principal_key_id)
TO agent $agent_name_q (key: $agent_key_id)
DELEGATION max 0 hops
ALLOW git.pr.merge
ON repo $GH_REPO_Q
WHERE context.time >= $VALID_FROM
  AND context.time < $VALID_UNTIL
  AND resource.environment == "staging"
  AND resource.owner == $GH_ORG_Q
  AND resource.pr >= 1
LIMIT 5 calls
HANDFEST_DRAFT

handfest_request github-draft.hf github-merge.signed.json --by-kind human --socket "$handfest_socket" \
  --valid-from="$VALID_FROM" --valid-until="$VALID_UNTIL"
```

Adopt it with the client steps below, `--policy-map "$policy_map_path"` and `"$mandates_dir/github-merge.signed.json"` as the chain. **Keep the token out of the project.** In project files (`.mcp.json`, checked-in examples, workspace configs), omit `GITHUB_PERSONAL_ACCESS_TOKEN` completely. Only a private operator config of mode 0600 that the agent cannot reach may set it. Codex forwards only its name with `env_vars = ["GITHUB_PERSONAL_ACCESS_TOKEN"]`, and you export the value in the launching shell.

### Shared Pre-Adoption Checks (All Six Consumers)

Run these before every adoption, including a decision to keep using a saved entry. `writable_roots` holds every directory that the agent can write on this host, including extra mounts. `private_files` is the list of the staging check. `client_path` is the search path of the client that will start the programs: `"$PATH"` when you start the client from this shell, otherwise the value from the client's own environment. `handfest_mcp_bin` is the trusted absolute path that the command `handfest-mcp` finds there. The policy map, trust policy, ledger, state directory, mandates, hook and executables, and every directory entry on the way to your home and to those executables, must all lie outside those roots. If you do not know every root or the search path, stop.

```bash
unset live_chain expected_proxy
handfest_verified_chain 1 --chain live-fs.signed.json --chain-id "$reviewed_live_id" &&
live_chain=("${handfest_published[@]}") &&
handfest_check_placement "${writable_roots[@]}" -- mcp "$client_path" "$handfest_mcp_bin" -- "${private_files[@]}" &&

expected_proxy=(handfest-mcp --chain "${live_chain[@]}" --ledger "$ledger_path" --actor-key "$agent_key_id" \
  --policy-map "$handfest_home/staging-fs-policy-map.json" --trust-policy "$handfest_home/trust-policy.json" \
  -- npx -y @modelcontextprotocol/server-filesystem "$handfest_staging")
```

A chain with more hops names each file and its reviewed ID in root-to-leaf order. The audit runs when you make this decision. A later automatic restart of the client does not repeat it. An empty or relative entry of the search path ahead of a program refuses.

### What Staging and Placement Refuse

This section states what `handfest_check_staging` and `handfest_check_placement` refuse. Both compare the identity of directories and files, not spellings. They read metadata, links and, on Linux, the kernel's mount table, but no private file. Each refusal prints a fixed identifier: `adoption.staging.display`, `adoption.staging.shared`, `adoption.staging.private` or `adoption.staging.entry`, and `adoption.placement.exposed`.

A *view* of a directory or file is the same one at another path, as a bind mount or another mount of its filesystem shows it. An overlay, FUSE or network mount and a second hard link are no views. The *protected directories* are the selected home and an existing default one, their `state`, `mandates`, `hooks`, `templates` and `public` directories, the user unit directory `~/.config/systemd/user` and the directory of each listed private file.

The staging check refuses a shared directory that:

1. is a protected directory, lies inside one or holds one, or is a directory above the place where an absent one would be created;
2. is a view of a protected directory or of a directory above one, lies in a view of a protected directory, or is or lies in a view of a directory inside a home or the user unit directory;
3. holds the `handfest` program that you confirmed, is its directory, or is a view of that directory or of one above it.

Inside the shared directory it refuses a link, an entry on another device, on Linux every mount point that the kernel's table lists, and an entry that is a listed private file or the confirmed program, a directory above one of them or above a protected directory, a protected directory, or anything inside a home or the user unit directory, also as a view or a second hard link. The check also refuses a path of the shared directory, or a file name that you give it, that the approver cannot display safely. It does not test the names of the entries for that.

Placement refuses a writable root that:

4. is as in sentence 1 or 2;
5. holds one of the programs it walks (the confirmed `handfest`, for the hook its script, `/bin/bash` and `python3`, and for MCP `handfest-mcp`), or a directory entry that the route to it or to your home as you spell it passes through, such as a link, a directory in the middle or a missing name earlier on the search path, or is a view of the directory that holds it or of one above that.

On Linux placement also refuses, and names, these mount points:

6. a mount point below a writable root that shows a protected directory, a listed private file, a directory above one of them, or anything inside a home or the user unit directory;
7. a mount at or below a writable root, or above it where none of the compared paths passes through it, of a filesystem that holds a protected directory, a listed private file, a program or an entry on those routes, or that is mounted anywhere below a protected directory or below the directory of a listed private file, of a program or of a link on those routes, the filesystem root excepted. It refuses such a mount also where it shows nothing protected, such as a project bind-mounted from the disk that holds your home.

For each refused mount point it adds a line such as `Mount point "/srv/agent/work/bin" must be unmounted or placed outside the writable root.` Do that, or use the directory through its original path.

Placement also refuses when no private file is listed and when one does not resolve, and, on Linux, when the mount table cannot be read. Both checks refuse a listed private file that has a second hard link when they run.

**Everything else is not checked. Passing these checks is no proof that the agent is isolated. Keeping the Handfest homes, private files and programs out of the agent's reach is your responsibility alone.** These are examples of what is not checked:

- **E1.** Without a mount table, as on macOS: a mount below a writable root, and a writable root that is a view holding something protected without matching it.
- **E2.** A program other than the confirmed CLI, or the directory that holds it, as the shared directory or as an entry inside it that is no mount point and lies below none there.
- **E3.** A view of a part of the directory of a listed private file that holds no listed file, as the shared directory, and without a mount table also inside it and as a writable root.
- **E4.** A change made after the check, also by another account, and a mount that only another mount namespace sees, such as that of a container or sandbox that the client starts.
- **E5.** A view that keeps neither identity nor device, such as an overlay, FUSE or network mount of a home, a private directory or a program.
- **E6.** What lies behind a mount through which a home, private directory, link or program, or a part of one, is reached: a source, backing or upper directory or image file that the agent can write, on whatever filesystem.
- **E7.** A writable root or mount that was not listed, and a mount that shows part of a listed root under another path.
- **E8.** A second hard link that the agent can write to a file of a home, a listed file or a program, where no rule refuses it, and one to an unlisted file of a listed file's directory, such as a recovery key, in the shared directory or a writable root, with a mount table and without. Both checks refuse a listed file that has a second hard link when they run, so for a listed file only a link made after the check is not checked.
- **E9.** A Handfest home other than the selected one and an existing default one, and a directory that the check is not told about: that of a saved client or settings file, of temporary working copies or of an unlisted key. Listing a private client configuration makes its directory protected.
- **E10.** Every link, final or intermediate, on a route to something compared, other than the routes of the selected home as spelled and of the trusted executables: for example on the way to a default home, the user unit directory, a listed file or a managed directory of either home.
- **E11.** Where the filesystem root holds a link on a route: a part of the root that is another filesystem, where no rule refuses it. The staging check refuses it as a mount point inside the shared directory on Linux and as an entry inside it on another device, and placement refuses a mount of it that sentence 7 covers, where that filesystem also holds something compared or is mounted below another directory named there.
- **E12.** Saved client and settings files, the interpreter and shell that run the check, programs it is not given (the client, the MCP upstream command and system libraries and modules), a search path or environment changed after the client starts, and settings such as `BASH_ENV` or `LD_PRELOAD`.
- **E13.** A view of the directory that holds a link on a route, or of a directory above it, in which the link cannot be seen, such as a second mount that shows a directory above a disk without what is mounted there, where no other named rule refuses it. The staging check accepts it as the shared directory, and without a mount table also as an entry inside it.

### Saving a Client Configuration

A file that you saved before trust policies existed lacks `--trust-policy`, so its server refuses to start. Add the two arguments and adopt it again.

Prepare the complete new file in private, starting from the current one. Change only the reviewed server and replace the whole `ed25519:<agent-public-key-hex>` slot with `"$agent_key_id"`. Compare first, then publish, then compare the published file again. `before` is a private copy of the current file, or empty for a new one.

```bash
handfest_check_client project "$edited" "$before" github-handfest "${expected_proxy[@]}" &&
handfest_publish_file "$config_base" "$config_relative" replace <"$edited" &&
handfest_check_client project "$handfest_file" "$before" github-handfest "${expected_proxy[@]}"
```

Use `private` instead of `project` only for a private config that carries a credential, and `new` instead of `replace` for an absent file. The templates keep your own spelling of the selected home and the checks use its physical path. Both name the bound installation, and the comparison accepts either.

`handfest_check_client` compares the following, and nothing else:

- **`project` and `private`:** every other server and every other top-level setting must equal `before`. A new file has no earlier state, so it may hold only `mcpServers`. For the reviewed server the direct command, every argument in order, the type and no working directory are required, and no environment unless the kind is `private`, which may never set `PATH`. Other keys of that server's own entry are not compared.
- **`codex`:** every other listed server must keep its transport record and its enabled state. For the reviewed server the command, every argument in order, the type, no working directory, no environment values and the enabled state are required. Other fields of any server entry, such as timeouts, tool filters and the reviewed server's `env_vars`, and every setting outside the server tables are not compared. Review them in the complete text that the publication shows.

If the agent can write the project that holds a saved file, protect that file with the client's own permissions, or repeat the adoption before each use. The adoption compares the saved entry again.

### Antigravity (`agy`)
Run `handfest_check_sources agy` and start from `"$handfest_home/templates/agy-mcp.json"`. Save it to your Antigravity MCP configuration with the steps above.

### Claude Code
* **MCP tools (`.mcp.json`):** Run `handfest_check_sources claude` and start from `"$handfest_home/templates/claude-mcp.json"`. Save it as `.mcp.json` in the project with the steps above.
* **Non-MCP tools (`PreToolUse` hook):** This live example permits writes to one file. Set `VALID_FROM` and `VALID_UNTIL` as above.

```bash
handfest_check_staging "$STAGING_DIR" notes.txt "${private_files[@]}" &&

handfest_publish_file "$handfest_home" claude-write-policy-map.json new <<'HANDFEST_POLICY' &&
{ "tools": { "Write": { "action": "fs.file.write", "resource_kind": "path", "resource_id_arg": "file_path" } } }
HANDFEST_POLICY

handfest_draft claude-write-draft.hf claude-write.signed.json <<HANDFEST_DRAFT &&
HANDFEST v1
FROM human $principal_name_q (key: $principal_key_id)
TO agent $agent_name_q (key: $agent_key_id)
DELEGATION max 0 hops
ALLOW fs.file.write
ON path $handfest_resource_q
WHERE context.time >= $VALID_FROM
  AND context.time < $VALID_UNTIL
LIMIT 5 calls
HANDFEST_DRAFT

handfest_check_staging "$STAGING_DIR" notes.txt "${private_files[@]}" &&
handfest_request claude-write-draft.hf claude-write.signed.json --by-kind human --socket "$handfest_socket" \
  --valid-from="$VALID_FROM" --valid-until="$VALID_UNTIL"
```

Merge `"$handfest_home/templates/claude-settings.json"` into the project's `.claude/settings.json`. Keep every other setting and narrow `"matcher"` to exactly `"Write"`. MCP tools already have their own gate, so a wider matcher would charge them twice, and any other matcher leaves `Write` without this gate. Check and publish the edited private copy `"$edited"` from the shell that will start the client:

```bash
unset handfest_hook_env
handfest_check_sources settings hook &&
handfest_verified_chain 1 --chain claude-write.signed.json --chain-id "$reviewed_write_id" &&
handfest_check_placement "${writable_roots[@]}" -- hook "$PATH" -- "${private_files[@]}" &&
handfest_prepare_hook "$edited" "$handfest_home/claude-write-policy-map.json" "${handfest_published[@]}" &&
handfest_publish_file "$config_base" .claude/settings.json replace <"$edited" &&   # new for an absent file
claude_settings="$handfest_file"
```

Then start it. The same checks run again, now on the published file. Run this block also when you keep a saved file:

```bash
unset handfest_hook_env
handfest_check_sources settings hook &&
handfest_verified_chain 1 --chain claude-write.signed.json --chain-id "$reviewed_write_id" &&
handfest_check_placement "${writable_roots[@]}" -- hook "$PATH" -- "${private_files[@]}" &&
handfest_prepare_hook "$claude_settings" "$handfest_home/claude-write-policy-map.json" "${handfest_published[@]}" &&
handfest_start_client claude
```

`handfest_prepare_hook` refuses an executable path that the hook would trim, a chain path with a colon (the hook separates files by colons, MCP arrays do not) and settings that set `PATH`, any `HANDFEST_` variable or `disableAllHooks`. Exactly one `PreToolUse` entry may name `pre-tool-use.sh`, and it must be the unchanged command under the matcher `"Write"`. Your other hook entries are not checked. It also refuses when the trust policy of your home is missing or no JSON, and it sets that policy as the hook's trust choice, so an inherited `HANDFEST_UNPINNED=1` has no effect. The hook blocks every call that no rule of the policy covers. It reads only the settings file you name, so keep the same settings out of `.claude/settings.local.json` and your user settings. `handfest_start_client` sets the hook variables only for that client, removes a practice clock (`HANDFEST_NOW`) and a tenant (`HANDFEST_TENANT`) and refuses to start if one remains. Your own shell keeps its variables. Start a new client session after every change.

### Codex
Choose `~/.codex/config.toml` or the project's `.codex/config.toml` and leave the other one alone. Run `handfest_check_sources codex` and start from `"$handfest_home/templates/codex-config.toml"`. Add its table to a private copy of your current file, or change only the approved values of an existing table.

Let your trusted Codex decode each file. This only lists the configuration. It starts no session and no server:

```bash
codex_list() {   # FILE: decode one config in an empty private Codex home
  local room rc=0
  room="$(mktemp -d)" || return 1
  mkdir "$room/home" "$room/empty" && cp -- "$1" "$room/home/config.toml" &&
    (cd -- "$room/empty" && CODEX_HOME="$room/home" "$codex_bin" mcp list --json) || rc=1
  rm -rf -- "$room"
  return "$rc"
}
codex_list "$current" >"$private_dir/before.json" && codex_list "$edited" >"$private_dir/after.json" &&
handfest_check_client codex "$private_dir/after.json" "$private_dir/before.json" github_handfest "${expected_proxy[@]}" &&
handfest_publish_file "$config_base" .codex/config.toml replace <"$edited" &&
codex_list "$handfest_file" >"$private_dir/saved.json" &&
handfest_check_client codex "$private_dir/saved.json" "$private_dir/before.json" github_handfest "${expected_proxy[@]}"
```

Finally run `codex mcp list --json` once where you will use Codex and compare that output in the same way, so an entry in the other file cannot override this one. See the [Codex instructions](../../plugins/codex/README.md).

### `dsh`
Run `handfest_check_sources dsh` and start from `"$handfest_home/templates/dsh-mcp.json"`. Save it to your `dsh` MCP configuration with the steps above. See the [dsh instructions](../../plugins/dsh/README.md).

### Qoder & Other Standard Stdio MCP Clients
`handfest-mcp` speaks standard MCP stdio JSON-RPC 2.0 with zero harness-specific Rust code. Replace all six slots with JSON strings and save the file with the steps above, using the server name `staging-fs-handfest`:

```json
{
  "mcpServers": {
    "staging-fs-handfest": {
      "command": "handfest-mcp",
      "args": [
        "--chain", "<SELECTED_LIVE_FS_CHAIN>",
        "--ledger", "<SELECTED_LEDGER_PATH>",
        "--actor-key", "<SELECTED_AGENT_KEY_ID>",
        "--policy-map", "<SELECTED_STAGING_POLICY_MAP>",
        "--trust-policy", "<SELECTED_TRUST_POLICY>",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "<SELECTED_STAGING_DIR>"
      ]
    }
  }
}
```

- `"<SELECTED_LIVE_FS_CHAIN>"` -> `"$mandates_dir/live-fs.signed.json"`
- `"<SELECTED_LEDGER_PATH>"` -> `"$ledger_path"`
- `"<SELECTED_AGENT_KEY_ID>"` -> `"$agent_key_id"`
- `"<SELECTED_STAGING_POLICY_MAP>"` -> `"$handfest_home/staging-fs-policy-map.json"`
- `"<SELECTED_TRUST_POLICY>"` -> `"$handfest_home/trust-policy.json"`
- `"<SELECTED_STAGING_DIR>"` -> `"$handfest_staging"`, the physical directory of the reviewed mandate

---

## 6. YubiKey & Deployment Topologies

Choose the deployment topology that matches where your AI agent runs and where your physical YubiKey and display live. See [`docs/security-model.md`](../security-model.md#deployment-topology-trust-boundaries) for trust-boundary comparisons.

### 6.1 Physical YubiKey on macOS

Supported hardware anchors on macOS:
* `ssh-sk-ed25519` / `ssh-sk-p256` (requires FIDO2-capable OpenSSH, e.g. `brew install openssh` ahead of `/usr/bin` on `PATH`)
* `fido2-ed25519` (`libfido2` `fido2-assert` / `fido2-token`)
* `openpgp-ed25519` (`gpg` smartcard — Ed25519 keys only; configure on-card `sig` touch policy `on`/`fixed`)
* `piv-ed25519` (pass `--piv-module /opt/homebrew/lib/libykcs11.dylib` on Apple Silicon or `/usr/local/lib/libykcs11.dylib` on Intel)

Follow the [shared socket and signer procedure](#effective-physical-socket--signer-selection-shared-procedure) and [run in the foreground](#run-in-the-foreground) with `--prompt auto`, or with `--prompt tmux` or `--prompt tty` over SSH.

The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`. The standalone terminal prompt (`--prompt tty`) has an open input-handling defect (HF-911); give exactly one answer to each request and do not paste or type ahead.

### 6.2 Physical YubiKey on Linux Desktop

The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`.

Follow the complete [Section 3 service procedure](#run-as-a-systemd---user-background-service-linux) on the desktop host, with the display import. Installing or refreshing Handfest never starts or changes the service.

### 6.3 Remote Linux Dev Box over SSH

#### Mode 3a — SSH + `tmux` Popup (Approver on Remote Host)

> [!WARNING]
> This mode confirms in a `tmux` popup, and that confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)).

On the remote host complete Section 1 and Section 2, then the complete [Section 3 service procedure](#run-as-a-systemd---user-background-service-linux) there. Do not import `DISPLAY` or `WAYLAND_DISPLAY` on a headless host. Keep a `tmux` client attached for the prompt.

#### Mode 3b — SSH `RemoteForward` to Laptop YubiKey (Principal Signing Key Off-Host)

Each host has its own selected installation, trusted executable, reader record, socket and staging check. Run the laptop steps in a laptop shell and the remote steps in a remote shell, each with the assignments of that host. Never copy a private handle or a profile between them.

1. **Laptop: export the public record.** It has one line and no comment. The digest is your independent reference, so carry it to the remote host separately from the line.
   ```bash
   handfest_load_public &&
   handfest_choose_signer &&
   laptop_public="${handfest_signer_args[1]}" &&
   { [[ "$laptop_public" == *.pub ]] || laptop_public="$laptop_public.pub"; } &&
   handfest_export_public "$laptop_public" "$principal_key_id" &&
   printf '%s\n' "$handfest_public_line" "$handfest_public_digest" "$principal_key_id"
   ```
2. **Remote, new installation: receive it and initialize.** Set `laptop_digest` and `laptop_principal_key_id` from your own confirmed record. The import accepts only those exact bytes and never replaces a different file.
   ```bash
   handfest_prepare_init &&
   { [[ -d "$handfest_init_dir/public" ]] || mkdir -m 700 -- "$handfest_init_dir/public"; } &&
   handfest_import_public "$laptop_digest" "$laptop_principal_key_id" <<<"$laptop_public_line" &&
   remote_public="$handfest_file" &&
   handfest_prepare_init &&
   "$handfest_bin" init --dir "$handfest_init_dir" --principal-name "Valentin" --ssh-key "$remote_public"
   ```
3. **Remote: compare before either endpoint starts.** This also covers an existing public-only profile. For that case skip step 2 completely. Nothing is transferred, rewritten or initialized again. An earlier guide's file may keep its comment.
   ```bash
   handfest_load_public &&
   [[ "$signer_kind" == ssh-sk && "$principal_key_id" == "$laptop_principal_key_id" ]] &&
   handfest_export_public "$signer_hint" "$laptop_principal_key_id" &&
   [[ "$handfest_public_digest" == "$laptop_digest" ]] &&
   cmp -s -- "$signer_hint" "$approved_public_copy" &&
   handfest_check_socket &&
   printf '%s\n' "$handfest_socket"
   ```
   `approved_public_copy` holds the exact bytes you approved for that file, including any comment. For a new installation it is the line from the laptop.
4. **Laptop: start the approver** as in [Section 3](#run-in-the-foreground) with `--prompt desktop`. Then forward the remote socket to the laptop socket, in that order. Stop if either path has a character that SSH cannot express there:
   ```sshconfig
   Host devbox
     HostName devbox.example.com
     User <remote-user>
     RemoteForward <remote_handfest_socket> <laptop_handfest_socket>
   ```
5. **Remote: draft and request.** In the forwarded `ssh devbox` session follow [Section 5](#shared-live-setup-live-fssignedjson) with the remote installation, its own `STAGING_DIR` and its own private files. No laptop private handle exists there, but the remote agent file still must be listed.

### 6.4 Windows via WSL2

Run Handfest's Linux binaries inside WSL2. Build them from source and install them into `~/.local/bin` as shown below. The Linux package channels are unverified. Use one only when both of its conditions are recorded:

| Channel | Published | Installed on a compatible WSL2 target |
| --- | --- | --- |
| Tarball | The Linux asset for your platform and its `SHA256SUMS` entry | Checksum verified and all five binaries installed |
| APT | Deployed packages and signed Release metadata | Repository authenticated and package installed |
| DNF | Deployed packages and a signed `repomd.xml` | Repository authenticated and package installed |
| Nix | A flake revision with the real digests of the published assets | Installed from that revision |

The `tmux` popup confirmation has an open defect: ambiguous input can approve a request ([HF-907](../../backlog/stories/HF-907.md)). This also applies when `auto` falls back to `tmux`.

1. **Build inside WSL2** (from the Handfest repository root):
   ```bash
   cargo build --release --workspace --locked --all-features --bins &&
   mkdir -p ~/.local/bin &&
   install -m 0755 \
     target/release/handfest \
     target/release/handfest-approver \
     target/release/handfest-mcp \
     target/release/handfest-exec \
     target/release/handfest-http \
     ~/.local/bin/
   ```
2. **Attach your physical YubiKey into WSL2 via `usbipd-win`** (elevated Windows PowerShell):
   ```powershell
   usbipd list
   usbipd bind --busid <BUSID>
   usbipd attach --wsl --busid <BUSID>
   ```
3. **Set up inside WSL2** with [Section 2](#2-select-an-installation-provision-the-reader--run-handfest-init) and its [Option B](#option-b-yubikey-openssh-fido2-ssh-sk-ed25519-or-ssh-sk-p256). An existing public file is reused, never enrolled again.
4. **Start the approver inside WSL2** with the [shared socket and signer procedure](#effective-physical-socket--signer-selection-shared-procedure) and [Run in the Foreground](#run-in-the-foreground). Use `--prompt tmux` inside an attached `tmux` session on stock Windows 11, or `--prompt auto` for a WSLg window (requires `zenity` inside WSL2).
5. **Complete one approval from a second WSL2 terminal** with [Section 5](#shared-live-setup-live-fssignedjson) in the same WSL2 environment.

---

## 7. Checked Procedures

Load the first block for drafts, signatures, requests and revocations. Load both for Sections 3, 5 and 6.

<!-- HANDFEST_OPERATOR_PROCEDURE_BEGIN -->
### Checked operator procedure

Use this block for every draft, signature, request and revocation. It is the same text in this guide, in each installed skill and in the installer handoff. A human runs it in their own terminal. An agent harness never runs it.

It needs Bash, Python 3.10 or later and one trusted `handfest` executable that has `preview-revocation`. First load the two selected assignments and the profile reader from the same artifact, then load this block. Loading performs no action.

Each function stops at the first refusal, prints its fixed identifier and leaves `handfest_published` unset. A second or third line names an outcome that may already have happened. It writes only an exclusively created private file beside the destination, shows the complete text and the exact command, and waits for a fresh `CONFIRM` line in this terminal. After that answer it repeats every check and preview, runs the writer once, compares the result with what you approved and only then publishes it.

```bash
# Checked files. One private sibling, one publication, no overwriting fallback.
IFS= read -r -d '' _HF_PUBLISH_PY <<'HANDFEST_PUBLISH_PY' || :
import secrets
LIMIT = 1048576
UNCERTAIN = "operator.publication.uncertain"
REACHED = []  # Outcomes that every later refusal, fault or interrupt must still report.

def report(error, fallback):
    """Name the refusal first, then each outcome that may already have happened."""
    first = str(error) if isinstance(error, Refusal) else fallback
    return "\n".join([first, *(line for line in REACHED if line != first)])

def visible(text):
    return all(unicodedata.category(c) != "Cc" and ord(c) not in INVISIBLE for c in text)

def snapshot(parent, name):
    """Return the identity, metadata and exact bytes of one entry, or None when absent."""
    first = leaf(parent, name)
    if first is None:
        return None
    raw = read_file(parent, name, LIMIT)
    last = os.lstat(name, dir_fd=parent)
    require(ident(first) == ident(last))
    return ident(last), last.st_mode, last.st_uid, last.st_nlink, raw

class Pending:
    """An exclusively created private sibling, removed only while it is provably ours."""

    def __init__(self, parent, final):
        self.parent, self.name, self.uncertain = parent, f".{final}.{secrets.token_hex(8)}.pending", False
        self.fd = os.open(self.name, os.O_RDWR | os.O_CREAT | os.O_EXCL | SAFE, 0o600, dir_fd=parent)
        self.st = os.fstat(self.fd)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        os.close(self.fd)
        st = None if self.uncertain else leaf(self.parent, self.name)
        if st is not None and ident(st) == ident(self.st):
            os.unlink(self.name, dir_fd=self.parent)

    def recheck(self):
        st = match(self.parent, self.name, self.st, self.fd)
        single_file(st)
        require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o600)

    def write(self, data):
        with check("operator.sibling.failed"):
            os.fchmod(self.fd, 0o600)
            self.recheck()
            rest = data
            while rest:
                count = os.write(self.fd, rest)
                require(count > 0)
                rest = rest[count:]
            require(self.read() == data)

    def read(self):
        with check("operator.sibling.failed"):
            self.recheck()
            data = os.pread(self.fd, LIMIT + 1, 0)
            require(len(data) == os.fstat(self.fd).st_size <= LIMIT)
            self.recheck()
            return data

def destination(parent, name, replace):
    """Bind the version being replaced, or its definite absence."""
    with check("operator.destination.refused"):
        prior = snapshot(parent, name)
        require((prior is not None) == replace)
        return prior

def unchanged(parent, name, prior):
    with check("operator.destination.changed"):
        require(snapshot(parent, name) == prior)

def publish(pending, name, prior, data):
    """Link a new name exclusively, or rename over exactly the approved version."""
    parent = pending.parent
    with check("operator.sibling.failed"):
        require(pending.read() == data)
    unchanged(parent, name, prior)
    with check(UNCERTAIN):
        pending.uncertain = True
        REACHED.append(UNCERTAIN)
        if prior is None:
            try:
                os.link(pending.name, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
            except FileExistsError:
                pending.uncertain = False
                REACHED.remove(UNCERTAIN)
                raise Refusal("operator.destination.occupied") from None
            for entry in (pending.name, name):
                st = os.lstat(entry, dir_fd=parent)
                require(ident(st) == ident(pending.st) and st.st_nlink == 2)
            os.unlink(pending.name, dir_fd=parent)
        else:
            os.rename(pending.name, name, src_dir_fd=parent, dst_dir_fd=parent)
        require(snapshot(parent, name) == (ident(pending.st), stat.S_IFREG | 0o600, os.geteuid(), 1, data))
HANDFEST_PUBLISH_PY

IFS= read -r -d '' _HF_OPERATOR_PY <<'HANDFEST_OPERATOR_PY' || :
import argparse
LAST_SECOND = "9999-12-31T23:59:59Z"
VERSIONS = {"mandate": "HANDFEST v1", "revocation": "HANDFEST REVOKE v1"}
TEXTS = ("canonical_words", "anchor_id", "assurance", "actor_kind", "signer_key", "signature_hex")
SIGNER_FLAGS = {"ed25519": "--key", "ssh-sk-ed25519": "--ssh-key", "ssh-sk-p256": "--ssh-key", "fido2-ed25519": "--fido2-cred",
                "openpgp-ed25519": "--gpg-key", "piv-ed25519": "--piv-pubkey", "webauthn-p256": "--webauthn-p256"}
SIGNER_OPTIONS = {"--fido2-cred": ("--fido2-device",), "--piv-pubkey": ("--piv-module", "--piv-id")}
FROM_LINE = re.compile(r'FROM (human|org|agent|service) "(?:[^"\\]|\\.)*" \(key: ([^\s,()"]+)[,)].*')

def leaf_name(name, suffix):
    with check("operator.name.invalid"):
        require(name == os.path.basename(name) and name.endswith(suffix) and len(name) > len(suffix) and visible(name))
        require(not name.startswith("."))
        name.encode("utf-8")
    return name

class Session:
    """One bound installation, its operator terminal and the public profile fields."""

    def __init__(self, stack, args):
        profile, chosen, root_id, approved, *fields = args
        self.chosen, self.approved = chosen, approved
        self.home = Home(stack, profile, root_id)
        (self.principal_name, self.principal_key, self.agent_name, self.agent_key,
         self.signer_kind, self.signer_hint) = fields[:6]
        with check("reader.directory.invalid"):
            self.mandates = child(stack, self.home.fd, "mandates")
            self.state = child(stack, self.home.fd, "state")
        self.ledger = self.ledger_identity()
        self.recheck()
        with check("operator.terminal.missing"):
            self.tty = terminal(stack)

    def ledger_identity(self):
        with check("reader.ledger.missing"):
            st = os.lstat(LEDGER, dir_fd=self.state)
            single_file(st)
            require(ident(os.lstat(self.home.join("state/" + LEDGER))) == ident(st))
            return ident(st)

    def recheck(self):
        self.home.recheck()
        with check("reader.confirmation.invalid"):
            require(self.home.saved() == (self.chosen, self.approved))
        with check("reader.ledger.missing"):
            require(self.ledger_identity() == self.ledger)

    def path(self, name):
        return self.home.join("mandates/" + name)

    def tool(self, code, *args):
        """Run a read-only command and return its complete standard output."""
        with check(code):
            done = run_bin(self.chosen, self.approved, args, wait=30)
            require(done.returncode == 0 and not done.stderr)
            return done.stdout

    def second(self, value):
        raw = self.tool("operator.validity.refused", "preview-revocation", "--timestamp-only=" + value)
        with check("operator.validity.refused"):
            require(re.fullmatch(rb"(?:0|-?[1-9][0-9]*)\n", raw))
            return int(raw)

    def signed_input(self, name):
        with check("operator.input.invalid"):
            found = snapshot(self.mandates, leaf_name(name, ".json"))
            require(found is not None)
            return found

    def verified_chain(self, names, reviewed):
        """Verify files in root-to-target order against the full reviewed list of IDs."""
        with check("operator.chain.mismatch"):
            require(names and len(names) == len(reviewed) and len(set(names)) == len(names))
        files = [self.signed_input(name) for name in names]
        raw = self.tool("operator.chain.refused", "verify", *map(self.path, names),
                        "--ledger", self.home.join("state/" + LEDGER))
        with check("operator.chain.mismatch"):
            result = strict_json(raw)
            require(type(result) is dict and result.get("status") == "verified")
            require(type(result.get("hops")) is int and result["hops"] == len(reviewed))
            require(type(result.get("chain_ids")) is list and len(result["chain_ids"]) == len(reviewed))
            for found, expected in zip(result["chain_ids"], reviewed):
                require(type(found) is str and found == expected)
        with check("operator.input.invalid"):
            require([self.signed_input(name) for name in names] == files)
        return files

    def approve(self, title, text, facts, vector):
        """Show everything that will happen and require a fresh decision."""
        with check("operator.review.refused"):
            words = text.decode("utf-8")
            require(words.endswith("\n") and visible(words.replace("\n", "")))
            rows = "".join("| " + row + "\n" for row in words[:-1].split("\n"))
            notes = "".join(f"{name}: {json.dumps(value)}\n" for name, value in facts)
            show(self.tty, f"\n{title}\nComplete text, {len(text)} bytes, one final line feed:\n{rows}{notes}")
        with check("operator.consent.missing"):
            local = any(word.startswith("--ssh-key=") for word in vector)
            confirm(self.tty, "This SSH identity can sign in this terminal now. Exact command" if local else "Exact command", vector)

def check_kind(words, kind):
    """Require the exact version line of the expected kind and content after it."""
    with check("operator.envelope.kind"):
        require(words.startswith(VERSIONS[kind] + "\n") and len(words) > len(VERSIONS[kind]) + 1)

def check_envelope(raw, plan, window):
    """Compare a writer's complete output with every approved value."""
    with check("operator.envelope.malformed"):
        found = strict_json(raw)
        require(type(found) is dict and found.keys() == {*TEXTS, "valid_from", "valid_until"})
        for name in TEXTS:
            require(type(found[name]) is str and found[name])
            found[name].encode("utf-8")
        for name in ("valid_from", "valid_until"):
            require(type(found[name]) is int and -2**63 <= found[name] < 2**63)
        require(re.fullmatch(r"(?:[0-9a-f]{2})+", found["signature_hex"]))
    check_kind(found["canonical_words"], plan.kind)
    for name, expected in (("canonical_words", plan.text.decode("utf-8")), ("signer_key", plan.key),
                           ("actor_kind", plan.actor), ("valid_from", window[0]), ("valid_until", window[1])):
        with check("operator.envelope." + name):
            require(found[name] == expected)

def signer_operands(session, key, extra):
    """Return the writer's signer options for the reviewed public identity."""
    with check("operator.signer.invalid"):
        flag = SIGNER_FLAGS[key.split(":")[0]]
        pairs = [(flag, session.signer_hint)] if not extra and key == session.principal_key else []
        require(len(extra) % 2 == 0)
        pairs += zip(extra[::2], extra[1::2])
        names = [name for name, _ in pairs]
        require(names.count(flag) == 1 and len(set(names)) == len(names))
        require(set(names) <= {flag, "--anchor-id", *SIGNER_OPTIONS.get(flag, ())})
        value = dict(pairs)[flag]
        if flag == "--gpg-key":
            require(re.fullmatch(r"(?:[0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})!?", value))
        for _, operand in pairs:
            require(operand and not any(c in operand for c in "\x00\r\n"))
    if flag != "--gpg-key":
        with check("setup.reader-name.reserved"):
            walk_location(session.home, value, False)
            if flag == "--ssh-key":
                public = value.endswith(".pub")
                walk_location(session.home, value[:-4] if public else value + ".pub", public)
    return [f"{name}={operand}" for name, operand in pairs]

class Plan:
    """The approved operands of one writer call. Subclasses render its exact text."""
    ledger_write = False

    def __init__(self, session, given):
        self.session, self.given, self.kind = session, given, "mandate"
        self.key, self.actor = given.by_key or session.principal_key, given.by_kind
        self.signer = signer_operands(session, self.key, given.signer)
        self.start, self.end = given.valid_from, given.valid_until
        self.text = b""

    def window(self):
        first, last = self.session.second(self.start), self.session.second(self.end)
        with check("operator.validity.refused"):
            require(first < last)
        return first, last

    def validity_operands(self):
        given = (("--valid-from", self.given.valid_from), ("--valid-until", self.given.valid_until))
        return [f"{name}={value}" for name, value in given if value is not None]

class MandatePlan(Plan):
    def __init__(self, session, given):
        super().__init__(session, given)
        self.draft = leaf_name(given.draft, ".hf")
        with check("operator.input.invalid"):
            self.source = snapshot(session.mandates, self.draft)
            require(self.source is not None)

    def inputs(self):
        with check("operator.input.invalid"):
            require(snapshot(self.session.mandates, self.draft) == self.source)

    def render(self):
        text = self.session.tool("operator.format.refused", "fmt", self.session.path(self.draft))
        self.inputs()
        with check("operator.actor.mismatch"):
            found = FROM_LINE.fullmatch(text.decode("utf-8").split("\n")[1])
            require(found and found.groups() == (self.actor, self.key))
        return text

    def writer(self, output):
        route = ["request", "--socket", self.given.socket] if self.given.step == "request" else ["sign"]
        return [*route, "--mandate", self.session.path(self.draft), *self.signer, *self.validity_operands(), "--out", output]

class RequestPlan(MandatePlan):
    def __init__(self, session, given):
        extra, given.signer = given.signer, []
        super().__init__(session, given)
        with check("operator.socket.invalid"):
            plain(given.socket)
            require(stat.S_ISSOCK(os.stat(given.socket).st_mode))
            require(set(extra[::2]) <= {"--anchor-id", "--timeout-secs"} and len(extra) in (0, 2, 4) and len(set(extra[::2])) == len(extra) // 2)
            require(all(value and visible(value) for value in extra[1::2]))
        self.signer = [f"{name}={value}" for name, value in zip(extra[::2], extra[1::2])]

class RevocationPlan(Plan):
    def __init__(self, session, given):
        super().__init__(session, given)
        self.kind, self.ledger_write = "revocation", given.record
        self.name = self.actor_name()
        self.start = given.effective if given.valid_from is None else given.valid_from
        self.end = LAST_SECOND if given.valid_until is None else given.valid_until
        with check("operator.effective.invalid"):
            require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", given.effective))
        self.files, target = None, given.target_mandate
        if given.chain:
            self.files = session.verified_chain(given.chain, given.chain_id)
            target = given.chain_id[-1]
        self.target = ["--target-key", given.target_key] if given.target_key else ["--target-mandate", target]

    def actor_name(self):
        """Decode a transferred profile name token once, or take one separate raw name."""
        with check("operator.name.invalid"):
            raw = self.given.by_name
            if raw is None:
                token = {self.session.principal_key: self.session.principal_name,
                         self.session.agent_key: self.session.agent_name}[self.key]
                require(self.given.by_name_token == token)
                raw, end = json.JSONDecoder().raw_decode(token)
                require(end == len(token) and type(raw) is str and json.dumps(raw, ensure_ascii=False) == token)
            require(raw.strip() and visible(raw))
            raw.encode("utf-8")
            return raw

    def inputs(self):
        if self.files is not None:
            with check("operator.input.invalid"):
                require([self.session.signed_input(name) for name in self.given.chain] == self.files)

    def shared(self):
        reason = [] if self.given.reason is None else ["--reason=" + self.given.reason]
        return ["--by-kind", self.actor, "--by-name=" + self.name], ["--effective", self.given.effective], reason

    def render(self):
        actor, effective, reason = self.shared()
        raw = self.session.tool("operator.preview.refused", "preview-revocation", *actor, "--by-key", self.key,
                                *effective, *self.target, *reason)
        with check("operator.preview.refused"):
            require(raw.endswith(b"]\n") and raw.count(b"\n") == 1)
            octets = strict_json(raw)
            require(type(octets) is list and all(type(octet) is int and 0 <= octet <= 255 for octet in octets))
            text = bytes(octets)
            require(text.decode("utf-8").endswith("\n"))
        return text

    def writer(self, output):
        actor, effective, reason = self.shared()
        target = ["--mandate", self.session.path(self.given.chain[-1])] if self.files is not None else self.target
        ledger = ["--ledger", self.session.home.join("state/" + LEDGER)] if self.ledger_write else []
        return ["revoke", *target, *effective, *actor, *reason, *self.signer, *self.validity_operands(), *ledger, "--out", output]

def write_signed(session, plan, final, replace):
    """Review, obtain consent, repeat every check, run the writer once and publish."""
    prior = destination(session.mandates, final, replace)
    window = plan.window()
    plan.text = plan.render()
    check_kind(plan.text.decode("utf-8"), plan.kind)
    with Pending(session.mandates, final) as pending:
        pending.write(b"")
        vector = [verify_bin(session.chosen, session.approved), *plan.writer(session.path(pending.name))]
        given = plan.given
        session.approve("Review this " + plan.kind + " before anything is signed.", plan.text, [
            ("Signer identity", [plan.actor, plan.key]),
            ("Your approval also states", "I have authority over this chain and this signer is usable in this terminal or daemon"),
            ("Valid from", [given.valid_from or "omitted, uses the effective time", window[0]]),
            ("Valid until", [given.valid_until or "omitted, uses " + LAST_SECOND, window[1]]),
            ("Final file", session.path(final)),
            ("Replaces", hashlib.sha256(prior[4]).hexdigest() if prior else "nothing, the name is new"),
            ("Ledger", [session.home.join("state/" + LEDGER), "records this revocation" if plan.ledger_write else "not written by this command"]),
        ], vector)
        with check("operator.validity.changed"):
            require(plan.window() == window)
        with check("operator.preview.changed"):
            require(plan.render() == plan.text)
        plan.inputs()
        session.recheck()
        unchanged(session.mandates, final, prior)
        with check("operator.writer.failed"):
            pending.recheck()
            require(verify_bin(session.chosen, session.approved) == vector[0])
            if plan.ledger_write:
                REACHED.append("operator.ledger.unreconciled")
            done = subprocess.run(vector, stdin=session.tty, stdout=subprocess.DEVNULL, stderr=session.tty)
            require(done.returncode == 0)
        raw = pending.read()
        check_envelope(raw, plan, window)
        session.recheck()
        publish(pending, final, prior, raw)
        return session.path(final)

def write_draft(session, given):
    """Publish the draft on descriptor 3 and require that it formats."""
    draft, signed = leaf_name(given.draft, ".hf"), leaf_name(given.final, ".json")
    prior = destination(session.mandates, draft, given.replace)
    with check("operator.destination.refused"):
        planned = leaf(session.mandates, signed)
        require(planned is None or stat.S_ISREG(planned.st_mode) and planned.st_nlink == 1)
    with check("operator.draft.invalid"):
        with os.fdopen(3, "rb") as stream:
            text = stream.read(LIMIT + 1)
        require(0 < len(text) <= LIMIT and text.endswith(b"\n") and visible(text.decode("utf-8").replace("\n", "")))
    with Pending(session.mandates, draft) as pending:
        pending.write(text)
        if prior:
            session.approve("Replace this draft.", text, [("Replaces", hashlib.sha256(prior[4]).hexdigest())], [session.path(draft)])
            session.recheck()
        publish(pending, draft, prior, text)
    session.tool("operator.format.refused", "fmt", session.path(draft))
    return session.path(draft)

def options():
    parser = argparse.ArgumentParser(prog="handfest_procedure", allow_abbrev=False, add_help=False)
    steps = parser.add_subparsers(dest="step", required=True)
    for step in ("draft", "sign", "request", "revoke", "chain"):
        sub = steps.add_parser(step, allow_abbrev=False, add_help=False)
        if step in ("sign", "request", "draft"):
            sub.add_argument("draft")
        if step != "chain":
            sub.add_argument("final")
            sub.add_argument("--replace", action="store_true")
        if step in ("sign", "request", "revoke"):
            sub.add_argument("--valid-from", required=step != "revoke")
            sub.add_argument("--valid-until", required=step != "revoke")
            sub.add_argument("--by-kind", choices=("human", "org", "agent", "service"), required=True)
            sub.add_argument("--by-key")
        if step == "request":
            sub.add_argument("--socket", required=True)
        if step in ("revoke", "chain"):
            sub.add_argument("--chain", action="append")
            sub.add_argument("--chain-id", action="append")
    revoke = steps.choices["revoke"]
    for name in ("--by-name", "--by-name-token", "--reason", "--target-key", "--target-mandate"):
        revoke.add_argument(name)
    revoke.add_argument("--effective", required=True)
    revoke.add_argument("--record", action="store_true")
    return parser

def operate(args):
    split = args.index("--") if "--" in args else len(args)
    fields, words, extra = args[:10], args[10:split], args[split + 1:]
    given = options().parse_args(words)
    given.signer = extra
    with contextlib.ExitStack() as stack:
        session = Session(stack, fields)
        if given.step == "chain":
            session.verified_chain(given.chain, given.chain_id)
            return [session.path(name) for name in given.chain]
        final = leaf_name(given.final, ".json")
        if given.step == "draft":
            return [write_draft(session, given)]
        if given.step == "revoke":
            with check("operator.target.invalid"):
                require(sum(map(bool, (given.chain, given.target_key, given.target_mandate))) == 1)
                require((given.by_name is None) != (given.by_name_token is None))
                require(final not in (given.chain or []))
        plan = {"sign": MandatePlan, "request": RequestPlan, "revoke": RevocationPlan}[given.step](session, given)
        return [write_signed(session, plan, final, given.replace)]

try:
    result = "".join(value + "\n" for value in operate(sys.argv[1:]))
    sys.stdout.buffer.write(result.encode("utf-8"))
    sys.stdout.buffer.flush()
except (Exception, KeyboardInterrupt) as error:
    sys.exit(report(error, "operator.internal"))
HANDFEST_OPERATOR_PY

# Load the public fields again for this one operation, then run it.
_hf_operator() {
  local loader="$1" count="$2"
  local -a _hf_lines=()
  shift 2
  unset handfest_published
  "$loader" || return 1
  _hf_run "$count" "${_HF_PUBLISH_PY}${_HF_OPERATOR_PY}" "$profile_path" "$handfest_bin" "$handfest_root_id" "$handfest_bin_id" \
    "$principal_name_q" "$principal_key_id" "$agent_name_q" "$agent_key_id" "$signer_kind" "$signer_hint" "$@" || return 1
  handfest_published=("${_hf_lines[@]}")
}
# handfest_draft DRAFT.hf SIGNED.json [--replace] with the draft text on standard input.
handfest_draft() { _hf_operator handfest_load_public 1 draft "$@" 3<&0; }
# handfest_sign or handfest_request DRAFT.hf SIGNED.json --by-kind KIND --valid-from=TIME --valid-until=TIME
handfest_sign() { _hf_operator handfest_load_public 1 sign "$@"; }
handfest_request() { _hf_operator handfest_load_public 1 request "$@"; }
# handfest_revoke REVOKED.json needs an audited ledger, and a writable one with --record.
handfest_revoke() {
  local word loader=handfest_load_audited
  for word in "$@"; do
    [[ "$word" != -- ]] || break
    [[ "$word" != --record ]] || loader=handfest_load_writable
  done
  _hf_operator "$loader" 1 revoke "$@"
}
# handfest_verified_chain COUNT --chain FILE --chain-id ID, repeated from root to leaf.
handfest_verified_chain() {
  local count="${1-}"
  [[ "$count" =~ ^[1-9][0-9]?$ ]] || return 1
  shift
  _hf_operator handfest_load_audited "$count" chain "$@"
}
```

**Drafts.** Load the public fields, then give the whole draft on standard input. The four quoted or complete values come from the checked profile. Do not add quotes around the name tokens or a scheme before a key. The draft is published only when the bytes are complete, and the step fails if it does not format.

```bash
handfest_load_public &&
handfest_draft draft.hf root.signed.json <<HANDFEST_DRAFT
HANDFEST v1
FROM human $principal_name_q (key: $principal_key_id)
TO agent $agent_name_q (key: $agent_key_id)
DELEGATION max 0 hops
ALLOW git.pr.merge
ON repo "handfest"
WHERE context.time >= 2026-11-24T17:00:00Z
  AND context.time < 2026-11-25T01:00:00Z
  AND resource.owner == "feedback-loop-ai"
  AND resource.environment == "staging"
  AND resource.pr >= 1
LIMIT 5 calls
HANDFEST_DRAFT
```

**Mandates.** Choose the direct signer or the approver daemon. The signer defaults to the stored hint of the profile. To use another one, end the command with `--` and the option and absolute path, for example `-- --ssh-key /absolute/key.pub`. For SSH, answer `CONFIRM` only when that exact identity works in this terminal, through its private handle or a loaded agent identity. A `.pub` file alone is not enough.

```bash
# Direct signature in this terminal:
handfest_sign draft.hf root.signed.json --by-kind human \
  --valid-from=2026-11-24T17:00:00Z --valid-until=2026-11-25T01:00:00Z

# Or a request to the running approver at its confirmed physical socket:
handfest_request draft.hf root.signed.json --by-kind human --socket "$handfest_socket" \
  --valid-from=2026-11-24T17:00:00Z --valid-until=2026-11-25T01:00:00Z
```

**Revocations.** Choose one real UTC second yourself and write it out. Relative times such as `now` are refused. A key may be revoked by itself or by an upstream principal of the affected chain. A mandate may be revoked by its issuer, an upstream principal or its grantee. An unrelated signer has no authority. State the actor explicitly. Use `--by-name-token` with the profile token that belongs to that key, or `--by-name=TEXT` for a separately reviewed name. `--reason=TEXT` and both validity options are optional.

These commands are alternatives. Choose one revocation. Copy the first two lines of the block and that one command, without an `&&` at its end. With one, Bash waits for more input and runs nothing. A recorded revocation is permanent: from its effective time this installation refuses the mandate everywhere. After the agent key is retired, no mandate to that key works.

```bash
handfest_load_public &&
revoke_at='2026-11-24T18:30:00Z' &&

# A signed mandate. Give the whole chain and the independently reviewed ID of each file, root first:
handfest_revoke root.revoked.json --chain root.signed.json --chain-id "$reviewed_root_id" \
  --by-kind human --by-name-token "$principal_name_q" --by-key "$principal_key_id" \
  --effective "$revoke_at" --reason='operator kill-switch' --record &&

# A reviewed mandate ID, without its file:
handfest_revoke root.revoked.json --target-mandate "$reviewed_root_id" \
  --by-kind human --by-name-token "$principal_name_q" --by-key "$principal_key_id" \
  --effective "$revoke_at" --record &&

# The agent's complete key, by its upstream principal:
handfest_revoke agent.revoked.json --target-key "$agent_key_id" \
  --by-kind human --by-name-token "$principal_name_q" --by-key "$principal_key_id" \
  --effective "$revoke_at" --reason='agent key retired' --record
```

Leave out `--record` to write only the signed file. The selected ledger must still exist and pass its audit. Add `--replace` to any of these commands to replace an existing file. The review shows the SHA-256 of the version you replace, and any later change to that version stops the operation.

**After a refusal.** Read every line. The first names the refusal. These two lines can follow it, also after an interrupt:

- `operator.publication.uncertain`: the final name or the private `.pending` file may exist. Look at both and decide before any retry. After `handfest_draft` with `operator.format.refused` the draft is in place. Correct it and repeat with `--replace`. Without this line nothing was published.
- `operator.ledger.unreconciled`: the writer was started with `--record` and the ledger may already hold the revocation, whatever happened to the file. Run `handfest_load_audited`, inspect the selected ledger and reconcile the two outcomes separately. Never repeat a recording to find out.

If the procedure ended without any line, for example because the terminal closed, treat both outcomes as open.

**Before use.** Name every file of the chain and its reviewed ID from root to leaf. The function checks each file, audits the ledger, verifies the chain and sets the array `handfest_published` to the checked paths in order.

```bash
handfest_verified_chain 1 --chain root.signed.json --chain-id "$reviewed_root_id"
```
<!-- HANDFEST_OPERATOR_PROCEDURE_END -->

### Adoption checks

Load this block after the profile reader and the [checked operator procedure](#checked-operator-procedure) in the same clean operator Bash. Sections 2 to 6 use these functions. Each one stops at the first refusal with one fixed identifier and changes nothing unless its description says so.

```bash
IFS= read -r -d '' _HF_ADOPT_PY <<'HANDFEST_ADOPT_PY' || :
import base64, tempfile
SOURCES = {"agy": "agy-mcp.json", "claude": "claude-mcp.json", "codex": "codex-config.toml", "dsh": "dsh-mcp.json",
           "settings": "claude-settings.json", "service": "handfest-approver.service", "policy": "policy-map.example.json"}
HOME_FILES = ("staging-fs-policy-map.json", "claude-write-policy-map.json", "biometric.json", "trust-policy.json")
SSH_TYPES = ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
MANAGED = ("state", "mandates", "hooks", "templates", "public")
MOUNT_TABLE = "/proc/self/mountinfo"
LINUX = sys.platform == "linux"  # no other system lists its mounts there

def physical(path):
    """Resolve one existing absolute path and return it with its identity."""
    plain(path)
    found = "/" + os.path.realpath(path, strict=True).lstrip("/")
    return found, ident(os.stat(found))

def upward(path):
    """Return a physical path and every directory above it."""
    found = [path]
    while path != "/":
        path = os.path.dirname(path)
        found.append(path)
    return found

def lineage(path):
    """Return the identity of a path and of every directory above it."""
    return [ident(os.stat(each)) for each in upward(path)]

def below(top, path):
    return path != top and path.startswith(top.rstrip("/") + "/")

def require_disjoint(first, second):
    """Compare whole directory identities, so aliases and prefixes cannot mislead."""
    one, two = physical(first), physical(second)
    require(one[1] not in lineage(two[0]) and two[1] not in lineage(one[0]))

def in_home(home, word):
    """Rewrite only the selected installation's own spelling to its physical directory."""
    return home.join(word[len(home.path) + 1:]) if word.startswith(home.path + "/") else word

def bound(stack, args):
    """Bind the confirmed installation again for one adoption step."""
    profile, chosen, root_id, approved, *rest = args
    home = Home(stack, profile, root_id)
    with check("reader.confirmation.invalid"):
        require(home.saved() == (chosen, approved))
    return home, chosen, approved, rest

def installed(stack, home, name):
    """Check one installed source below its real directory and return its bytes."""
    folder, leaf_text = ("hooks", "pre-tool-use.sh") if name == "hook" else ("templates", SOURCES[name])
    with check("adoption.source.invalid"):
        parent = child(stack, home.fd, folder)
        raw = read_file(parent, leaf_text, LIMIT)
        access(home.join(folder + "/" + leaf_text), os.R_OK | (os.X_OK if name == "hook" else 0))
        return raw

def sources(stack, args):
    home, _, _, names = bound(stack, args)
    require(names)
    for name in names:
        installed(stack, home, name)
    return []

def open_parent(stack, base, relative):
    """Open every directory below one confirmed base without following a link."""
    root, _ = physical(base)
    *folders, name = relative.split("/")
    require(name not in ("", ".", "..") and visible(name) and all(part not in ("", ".", "..") for part in folders))
    fd = held(stack, root, DIRECTORY)
    for part in folders:
        fd = child(stack, fd, part)
    return fd, name, "/".join([root.rstrip("/"), *folders, name])

def publish_file(stack, args):
    """Publish standard input as one new or explicitly replaced private file."""
    home, _, _, (base, relative, mode) = bound(stack, args)
    with check("adoption.destination.refused"):
        require(mode in ("new", "replace"))
        parent, name, path = open_parent(stack, base, relative)
        require(name.casefold() != RECORD.casefold())
        inside = ident(os.fstat(home.fd)) in lineage(os.path.dirname(path))
        require(not inside or (ident(os.fstat(parent)) == ident(os.fstat(home.fd)) and name in HOME_FILES))
        for source in SOURCES:
            entry = leaf(child(stack, home.fd, "templates"), SOURCES[source])
            require(entry is None or leaf(parent, name) is None or ident(entry) != ident(leaf(parent, name)))
    prior = destination(parent, name, mode == "replace")
    with check("adoption.content.invalid"):
        with os.fdopen(3, "rb") as stream:
            data = stream.read(LIMIT + 1)
        require(0 < len(data) <= LIMIT)
        data.decode("utf-8")
        if name.endswith(".json"):
            strict_json(data)
    tty = terminal(stack)
    with Pending(parent, name) as pending:
        pending.write(data)
        with check("adoption.consent.missing"):
            confirm(tty, "Publish this complete text", [path, data.decode("utf-8"), hashlib.sha256(prior[4]).hexdigest() if prior else "new file"])
        home.recheck()
        publish(pending, name, prior, data)
    return [path]

def servers(kind, raw):
    """Return the decoded stdio servers of one client, keyed by unique name."""
    found = strict_json(raw)
    if kind == "codex":
        require(type(found) is list)
        result = {}
        for entry in found:
            require(entry["name"] not in result)
            result[entry["name"]] = {**entry["transport"], "enabled": entry.get("enabled")}
        return result
    require(type(found) is dict and type(found.get("mcpServers", {})) is dict)
    return found.get("mcpServers", {})

def beside(path):
    """Return every top-level setting of one client file but its servers. A new file has no earlier state."""
    found = strict_json(open(path, "rb").read()) if path else {}
    return {key: value for key, value in found.items() if key != "mcpServers"}

def client(stack, args):
    """Compare one saved server with the reviewed vector and every other one with before."""
    home, _, _, (kind, after, before, name, *vector) = bound(stack, args)
    require(kind in ("project", "private", "codex") and vector)
    with check("adoption.client.unreadable"):
        found = servers(kind, open(after, "rb").read())
        earlier = servers(kind, open(before, "rb").read()) if before else {}
        require(kind == "codex" or beside(after) == beside(before))
    with check("adoption.client.unrelated"):
        require({key: value for key, value in found.items() if key != name} == {key: value for key, value in earlier.items() if key != name})
    with check("adoption.client.command"):
        entry = found[name]
        saved = [entry["command"], *entry["args"]]
        require(saved[0] == vector[0] and [in_home(home, word) for word in saved] == [in_home(home, word) for word in vector])
        require(entry.get("cwd") is None and entry.get("type", "stdio") == "stdio")
        require(kind != "codex" or entry["enabled"] is True)
        require(kind != "private" or "PATH" not in (entry.get("env") or {}))
    with check("adoption.client.credential"):
        require(kind == "private" or not entry.get("env"))
    return []

def unit(stack, args):
    """Compare the loaded user unit with the reviewed fragment and vector."""
    fragment, *vector = args
    name = os.path.basename(fragment)
    manager = "org.freedesktop.systemd1"

    def query(*words):
        done = subprocess.run(["busctl", "--user", "--json=short", *words], stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        require(done.returncode == 0)
        return [strict_json(line)["data"] for line in done.stdout.splitlines()]

    with check("adoption.unit.unreadable"):
        (path,), = query("call", manager, "/org/freedesktop/systemd1", manager + ".Manager", "LoadUnit", "s", name)
        state, loaded, stale, names, extra, active = query("get-property", manager, path, manager + ".Unit", "LoadState",
                                                           "FragmentPath", "NeedDaemonReload", "Names", "DropInPaths", "ActiveState")
        start, *others = query("get-property", manager, path, manager + ".Service", "ExecStart", "ExecCondition", "ExecStartPre", "ExecStartPost",
                               "ExecReload", "ExecStop", "ExecStopPost")
    with check("adoption.unit.mismatch"):
        require(state == "loaded" and loaded == fragment and stale is False and names == [name] and extra == [])
        require(others == [[]] * 6 and len(start) == 1)
        require(start[0][0] == vector[0] and start[0][1] == vector and start[0][2] is False)
    with check("adoption.unit.state"):
        require(active in ("active", "inactive"))
    return [active]

def tree(top):
    """Yield every entry below one directory with its metadata. No link is followed and none may be unreadable."""
    def unreadable(error):
        raise error

    for folder, folders, files in os.walk(top, onerror=unreadable):
        for name in folders + files:
            yield os.lstat(os.path.join(folder, name))

def existing(path):
    """Return the longest part of a name that exists. Only a missing entry counts as absent."""
    while leaf(None, path) is None:
        path = os.path.dirname(path)
    return path

class Kept:
    """What staging and placement keep from the agent: physical paths and two sets of identities."""

    def __init__(self, home, user, private, programs=()):
        plain(user)
        require(private)
        names = [user + "/.config/systemd/user"]
        for base in (home.physical, user + "/.handfest"):
            names += [base, *(base + "/" + name for name in MANAGED)]
        self.areas = [physical(name)[0] for name in names if leaf(None, name) is not None]
        self.absent = [physical(existing(name))[0] for name in names if leaf(None, name) is None]
        for location in private:
            single_file(os.stat(location))
        self.files = [physical(location)[0] for location in private]
        self.holders = [physical(os.path.dirname(location))[0] for location in (*private, *self.files)]
        self.entries = {ident(st) for area in self.areas for st in tree(area)}
        self.above = {each for path in (*self.areas, *self.absent, *self.holders, *self.files, *programs) for each in lineage(path)}
        self.inside = self.entries | {ident(os.stat(path)) for path in (*self.areas, *self.holders)}

    def apart(self, path):
        """Require that a path is and holds nothing kept, and is not and lies not below a kept directory."""
        chain = lineage(path)
        require(chain[0] not in self.above)
        require(not self.inside.intersection(chain))

def mounts():
    """Read the kernel's mount table once and return the filesystem and the mount point of every line."""
    with open(MOUNT_TABLE, "rb") as stream:
        *lines, rest = stream.read().split(b"\n")
    found = []
    for line in lines:
        fields = line.split(b" ")
        require(len(fields) >= 10 and b"-" in fields[6:] and re.fullmatch(rb"[0-9]+:[0-9]+", fields[2]))
        point = re.sub(rb"\\([0-7]{3})", lambda code: bytes([int(code[1], 8)]), fields[4])
        require(point.startswith(b"/"))
        found.append((fields[2], os.fsdecode(point)))
    require(not rest and any(point == "/" for _, point in found))
    return found

def staging(stack, args):
    """Check one shared directory against every installation and private file."""
    home, chosen, _, (path, name, user, *private) = bound(stack, args)
    with check("adoption.staging.display"):
        require(path.startswith("/") and "*" not in path and visible(path) and visible(name))
        require(name == "*" or name not in ("", ".", "..") and "/" not in name and "*" not in name)
    with check("adoption.staging.shared"):
        found, _ = physical(path)
        require(found != "/" and "*" not in found and visible(found))
        require_disjoint(found, home.physical)
        if os.path.lexists(user + "/.handfest"):
            require_disjoint(found, user + "/.handfest")
    with check("adoption.staging.private"):
        kept = Kept(home, user, private, [physical(chosen)[0]])
        kept.apart(found)
    with check("adoption.staging.shared"):
        if LINUX:
            require(not any(below(found, point) for _, point in mounts()))
        device = ident(os.stat(found))[0]
        for st in tree(found):
            require(not stat.S_ISLNK(st.st_mode))
            require(ident(st)[0] == device)
            with check("adoption.staging.entry"):
                require(ident(st) not in kept.above and ident(st) not in kept.inside)
    return [found, json.dumps(found + "/" + name, ensure_ascii=False)]

def find_command(search, name):
    """Walk a client's search path to the first directory that holds a command. Return its spelling and every step."""
    steps = []
    for folder in search.split(":"):
        require(folder.startswith("/"))
        spelled = folder + "/" + name
        steps += route(spelled)
        if os.path.isfile(spelled) and os.access(spelled, os.X_OK):
            return spelled, steps
    raise ValueError()

def trusted(home, chosen, kind, search, stated):
    """Return every step on the routes to the home and to each trusted program, and those programs resolved."""
    require(len(stated) == {"hook": 0, "mcp": 1}[kind])
    spelled = [chosen, *stated]
    if kind == "hook":
        spelled += [home.path + "/hooks/pre-tool-use.sh", "/bin/bash"]
    found, steps = find_command(search, "python3" if kind == "hook" else "handfest-mcp")
    require(all(os.path.samefile(found, program) for program in stated))
    for spelling in (home.path, *spelled):
        steps += route(spelling)
    return steps, [physical(program)[0] for program in (found, *spelled)]

def guarded(table, kept, steps, programs):
    """Return the paths on the way to everything compared, and the device numbers and filesystems of it."""
    compared = {*kept.areas, *kept.absent, *kept.holders, *kept.files}
    numbers = {ident(os.stat(path))[0] for path in compared} | {number for number, _ in kept.entries}
    holders = {*kept.holders, *(os.path.dirname(program) for program in programs)}
    for folder, holder, _, path, st, _ in steps:
        compared.add(folder)
        numbers.add(ident(holder)[0])
        if st is not None:
            compared.add(path)
            numbers.add(ident(st)[0])
            if stat.S_ISLNK(st.st_mode):
                holders.add(folder)
    holders.discard("/")
    passed = {each for path in compared for each in upward(path)}
    systems = {system for system, point in table if point in passed or any(below(top, point) for top in (*kept.areas, *holders))}
    return passed, numbers, systems

def refused_mounts(roots, kept, steps, programs):
    """Return every mount at, below or above a writable root that shows, or shares a filesystem with, something compared."""
    table, refused = mounts(), set()
    passed, numbers, systems = guarded(table, kept, steps, programs)
    for system, point in table:
        inside = any(below(root, point) for root in roots)
        second = point not in passed and any(below(point, root) for root in roots)
        if not (inside or point in roots or second):
            continue
        try:
            require(system not in systems and ident(os.lstat(point))[0] not in numbers)
            if inside:
                kept.apart(point)
        except (OSError, ValueError):
            refused.add(point)
    return sorted(refused, key=os.fsencode)

def placement(stack, args):
    """Keep the enforcement files, every route to them and the private files outside every agent-writable root."""
    home, chosen, _, (user, *rest) = bound(stack, args)
    with check("adoption.placement.exposed"):
        cut = rest.index("--")
        roots = [physical(root)[0] for root in rest[:cut]]
        kind, search, *more = rest[cut + 1:]
        cut = more.index("--")
        steps, programs = trusted(home, chosen, kind, search, more[:cut])
        kept = Kept(home, user, more[cut + 1:])
        require(roots)
        if LINUX:
            for point in refused_mounts(roots, kept, steps, programs):
                shown = json.dumps(point).replace("\x7f", "\\u007f")
                REACHED.append(f"Mount point {shown} must be unmounted or placed outside the writable root.")
            require(not REACHED)
        holders = {ident(holder) for _, holder, *_ in steps}
        for root in roots:
            require(os.path.isdir(root))
            require_disjoint(root, home.physical)
            kept.apart(root)
            require(ident(os.stat(root)) not in holders)
            require(all(ident(os.stat(root)) not in lineage(program) for program in programs))
    return []

def hook(stack, args):
    """Return the complete hook environment only when every live input passes."""
    home, chosen, _, (settings, policy, ledger, actor, *chain) = bound(stack, args)
    installed(stack, home, "hook")
    with check("adoption.hook.executable"):
        require(chosen and chosen == chosen.strip())
    with check("adoption.hook.chain"):
        mandates = child(stack, home.fd, "mandates")
        require(chain and not any(":" in path for path in chain))
        for path in chain:
            require(os.path.dirname(path) == home.join("mandates"))
            single_file(os.lstat(os.path.basename(path), dir_fd=mandates))
    with check("adoption.hook.policy"):
        name, policy = os.path.basename(policy), in_home(home, policy)
        require(policy == home.join(name) and name in (POLICY, *HOME_FILES[:2]))
        strict_json(read_file(home.fd, name, LIMIT))
        strict_json(read_file(home.fd, HOME_FILES[3], LIMIT))
    with check("adoption.hook.settings"):
        saved = strict_json(open(settings, "rb").read())
        require(not any(name.startswith("HANDFEST_") or name == "PATH" for name in saved.get("env", {})))
        require(saved.get("disableAllHooks", False) is False)
        script = "'" + (home.path + "/hooks/pre-tool-use.sh").replace("'", "'\\''") + "'"
        entries = [(group, item) for group in saved["hooks"]["PreToolUse"] for item in group["hooks"]]
        (group, item), = [entry for entry in entries if "pre-tool-use.sh" in json.dumps(entry[1])]
        require(group.keys() == {"matcher", "hooks"} and group["matcher"] == "Write" and item == {"type": "command", "command": script})
    return ["HANDFEST_BIN=" + chosen, "HANDFEST_ALLOW_CREATE_LEDGER=0", "HANDFEST_POLICY_MAP=" + policy,
            "HANDFEST_TRUST_POLICY=" + home.join(HOME_FILES[3]), "HANDFEST_UNPINNED=0",
            "HANDFEST_LEDGER=" + ledger, "HANDFEST_CHAIN=" + ":".join(chain), "HANDFEST_ACTOR_KEY=" + actor]

def socket_path(stack, args):
    home, _, _, _ = bound(stack, args)
    with check("adoption.socket.invalid"):
        st = os.fstat(child(stack, home.fd, "state"))
        require(st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700)
        path = home.join("state/approver.sock")
        require(visible(path) and len(path.encode("utf-8")) <= 103)
    return [path]

def consent(stack, args):
    title, *words = args
    with check("adoption.consent.missing"):
        confirm(terminal(stack), title, words)
    return []

def first_policy(stack, args):
    """Publish the reviewed installed example once. Any failure is left for recovery."""
    home, _, _, (target,) = bound(stack, args)
    raw = installed(stack, home, "policy")
    with check("adoption.source.invalid"):
        folder = child(stack, home.fd, "templates")
        source = snapshot(folder, SOURCES["policy"])
        require(source and source[4] == raw)
    with check("adoption.consent.missing"):
        confirm(terminal(stack), "This installation never had an active policy. Publish exactly this example",
                [home.join("templates/" + SOURCES["policy"]), raw.decode("utf-8"), target])
    home.recheck()
    with check("adoption.source.invalid"):
        require(installed(stack, home, "policy") == raw and target == home.join(POLICY))
        require(snapshot(folder, SOURCES["policy"]) == source)
    with check("adoption.policy.incomplete"):
        try:
            fd = os.open(POLICY, os.O_RDWR | os.O_CREAT | os.O_EXCL | SAFE, 0o600, dir_fd=home.fd)
        except FileExistsError:
            raise Refusal("reader.policy.occupied") from None
        try:
            rest = raw
            while rest:
                count = os.write(fd, rest)
                require(count > 0)
                rest = rest[count:]
            owned = ident(os.fstat(fd))
        finally:
            os.close(fd)
        require(snapshot(home.fd, POLICY) == (owned, stat.S_IFREG | 0o600, os.geteuid(), 1, raw))
    return [target]

def refresh(stack, args):
    """Bind the trusted installer and the active policy of one existing installation."""
    path, root_id, checkout = args
    with check("reader.root.identity"):
        home = Home(stack, path + "/profile.json", root_id or "{}:{}".format(*ident(os.stat(path))))
    with check("adoption.refresh.source"):
        tool = physical(checkout)[0] + "/plugins/install.sh"
        resolved, identity = capture(tool)
        require(resolved == tool)
    with check("adoption.refresh.policy"):
        policy = snapshot(home.fd, POLICY)
        require(policy)
    return [tool, identity, hashlib.sha256(repr((home.root_id, policy)).encode("utf-8")).hexdigest()]

def new_key(stack, args):
    """Let the confirmed CLI create one software key and link it to an absent name."""
    home, chosen, approved, (path,) = bound(stack, args)
    with check("setup.reader-name.reserved"):
        walk_location(home, path, True)
    folder, name = os.path.split(path)
    with check("adoption.destination.refused"):
        parent = held(stack, folder, DIRECTORY)
        st = os.fstat(parent)
        require(physical(folder)[0] == folder and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) & 0o077 == 0)
        require(leaf(parent, name) is None)
    with check("adoption.consent.missing"):
        confirm(terminal(stack), "Create one new private key", path)
    with check("adoption.key.failed"):
        room = tempfile.mkdtemp(prefix=".handfest-key.", dir=folder)
        inner = held(stack, room, DIRECTORY)
        try:
            done = run_bin(chosen, approved, ["keygen", "--out", room + "/key"], wait=30)
            made = os.lstat("key", dir_fd=inner)
            single_file(made)
            require(done.returncode == 0 and stat.S_IMODE(made.st_mode) == 0o600 and made.st_uid == os.geteuid() and made.st_size > 0)
            require(ident(os.stat(folder)) == ident(os.fstat(parent)))
            os.link("key", name, src_dir_fd=inner, dst_dir_fd=parent, follow_symlinks=False)
            both = os.lstat(name, dir_fd=parent)
            require(ident(both) == ident(made) and both.st_nlink == 2)
        finally:
            if leaf(inner, "key") is not None:
                os.unlink("key", dir_fd=inner)
            os.rmdir(room)
        single_file(os.lstat(name, dir_fd=parent))
    return [path]

def public_record(chosen, approved, raw, expected):
    """Return the canonical SSH public line after the confirmed CLI names its identity."""
    require(raw.endswith(b"\n") and raw.count(b"\n") == 1)
    kind, blob, *_ = raw.decode("utf-8")[:-1].split(" ")
    require(kind in SSH_TYPES)
    line = f"{kind} {base64.b64encode(base64.b64decode(blob, validate=True)).decode('ascii')}\n".encode("ascii")
    with tempfile.TemporaryDirectory(prefix="handfest-public.") as room:
        fd = os.open(room + "/record.pub", os.O_WRONLY | os.O_CREAT | os.O_EXCL | SAFE, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(line)
        done = run_bin(chosen, approved, ["keyid", "--ssh-key", room + "/record.pub"])
    require(done.returncode == 0 and not done.stderr and done.stdout == (expected + "\n").encode("ascii"))
    return line

def public_export(stack, args):
    """Read one public companion and return its canonical line and digest."""
    _, chosen, approved, (path, expected) = bound(stack, args)
    with check("adoption.public.invalid"):
        folder, name = os.path.split(path)
        raw = read_file(held(stack, folder, DIRECTORY), name, 16384)
        line = public_record(chosen, approved, raw, expected)
    return [line.decode("ascii")[:-1], hashlib.sha256(line).hexdigest()]

def public_import(stack, args):
    """Install a received public line once, or accept only identical existing bytes."""
    home, chosen, approved, (digest, expected) = bound(stack, args)
    with check("adoption.public.invalid"):
        with os.fdopen(3, "rb") as stream:
            raw = stream.read(16385)
        require(re.fullmatch(r"[0-9a-f]{64}", digest) and hashlib.sha256(raw).hexdigest() == digest)
        require(public_record(chosen, approved, raw, expected) == raw)
        folder = child(stack, home.fd, "public")
        require(stat.S_IMODE(os.fstat(folder).st_mode) == 0o700)
        found = snapshot(folder, "laptop-principal.pub")
        require(found is None or found[4] == raw)
    if found is None:
        with Pending(folder, "laptop-principal.pub") as pending:
            pending.write(raw)
            publish(pending, "laptop-principal.pub", None, raw)
    return [home.join("public/laptop-principal.pub")]

STEPS = {"sources": sources, "publish": publish_file, "client": client, "unit": unit, "staging": staging,
         "placement": placement, "hook": hook, "socket": socket_path, "consent": consent, "first-policy": first_policy,
         "refresh": refresh, "new-key": new_key, "public-export": public_export, "public-import": public_import}
try:
    with contextlib.ExitStack() as stack:
        result = "".join(value + "\n" for value in STEPS[sys.argv[1]](stack, sys.argv[2:]))
    sys.stdout.buffer.write(result.encode("utf-8"))
    sys.stdout.buffer.flush()
except (Exception, KeyboardInterrupt) as error:
    sys.exit(report(error, "adoption.internal"))
HANDFEST_ADOPT_PY

_hf_adopt() {
  local count="$1"
  shift
  _hf_run "$count" "${_HF_PUBLISH_PY}${_HF_ADOPT_PY}" "$@"
}
_hf_adopt_bound() {
  local count="$1" step="$2" bin id
  shift 2
  _hf_bound && _hf_call 2 --lookup "$handfest_home/profile.json" "$handfest_root_id" || return 1
  bin="${_hf_lines[0]}" id="${_hf_lines[1]}"
  _hf_adopt "$count" "$step" "$handfest_home/profile.json" "$bin" "$handfest_root_id" "$id" "$@"
}
# Show words on the terminal and require a fresh CONFIRM line. TITLE, then each word.
handfest_consent() { local -a _hf_lines=(); _hf_adopt 0 consent "$@"; }
# Check installed sources together: agy claude codex dsh settings hook service policy.
handfest_check_sources() { local -a _hf_lines=(); _hf_adopt_bound 0 sources "$@"; }
# Publish standard input as BASE and RELATIVE path, with new or replace, after your review.
handfest_publish_file() {
  local -a _hf_lines=()
  unset handfest_file
  { [[ $# == 3 ]] && _hf_adopt_bound 1 publish "$@"; } 3<&0 || return 1
  handfest_file="${_hf_lines[0]}"
}
# Compare a saved client: project, private or codex, AFTER, BEFORE or '', SERVER, then the vector.
handfest_check_client() { local -a _hf_lines=(); _hf_adopt_bound 0 client "$@"; }
# Compare the loaded unit with FRAGMENT and the vector. Sets handfest_unit_state.
handfest_check_unit() {
  local -a _hf_lines=()
  unset handfest_unit_state
  _hf_adopt 1 unit "$@" || return 1
  handfest_unit_state="${_hf_lines[0]}"
}
# DIRECTORY, NAME or '*', then every private signer and agent file on this host.
# Sets handfest_staging and the quoted handfest_resource_q.
handfest_check_staging() {
  local -a _hf_lines=()
  unset handfest_staging handfest_resource_q
  [[ $# -ge 3 ]] || return 1
  _hf_adopt_bound 2 staging "$1" "$2" "$HOME" "${@:3}" || return 1
  handfest_staging="${_hf_lines[0]}" handfest_resource_q="${_hf_lines[1]}"
}
# Every agent-writable root, then --, the kind hook or mcp, the client's search path, for mcp the
# trusted handfest-mcp, then -- and every private file. Names each refused mount point.
handfest_check_placement() { local -a _hf_lines=(); _hf_adopt_bound 0 placement "$HOME" "$@"; }
# Sets handfest_socket below the real private state directory.
handfest_check_socket() {
  local -a _hf_lines=()
  unset handfest_socket
  _hf_adopt_bound 1 socket || return 1
  handfest_socket="${_hf_lines[0]}"
}
# Sets the array handfest_signer_args from the stored hint, or from FLAG and OPERAND.
handfest_choose_signer() {
  local flag operand kind=principal
  unset handfest_signer_args
  case "${signer_kind-}" in
    local-ed25519) flag=--key ;;
    ssh-sk) flag=--ssh-key kind=ssh ;;
    fido2) flag=--fido2-cred ;;
    openpgp) flag=--gpg-key ;;
    piv) flag=--piv-pubkey ;;
    webauthn-p256) flag=--webauthn-p256 ;;
    *) _hf_refuse adoption.signer.invalid; return 1 ;;
  esac
  [[ $# == 0 || ( $# == 2 && "$1" == "$flag" ) ]] || { _hf_refuse adoption.signer.invalid; return 1; }
  operand="${2-$signer_hint}"
  if [[ "$flag" == --gpg-key ]]; then
    [[ ${operand%'!'} =~ ^([0-9A-Fa-f]{16}|[0-9A-Fa-f]{40})$ ]] || { _hf_refuse adoption.signer.invalid; return 1; }
  else
    handfest_anchor_file "$kind" "$operand" || return 1
    operand="$handfest_file"
  fi
  handfest_signer_args=("$flag" "$operand")
}
# Refresh or upgrade handfest_home with the installer of the trusted handfest_checkout.
# The active policy must exist and stay the same. Prints the new handoff only then.
handfest_refresh() {
  local handoff
  local -a _hf_lines=() bound=()
  [[ $# == 0 && -n "${handfest_home-}" && -n "${handfest_checkout-}" ]] || return 1
  _hf_adopt 3 refresh "$handfest_home" "${handfest_root_id-}" "$handfest_checkout" || return 1
  bound=("${_hf_lines[@]}")
  handfest_consent "Refresh this existing installation" "${bound[0]}" --handfest-home "$handfest_home" || return 1
  _hf_adopt 3 refresh "$handfest_home" "${handfest_root_id-}" "$handfest_checkout" || return 1
  [[ "${_hf_lines[*]}" == "${bound[*]}" ]] || { _hf_refuse adoption.refresh.changed; return 1; }
  handoff="$("${bound[0]}" --handfest-home "$handfest_home")" || return 1
  _hf_adopt 3 refresh "$handfest_home" "${handfest_root_id-}" "$handfest_checkout" || return 1
  [[ "${_hf_lines[*]}" == "${bound[*]}" ]] || { _hf_refuse adoption.refresh.changed; return 1; }
  printf '%s\n' "$handoff"
}
# Create one private software key at an absent absolute name.
handfest_new_key() { local -a _hf_lines=(); [[ $# == 1 ]] && _hf_adopt_bound 1 new-key "$1"; }
# Publish the installed policy example. Only for an installation that never had a policy.
handfest_publish_first_policy() {
  local -a _hf_lines=()
  handfest_first_policy && _hf_adopt_bound 1 first-policy "$handfest_first_path"
}
_hf_first_target() {
  case "$1" in
    ledger) handfest_first_ledger "$2" ;;
    witness) handfest_load_public && [[ "$2" == "$agent_key_id" ]] && handfest_first_witness ;;
    *) return 1 ;;
  esac
}
# Run one first evaluation: ledger or witness, ACTOR, then every check operand after --ledger.
handfest_first_evaluation() {
  local kind="${1-}" actor="${2-}" target
  [[ $# -ge 3 ]] || return 1
  shift 2
  _hf_first_target "$kind" "$actor" || return 1
  target="$handfest_first_path"
  handfest_consent "This $kind database never existed here. Create it with this one evaluation" \
    "$handfest_bin" check --ledger "$target" "$@" || return 1
  _hf_first_target "$kind" "$actor" && [[ "$handfest_first_path" == "$target" ]] || return 1
  "$handfest_bin" check --ledger "$target" "$@"
}
# Read one public SSH companion. Sets handfest_public_line and handfest_public_digest.
handfest_export_public() {
  local -a _hf_lines=()
  unset handfest_public_line handfest_public_digest
  _hf_adopt_bound 2 public-export "$@" || return 1
  handfest_public_line="${_hf_lines[0]}" handfest_public_digest="${_hf_lines[1]}"
}
# Receive that line on standard input: DIGEST and the expected public identity.
handfest_import_public() {
  local -a _hf_lines=()
  unset handfest_file
  { _hf_adopt_bound 1 public-import "$@"; } 3<&0 || return 1
  handfest_file="${_hf_lines[0]}"
}
# SETTINGS, POLICY, then the checked chain. Sets the array handfest_hook_env.
handfest_prepare_hook() {
  local settings policy
  local -a _hf_lines=()
  unset handfest_hook_env
  [[ $# -ge 3 ]] || return 1
  settings="$1" policy="$2"
  shift 2
  handfest_load_audited || return 1
  _hf_adopt_bound 8 hook "$settings" "$policy" "$ledger_path" "$agent_key_id" "$@" || return 1
  handfest_hook_env=("${_hf_lines[@]}")
}
# Start one client in its own environment. Your shell keeps its variables unchanged.
handfest_start_client() (
  [[ -n "${handfest_hook_env+set}" && ${#handfest_hook_env[@]} == 8 && $# -ge 1 ]] ||
    { _hf_refuse adoption.hook.environment; exit 1; }
  unset HANDFEST_NOW || { _hf_refuse adoption.hook.clock; exit 1; }
  [[ -z "${HANDFEST_NOW+set}" ]] || { _hf_refuse adoption.hook.clock; exit 1; }
  unset HANDFEST_TENANT && [[ -z "${HANDFEST_TENANT+set}" ]] || { _hf_refuse adoption.hook.tenant; exit 1; }
  for pair in "${handfest_hook_env[@]}"; do export "$pair" || exit 1; done
  exec "$@"
)
```
