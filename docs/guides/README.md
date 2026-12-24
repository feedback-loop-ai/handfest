# Handfest Guides

Task-oriented guides for setting up Handfest, signing mandates with hardware keys, running the out-of-band approver daemon, and wiring AI harnesses.

## Start Here

* **[Try Handfest with a folder](folder.md)** — sign a read-only permission slip and check one allowed request and one blocked request.
* **[60-Second Quickstart](quickstart.md)** — end-to-end walkthrough from source build and `handfest init` to out-of-band approval, enforcement, revocation, and witnessed audit.

## By Task

| Goal | Where to go |
| --- | --- |
| Bootstrap `~/.handfest` with local Ed25519 or YubiKey (SSH-SK, FIDO2, OpenPGP, PIV) | [Quickstart § 1–2](quickstart.md#1-install-binaries) |
| Run `handfest-approver` as a `systemd --user` daemon (`--prompt auto` for desktop & SSH/`tmux`) | [Quickstart § 3](quickstart.md#3-start-handfest-approver-manual-or-systemd---user) & [`plugins/systemd/handfest-approver.service.example`](../../plugins/systemd/handfest-approver.service.example) |
| Deploy with a physical YubiKey on macOS, Linux desktop, SSH (`tmux` / `RemoteForward`), or Windows WSL2 (`usbipd-win`) | [Quickstart § 6](quickstart.md#6-yubikey--deployment-topologies) & [Security Model](../security-model.md#deployment-topology-trust-boundaries) |
| Request, sign, verify, check, revoke, and audit mandates | [Quickstart § 4](quickstart.md#4-request-verify-enforce-revoke-and-audit) |
| Fix the meaning of a grant's terms with a signed domain profile, or move an existing chain to one | [Domain Profiles](domain-profiles.md) |
| Decide requests on profiled grants inside your own server, with facts it read itself | [Decide in Your Own Server](embedding-facts.md) |
| Enforce a profiled grant on a resource that your server owns | [Enforce on your own resource](embedding-facts.md#9-enforce-on-your-own-resource) |
| List or search the resources of your server and show only what a profiled grant lets the caller read | [List and search your own resources](embedding-facts.md#11-list-and-search-your-own-resources) |
| Recheck a grant for callers who wait, for streams and for queued effects | [Recheck waits, streams and queued effects](embedding-facts.md#10-recheck-waits-streams-and-queued-effects) |
| Compare what your mail server shows, records and charges with stated cases (proposed profile, synthetic server) | [Mail conformance suite](../reference/mail-conformance.md) |
| Give a worker host less than your own authority at a run broker (synthetic example, no such server exists) | [Let a Worker Host Do Less Than You](run-broker.md) |
| Let a person approve one exact draft, and hand it off at most once | [Approve One Exact Draft](exact-draft-approval.md) |
| Enable external OpenTimestamps checkpoint witnessing (`--features witness-ots`) | [Quickstart § 4.5](quickstart.md#45-audit-and-optional-external-witnessing) |
| Wire `handfest-mcp` into `agy`, Claude Code, Codex, `dsh`, or Qoder | [Quickstart § 5](quickstart.md#5-wire-handfest-mcp-across-ai-harnesses) & [`plugins/README.md`](../../plugins/README.md) |
| Configure Claude Code non-MCP `PreToolUse` hook | [`plugins/README.md`](../../plugins/README.md) & [`plugins/claude-code/settings.example.json`](../../plugins/claude-code/settings.example.json) |
| Wrap raw CLI commands (`handfest-exec`) or REST APIs (`handfest-http`) | [CLI Reference](../reference/cli.md) & [Architecture](../../ARCHITECTURE.md#5-the-three-policy-enforcement-points) |

## Harness-Specific Plugin Docs

* Antigravity (`agy`): [`plugins/agy/SKILL.md`](../../plugins/agy/SKILL.md), [`plugins/agy/mcp.example.json`](../../plugins/agy/mcp.example.json)
* Claude Code: [`plugins/claude-code/SKILL.md`](../../plugins/claude-code/SKILL.md), [`plugins/claude-code/mcp.example.json`](../../plugins/claude-code/mcp.example.json)
* Codex: [`plugins/codex/README.md`](../../plugins/codex/README.md), [`plugins/codex/config.example.toml`](../../plugins/codex/config.example.toml)
* `dsh`: [`plugins/dsh/README.md`](../../plugins/dsh/README.md), [`plugins/dsh/mcp.example.json`](../../plugins/dsh/mcp.example.json)

## Reference & Background

* [CLI Reference](../reference/cli.md) — every binary, subcommand, flag, and exit code
* [Security Model](../security-model.md) — threat model, trust boundaries, and hardening
* [Status Matrix](../status.md) — what works today vs. planned items
* [Research & Prior Art](../research/README.md) — paper v2 and bibliography
