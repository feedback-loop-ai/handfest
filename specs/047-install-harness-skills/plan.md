# Implementation plan · Install the review skills and local templates

**Handfest** · Bash installer and client guidance · [Repository pin](repos.yaml)

## Technical approach

The Bash installer localizes JSON, TOML, shell command and systemd strings separately. It writes templates via temporary files and uses the Antigravity skill source for the Codex copy. The user service example is staged alongside the client templates.

## Project structure

- [`plugins/install.sh`](../../plugins/install.sh)
- [`plugins/systemd/handfest-approver.service.example`](../../plugins/systemd/handfest-approver.service.example)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [025 · Initialize a Handfest profile and identify principals](../025-profile-bootstrap/spec.md)
- [026 · Request a verified signature through a Unix socket](../026-approval-transport/spec.md)
- [048 · Route harness tool calls through Handfest](../048-mcp-client-templates/spec.md)
- [049 · Check non-MCP tool calls before execution](../049-claude-tool-hook/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Give a developer one installation step for review instructions, the approval hook and editable client templates. |
| 6 · Size | N/A · No Rust production module in this scope. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`fe3438c` · feat(cli,plugins): multi-interface keyid, handfest init bootstrap, install.sh, and skills

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
