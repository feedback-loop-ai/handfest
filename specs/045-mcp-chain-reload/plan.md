# Implementation plan · Refresh MCP mandate files during a session

**Handfest** · Rust 2021 · `handfest-mcp` · [Repository pin](repos.yaml)

## Technical approach

`ChainReloader::load_initial` reads regular files and ties each opened handle to the watched path. `reload_if_changed` compares fingerprints and rechecks file identity after verification. `refresh_chain_if_changed` replaces the engine chain on success and records a reload error on failure.

## Project structure

- [`crates/handfest-mcp/src/reloader.rs`](../../crates/handfest-mcp/src/reloader.rs)
- [`crates/handfest-mcp/src/proxy.rs`](../../crates/handfest-mcp/src/proxy.rs)
- [`crates/handfest-mcp/src/main.rs`](../../crates/handfest-mcp/src/main.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [030 · Verify an ordered delegation from the CLI](../030-verify-chain/spec.md)
- [034 · Shared authorization for a verified mandate chain](../034-shared-authorization/spec.md)
- [044 · Authorize MCP tool calls and record refusals](../044-mcp-invocation/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Let operators replace a mandate chain without restarting the proxy while stopping calls whenever the replacement cannot be verified. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`38cb248` · feat(approver,mcp,plugins): tmux/auto popup prompts, systemd user service, and fail-closed MCP chain hot-reload

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
