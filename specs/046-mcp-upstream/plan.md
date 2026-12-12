# Implementation plan · Manage the upstream MCP process and its streams

**Handfest** · Rust 2021 · `handfest-mcp` · [Repository pin](repos.yaml)

## Technical approach

`build_proxy` validates inputs before spawning the upstream process with piped stdin and stdout. `DuplexTransport::start` separates client reading, upstream reading and upstream writing into workers. `ChildGuard` checks for graceful exit on success and otherwise kills and waits for the child.

## Project structure

- [`crates/handfest-mcp/src/transport.rs`](../../crates/handfest-mcp/src/transport.rs)
- [`crates/handfest-mcp/src/main.rs`](../../crates/handfest-mcp/src/main.rs)
- [`crates/handfest-mcp/src/session.rs`](../../crates/handfest-mcp/src/session.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [042 · Frame and correlate MCP requests over stdio](../042-mcp-session/spec.md)
- [044 · Authorize MCP tool calls and record refusals](../044-mcp-invocation/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Keep an upstream MCP subprocess responsive to replies and shutdown while either stream is busy. |
| 6 · Size | FAIL · See complexity tracking below. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## Complexity tracking

- [`crates/handfest-mcp/tests/mcp_tests.rs`](../../crates/handfest-mcp/tests/mcp_tests.rs) has 2,011 lines against the 2,000 line guideline.

The exception predates this reconstruction. Its size increases the review surface for changes to this behavior.

## History

`344df89` · feat(mcp): add fail-closed handfest-mcp stdio proxy and shared core/anchors/cli codecs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
