# Quickstart · Refresh MCP mandate files during a session

## Setup

Supply root-to-leaf paths via `--chain` and the leaf `--actor-key`. The integration fixture atomically replaces temporary signed files.

Run from the root of the [recorded revision](repos.yaml).

```bash
cargo test --locked -p handfest-mcp --test hot_reload_tests
```

## Expected results

- The counting verifier runs once on initial load and once on a valid replacement across repeated requests.
- The invalid interval produces zero forwarded calls and access resumes on a successful reload.

The selected local command passed (12 tests). The focused run is a sample. The checklist also cites related workspace tests.

[Review all evidence](checklists/requirements.md) · [Verification limits](../assurance.md)

## File history

| Path | Role | Last change at snapshot |
| --- | --- | --- |
| [`crates/handfest-mcp/src/reloader.rs`](../../crates/handfest-mcp/src/reloader.rs) | Implementation and checks | `38cb248` |
| [`crates/handfest-mcp/src/proxy.rs`](../../crates/handfest-mcp/src/proxy.rs) | Implementation | `38cb248` |
| [`crates/handfest-mcp/src/main.rs`](../../crates/handfest-mcp/src/main.rs) | Implementation | `38cb248` |
| [`crates/handfest-mcp/tests/hot_reload_tests.rs`](../../crates/handfest-mcp/tests/hot_reload_tests.rs) | Verification | `38cb248` |
