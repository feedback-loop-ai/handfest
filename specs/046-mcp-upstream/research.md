# Design record · Manage the upstream MCP process and its streams

## Observed decision

`build_proxy` validates inputs before spawning the upstream process with piped stdin and stdout. `DuplexTransport::start` separates client reading, upstream reading and upstream writing into workers. `ChildGuard` checks for graceful exit on success and otherwise kills and waits for the child.

## Inferred rationale

Worker threads keep reading independent of stalled writes. Bounded queues cap retained frames and require an explicit overflow failure.

## Alternative and tradeoff

A synchronous write in the session loop would postpone processing replies and client shutdown until the pipe drained.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
