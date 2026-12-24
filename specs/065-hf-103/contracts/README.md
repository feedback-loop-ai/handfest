# Contracts: HF-103

All interfaces below are test-only. No command, library item, message, receipt or file format of the product changes.

## Interface

### Child server helper: `crates/handfest-http/tests/support/server.rs`

| Item | Contract |
| --- | --- |
| Input | A prepared `Command` without `--bind`, and a hang bound |
| Behavior | Adds `--bind=127.0.0.1:0`; polls the child's status, then its listening socket (Linux: descriptor inodes against `/proc/<pid>/net/tcp`) |
| Output | `Listening { server, address }`, `Exited { status, stdout, stderr }` or `Expired { stderr }` |
| Refusals | A failed status check, or two listening sockets, panics with the reason. A descriptor that vanishes during a sample is skipped |
| Cleanup | The owner kills and reaps within a bound. If the first cleanup fails, the result says so, the owner keeps the child and tries again on drop, and records the real wait status |
| Other Unix hosts | The present bind-and-drop address, named as a limit |

Controls in the same file: a child that exits at once reports `Exited`; one that never listens reports `Expired` and is reaped; one that exits while sampled reports `Exited`; a forced first cleanup failure still ends reaped.

### Bounded upstream, same file

Input: a response script. Output: the received requests after stop. Accept is nonblocking with a stop flag and a hang bound; after stop it drains the backlog. A worker panic is re-raised on `finish`, and printed when the test is already unwinding. Controls: no connection; one queued before stop; a panicking worker.

### Held client input: `crates/handfest-mcp/tests/common/mod.rs`

Input: script bytes and the number of response frames expected. Output: every line until end of output. Refusal: fewer frames within the hang bound fails and prints those received.

### Ledger reader clock: `crates/handfest-ledger/src/read_gate.rs`, `cfg(test)` only

A thread-local `Timing` that `ReadGate::begin` uses when a test installed it on the calling thread, else the system timing. It is absent from every non-test build. It changes no constant, decision or error.

### Controlled approver clock

The existing `Clock::controlled` and `Clock::watched`, and the existing `CallerFlow`, `DirectRun` and `StreamTask` fields. No new production item.

## Compatibility

- Public API, CLI, protocol, error text, deadlines and order: unchanged. No migration.
- `tests/common` helpers keep their present names and signatures; additions only.
- Moved cases keep their test names, under `tmux::outcome_tests`, `tmux::ownership_tests` or the ledger's `read_gate` test modules.
- Platforms: the `/proc` address is Linux; other hosts are unverified.

## Trust boundaries

Fixtures use synthetic mandates and disposable keys, loopback and temporary directories. The helper reads `/proc` entries of its own child only. The override cannot be reached from a release build.
