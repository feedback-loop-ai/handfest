# Contracts: HF-103

All interfaces below are test-only. No command, library item, message, receipt or file format of the product changes.

## Interface

### Child server helper: `crates/handfest-http/tests/support/server.rs`

| Item | Contract |
| --- | --- |
| Input | A prepared `Command` without `--bind`, a hang bound and a payment closure |
| Behavior | Adds `--bind=127.0.0.1:0`. Each turn checks the child's status, records the instant at which the check completed, then scans for its listening socket (Linux: descriptor inodes against `/proc/<pid>/net/tcp`). Calls the payment closure only on `Listening` |
| Output | `Listening { server, address }`, `Exited { status, stdout, stderr }` or `Expired { stderr }` |
| Refusals | A failed status check, or two listening sockets, fails with the reason. A descriptor that vanishes during a scan makes the sample stale: status is checked again and the scan repeated within the same budget |
| Cleanup | The owner kills and reaps within a bound. If the first cleanup fails, that result is reported, the owner keeps the child and tries again on drop, and records the real wait status |
| Other Unix hosts | The present bind-and-drop address, named as a limit |

Controls, in the same file, each on the function that the real test uses:

| Control | Expected |
| --- | --- |
| Child exits at once | `Exited`, payment count 0, reaped |
| Child never listens | `Expired`, payment count 0, reaped |
| An unrelated process listens while the child does not | `Expired`, payment count 0 |
| Child listens | payment count 1 |
| Child exits during a scan that returns a stale sample | the next check reports `Exited` |
| Every scan is stale | `Expired` after at least two scans |
| Forced first cleanup failure | reported, then reaped with its status |
| Forced assertion failure after `Listening` | no unreaped child |

### Bounded upstream: same file

Input: a response script. Output: the received requests after stop. Accept is nonblocking with a stop flag and a hang bound; after stop a fresh accept drains the backlog. A worker panic is re-raised on `finish`, and printed when the test is already unwinding. Controls: no connection; one queued before stop; a panicking worker.

### Held client: `crates/handfest-mcp/tests/support/held_client.rs`

| Item | Contract |
| --- | --- |
| Input | Script bytes and the number of response frames expected; for a binary, the started child |
| Behavior | The reader yields the script and reports end of input only after that many complete frames were written, the writer was dropped, or the hang bound passed |
| Output | Every byte of output to its end, the session result or exit status, and the child's error output |
| Refusal | Fewer frames within the hang bound fails and prints those received. Extra frames stay in the output, where the count assertion fails |
| Cleanup | Reader thread joined; child waited within a bound, else killed and reaped |

Included by `#[path]` only where used, so no target carries unused items.

### Ledger reader clock: `crates/handfest-ledger/src/read_gate.rs`, `cfg(test)` only

A thread-local `Timing` that `ReadGate::begin` uses when a test installed one on the calling thread, else the system timing. It is absent from every non-test build and changes no constant, decision or error. It also counts pauses.

### Controlled approver clock

The existing `Clock::controlled` and `Clock::watched` and the existing `CallerFlow`, `DirectRun` and `StreamTask` fields. No new production item.

## Compatibility

- Public API, CLI, protocol, error text, deadlines and order: unchanged. No migration.
- Existing `tests/common` helpers keep their names and signatures; the new helpers are separate files.
- Moved cases keep their test names, under `tmux::outcome_tests` or the ledger's `read_gate` test modules. One test is renamed (I-01); the record maps the old name to the new.
- Platforms: the `/proc` address is Linux; other hosts are unverified.

## Trust boundaries

Fixtures use synthetic mandates and disposable keys, loopback and temporary directories. The HTTP helper reads `/proc` entries of its own child only. The reader clock cannot be reached from a release build.
