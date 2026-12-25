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

### Read gate test override: `crates/handfest-ledger/src/read_gate.rs`, `cfg(test)` only

| Item | Contract |
| --- | --- |
| Input | Installed by a test for its own thread, and removed when its guard drops |
| Behavior | `ReadGate::begin` reports each entry with its `ReadCaller`, then runs on the override's `Timing`. Each pause is counted and can run a fixture action before it returns |
| Without one | The system timing, as today |
| Limits | Absent from every non-test build. It changes no constant, decision or error |

### Contention rounds: `crates/handfest-ledger/src/read_rounds_tests.rs`

Input: a ledger, a writer and a reader operation. Behavior: the round of the [plan](../plan.md#ledger-fixtures). Output: per round the pause seen, the counts read and both results. Refusals: a reader that returns without a pause, a writer error, or a side that passes the hang bound fails the round with its step. Cleanup: the hold is released and both threads are joined on every path. Shared builders are in `crates/handfest-ledger/tests/support/contention.rs`.

### Approver clock seam: `crates/handfest-approver/src/tmux.rs`

`AutoPrompt::run_on(clock, view, timeout)`, private and Unix only, holds the former body of `run_with_timeout`, which calls it with `Clock::default()`. Same order, errors and outcomes.

### Expiry of the managed popup: `crates/handfest-approver/src/tmux_expiry_tests.rs`

A test module of the program, beside `tests` and `boundary_tests` in `main.rs`. It uses the `Attempt`, `Terminal` and `Family` fixtures of `tmux_exec_tests.rs`, whose items become visible to it where they are not yet; their behavior does not change.

### Schedule E report

Only in a disposable copy: the file that `HF103_OWED` names gets one line for each session with the default limit that ended at it with owed replies. A session with a limit of its own writes nothing. No tracked file reads or writes it.

### Controlled approver clock

The existing `Clock::controlled` and `Clock::watched` and the existing `CallerFlow`, `DirectRun` and `StreamTask` fields. The one new production item is `run_on` above.

## Compatibility

- Public API, CLI, protocol, error text, deadlines and order: unchanged. No migration.
- Existing `tests/common` helpers keep their names and signatures; the new helpers are separate files.
- Moved cases keep their test names (S-21 names its two sections, which had none), under `tmux::outcome_tests`, the `expiry_tests` module of the approver program, the ledger's `read_gate` test modules or the MCP `session` test module, and run once. I-22, I-23 and possibly I-25 move from integration targets to the ledger library tests, and the drain test S-20 from `round10_tests` to `session_tests`. One test is renamed (I-01); the record maps the old name to the new.
- Platforms: the `/proc` address is Linux; other hosts are unverified.

### Upstream marker: `round12_tests`, `mcp_tests` and `mcp_bin_tests`

Input: a shell stub as the upstream and a marker path. The stub writes the marker when it runs (I-18: after it has read the request), then does what its test needs: says nothing, or writes one line that is not JSON (S-18), and stays until its input ends or it is killed. Output: the time from the trigger to the end of the process, and its status and streams. Refusals: no marker within its hang bound fails as "upstream did not start"; the process still running after the step's limit fails and is killed and reaped. The product's error output stays `runtime_error` with its message (S-18).

The four fixtures of S-22 keep the start file that their upstreams write already. Each waits for it with its input open and measures no time; no file within 10 s fails with the same message.

## Errors

No product error changes. Fixtures assert exact variants: `ProxyError::Io` with `BrokenPipe` (S-20), the `runtime_error` code with the upstream JSON message (S-18), `ProxyError::UpstreamEof` and the typed client, daemon, prompt and ledger errors that the tests assert today. A fixture failure names the step that passed its bound.

## Trust boundaries

Fixtures use synthetic mandates and disposable keys, loopback and temporary directories. The HTTP helper reads `/proc` entries of its own child only. The reader clock cannot be reached from a release build.
