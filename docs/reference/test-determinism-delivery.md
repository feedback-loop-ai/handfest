# HF-103 delivery record: deterministic timing-sensitive tests

[Specification](../../specs/065-hf-103/spec.md) · [Plan and inventory](../../specs/065-hf-103/plan.md) · [Tasks](../../specs/065-hf-103/tasks/handfest.md)

Only results that were observed on this tree are recorded as results. Anything not measured is listed under [Not measured](#not-measured).

## Declared before measuring

| Item | Declaration |
| --- | --- |
| Host | Linux 7.0, x86-64, rustc 1.98.0, tmux 3.6 |
| CPUs | The eight CPUs that this run may use (affinity mask `ff00`). Load and tests are both confined to them. Other work shares them: the load average was 22 to 56 before any load of this story started |
| L1 | Eight busy shell loops and one loop that writes and syncs 32 MiB on the disk under test |
| L2 (HTTP programs) | 32 busy shell loops |
| Second load for I-25 | 32 busy shell loops and two sync writers |
| Storage on disk | `TMPDIR` on ext4 |
| Storage in memory | `TMPDIR` on tmpfs (`/dev/shm`) |
| Repetitions | 50 of each program with a repaired or moved test, under L1 (HTTP: L2). Ledger programs 50 on disk and 50 in memory. Port-using HTTP programs: 20 rounds of eight copies started together. I-25: 200 on disk under L1, then 200 under its second load. Each recheck target: 50 under L1 |
| Workspace | Three runs with default features and three with all features, beside L1 |
| Unit of repetition | The whole test program, never one test alone |
| Load check | Before and after every run. A run without its load is void and the whole series is measured again; both series are recorded |
| Logs | Every log is kept, passing runs too, compressed, in `.brokkr/state/hf103/logs`. That directory is not tracked |

Base counts at `90ac737` (the code of `53731fd`): 2,512 listed tests with default features, 0 ignored, no serialization attribute. `--test-threads=1` stands in four places of the approver tests. Each starts one selected case in its own process and none limits a workspace run.

## State of this record

The fixtures of all four groups are changed and committed. The MCP and approver series have mostly run. They found two faults in the approver's new fixtures, which are repaired, and one in the HTTP helper, which is **not repaired yet**. The ledger schedules now pass. This change is not delivered yet.

**Open: the HTTP child server helper can read a wrong address.** In run 11 of 50 of `proxy_e2e_tests` a control failed with `the child listens twice`. The child had run `sh` and never listened. A new process still holds the open sockets of its parent for a moment after `spawn` has returned, until the kernel closes them during the program start. A look in that moment sees listeners of neighbouring tests. With two of them the helper stops, as here. With one it would take that address for the child's and pay another server. The helper has to ignore sockets until the child runs its own program. All HTTP series count only after that repair.

## Schedules and guard removals

Each schedule and each guard removal ran in a disposable copy, in most cases once. "Old" is the test at the base.

| Items | Old test under its schedule | New test under it | Guard removed |
| --- | --- | --- | --- |
| I-01 to I-07, I-09, I-10, S-03 to S-11, S-17, S-21, S-24, S-25 | Fails | Passes | Fails. S-09's silent case and S-24 were blind in their old form |
| S-26 | Passes with delays of 300 ms and 2,000 ms | Not changed | None. **Open** |
| I-08 | Fails on the parent of `0451828` | No change needed | Fails |
| I-11, I-12, I-13 | Fails | Passes | Fails, also for each removed part of the shared helper |
| I-14 | Fails on the parent of `bf5bb3f` when the reader queues its line 400 ms late | No change needed. Passes | Not shown: the first removal was undone by a second check, and the corrected one did not compile. **Open** |
| I-19 | Fails on the parent of `6aa4083` when the end of input is published 400 ms late | No change needed. Passes | Fails |
| I-15 to I-18, I-20, S-11, S-14, S-15, S-18, S-20, S-22 | Fails | Passes | Fails. S-14 used a lost and an added frame. For I-20 the regular-file check was removed, for S-22 a denied call was forwarded |
| S-01 | Fails with `UpstreamEof` when the upstream writer lags 500 ms. A late end of the client's input does not reproduce it | Passes | Fails: `timed out waiting for line: refusal of the reused id`. The test waited without a bound before |
| S-23 | Fails with the same writer lag | Passes | Fails |
| I-21, S-13 | Fails when the held writer needs 4.7 s more | Passes | Fails |
| I-22 | Fails at 200 ms (2 of 2, reader busy for 5 s), and with a false recovery error when the journal is cleared after 600 ms | Passes at 200 ms (2 of 2). The journal goes at an observed pause | Fails for a split snapshot, no grace and no wait |
| I-23 | Fails at 200 ms (2 of 2): its 10 s limit passes | Passes at 200 ms (2 of 2) | Fails for a split snapshot and no wait |
| I-24 | Fails at 1,000 ms (2 of 2): `database is locked` | Passes at 1,000 ms, 2 of 2 on disk and 2 of 2 in memory | Fails |
| I-26 | Passes at 100 ms, fails at 200 and 300 ms (2 of 2 each): `database is locked` | Passes at 100, 200 and 300 ms (2 of 2 each) and at 200 ms in memory (2 of 2) | Fails |
| S-02 | Fails at 100 ms (7 of 7) | Passes at 100 ms, 7 of 7 on disk and 3 of 3 in memory. **Fails at 200 and 300 ms**, beyond the slow-disk limit | Fails |
| S-12, S-16 | Fails | Passes | Fails |

**The earlier failures of I-26, S-02 and I-24 came from the measuring tool.** `strace` stopped every thread at every system call, and the waiting threads poll the lock without pause, so they slowed the writer that they waited for. The figures above come from a small preloaded library that only delays `fsync` and `fdatasync` and records their real time. Without the added delay one sync took 2.5 ms on average. With it, the disk itself took 3 to 20 ms of each sync, with single peaks up to 12 s.

**S-02 and the slow-disk limit.** HF-910 states that healthy contention can exceed the 5 s wait where one sync takes about 100 ms or more. The new fixture holds at that figure and the old one does not. Above it three writers in a row still use up the wait, which the product reports as busy. No old failure was seen with syncs below the limit, so none is a product defect.

**Open: S-19.** The whole program ran three times at `89f3662` and three times at the base with 300 ms added to each sync. The test of S-19 passed in all six. The only failure in them was the old I-22. Its cause is not established and its test is unchanged.

## Faults that the series found in new fixtures

| Case | What happened | Repair and proof |
| --- | --- | --- |
| S-10, killed and reaped child | Failed in 18 of 50 runs of the approver library. The clock moved as soon as the script had written its process ID, which could be before the caller had taken the child over. Such a child is reaped later by its private owner, as the product documents | The clock moves only after the first read of a captured stream. With a hand-over 300 ms late the earlier form fails and the new one passes |
| S-10, descendant that holds the pipes | Never ended in 2 of 50 runs. The exit was seen exactly at the deadline, and the wait for the reap then needs the clock, which stood still | The deadline comes at the second sample behind the reap. With 300 ms before the first check the earlier form hangs in 7 of 10 runs and the new one in none |
| `tmux_terminal_send_failures_keep_their_own_cause` (new finding, unchanged so far) | Failed in 1 of 50 runs at a load average of 144. All five of its processes were killed at their bound of 60 s. Alone beside eight busy loops the test took 18 to 20 s | Each of its 20 rows has its own process, so the same bound covers a quarter of the work. No assertion or bound changed |

Both guards of S-10 (no wait for the reap, no deadline on the pipes) still fail. The two repaired S-10 cases passed 300 focused runs beside eight busy loops. **The approver library has not been repeated as a whole program since.**

## Repetition series

Each run is a whole test program, 50 runs, no void run. The MCP and approver programs ran beside L1 with files on disk at `9ac02f4`, the HTTP programs beside L2 at the same revision.

| Programs | Failed runs |
| --- | --- |
| MCP: library, `denial_receipt`, `case_collision`, `round7`, `round10`, `round11`, `round12`, `session_transport`, `mcp_bin`, `mcp`, `hot_reload`, `hf903_mcp`, `transition_required` | 0 in each |
| Approver: program, `tmux_and_auto_prompt`, `tmux_managed_binary`, `socket_and_client`, `daemon` | 0 in each |
| Approver library | **21**: 18 and 2 for S-10, 1 for the send failures, as above |
| HTTP: `curl_transport`, `hf903_http` | 0 in each, to be repeated after the repair of the helper |
| HTTP: `proxy_e2e` | **1**, as above |

One further series of `tmux_managed_binary` is void. All its 43 finished runs failed alike in the two daemon cases, because the harness used a temporary directory whose path is too long for a Unix socket. The series was repeated with a short path.

## MCP replies

With the client's input open, every reply arrived. In each old fixture a reply was lost only after the client had closed its input, when the 500 ms limit ended the session with `Ok(())` and three to five replies still owed. No operator has ruled on whether such an end counts as a lost reply. The new fixtures keep the input open until they have what they expect. With a limit of zero, only the test that owns the default limit fails, and the only report is the expected one of I-18. This was repeated at `9ac02f4`.

## Interrupted read

Three traced runs of the old approver library showed only `SIGCHLD` and `SIGPIPE`, and no read of the test client that returned `EINTR`. The source is not established.

## Changed and moved tests

- The transient-journal case (I-22) and the snapshot case (I-23) moved, under their names, from the ledger's test programs to `crates/handfest-ledger/src/read_rounds_tests.rs`. The drain case (S-20) moved to `crates/handfest-mcp/src/session_tests.rs`.
- A snapshot limit of 10 s became a hang bound of 60 s for each round. Limits on elapsed time in the read gate became "makes no pause", and attempts are counted in 200 ms of a controlled clock.
- No longer exercised: a reader that must find a gap in 30 or 40 unbroken writes, eight ledger writers at once, and more than three writes in a row without a meeting point.
- Production code: the prompt is split so that a test can give it a clock, and the ledger's read gate has an override that exists only in test builds.

## Not measured

- The series of the approver library after its last repair, of the MCP programs `domain_profile_refusal`, `trust_mcp` and `hf212_capture`, and of every ledger program on disk and in memory.
- The HTTP programs after the repair of the helper, and their eight-copy rounds.
- I-25, the 50 runs of S-19's program at the base, and the rechecks of HF-203, HF-208, HF-211 and HF-212.
- The complete workspace test. Two runs were cut off by a time limit of 230 s and 215 s; the second had 52 programs with 888 passed and 0 failed. No run with all features was made.
- The final search, the full item table, the list of stale sentences for HF-111 and the review of the whole diff.

The disposable copies lay in the ignored state directory of this checkout, because the sandbox keeps nothing outside it. Each had its own target directory.
