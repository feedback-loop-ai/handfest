# HF-103 delivery record: deterministic timing-sensitive tests

[Specification](../../specs/065-hf-103/spec.md) · [Plan and inventory](../../specs/065-hf-103/plan.md) · [Tasks](../../specs/065-hf-103/tasks/handfest.md)

Only results that were observed on this tree are recorded as results. Anything not measured is listed under [Not measured](#not-measured).

## Declared before measuring

| Item | Declaration |
| --- | --- |
| Host | Linux 7.0, x86-64, rustc 1.98.0, tmux 3.6 |
| CPUs | Groups of eight CPUs. Each program runs in one group together with its own load. The final series used ten groups at once, and other work shared the host: its load average was 100 to 175 |
| L1 | Eight busy shell loops in the group of the program, and one loop that writes and syncs 32 MiB on the storage under test. Programs on disk that run at the same time share one such writer |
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

The change is complete. Every item has one disposition, listed under [Items](#items). One result stays open by the rules of the plan: the source of the interrupted read of I-07, which the repaired test no longer depends on.

The branch was joined with `main` at `5aae241c`, which holds HF-203 to HF-212. The final series ran on the joined tree.

## Schedules and guard removals

Each schedule and each guard removal ran in a disposable copy, in most cases once. "Old" is the test at the base.

| Items | Old test under its schedule | New test under it | Guard removed |
| --- | --- | --- | --- |
| I-01 to I-07, I-09, I-10, S-03 to S-11, S-17, S-21, S-24, S-25. The held-buffer case of S-04 only since [the seventh review](#seventh-review) | Fails | Passes | Fails. S-09's silent case and S-24 were blind in their old form |
| S-26 | Passes with delays of 300 ms and 2,000 ms at the place that the plan names. Fails with 30 ms between the reap of the client and its stamp | Passes with 30 ms and with 300 ms there | Changed after [the fourth review](#fourth-review-second-reviewer), which found the place |
| I-08 | Fails on the parent of `0451828` | No change needed | Fails |
| I-11, I-12, I-13 | Fails | Passes | Fails, also for each removed part of the shared helper |
| I-14 | Fails on the parent of `bf5bb3f` when the reader queues its line 400 ms late | No change needed. Passes | Fails: `poll_upstream_eof failed to detect UpstreamWriteFailed behind notification` |
| I-19 | Fails on the parent of `6aa4083` when the end of input is published 400 ms late | No change needed. Passes | Fails |
| I-15 to I-18, I-20, S-11, S-14, S-15, S-18, S-20, S-22 | Fails | Passes | Fails. S-14 used a lost and an added frame. For I-20 the regular-file check was removed, for S-22 a denied call was forwarded |
| S-01 | Fails with `UpstreamEof` when the upstream writer lags 500 ms. A late end of the client's input does not reproduce it | Passes | Fails: `timed out waiting for line: refusal of the reused id`. The test waited without a bound before |
| S-23 | Fails with the same writer lag | Passes | Fails |
| I-21, S-13 | Fails when the held writer needs 4.7 s more | Passes | Fails |
| I-22 | Fails at 200 ms (2 of 2, reader busy for 5 s), and with a false recovery error when the journal is cleared after 600 ms | Passes at 200 ms (2 of 2). The journal goes at an observed pause | Fails for a split snapshot, no grace and no wait |
| I-23 | Fails at 200 ms (2 of 2): its 10 s limit passes | Passes at 200 ms (2 of 2) | Fails for a split snapshot and no wait |
| I-24 | Fails at 1,000 ms (2 of 2): `database is locked` | Passes at 1,000 ms, 2 of 2 on disk and 2 of 2 in memory | Fails |
| I-25 | Failed without any delay added, in 3 of 200 runs of the series beside syncs of up to 5.4 s | Passes. Its ledger is in shared memory where the system has it | Fails for a reader that does not wait and for a writer that does not wait |
| I-26 | Passes at 100 ms, fails at 200 and 300 ms (2 of 2 each): `database is locked` | Passes at 100, 200 and 300 ms (2 of 2 each) and at 200 ms in memory (2 of 2) | Fails |
| S-02 | Fails at 100 ms (7 of 7) | Passes at 100 ms, 7 of 7 on disk and 3 of 3 in memory. It failed at 200 and 300 ms, beyond the slow-disk limit, until its ledger left the disk | Fails |
| S-12, S-16 | Fails | Passes | Fails |
| S-19 | Fails at 1,200 ms (2 of 2): `database is locked`. Passes at 300 and 600 ms | Passes at 300, 600 and 1,200 ms (2 of 2 each) | Fails (6 of 6) when the layout is made in a deferred transaction. At `89f3662`, before HF-910, it also passes at 300 ms (6 of 6), so HF-910 did not repair it. In those runs I-22 failed 6 of 6 |
| S-27 | Hangs when the look at the clock comes 20 ms late | Passes with and without that delay | Fails |
| S-28 | Fails when a refusal returns 1,200 ms late: 9 tests | Passes: all 47 tests of the read gate | Fails for each bound one poll late, for a lock wait of 7 s, for no lock wait, and for a new bound at a second wait |

### What fails without the guard

The table gives the text of the failed assertion of each removal. Where a value stands for another, the first is what the test saw. The texts come from the logs of the removals. S-19, S-26, S-27 and S-28 were removed again for this table, and each failed; S-26 with a failed wait that counts as an unsuccessful exit, S-28 with a lock wait of 7 s. I-25 and the items found by the later reviews have theirs in their own sections. With the guard back each of them passes.

| Items | Text of the failed assertion |
| --- | --- |
| I-01 | `timed-out popup must NEVER write result file`. `popup with <25ms remaining must exit 143 (TimedOut)`: `Some(0)` for `Some(143)`. On the controlled clock `Ok(Approved)` for `Ok(TimedOut)`, and `the reply was not consumed`: `Ok(4)` for `Ok(0)` |
| I-02 | The launch goes to `/dev/pts/1` instead of `/dev/pts/4` |
| I-03 | `failed_wait: the publication tree must be disposed` |
| I-04 | `Result::unwrap()` on `SocketAlreadyActive` |
| I-05 | `the client must leave a peer that still sends`. For the time of each read: `no deadline ends this request` |
| I-06 | `the client must leave a peer that still holds` |
| I-07 | `no deadline ends this read` |
| I-08 | `Some(0)` for `Some(1)` |
| I-09 | `the discovery gets the whole budget`: `120s` for `120ms` |
| I-10 | `allocation: returned at Tick(9370000000) after Tick(1375000000)` |
| I-11 | `handfest-http ended`, with the code `bind_failed` |
| I-12, I-13, the shared helper | No drain: `0` for `2`. Another socket taken for the child: `matches!(followed.result, Ok(Launch::Expired { .. }))`. No drop: `the child was not reaped`. One look alone: `0 looks`. Paid too early: `Connection refused`. A failure of the upstream that is swallowed: `Result::unwrap_err()` on an `Ok` value |
| I-14 | `poll_upstream_eof failed to detect UpstreamWriteFailed behind notification` |
| I-15 to I-17, S-14 | One lost and one added frame. The number of frames differs, among others `3` and `8` for `4`; a malformed text gives `trailing characters`; a lost last frame gives `6 of 7 frames` |
| I-18, S-15, S-18 | `still running after 5s` |
| I-19 | `left: Null`, `right: Number(2)` |
| I-20 | `expected regular-file error on startup FIFO` |
| I-21, S-13 | `the reader must wait`: `Err(Disconnected)` for `Ok(())` |
| I-22, I-23 | No wait: `could not be read within the 5 s wait for writers`. No grace: `open_read_only must retry a transient -journal until it clears`. A split snapshot: `receipt count and summary diverged`: `3` for `2` |
| I-24 | `database is locked` for a deferred write. No usage recorded: `4` for `2` |
| I-26 | `one permit, from the meeting leaf`: four permits for one |
| S-01 | `timed out waiting for line: refusal of the reused id` |
| S-02 | `RepairRequired`, and `concurrent reader must never see false rollback or torn snapshot`, for a checkpoint that is written late |
| S-03 | `["--timeout-ms", "2000"]` for `["--timeout-ms", "1440"]` |
| S-04 | `acquisition: returned at Tick(9150000000) after Tick(1405000000)` |
| S-05 | `(Cancelled, Verified)` for `(TimedOut, Verified)` |
| S-06 | `tmux approval prompt produced invalid confirmation file` for `tmux approval prompt timed out` |
| S-07 | `published beside a running job`: `Some(false)` for `Some(true)` |
| S-08 | `backlog refused a connection`. `a refused timeout never connects`: `3` for `0`. `the client must leave first` |
| S-09 | `the daemon never closed`. The silent case: `serve_until`, with `silent client` |
| S-10 | `timed-out child process must be killed and reaped before returning`. `pipe reader wait must be bounded by deadline instead of the end of the descendant` |
| S-11 | `connect_op must not run when deadline already expired`. `Result::unwrap_err()` on `Ok(99)`. `pre-read fd guard must reject the pipe while its writer still runs`. `send_upstream blocked when writer queue was full`. `chatty upstream defeated shutdown timeout (proxy hung)` |
| S-12 | `must not wait`: `1` pause for `0` |
| S-16 | `only 2 attempts in 200 ms` |
| S-17 | `Err(CommandFailed { program: "auto", .. })` after a detection of 40 ms, where the time is over |
| S-19 | `concurrent SqliteLedger::open on fresh DB must succeed: Storage("database is locked")` |
| S-20 | `expected ProxyError::Io(BrokenPipe) during the drain` |
| S-21 | `the refusal is acknowledged`: `X` for `Y`. `no proposal and no role entry`. The exit status `1` for `143` |
| S-22 | `upstream did not start`. For the forwarded denial `None` for the reason with its policy digest |
| S-23 | `the session ends at its limit while the input is open: Timeout` |
| S-24 | `a timeout leaves no result file`. `Some(0)` for `Some(143)` |
| S-25 | `951`, the time at which the case fails |
| S-26 | `Ok(Approved)` for `popup client output could not be captured` |
| S-27 | `whole`: the state `B` for `K` |
| S-28 | `upgrade` and `repair`: `7s` for `5s` |

**The earlier failures of I-26, S-02 and I-24 came from the measuring tool.** `strace` stopped every thread at every system call, and the waiting threads poll the lock without pause, so they slowed the writer that they waited for. The figures above come from a small preloaded library that only delays `fsync` and `fdatasync` and records their real time. Without the added delay one sync took 2.5 ms on average. With it, the disk itself took 3 to 20 ms of each sync, with single peaks up to 12 s.

**S-02 and the slow-disk limit.** HF-910 states that healthy contention can exceed the 5 s wait where one sync takes about 100 ms or more. The new fixture holds at that figure and the old one does not. Above it three writers in a row still use up the wait, which the product reports as busy. No old failure was seen with syncs below the limit, so none is a product defect.

## One stalled sync of the disk

A writer or reader waits 5 s for the lock of a ledger. On this host one sync took 4,394 ms while the series ran, beside a median of 13 ms. In that stall two programs failed, each once in 50 runs:

- S-19, `concurrent_multi_thread_open_on_fresh_database_initializes_schema_cleanly`: `database is locked`. Seven openers wait for the first one to write. The test was unchanged until then, and its cause had not been established.
- I-22 in its new form: `could not be read within the 5 s wait for writers`.

HF-910 states that a wait can fail where syncs take 100 ms or more, so neither is a product defect. A test cannot bound a stall of the disk. The seven tests in which several connections meet on one ledger (I-22, I-23, I-24, I-25, I-26, S-02 and S-19) therefore keep that ledger in shared memory where the system has it, as the later tests of HF-204, HF-206 and HF-207 already did. No assertion, count or product wait changed. With 1,200 ms added to each sync of a disk, all seven pass, and the forms of I-24, S-02 and S-19 at the base fail.

A later stall settled I-25, whose cause was open. Its unchanged test failed in 3 of 200 runs, all three started in the same stall and with the same error text as I-22. In each of them the median sync took 408 or 473 ms and the longest 5,382 ms. Under the rule of the plan that is a lock wait on a slow disk, so the test was repaired.

Under the second load it failed in 7 of 200 runs, always with that error. In six of them the longest sync beside the run took 1,035 to 2,670 ms. In the seventh the median was 31 ms and the longest 120 ms, which does not show by itself that the disk was slow. The unchanged test therefore ran again in shared memory with one fixed delay at every sync, 12 runs of each kind on eight CPUs:

| Delay of each sync | 6 busy loops, the CPU load of HF-910 | 32 busy loops |
| --- | --- | --- |
| None | 0 failed | 0 failed |
| 30 ms | 0 failed | 0 failed |
| 60 ms | 0 failed | 4 failed |
| 100 ms | 2 failed | 2 failed |

All eight failures are the same lock wait. Fast syncs did not cause it under either load, so no product defect is found. The figure of about 100 ms in the documentation of the ledger holds for the load of HF-910. On a machine with four times as many busy processes the limit came at 60 ms or less. The cause of the seventh failure is inferred from this table, not observed.

No longer exercised by these seven on a host with `/dev/shm`: the same meeting on a real disk. The other programs of the ledger still use the disk.

An earlier part of the series is void, because four sync writers shared the disk instead of one. In it the ledger library failed twice in at least 43 runs (I-22 and I-23 once together, and `repairs_at_once_serialize` once with `database is locked`) and S-19 once in 50. `repairs_at_once_serialize` has two repairs that wait for each other only, and did not fail under the declared load, so it is unchanged.

## Faults that the series found in new fixtures

| Case | What happened | Repair and proof |
| --- | --- | --- |
| S-10, killed and reaped child | Failed in 18 of 50 runs of the approver library. The clock moved as soon as the script had written its process ID, which could be before the caller had taken the child over. Such a child is reaped later by its private owner, as the product documents | The clock moves only after the first read of a captured stream. With a hand-over 300 ms late the earlier form fails and the new one passes |
| S-10, descendant that holds the pipes | Never ended in 2 of 50 runs. The exit was seen exactly at the deadline, and the wait for the reap then needs the clock, which stood still | The deadline comes at the second sample behind the reap. With 300 ms before the first check the earlier form hangs in 7 of 10 runs and the new one in none |
| `tmux_terminal_send_failures_keep_their_own_cause` (new finding) | Failed in 1 of 50 runs at a load average of 144. All five of its processes were killed at their bound of 60 s. Alone beside eight busy loops the test took 18 to 20 s | Each of its 20 rows has its own process, so the same bound covers a quarter of the work. No assertion or bound changed |
| HTTP child server helper | In run 11 of 50 of `proxy_e2e_tests` a control failed with `the child listens twice`. A new process holds copies of its parent's sockets until its program starts, so a look in that moment sees listeners of other tests | The helper ignores a child that still has the name of the thread that started it. `a_listener_of_a_child_that_has_the_name_of_its_starter_is_not_its_own` holds that case |
| S-27, `tmux_recovery_settles_an_activation_that_its_deadline_overtakes` (new finding, a test of HF-909) | Failed in 1 of 50 runs of the approver program. The test set the clock to the deadline, read the number of samples, and waited for one more, which had sometimes been the last | The next sample itself brings the deadline |
| S-28, `blocking_writer_with_a_journal_is_busy_without_a_lock_table` (new finding) | Failed in 1 of 50 runs of the ledger library in memory, at a load average of 244: the wait of 5 s was seen to end after 6.02 s, and the limit was 6 s | The wait is measured on a clock that only its own pauses move, and must be exactly 5 s. The same limit stood in three more places of the two files and changed with it. The lock wait of writable handles takes the same clock in unit tests. `read_beside_writer_tests` measures the public calls, which have no such clock, so its limit is now 10 s and tells one wait from two |

Both guards of S-10 (no wait for the reap, no deadline on the pipes) still fail. The two repaired S-10 cases passed 300 focused runs beside eight busy loops.

## Many ledger programs at once

The first series in memory after the repair of I-25 ran ten ledger programs at once, beside the workspace checks. `read_beside_writer` then failed in 4 of 50 runs, in two tests that had not failed in the 400 runs before: `killed_writer_journal_with_zeroed_magic_follows_what_the_reader_can_prove` twice, with `writer not established` where it expects `requires recovery`, and `blocked_handles_take_the_lock_soon_after_it_is_free` twice, with a fastest write 106 and 110 ms after the release where it allows 40 ms. The other programs of that series were stopped with it.

The cause is outside the tests. A reader that waits beside a journal reads `/proc/locks` up to once in 1 ms, and each read holds up every file lock of the host for a moment. One lock and unlock of an unrelated file took 3 to 14 ms at the median during that series and 0.003 ms after it was stopped. A stand-in that only reads the table every 1 ms had this effect on its own:

| Readers of the table | Median of one lock and unlock | Longest |
| --- | --- | --- |
| None | 0.002 to 0.004 ms | 0.2 ms |
| One | 0.003 to 0.005 ms | 2.5 to 18 ms |
| Four | 0.5 to 0.9 ms | 6 to 15 ms |

Both tests stay as they are. The first got the refusal that HF-910 defines for a reader that cannot collect its evidence within 5 s, and no read was accepted. The second measures the real delay of a lock, which was really late. The effect on the host was a property of the ledger since HF-910. HF-103 reported it and did not change it. The series was repeated with three ledger programs at once, as the programs on disk already ran.

### The repair of this limit

Added on 2026-12-26, after v0.1.1. A waiting reader still looks for a writer 1 ms after the last look began, but first asks the kernel about its own ledger file (`F_GETLK`). After a read of `/proc/locks` that names no writer it also asks `/proc/self/fdinfo` for writers in its own process. Neither question holds up other files. Only `/proc/locks` can prove that no writer exists, so it is still read, first after 1 ms and then after twice as long each time, up to 32 ms. The [plan of HF-910](../../specs/133-hf-910/plan.md#later-change-the-table-is-read-more-rarely) gives the rules.

One lock and unlock of an unrelated file, beside readers that each wait at an abandoned journal, one call after another. Two rounds of 15 s for each figure, before and after in turn, in memory, on 32 CPUs of a host with a load average of 49 to 66:

| Waiting readers | Median before | Median after | Longest before | Longest after |
| --- | --- | --- | --- | --- |
| None | 0.003 ms | 0.003 ms | 0.05 and 0.14 ms | 0.04 and 0.23 ms |
| One | 0.003 and 0.004 ms | 0.003 ms | 3.9 and 5.9 ms | 2.0 and 1.0 ms |
| Four | 0.12 and 0.19 ms | 0.003 ms | 7.7 and 5.7 ms | 4.7 and 14.1 ms |
| Ten | 0.44 and 0.56 ms | 0.003 and 0.004 ms | 18.0 and 5.6 ms | 4.4 and 4.0 ms |

The median no longer grows with the readers. The longest time shows no clear change: a single read of the table still holds up the host.

| Time of a reader | Before | After |
| --- | --- | --- |
| Refusal of an abandoned journal, median and longest | 501 to 509 ms, 521 ms | 501 to 503 ms, 518 ms (one round, at a load average of 20 to 31) |
| New open after the journal has gone, median, 95% and longest | 0.13, 0.4 and 0.6 ms | 0.12 to 0.16, 14 to 18 and 30 ms |
| New open after a writer in another process took its lock beside a leftover journal, the same | 0.7 to 0.8, 1.2 and 1.3 ms | 0.7, 16 and 48 ms |
| The same for a writer in the reader's own process | 0.7 to 0.8, 1.2 and 1.3 ms | 9 to 11, 29 to 31 and 39 ms |

The slower tail is the price. A likely cause is that the kernel makes a rare read of the table wait longer than one that follows another closely; this was not traced.

The other effect is on healthy readers. 40 programs opened a ledger again and again beside its live writer, while 200 programs changed locks without pause:

| Version | Opens | Refused wrongly as needing recovery |
| --- | --- | --- |
| Before, beside a writer in another process | 32,136 in five runs | 1 |
| Longer interval alone, without the direct questions | 9,693 in two runs | 7 |
| After, beside a writer in another process | 1,453,877 in three runs | 0 |
| Before, beside a writer in the same process | 11,879 in two runs | 0 |
| After, beside a writer in the same process | 846,165 in two runs | 0 |

So the longer interval alone would have weakened the gate, and was not used. Beside a writer in another process, one open took 122 to 175 ms at the median before and about 0.25 ms after, because a writer that the kernel names needs no read of the table.

A review then moved the question to the own process behind the read of the table. The figures of the two tables above are from before that, except for the refusal of an abandoned journal. Repeated with 10 readers beside 20 programs that changed locks, for 12 s each:

| Version | Opens beside another process, median | Opens beside the own process, median | Refused wrongly |
| --- | --- | --- | --- |
| Before | 24,068, 4.8 ms | 24,814, 4.5 ms | 0 |
| Own process asked first | 501,895, 0.23 ms | 430,035, 0.27 ms | 0 |
| Table asked first, as delivered | 513,452, 0.24 ms | 25,523, 4.4 ms | 0 |

Beside a writer in its own process a reader is thus as fast as before the change, and no longer pays for its open descriptors. That cost remains at an abandoned journal, where every read of the table that names no writer is followed by the question:

| Open descriptors | Refusal of an abandoned journal: before, delivered | Beside a writer in the own process: before, own process first, delivered |
| --- | --- | --- |
| 10 | 501, 502 ms | 0.33, 0.33, 0.31 ms |
| 1,000 | 501, 519 ms | 0.33, 9.35, 0.31 ms |
| 20,000 | 501, 776 ms | 0.30, 167, 0.29 ms |

In a PID namespace of its own, where the table hides the writer, a new open beside a live writer failed after 5 s before and succeeds now.

## Repetition series

Each run is a whole test program. A run counts only if its load ran before and after it. No run below is void.

| Programs | Load and storage | Runs | Failed |
| --- | --- | --- | --- |
| Approver: library, `tmux_and_auto_prompt`, `tmux_managed_binary`, `socket_and_client`, `daemon` | L1, disk | 50 each | 0 |
| Approver: program | L1, disk | 50 before and 50 after the repair of S-27 | 1 before, 0 after |
| MCP: library, `denial_receipt`, `case_collision`, `round7`, `round10`, `round11`, `round12`, `session_transport`, `mcp_bin`, `mcp`, `hot_reload`, `hf903_mcp`, `transition_required`, `domain_profile_refusal`, `trust_mcp`, `hf212_capture` | L1, disk | 50 each | 0 |
| HTTP: `curl_transport`, `proxy_e2e`, `hf903_http`, `hf212_capture`, `domain_profile_refusal`, `trust_http` | L2, disk | 50 each | 0 |
| The same six, eight copies started together | L2, disk | 20 rounds of 8 each | 0 |
| Ledger: library, `hardening_and_denial`, `ledger`, `trust_ledger`, `witness`, before the change above | L1, disk | 50 each | 1 of the library, 1 of `hardening_and_denial`, 0 of the others |
| The same five, after it | L1, disk, and again in memory | 50 and 50 each | 0. At `d2882bb9`, before the repair of S-28, 1 of 50 of the library failed in memory |
| Ledger: `resource_ledger`, `revocation_read`. Command line: `resource_gate_ledger`, `wait_gate_ledger` | L1, disk, and again in memory | 50 and 50 each | 0. `resource_ledger` on both, and the other three in memory, ran at `f6c453f7` |
| `hardening_and_denial` at the base `5aae241c` | L1, disk, and again in memory | 50 and 50 | S-19: 0. I-22: 2 on disk and 1 in memory, by its two causes. On disk a reader waited 5 s in vain beside syncs of up to 5,030 ms; in memory the open returned after 18.7 ms, and the old test asked for 20 ms of the 30 ms that its helper slept |
| `read_beside_writer` (I-25, unchanged) | L1, disk | 200 | 3, all in one stall of the disk. The case of the short poll in the same program, `blocked_handles_take_the_lock_soon_after_it_is_free`: 0 |
| `read_beside_writer` (I-25, unchanged) | Second load, disk | 200 | 7. Median sync 31 to 113 ms, longest 120 to 2,670 ms. The short poll: 0 |
| Ledger: library and `read_beside_writer`, after the repair of I-25, three ledger programs at once | L1, disk, and again in memory | 50 and 50 each | 0. On disk the probe saw 3,106 syncs, median 22 ms, longest 7,371 ms |
| `window_limit` of the ledger | L1, in memory | 50 | 0 |

The approver, MCP and HTTP rows ran at the join `516aef1f`, and the repeated approver program at `f6c453f7`. The ledger rows after the change ran at `0f4ffe24`, and the last two rows at `91bf0e7b`. All of these series ran before the changes of [the landing review](#landing-review), which touched tests, test hooks and the split of `client.rs`; the runs after them are given there. The commits between them touch no file of the other programs. A probe measured one small sync every half second beside the 25 programs of that last series: 6,698 syncs, median 6 ms, 95% at most 126 ms, longest 22.3 s. Another project built and tested on part of the same CPUs during that series, so its load was above L1.

A second form of I-13 was seen once, in the GitHub checks of another story on the base: `hf212_http_serves_on_after_a_denial_without_a_record` ended with `Connection reset by peer`. The old helper found its port with a listener that it closed again. The child of a neighbouring test holds a copy of that listener between `fork` and `exec`, the start loop connected to the copy and took it for the server, and the next request was reset. With a child that waits 60 ms before `exec`, the old helper failed in 6 of 6 runs with the same message, and the new one passed 6 of 6 with six such children beside the start. I-04 has the same cause and failed once on the same base.

Storage: "disk" is ext4 under `/var/tmp`. An earlier series, at `9ac02f4`, named its storage disk but used `/tmp`, which is tmpfs on this host. It is not counted here.

Two series are void. In one all 50 runs of `socket_and_client` failed, because `rustc`, which that program calls, was not on the path of the harness. In the other, `tmux_managed_binary` had a temporary directory whose path is too long for a Unix socket. Both were repeated.

The workspace tests ran three times with default features and three times with all features beside L1: 0 of 2,902 tests failed in each run with default features, and 0 of 2,928 in each run with all features. The three runs of each kind took between 939 and 1,461 s. The two kinds ran side by side, each beside eight busy loops of its own, and one sync writer wrote to the same disk. These runs were at `839a0d58`, whose code and tests are those of `91bf0e7b`.

## MCP replies

With the client's input open, every reply arrived. In each old fixture a reply was lost only after the client had closed its input, when the 500 ms limit ended the session with `Ok(())` and three to five replies still owed. No operator has ruled on whether such an end counts as a lost reply. The new fixtures keep the input open until they have what they expect. With a limit of zero, only the test that owns the default limit fails, and the only report is the expected one of I-18. This was repeated on the joined tree: each of the 194 MCP tests alone, 193 passed, the owner of the default limit failed as it must, and one report came, from I-18.

### Ways for a reply to go missing while the client still listens

Found by reading, before any fixture changed. **Lost** would have stopped the work. **Uncertain** means that the session ends with an error for a named cause, and that the receipt and the charge stay stored. No operator has ruled on this division, and this table is here so that one can.

| Way | What the client is sent | A permitted call without its reply | Class |
| --- | --- | --- | --- |
| A write to the upstream fails, or its input is already closed. A reply that was received and not yet handled is dropped | Nothing | Yes | Uncertain |
| Reading from the upstream fails | Nothing | Yes | Uncertain |
| Reading from the client fails | Nothing | Yes | Uncertain |
| The upstream ends, breaks the protocol or sends an invalid or too long line | One error, with the active ID, or at the end of the output the first queued ID | A cancelled call can be left without one | Uncertain |
| A frame of the client is too long, or a queue reaches its limit | One error, or nothing for the queue to the upstream | Yes, unless the error carries its ID | Uncertain |
| The ledger, the gate or the capture of a decision fails | An error for the failing request, or nothing for another fault of the gate | The failing call had no permit | Uncertain |
| Writing to the client fails | Nothing more | Yes | Uncertain |
| The session goes on or ends with `Ok`, and an owed reply does not arrive | - | - | **Lost.** None was found, by reading or in a run |

## Prompt outcomes

Each case with a real child ran ten times alone beside eight busy loops on its eight CPUs. The times include the start of the test program.

| Outcome | Test | Budget | Median, longest |
| --- | --- | --- | --- |
| Approval, two forms | `tmux_internal_popup_binary_approves_clean_eof_and_open_pty` | 5 s each | 334 ms, 346 ms |
| Clear denial, every other reply | `…_denies_every_other_terminal_reply` | 5 s each | 165 ms, 172 ms |
| Contradictory input | `…_rejects_two_separate_stdin_writes_yes_then_no` | 5 s | 150 ms, 164 ms |
| No input until the limit | `…_enforces_timeout` | 1 s | 1,020 ms, 1,024 ms |
| Late: a waiting `yes` and 15 ms | `…_with_a_waiting_yes_and_15ms_times_out_without_a_result` | 15 ms | 22 ms, 25 ms |
| Near the limit: read with less than 25 ms left | `popup_direct_waiting_yes_with_under_25ms_left_times_out` | controlled clock | 10 ms, 11 ms |

## Interrupted read

Three traced runs of the old approver library showed only `SIGCHLD` and `SIGPIPE`, and no read of the test client that returned `EINTR`. The source is not established.

## Changed and moved tests

At the join there are 2,776 test functions on `main` and 2,797 here, and [the landing review](#landing-review) added eight. None is ignored in either. `--test-threads=1` stands in the same four places. One test was renamed, seven moved under their names, and 21 are new, 14 of them controls of the HTTP helper that run in each program that includes it.

| Test | Was in | Is in |
| --- | --- | --- |
| `tmux_internal_popup_binary_times_out_when_yes_arrives_with_less_than_25ms_remaining` | `tmux_and_auto_prompt_tests.rs` | Same file, as `tmux_internal_popup_binary_with_a_waiting_yes_and_15ms_times_out_without_a_result`. Its check that the reply was read is now in `popup_direct_waiting_yes_with_under_25ms_left_times_out` |
| The outcome "tmux approval prompt timed out" in `tmux_internal_popup_binary_enforces_timeout` (S-24) | `tmux_and_auto_prompt_tests.rs` | `tmux_outcome_uses_typed_cleanup_and_transport_evidence` in `tmux_outcome_tests.rs`. The case with the real program keeps its exit status, its silence and the missing result |
| The expiry at the question in `tmux_managed_binary_reports_expiry_without_a_diagnostic`, with the state `Z`, the entries and the registration (S-21) | `tmux_managed_binary_tests.rs` | `tmux_managed_expiry_at_the_question_restores_and_leaves_nothing` in `tmux_expiry_tests.rs`, in the unit tests of the same program, on a clock that only the test moves. The case with the real program keeps its exit status, its silence, the terminal settings and the lock |
| The 2,000 ms start of `tmux_preclaim_retirement_still_acknowledges` (S-21) | `tmux_managed_binary_tests.rs` | `tmux_waiting_job_acknowledges_a_late_refusal` in `tmux_expiry_tests.rs` |
| The last section of `tmux_timely_cancellation_is_not_expiry` | `tmux_exec_tests.rs` | `tmux_managed_expiry_at_the_question_restores_and_leaves_nothing` |
| `tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent` | `tmux_and_auto_prompt_tests.rs` | `tmux_outcome_tests.rs` |
| `tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup` | `tmux_and_auto_prompt_tests.rs` | `tmux_outcome_tests.rs` |
| `tmux_prompt_passes_millisecond_timeout_never_exceeding_remaining_budget` | `tmux_and_auto_prompt_tests.rs` | `tmux_outcome_tests.rs` |
| `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors` | `hardening_and_denial_tests.rs` | `read_rounds_tests.rs` |
| `audit_snapshot_stays_consistent_under_concurrent_writes` | `ledger_tests.rs` | `read_rounds_tests.rs` |
| `opens_and_audits_during_back_to_back_transactions_stay_consistent` | `read_beside_writer_tests.rs` | `read_rounds_tests.rs` |
| `round10_post_eof_drain_surfaces_broken_pipe_from_upstream_writer` | `round10_tests.rs` | `session_tests.rs` of the MCP crate |

- A snapshot limit of 10 s became a hang bound of 60 s for each round. Limits on elapsed time in the read gate became "makes no pause", and attempts are counted in 200 ms of a controlled clock. A limit on elapsed time elsewhere became the same bound on a controlled clock, or the state that it stood for. [Each old limit](#old-limits-on-elapsed-time) is listed below. In five places the new state did not stand for the limit, which [the landing review](#landing-review) found.
- No longer exercised: a reader that must find a gap in 30 or 40 unbroken writes, a second write that contends with a read in I-22 and I-23, eight ledger writers at once, and more than three writes in a row without a meeting point.
- Production code: the prompt is split so that a test can give it a clock, and the ledger's read gate, the start of its audits, the lock wait of its writable handles and the clock of a single command have an override that exists only in test builds. In test builds a submission also notes that it has seen its admission (`tmux_submission.rs`), and the controlled clock counts its samples for each thread (`tmux_deadline.rs`). The wait of the client for its connect worker has a function of its own, which notes the span in test builds.

### A check that moved against the text of HF-907

This is reported for the operator, who has not ruled on it. HF-907 asks in its SC-006 that cases with a short budget show that the answer was written, flushed and parsed, and position 12 of its table of findings asks that the case of 15 ms with a real child fails on a timeout without input. That child reads the system clock, so the host decides whether it reaches the answer. The case with the real child keeps its checked write, and no longer fails when the child times out before it reads. That the answer was read is now shown by `popup_direct_waiting_yes_with_under_25ms_left_times_out` on a controlled clock. The behavior that HF-907 delivered is unchanged.

### Old limits on elapsed time

| Old limit | Was in | Is now | Fails without |
| --- | --- | --- | --- |
| 250 ms for a blocked connect | `client.rs` | The connect is still blocked, and the noted wait is exactly the 50 ms left. A second case leaves a blocked connect at a real deadline of 50 ms, and one of up to 20 such calls must end below the 250 ms of the old check. Load can only lengthen a call, so one short one is enough | The limit of the wait, or a pause behind it |
| 200 ms for a dripping and for a silent peer, 80 ms budget | `socket_and_client` | The peer is still there. On a controlled clock each read gets exactly what is left. In real time one of up to 20 public calls beside each peer must end below the old 200 ms | The overall deadline, or a longer wait in the socket |
| 250 ms for a full backlog | `socket_and_client` | The backlog is still full, and the noted wait. In real time one of up to 20 calls, each beside its own full backlog, must end below the old limit | The limit of the wait, or a pause behind it |
| 200 ms for a refused timeout | `socket_and_client` | No connection reached the listener, and one of up to 20 refusals ends below the old limit | The check of the timeout, or a pause in it |
| 160 and 200 ms for one budget of write and read | `socket_tests.rs` | Exactly 40 ms after 60 of 100 on a controlled clock. In real time one of up to 20 stalled reads and writes must end below the old limits | One shared deadline, or a longer wait in the socket |
| 1,000 and 500 ms for a command and for a held pipe | `tmux_tests.rs` | The process is gone and its script had not ended. The public runner stops at exactly its timeout on a controlled clock, and in real time one of up to 20 runs must end below the old limits | The deadline, the kill, the wait for the reap, or a pause behind them |
| 800 ms for a hung list and a hung popup | `tmux_and_auto_prompt` | The runner receives exactly 120 ms, then the limit passes on a controlled clock. In real time one of up to 20 prompts, each in a process of its own, must end below the old 800 ms | The limit that is passed on, or a pause behind it |
| 200 ms above the detection of a display | `tmux_outcome_tests.rs` | The clock reads exactly the 60 ms of the detection. The detection takes no real time, and one of up to 20 expired prompts must end within 200 ms of it | The deadline taken before the detection, or a pause behind it |
| Limits of held owners and streams | `tmux_attempt_tests.rs`, `tmux_ownership_tests.rs` | The same limit on a controlled clock, while the owner is still held. That clock takes hardly any real time once it runs, and one of up to 20 calls for each held step must end within 100 ms of it, the allowance of the old tests. For the held image the 100 ms begin with the clock | The cutoff, or a pause that the clock does not see |
| "Does not wait" below 500 ms | `read_gate_tests.rs`, `read_gate_v2_tests.rs` | The call makes no pause, and one of up to 20 ends below the old limit | The check before the wait, or a pause of another kind |
| 5 to 6 s for one wait | `read_gate_tests.rs`, `read_gate_v2_tests.rs` | Exactly 5 s on a stepped clock, also for the public open and audit. That clock takes hardly any real time, and one of up to 20 calls must end within the old second. This holds for the two waits in a row, the open and the audit without a lock table, and the lock wait of an upgrade, a repair and a reopen | The limit of the wait, or a pause that the clock does not see |
| 5 to 6 s for one wait beside a process | `read_beside_writer` | 5 to 10 s. This is wider, and only tells one wait from two. The row above holds the exact value | The limit of the wait |
| At least 400 ms beside a writer | `read_gate_v2_tests.rs` | The reader looks again when its clock stands at 400 ms, and still waits | The wait |
| 500 ms before a pipe is refused | `reloader.rs` | The writer of the pipe still runs, and one of up to 20 refusals ends below the old limit | The check of the file type, or a pause behind it |
| 250 ms for a frame beside a full queue | `transport_tests.rs` | The call returns while the queue is still held, and one of up to 20 ends below the old limit | The overflow queue, or a pause before it |
| 1 s for a chatty upstream, 80 ms limit | `session_transport` | It ends although the upstream goes on, one of up to 20 sessions below the old limit, and the armed deadline is exactly the limit after the end of the input | The deadline, or its length |
| 5 s for the end beside a silent upstream | `mcp`, `mcp_bin` | The same 5 s, from a point when the upstream runs, for the program and both its outputs | The deadline, or the kill of the upstream |

### What still overlaps in the ledger fixtures

| Fixture | Asserted in every run | Left to scheduling |
| --- | --- | --- |
| I-22, 20 rounds; I-23, 15 rounds | In each round a waiting write has refused a read, which pauses and then succeeds. The second write comes between two audits | Further contention of reads and the first write |
| I-25 | The same refusal in each round, and then a second write straight after the first while the reader audits | Which audits meet the second write |
| I-24 | Both handles are open, and both evaluations start at a barrier | Which one waits |
| I-26 | Four calls, two of each leaf, start together in each of two waves | The order of the four |
| S-02 | Each step of the three writers starts at a barrier | Which reads meet a write |
| I-21, S-13 | The readers wait beside a writer that is held in the middle of its operation | Nothing |

## Resources of the fixtures

Read for every added or edited fixture. The HTTP owner kills and reaps its child on every path within 60 s and keeps it after a failed cleanup, which drop repeats. Its controls cover a failed first cleanup, a failed payment and a failing upstream. Every accept is bounded, and an upstream is stopped and joined when it is dropped. The held MCP client bounds each wait by 60 s, kills and reaps its child when it is dropped, and joins the threads on its pipes or says that one did not end. The ledger rounds use scoped threads, which end when either side fails, since each holds what the other waits for. Temporary directories are owned by the case. No FIFO writer was added.

## Items

| Items | Owner | Disposition |
| --- | --- | --- |
| I-01, I-02, I-03, I-09, I-10 | Approver, prompt | Repaired. I-01 is split, I-02 and I-09 moved |
| I-04, I-05, I-06, I-07 | Approver, sockets and client | Repaired |
| I-08 | Approver, prompt | Already repaired by `0451828` |
| I-11, I-12, I-13 | HTTP | Repaired with the child server helper |
| I-14, I-19 | MCP | Already repaired by `bf5bb3f` and `6aa4083` |
| I-15, I-16, I-17, I-18, I-20 | MCP | Repaired |
| I-21, I-22, I-23, I-24, I-26 | Ledger | Repaired |
| I-25 | Ledger | Repaired. The unchanged test failed under the declared load with a lock wait beside slow syncs, which establishes its cause |
| I-27 | Resource gates | No dependency on timing found. Unchanged |
| S-01, S-14, S-15, S-18, S-20, S-22, S-23 | MCP | Repaired. S-20 moved |
| S-02, S-12, S-13, S-16, S-19, S-28 | Ledger | Repaired |
| S-03 to S-10, S-17, S-21, S-24, S-25, S-27 | Approver | Repaired. S-03 moved |
| S-11 | Approver for the client, MCP for the rest | Repaired |
| S-26 | Approver | Repaired after [the fourth review](#fourth-review-second-reviewer) |
| S-29, S-30, S-31 | Approver | Found and repaired after [the eighth review](#eighth-review). S-29 was corrected after [the ninth](#ninth-review) |

Cause, observed state and guard removal of each are in the [plan](../../specs/065-hf-103/plan.md#inventory) and in the table of schedules above. The waits that stay, with their reasons, are in the [plan](../../specs/065-hf-103/plan.md#search-findings-fr-014).

The search was repeated for what `main` added since the plan. Its 40 new test files hold no sleep, elapsed limit or short budget. In their races of threads or processes one side alone writes to the ledger, or the ledger is in shared memory. No new finding came from it.

## Earlier review record

| Entry | Answer |
| --- | --- |
| `popup-ambiguous-input-approval`, High | Corrected by HF-907. The tests of ambiguous input are unchanged and pass in the approver series. One check of the case of 15 ms [moved](#a-check-that-moved-against-the-text-of-hf-907) |
| `popup-split-input-proof`, Medium | The case with two writes to a real child stays. The order of events is held by scripts on a controlled clock |
| `upstream-shutdown-drain`, Medium | A last accept after the stop. Control: `an_upstream_serves_a_connection_that_waited_at_its_end` |
| `probe-peer-unbounded-accept`, Medium | Every accept is bounded. Control: `an_accept_without_a_peer_ends` |
| `readiness-payment-observation`, Medium | A payment is made only to a child that listens, and counted. Control: `a_listening_child_is_paid_once` |
| `child-cleanup-recovery`, Medium | The owner keeps the child until its status is recorded. Control: `a_failed_payment_leaves_no_child` |
| `stale-fd-exit-proof`, Medium | Controls: `an_exit_during_a_stale_look_is_found_by_the_next_check`, `stale_looks_alone_expire_after_two_at_least` |
| `observer-fifo-writer-lifetime`, Medium | No FIFO writer was added |
| `observer-exit-evidence`, Medium | The time counts from the end of a status check, and a failed check is an error. Control: `a_failed_status_check_is_an_error` |
| `upstream-unwind-worker-result`, Medium | Control: `a_failure_of_an_upstream_fails_its_test` |
| `http-startup-test-file-size`, Low | The helper has its own file. The largest edited test file has 1,997 lines |
| `delivery-proof-record`, Low | This record |

## Landing review

A review before the merge compared the repaired tests with those of `main` on the same broken product. The product code had no fault. Five faults that the old tests found went unnoticed. Each has a check of its own now, which fails on that fault again.

| Item | Fault that passed | Check now |
| --- | --- | --- |
| I-18, S-15 | The proxy leaves its upstream running. The fixture gave the end of the error output, which the upstream holds open, 60 s more | The program and both its outputs share the 5 s |
| S-08, S-11, I-05, I-06 | The client waits 5 s for a connect with 50 ms left, or 30 times the timeout of the public call | The span of the wait is noted: exactly the 50 ms that are left, and in the public call at most its timeout. `a_blocked_connect_is_left_at_the_deadline_in_real_time` measures the public deadline itself, and fails for a wait that is six times too long |
| S-09 | The daemon reads for 20 times its timeout | `handle_stream_ends_a_dripping_request_at_exactly_its_timeout`: with 80 ms and a byte every 25 ms on a controlled clock, three reads and then the refusal |
| S-10 | The public runner waits for 20 times its timeout | `system_bounded_runner_waits_exactly_its_timeout`: on a controlled clock the wait stops at 52 ms |
| S-11 | The session arms 15 times its shutdown timeout. The assertion that the upstream still emits could not fail and is gone | The armed deadline is exactly the timeout after the end of the input, and does not move |

Three more checks were made as strict as they had been. The expired real job must leave the terminal settings and its lock as they were (S-21). A reader beside a held writer must look a second time and wait on, where a lower limit was true by construction (I-21, S-13). The helper's unused parts are named as such in each program that includes it.

After these changes the seven programs of the approver and of MCP that they touch most (`handfest_approver` and `handfest_mcp` libraries, `socket_and_client`, `tmux_managed_binary`, `session_transport`, `mcp_bin`, `mcp`) ran 50 times each and the ledger library 20 times, in memory, 14 programs at once and three ledger programs at once, at a host load of about 100: 0 failed.

A second review found one more pair of tests that scheduling decides, which this record had not listed. The caller ends the lease, and the foreground and recovery both notice it. If recovery is quicker, its failure record can reach the foreground first, and the diagnostic is "popup role failed" in place of "handfest popup cancelled". Both are the same refusal with the same status and the same cleanup. The review saw it in 3 of 420 runs of the whole program beside other load, and `main` does the same.

| Test | Was | Is now |
| --- | --- | --- |
| `tmux_first_revocation_reaches_managed_cleanup` | One job checked the cutoff of the worker and the diagnostic | A job keeps the cutoff, the status and the cleanup, and accepts either of the two exact diagnostics. [The cutoff](#third-review) no longer depends on when the test looks. A new job, and those for the changed byte and the retired tree, hold recovery back until the foreground has closed its channel, and require the exact cancellation |
| The stopped worker in `tmux_managed_cleanup_requires_reap_and_restoration` | The order was open | The same order, and the exact cancellation |
| `tmux_managed_cleanup_is_withheld_while_recovery_is_stopped` | The foreground had 250 ms to notice | The test waits until it has noticed |

The same review found two repaired tests that had lost a fault which `main` finds, and one that hung on a fault.

| Item | Fault | Before | Check now |
| --- | --- | --- | --- |
| I-22, I-23 | `audit_snapshot` reads its count through the gate and its summary in a second transaction that does not pass the gate | Unnoticed. Only I-25 found it, and on one CPU in 4 of 40 runs | The ledger tells a test build when an audit begins to read. The second write runs at the second gate entry or at the second reading, whichever comes first. Both tests fail in 10 of 10 runs on eight, on two and on one CPU, for this form and for the gated one |
| `hf212_mcp_ends_when_the_record_of_a_permit_cannot_be_written`, S-15 | The proxy ends only after more than 60 s | A wait that timed out counted as the end | The helper gives no reply only if the output is closed, and fails otherwise |
| `tmux_caller_returns_by_cutoff_with_held_owner` | The caller, or the drop of the attempt, waits for a held owner without a limit | The test hung | The hold ends after 20 s. The caller is then late, and a drop that waited finds the hold gone, so the case fails |

The witness of the order is the only socket of the foreground, read from `/proc`. On a host without it the order stays open. With 200 ms of sleep between the two observations of the foreground the program fails before this change and passes now, and 600 runs of it, 40 at a time, had 0 failures. The tests of `client.rs` are in `client_tests.rs` now, unchanged but for the case above.

### Third review

A third review found that the cutoff of the worker still depended on scheduling, and one more inherited descriptor. In 1,040 runs of the whole managed program, 20 at once at a load of 109 to 187, the first failed twice and the second once.

| Item | Cause | Repair | Fault that the check finds |
| --- | --- | --- | --- |
| `tmux_first_revocation_reaches_managed_cleanup` | The test read its own clock when it saw the lock of the worker free. If it woke 250 ms late, it called a worker late that was not. `main` does the same | The time is the one that the kernel noted when the job recorded its cleanup, which follows the end of the worker. Load can only delay that, so one of up to ten jobs has to be in time | A worker that is ended 300 ms late fails all ten. With the review's delay of 260 ms in the test itself, which failed 10 of 10 runs before, it passes |
| `daemon::approver_daemon_asks_on_its_controlling_terminal` | A neighbour opened a terminal and closed it to children in a second call. A child that started in between kept the descriptor, and the daemon found one number less than its trial counts on. The cause is that of I-04 | On Linux the terminal is closed to children by the call that opens it, here and in the three other helpers that used two calls | Nothing about the product changed |
| `send_upstream_fails_closed_when_pending_overflow_reaches_cap` | It hung if a full queue blocked | The same limit of 20 s as its neighbour | A send that blocks |
| `a_new_wait_for_the_lock_has_its_whole_time`, new | No library test held that a second wait for the lock owes nothing to the first | The rule is asked at given times | A wait whose start is kept |
| `popup_direct_request_checks_its_limits_and_paths`, `popup_direct_request_survives_a_lost_owner_without_a_decision` | Each asks for a decision that does not depend on time, with 1 s on the clock of the system. A stall of 1 s gave a timeout in its place. `main` does the same | A limit of 60 s, which only ends a case that hangs. The preparation in `tmux_attempt_tests.rs` had 5 s and has the same limit now | Nothing about the product changed |

After these changes 400 runs of the whole managed program, 20 at once, had 0 failures.

The numbers of tests in [the workspace runs](#repetition-series) count the lines in which a program announces its tests. Two ledger tests start their own program again for one test each, so 2,902 and 2,928 stand for 2,900 and 2,926 different tests. The reviews after those runs added eight more.

### Fourth review

A fourth review found that two old limits had no equal in real time, and three neighbours had the same gap. No library code changed.

| Item | Cause | Repair | Fault that the check finds |
| --- | --- | --- | --- |
| Blocked connect, silent peer, stalled read and write, command that never ends, held pipe, hung listing and popup | The exact cases run on a controlled clock or time an inner function. A product that waited longer in real time passed as long as it ended within the 10 s that end a hanging case | Each public call is made up to 20 times in real time, and one must end below the old limit. `tmux_prompt_leaves_a_hung_command_at_the_deadline_in_real_time` is new | 1 s behind the deadline of the connect, of the command or of the prompt; 20 times the read or write timeout of a socket. Each fails |
| Moves of S-21 | Only the plan named them | They are in [the table of moved tests](#changed-and-moved-tests) | Nothing about the product changed |

**What this form does not see.** A fault that delays only some calls passes, because one call in time is enough. This holds for every row above, for the checks that [the fifth review](#fifth-review) added, and for the worker of `tmux_first_revocation_reaches_managed_cleanup`, where the old check would have failed in some of its runs: with a worker that is 300 ms late in about half of the jobs, the test of `main` failed in 21 of 40 runs and this one in none. A limit for every call is what made these tests depend on the load of the machine.

### Fourth review, second reviewer

The second reviewer of the same tree ran the whole library program of the approver 60 times, ten at once at a load of 137 to 192. Two runs failed, of `main` 50 of 60. No library code changed.

| Item | Cause | Repair | Old test under the schedule | New test under it |
| --- | --- | --- | --- | --- |
| S-26: `tmux_failed_submission_terminates_a_live_client_at_once`, `tmux_wrapped_system_runner_keeps_its_possible_jobs` and the other cases of `Timeline` | The product reaps the client and then takes the time. The test saw the client gone and moved the clock before that | The test clock counts the samples of each thread, and the clock moves only after two more samples of the caller. Where the time passes by itself, each step waits for them too | 30 ms between the reap and the stamp: 4 of 4 runs fail in the first. 300 ms: 4 of 4 fail in both | Neither test fails, in 4 runs with each delay |
| `bind_cleans_up_socket_on_first_post_bind_metadata_error_but_preserves_foreign_file` | The cause of I-04: a child of a neighbouring test holds a copy of the closed listener until its `exec`, and the product rightly keeps a socket on which somebody answers | The case has a process of its own | Beside six neighbours whose children wait 60 ms before `exec`: 1 of 300 runs of the socket tests that bind or run a program | 0 of 300 |
| `run_trusted_id_command_clears_env_and_passes_dash_u` | The same with a written program: the system does not run a file that such a child still has open for writing (`Text file busy`) | Another process writes the program and has ended before it is run | 4 of the same 300 runs | 0 of 300 |
| 13 other places in the tests of the approver and of the command line that write a program and run it, found by a search for `#!/bin/sh` | The same. None was seen to fail | The same helper, `tests/support/program.rs` | Not measured | Not measured |
| The input that is held open for the in-process MCP fixtures | After 60 s without the replies it ended the input and said nothing, so a proxy that answers only when its client has gone would pass | It remembers that it gave up, and the test fails | A reply that comes only after the end is accepted | It is refused |

With 300 ms after every reap, `system_bounded_runner_times_out_when_descendant_holds_pipes_open` fails, as it must: a runner that is so late in every one of 20 runs is above the old limit. The fixtures of `tmux_command_tests.rs` that run a program they wrote are in processes of their own, one case at a time, and stay as they are.

### Fifth review

A fifth review found the same gap in more places, and a check that could not try as often as it said. Every elapsed limit that this story removed was then listed from the difference to `main`, and each has a real-time equal now or is named below. No library code changed.

| Item | Cause | Repair | Fault that the check finds |
| --- | --- | --- | --- |
| Hung listing and popup | A hung popup keeps one of the two server places of its process, so the third of "up to 20" prompts would have failed with an error about the places | Each prompt has a process of its own | With the first four popups counted as late the case passes |
| Frame beside a full queue, held owners, detection of a display | The state or the controlled clock was checked alone. A pause that this clock does not see passed | One of up to 20 calls must end below a limit in real time. On a controlled clock the call takes hardly any real time, so the limit there is the allowance beside the wait, and not the wait with it | 1 s before the overflow queue; 300 ms behind an expired owner; 600 ms behind the limit of a prompt. Each fails |
| Held streams and held display, pipe without a file, refused timeout, full backlog, dripping peer, chatty upstream | The same, found by the list | The same | 300 ms behind the expired streams and the expired display; 600 ms behind the refusal of a pipe; 300 ms behind a failed request, for all four peers; 15 times the shutdown timeout. Each fails |
| Read gate and lock wait of the ledger | The same, found by the list | The same. The call whose real time counts waits in 25 steps, because 500 passes alone can take more than a second under load. The exact 5 s are still measured in steps of 10 ms | 1.1 s behind the refusal of the gate, behind the last lock wait and before a transition; 600 ms behind a missing descriptor and before an audit. Each fails |
| `tmux_terminal_send_failures_keep_their_own_cause` and the other cases of `Failure` with a part of the submission sent | Found by the repetition, and `main` has it too: the clock went to the cutoff although the owner, on a thread of its own, had not yet retired the storage. 3 of 60 runs failed at a load of 260 to 335 | The clock goes to the cutoff only after the storage is retired, so a retirement that needs the cutoff now fails the case. Before, the test looked once after the return | Nothing about the product changed |
| `tmux_attempt_retires_with_one_complete_cancellation_record` | Found by the repetition: 3 of 100 runs failed at a load near 400, because the disposal had the real 250 ms of the grace | The clock stands still, and one of up to 20 conclusions must end within the grace in real time | 300 ms before each disposal. It fails |
| `full_descriptor_cap_refuses_a_new_open_but_not_an_open_reader` | Found by the repetition: 1 of 30 runs reported recovery beside a live writer. The likely cause is the limit that [HF-910](../../specs/133-hf-910/spec.md) states: a stalled reader looks only twice within the grace, and the lock table can omit the writer both times | The reader waits on the stepped clock, so it looks as often as a normal one | The limit itself stays, and the product is unchanged |
| `tmux_wrapped_system_runner_keeps_its_possible_jobs` | Found by the repetition: 1 of 100 runs. An earlier step of this story lets the clock pass as fast as the caller sees it, so the 250 ms of the grace could end before the client had | The clock stands still until the end of the client has been seen | The case never measured real time |
| `killed_writer_is_not_established_without_proof_that_no_writer_exists` | Found by the repetition: 3 of 60 runs. One of its four sources read the system's lock table on every pass, and such a read is slow while other processes change their locks | That source reads a copy that lists the reader, so the other namespace alone rules out a proof | `writer_lock.rs` still tests the answers for another namespace |
| `bind_cleans_up_socket_on_first_post_bind_metadata_error_but_preserves_foreign_file` | The product asks for 50 ms whether anybody answers on the socket, and leaves the socket if it learns nothing by then. A slow thread was enough to fail the case | One of up to 20 failed binds must remove its socket | The product and its 50 ms are unchanged |
| `tmux_wrapped_system_runner_keeps_its_possible_jobs`, slow discovery | The clock ran during the discovery as well | The clock stands still until the popup was asked for | As above |
| `a_listener_of_a_child_that_has_the_name_of_its_starter_is_not_its_own` | Found by the full local check. A look that read the name of the child before its change, and its sockets after it, took the listener for the child's own | The first look comes after the child has its name | The rule for the name is unchanged |
| `bad_stored_row_is_an_authentication_error_until_the_ledger_cannot_be_read` and the other cases of `read_beside_writer_tests` with a writer that lets readers in | Found by the full local check: one refusal beside a live writer. The likely cause is again the limit that HF-910 states. In a recorded run with other tests changing locks, 460 of 7,308 looks missed the live writer and half of all looks took 75 ms or more, but no read was refused | One refusal is allowed for each read, if it used up the whole grace. The second read is final | A gate that never sees the writer, and one that also refuses after 200 ms. Each fails in all five cases |
| `tmux_disposal_removes_only_listed_entries` | Named by the fifth review: 2 of 40 runs far above the declared load. The conclusion waits for the retirement for the real 250 ms of the grace, and the test looked right after it | The test waits until the live name is gone | A disposal that is 300 ms late fails `tmux_attempt_retires_with_one_complete_cancellation_record` alone |
| `hf212_mcp_decides_alike_with_capture_and_each_record_replays` | Found by the repetition: 5 of 100 runs. A case with two calls runs twice in the same folder, so the refused call could still read the count of the permitted one before the new upstream cleared it. `main` has a second race, repaired earlier in this story: the count was read before the upstream had started | The old count is removed before the proxy starts | The proxy sent nothing for a refused call |
| `blocked_handles_take_the_lock_soon_after_it_is_free` | Found by the repetition: 2 of 60 runs were late in all five rounds | Up to 20 rounds, until one is early enough. The release is now timed before it and not after it, so a pause there cannot make a late lock look early | A reader that tries every 100 ms. It fails |

The repetition ran both library test programs side by side, crowded on 72 of the 128 processors. After the last repair 200 runs for the approver and 100 for the ledger passed, at a load of 324 to 406. The four repairs that the full check and the next repetition brought were repeated on their own: 100 runs of `hf903_http_tests` and of the approver's library tests, 200 of `hf212_capture_tests` and 80 of `read_beside_writer_tests` passed, at a load of 240 to 290.

What stays wider than it was: a read beside a live writer may be refused once, only with the recovery error and only after its whole grace of 500 ms. This is a retry and a wider result, which FR-016 and SC-008 forbid, and the specification names it as the one exception. A product that wrongly refuses the first read of each pair in just this way, and accepts the second, passes here and failed on `main`. The gate's own tests give it a lock table that they control and allow no refusal. Also, `read_beside_writer` allows 5 to 10 s in real time beside another process. The cases above hold the same open, audit and lock wait to the old second. The fixtures of the ledger that wait inside a visit of a write step, and those with a proof that is given only once, run once and check the stepped clock alone.

### Sixth review

A sixth review found no fault in the product. One of the new real-time limits failed under load, one case could run without an end, one span was held in real time only, and one test could not fail.

| Item | Cause | Repair | Fault that the check finds |
| --- | --- | --- | --- |
| `tmux_direct_request_returns_by_cutoff_with_held_streams`, step `render` | The new limit in real time failed in 14 of 15 runs beside 32 busy loops on 16 processors, and `main` in none. The fixture knows that the pipe is full only after the owner has looked at the clock 50 times, about 120 ms on an idle host, and the limit, then 200 ms, held them too | The limit begins when the clock starts to run | A pause of 300 ms behind the expired streams |
| `popup_direct_waiting_yes_with_under_25ms_left_times_out` | With a quiet interval of 20 ms the case never ended | The clock goes to the limit after 10 s whatever the reply does | A quiet interval of 20 ms now fails the case |
| `a_new_wait_for_the_lock_has_its_whole_time` | Only a test in real time held the 1 ms between two attempts of a writable handle, and load can hide a longer span from it | The span itself is asserted | A span of 100 ms |
| `a_meeting_ends_only_when_every_thread_has_come` | The test of the meeting point passed 300 of 300 runs with one that holds nobody, so nothing would have shown the loss of the simultaneous starts | The early thread must still wait after 100 ms, when only the test can let it go on | A meeting point that returns at once |

After the repair the first test passed 30 of 30 runs beside the same 32 loops. The whole approver library passed 40 of 40 runs, four at a time on 16 processors, where the review saw 4 of 20 fail. The 200 runs of the fifth review were made with less crowding for each processor and did not show the fault, so they are no evidence for this test.

The review also saw `hardlink_open_read_only_preserves_writer_lock_and_limit_one_across_processes` fail in 1 of 25 runs of the ledger library under load: a child reported a locked database after its whole wait of 5 s. This story did not change that test, and HF-111 receives the observation.

### Seventh review

A seventh review found no fault in the product. One test that the plan calls repaired had never been changed, and this record counted it as proven.

| Item | Cause | Repair | Fault that the check finds |
| --- | --- | --- | --- |
| `popup_shared_buffer_in_use_leaves_the_terminal_untouched` (S-04) | Its 150 ms ran on the clock of the system from before the display was read. A stall of 200 ms there failed the test every time, and it failed in 2 of 20 runs beside seven other copies of the library | From the opened streams to the held buffer the owner does not look at the clock. The clock starts 400 ms of real time after the streams were opened, which is the budget and the cleanup of the old test. A stall of 400 ms before the request or while the streams open passes, and one of 900 ms before the buffer | An owner that does not take the shared buffer, also when it comes there 20, 100 or 300 ms late, and one that writes to the terminal after the expiry |
| `readers_beside_an_upgrade_wait_and_see_one_whole_format` (I-21), and the cases of S-13 | Once the writer was done, the readers' clock ran with the system, so a reader that was held up for 4.7 s failed although its read was right. One of 14 runs of the library failed so | Then only the reader's own pauses move its clock. A stall of 4.7 s for each reader passes | A reader that no longer sees the free lock after 400 ms fails five tests of `read_gate_v2_tests` |
| `tmux_wrapped_system_runner_keeps_its_possible_jobs`, `tmux_success_needs_its_program_status_and_time` | Each controlled millisecond waited for the caller, although only the outcome is judged | The time moves on by 10 ms at once. The first test takes 0.3 s in place of 1.2 s | As before |
| `tmux_terminal_send_failures_keep_their_own_cause` | One process still held 17 runs under its 60 s | Each of the three checks of a row has its own process, which holds 13 runs at most | As before |
| Attempts in `tmux_outcome_tests` and `tmux_attempt_tests` that a test drives itself | They had 10 s on the clock of the system, though time is not their subject | Their clock stands still. After 20 s it moves, so a case that waits for its deadline still ends. Three tests that wait for an interval of the product keep the clock of the system | As before |
| `tmux_denial_waits_for_exclusion_and_for_the_registered_process`, second half | Found by the operator while trying faults. It took the present time after it had waited for the thread that kills the process, so its comparison was always true, on `main` as well. Two other tests hold the rule | The time at which the denial returned is compared with the time before the kill | An approver that takes every registered process for gone |

An eighth review found that the first form of the first repair started the clock at the opened streams. The whole budget then passed in less than 100 ms of real time, and an owner that ignored the buffer and was 20 ms late went unnoticed. The table above shows the final form.

Every other item that the plan calls repaired was compared with `main` afterwards. In each of them the test or its shared fixture differs.

Far above the declared load the approver library can still fail. The review ran four copies of it beside four copies of `main` on 16 processors, and every run of both failed, mostly because a case process reached its bound of 60 s. That bound ends a test that hangs, and it is not raised. The repairs above lower the work under it. Whether they lower the number of such failures is not shown: three copies beside 32 busy loops passed 9 of 9 runs before the repair and 9 of 9 with the shorter steps and the split checks.

### Eighth review

An eighth review found no fault in the product. Besides the first repair of the seventh review, which is corrected above, it named two tests that depend on time and that this record had not listed. `main` has both in the same form. The operator then gave the approver library random stalls of 60 ms: at samples of the clock, before and after the work of each owner thread, and before each launch. That showed a third cause.

| Item | Cause | Repair | Schedule | Fault that the check finds |
| --- | --- | --- | --- | --- |
| `tmux_approval_needs_time_behind_its_disposal` (S-29) | Its last case gave the owner about 25 ms for its reply, then the deadline passed | The deadline stays away until the result is there. After 20 s it passes, so a run that hangs still ends ([the ninth review](#ninth-review) corrected this for a disposal that never ends) | 60 ms before each reply: failed 3 of 3 for the review, passes now | An approval that is given although the time is over |
| `tmux_expiry_preserves_timeout_through_failed_cli_completion` (S-30) | The clock moved to the deadline once the client was gone, although the caller might not have taken it over | The fixture waits until the caller has asked for the status of its client | 300 ms before the caller takes the client: failed 2 of 2 for the review, passes now | A failure of the client that replaces the expiry |
| Tests of `tmux_command_tests` that end a popup through `finish_job` (S-31) | The fixture ended the client once the admission stood in the record. A caller that had not learned of it yet refused the client, as it must | The fixture waits until the caller has seen the admission. One `cfg(test)` note in `tmux_submission.rs` tells it | The random stalls: four tests failed in 7 of 97 runs before. After the repair 0 of 200 failed, also with stalls up to twice as often | An approval without a seen admission fails `tmux_success_needs_its_program_status_and_time` |

The random stalls were given to the approver library alone.

### Ninth review

A ninth review found no fault in the product. It found two checks that earlier repairs had lost, and a test that could hang.

| Item | Cause | Repair | Fault that the check finds |
| --- | --- | --- | --- |
| The time that the public prompt forwards | `tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent` and its two neighbours now give the inner caller a finished deadline. Nothing held the step from the request to that deadline, so a prompt that forwarded 100 ms more than the request passed | `public_prompts_give_no_command_more_time_than_the_request` is new. It makes 20 approvals through the public call of `TmuxPrompt` and 20 through that of `AutoPrompt`, with one hour each, which cannot expire. The selection, the popup and `--timeout-ms` may never get more than the request | 100 ms and 10 ms more than the request, in each of the two prompts |
| The time until a caller learns of its admission (S-31) | The repaired fixture waits for the caller, so a caller that learned of it 100 ms late passed. On `main` six tests failed then | `tmux_caller_learns_of_its_admission_without_a_pause` is new. One of up to 20 callers on each route has to learn of it within 20 ms. The clock starts at the last look at the closed admission, so load only lengthens the time | 100 ms and 30 ms between the request and its answer |
| `tmux_approval_needs_time_behind_its_disposal` (S-29) | The 20 s that end a hanging run were looked at only after the disposal. With a disposal that never ends the test hung, as on `main` | They are looked at in every sample, and a run that needed them fails | A disposal that stays pending until the attempt is revoked fails after 20 s |
| `popup_shared_buffer_in_use_leaves_the_terminal_untouched` (S-04) | The thread that starts the clock was not joined | It is joined at the end | As before |
| The spec | It did not name the checks in which one of up to 20 real calls has to be in time | FR-016 names them, with what they do not see | Nothing about the product or the tests changed |

The approver library with the last three repairs ran 15 times, three copies at once beside 32 busy loops on 16 processors. No run failed.

### Tenth review

The first report of a tenth review found no fault in the product and three low points. The thread that holds an owner in `tmux_caller_returns_by_cutoff_with_held_owner` was not joined; a drop now lets the owner go and joins it. The plan left out one new test file and the `cfg(test)` clock of `tmux_deadline.rs`, and this record the texts of the failed assertions, three items and two of the edits. A recovery process that a test of the managed program stops now goes on when that test fails.

### After the merge

A security review of the tree before the last repairs ended after this change was merged. It found no fault of the product. It put 66 faults into copies of this tree and of the base, and found two tests that had become weaker: `tmux_caller_returns_by_cutoff_with_held_owner` (I-10) and `tmux_direct_request_returns_by_cutoff_with_held_streams` (S-04) allowed 200 ms of real time beside the controlled clock, where the base allowed 100 ms beyond its limit. A pause of 150 ms at the end of `Attempt::conclude` or of `DirectRun::expire` failed at the base and passed here.

Both allow 100 ms again. With both pauses in place both tests fail. Without them the two tests passed 40 of 40 runs, two at a time, and the library of the approver passed 6 of 6, three at a time, beside 32 busy loops on 16 processors.

## For the release rehearsal

HF-111 refreshes these. Dated records that name old places are not edited; the table of moved tests answers them.

- `docs/product-brief.md`: links with line numbers into `daemon_tests.rs`, `session_transport_tests.rs` and `witness_tests.rs`, and the lines that call HF-103 proposed or waiting.
- The number of workspace tests, and any list of tests that depend on load, in the documents, the packaging script and the review packet for P-256.

## Rechecks for other stories

| Story | Result |
| --- | --- |
| HF-203 | `resource_ledger`, `resource_gate`, `resource_gate_order`, `resource_example` and `resource_gate_ledger`: 0 of 50 failed each, under L1 on disk |
| HF-206, HF-207 | `window_limit` of the core and of the ledger: 0 of 50 failed each, under L1 on disk, and that of the ledger again in memory. The other ledger tests ran in the ledger programs and in the workspace runs. I-21 to I-26 and S-02 ran on the tree that holds both |
| HF-208 | `wait_gate_bounds`, `wait_gate_check`, `wait_gate_delivery`, `wait_gate_handoff`, `wait_gate_outage`, `wait_gate_revocation` and `wait_gate_ledger`: 0 of 50 failed each, under L1 on disk |
| HF-211 | `run_broker`: 0 of 50 failed, under L1 on disk |
| HF-212 | `hf212_capture_tests` of HTTP and MCP: 0 of 50 failed each |

## Not measured

- The source of the interrupted read (I-07).
- Other hosts. Without `/proc`, the HTTP helper keeps a probed port, and without `/dev/shm` the seven ledger tests above use the disk.
- The three workspace runs with each feature set beside L1 were made at `839a0d58` and were not repeated after the later repairs. The programs that those repairs touch were repeated on their own, as the review sections say, and the whole workspace ran once more with each feature set on the last tree without a declared load.

The logs, the harness and the disposable copies lay in ignored state directories. They are not part of the change.
