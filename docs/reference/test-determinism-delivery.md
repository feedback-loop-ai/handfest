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

The fixtures of all four groups are changed and committed. No repetition series has run. The proof of the ledger group has two open failures. This change is not delivered yet.

## Schedules and guard removals

Each schedule and each guard removal ran in a disposable copy, in most cases once. "Old" is the test at the base.

| Items | Old test under its schedule | New test under it | Guard removed |
| --- | --- | --- | --- |
| I-01 to I-07, I-09, I-10, S-03 to S-11, S-17, S-21, S-24, S-25 | Fails | Passes | Fails. S-09's silent case and S-24 were blind in their old form |
| S-26 | Passes with delays of 300 ms and 2,000 ms | Not changed | None. **Open** |
| I-08 | Fails on the parent of `0451828` | No change needed | Fails |
| I-11, I-12, I-13 | Fails | Passes | Fails, also for each removed part of the shared helper |
| I-15 to I-18, I-20, S-11, S-14, S-15, S-18, S-20, S-22 | Fails | Passes | Fails where a guard ran. None ran for I-20, nor a forwarded denied call for S-22. S-14 used a lost and an added frame |
| S-01 | Fails with `UpstreamEof` when the upstream writer lags 500 ms. A late end of the client's input does not reproduce it | Passes | Does not pass, but only by reaching the 90 s limit of the harness |
| S-23 | Fails with the same writer lag | Passes | Fails |
| I-21, S-13 | Fails when the held writer needs 4.7 s more | Passes | Fails |
| I-22 | Fails with a false recovery error when the journal is cleared after 600 ms. Sync delays of 200 and 400 ms did not make it fail | The journal goes at an observed pause. Passes at 200 ms, on disk and in memory | Fails for a split snapshot, no grace and no wait |
| I-23 | Fails at 200 ms sync delay: its 10 s limit passes | Passes, on disk and in memory | Fails for a split snapshot and no wait |
| I-24 | Fails at 1,000 ms, passes at 500 ms | At 1,000 ms passes in memory and **fails on disk**, in a run beside nine others | Fails |
| I-26 | Fails at 140, 200 and 300 ms, passes at 100 ms | **Fails at 100, 140 and 200 ms**: `database is locked` | Fails |
| S-02 | Fails at 100, 140, 200 and 300 ms | Passes at 140 ms, **fails at 100 and 200 ms**: the reader is busy for 5 s | Fails |
| S-12, S-16 | Fails | Passes | Fails |

**Open: I-26 and S-02.** Two waves of four writers, and steps of three writers beside an unchanged reader, still ask for more than the 5 s wait when each sync takes 100 ms. The design expected them to pass. Both need fewer transactions that queue at once, or a decision on the sync time that they must bear. Sync times were not measured, so the evidence gate for the changed contention fixtures is not complete.

**Open: S-19.** Three whole-program runs at `89f3662` with 300 ms sync delay did not fail its test. The runs at the base did not finish.

## MCP replies

With the client's input open, every reply arrived. In each old fixture a reply was lost only after the client had closed its input, when the 500 ms limit ended the session with `Ok(())` and three to five replies still owed. No operator has ruled on whether such an end counts as a lost reply. The new fixtures keep the input open until they have what they expect. With a limit of zero, only the test that owns the default limit fails.

## Interrupted read

Three traced runs of the old approver library showed only `SIGCHLD` and `SIGPIPE`, and no read of the test client that returned `EINTR`. The source is not established.

## Changed and moved tests

- The transient-journal case (I-22) and the snapshot case (I-23) moved, under their names, from the ledger's test programs to `crates/handfest-ledger/src/read_rounds_tests.rs`. The drain case (S-20) moved to `crates/handfest-mcp/src/session_tests.rs`.
- A snapshot limit of 10 s became a hang bound of 60 s for each round. Limits on elapsed time in the read gate became "makes no pause", and attempts are counted in 200 ms of a controlled clock.
- No longer exercised: a reader that must find a gap in 30 or 40 unbroken writes, eight ledger writers at once, and more than three writes in a row without a meeting point.
- Production code: the prompt is split so that a test can give it a clock, and the ledger's read gate has an override that exists only in test builds.

## Not measured

- Every repetition series, the eight-copy HTTP rounds, I-25, and the rechecks of HF-203, HF-208, HF-211 and HF-212.
- The old forms of I-14 and I-19 on the parents of their repairs.
- The complete workspace test. Two runs were cut off by a time limit of 230 s and 215 s; the second had 52 programs with 888 passed and 0 failed. No run with all features was made.
- The final search, the full item table, the list of stale sentences for HF-111 and the review of the whole diff.

The disposable copies lay in the ignored state directory of this checkout, because the sandbox keeps nothing outside it. Each had its own target directory.
