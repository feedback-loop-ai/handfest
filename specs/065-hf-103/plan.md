# Plan: HF-103, deterministic timing-sensitive tests

Base `53731fd`, spec as corrected at `4c564b8`. Companion files: [research](research.md), [states](data-model.md), [interfaces](contracts/README.md), [quickstart](quickstart.md), [paths](repos.yaml).

**No Rust was built or run for this plan.** The design sandbox has no `cargo`. This revision follows the spec's definition of a lost reply and adds S-18 to S-26. Causes below come from the source, `git log`, the delivery records and small kernel, Python and SQLite probes (`.brokkr/state/hf103/logs/probe-*.txt`); the seven `scripts/check-hf2*-documents.py` checks pass at the base. Each cause is a hypothesis until its controlled schedule reproduces it. Reproducing it is the first task of every item. An item whose schedule does not reproduce it is left unchanged and reported.

## Approach

One rule for every item: the fixture states its premise as something it observes or controls, never as something the host is fast enough to do.

| Technique | Used for | Why it is not a longer timeout |
| --- | --- | --- |
| Test-controlled `Clock` (exists: `Clock::controlled`, `watched`) | approver deadlines | No product value changes. Bounds are asserted exactly on the clock the product reads |
| Observed peer, process, pipe or channel state | popup, sockets, HTTP, MCP | The fixture acts after the event, not after a delay |
| Reader clock that the fixture controls while it holds the writer (new `cfg(test)` override) | in-crate ledger readers | The 5 s wait is unchanged |
| Rounds that release a pending write only after the reader was refused (the same override) | ledger tests beside writers | Overlap is observed in every round, and a call waits behind at most two transactions |
| Private split of one function, so that a test hands in the clock | `AutoPrompt` | The real budget becomes a controlled one; the public call is unchanged |

No production behavior, deadline, message, order or public interface changes. The edits to production files outside test modules are:

- `handfest-ledger/src/read_gate.rs`: one `cfg(test)` override and one `cfg(test)` module declaration. `handfest-ledger/src/reconcile.rs`: one `cfg(test)` call of that override where an audit begins to read (added after the landing review).
- `handfest-ledger/src/sqlite.rs`: the body of `wait_for_lock` moves to a private `keeps_waiting(earlier_attempts, now, pause)`, which gets the system's time and sleep, or under `cfg(test)` those of the same override (S-28).
- `handfest-approver/src/tmux.rs`: the body of `AutoPrompt::run_with_timeout` moves to a private `run_on(clock, view, timeout)`, which `run_with_timeout` calls with `Clock::default()`.
- `handfest-approver/src/tmux_command.rs`: the clock of a single command comes from a private `single_command_clock()`, which is `Clock::default()` or, under `cfg(test)`, the clock of `SINGLE_COMMANDS` (added after a landing review).
- `handfest-approver/src/client.rs`: the wait for the connect worker moves to a private `await_worker`, which notes its span under `cfg(test)` (added after a landing review).
- `handfest-approver/src/tmux_submission.rs`: one `cfg(test)` note that the submission has seen its admission, beside the existing test seams (S-31, added after a landing review).
- `handfest-approver/src/tmux_deadline.rs`: the `cfg(test)` clock counts its samples for each thread and no longer for all together (S-26, added after a landing review).
- `handfest-approver/src/main.rs`: one `cfg(test)` module declaration for `tmux_expiry_tests.rs`.
- `docs/security-model.md`: the FR-021 sentence.

A bound that only stops a hung test is a **hang bound**. The product does not judge it, and it is at least 10 s where it covers a process or a disk.

### Existing and new files

[`repos.yaml`](repos.yaml) lists every path. Nine are new outside this directory: `crates/handfest-approver/src/client_tests.rs` (the tests of `client.rs`, moved), `crates/handfest-approver/src/tmux_admission_tests.rs` (a child module of `tmux_command_tests.rs`, added after the ninth review), `crates/handfest-approver/src/tmux_expiry_tests.rs`, `crates/handfest-approver/tests/support/program.rs`, `crates/handfest-http/tests/support/server.rs`, `crates/handfest-ledger/src/read_rounds_tests.rs`, `crates/handfest-ledger/tests/support/contention.rs`, `crates/handfest-mcp/tests/support/held_client.rs`, `docs/reference/test-determinism-delivery.md`. All others exist at the base; `docs/security-model.md` is the only existing document edited. No state, schema or format changes, so nothing migrates.

### Work packages

One owner per item: P1 approver on a controlled clock, P2 approver sockets and peers, P3 HTTP, P4 MCP, P5 ledger, P6 record, documents and HF-203 recheck (I-27). Each finished package is committed; a coding attempt ends after 7,200 s.

### Inventory

"Schedule" is the disturbance, made only in a disposable copy, under which the old fixture must fail and the new one pass. "Guard" is what is removed there so that the new fixture must fail. A guard removal may add a pause inside the window that it opens, so that the failure does not depend on chance.

| Item, owner, disposition | Cause and evidence | Observed state that replaces the wait | Schedule | Guard removed |
| --- | --- | --- | --- | --- |
| I-01 popup near-deadline test, P1, repaired (split) | `DirectRun::begin` fixes the limit before the child reads its display file (`tmux_stream_owner.rs`). A slow child expires before its first read: `Ok(4)` for `Ok(0)` (`wait-gate-delivery.md`) | See [the split](#the-popup-split-i-01) | 100 ms sleep before the popup's display read | Per test, in the same section |
| I-02 `tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent`, P1, repaired (move) | A 250 ms budget that the product judges covers preparation and a runner thread | Same name in `tmux_outcome_tests.rs`: `CallerFlow` on a frozen clock, budget 250 ms, client list unchanged. Asserts `/dev/pts/4`, forwarded `--timeout-ms` exactly `250`, approval, disposal of the attempt and its private parent before return, two calls | 400 ms sleep in the discovery step | Control-mode and read-only filter |
| I-03 `tmux_handed_off_attempt_stays_charged`, P1, repaired | `conclude()` requests disposal only while the clock is before C. A stall leaves the pass unfinished or never asked, and the directory is read at once (`.ownership` with `.retired` seen) | Frozen clock on `trial_on`; a watched hook moves it to C once the publication tree is gone, or at a hang bound, so the assertion then fails. Charge and pending-client assertions unchanged | 400 ms sleep in the file owner before its disposal pass | Disposal while the client is unreaped |
| I-04 `bound_socket_enforces_permissions_symlink_safety_and_stale_cleanup`, P2, repaired | A neighbouring test forks while the listener is open; the child holds it until `exec` (strace record in the brief). The product refuses correctly | The stale file is made with `socket` and `bind` and no `listen` (`rustix::net`, already a dev-dependency). `connect` is refused although a descriptor is open (probe) | A child that keeps every descriptor open across the check | Stale-socket removal |
| I-05 `client_enforces_overall_request_deadline_against_slow_drip_peer`, P2, repaired | 200 ms upper limit on an 80 ms deadline; a finite drip races the deadline | The peer drips without end until the client hangs up (hang bound); asserts the timeout error and that the peer was still sending when the client returned. The bound is asserted exactly in a new controlled-`DeadlineClock` case in `client.rs` | 300 ms sleep in the client before its first read | Overall deadline (fresh timeout per read) |
| I-06 `client_shared_deadline_bounds_silent_peer_write_plus_read`, P2, repaired | 200 ms upper limit; the peer's 250 ms sleep races the client | The peer holds the connection until the client has returned; asserts the error and "still held". Exact shared remainder in the same controlled case | 300 ms sleep in the client before its read | Deadline on the read |
| I-07 `deadline_stream_writer_and_reader_share_single_overall_budget`, P2, repaired | Raw `read` returned `Interrupted`, from a source that [is not established](#source-of-the-interrupted-read); upper limits 160 and 200 ms. Both product callers, `client.rs` and `daemon.rs`, read through `FrameReader`, which retries `Interrupted` in both of its loops (checked). See [the source](#source-of-the-interrupted-read) | Recording stream and controlled `DeadlineClock`: read timeout exactly 40 ms after 60 ms of 100, write timeout exactly 60 ms, then `TimedOut` once the clock passes. Reads go through `FrameReader`. The real stalled-peer write keeps its error-kind assertion under a hang bound | A stream wrapper that returns one `Interrupted` first; `SIGSTOP`/`SIGCONT` for the old form | Shared deadline (read gets the full budget) |
| I-08 `tmux_internal_popup_binary_rejects_nul_and_missing_display`, P2, already repaired | Write to a child that had ended. `0451828` fills the pipe before the child exists | Already observed: `preloaded()`. No change | Child ends before the write, on the parent of `0451828` | Missing-display refusal |
| I-09 `tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup`, P1, repaired (move) | 800 ms upper limit; 1.84 s recorded. A 120 ms budget must also survive until the popup call | Same name in `tmux_outcome_tests.rs`: the runner records the timeout it receives (exactly 120 ms on a frozen clock), moves the clock past the limit and reports `TimedOut`; exact errors and call counts for both hung steps. The public override keeps a case in the integration file: `prompt_with_timeout(Duration::ZERO)` refuses with `tmux list-clients timed out` and no runner call | 1 s sleep in the hung step | Per-call timeout replaced by the default |
| I-10 `tmux_caller_returns_by_cutoff_with_held_owner` (`tmux_attempt_tests.rs`), P1, repaired | Shared setup unwraps `prepare` under a real 120 ms budget (`Option::unwrap()` on `None`); 100 ms allowance on the bound | Clock frozen during setup, armed after `hold_owner`: each later caller sample advances 5 ms. Asserts the clock at return is at most limit + `CLEANUP_GRACE` + one step while the owner is still held; a hang bound releases it | 200 ms sleep in `prepare` | Cutoff on the wait |
| I-11 `cli_binary_rejects_non_loopback_and_serves_loopback_requests`, P3, repaired | Probe port dropped before the child binds; 50 polls of 20 ms; child killed only on success | [Child server helper](contracts/README.md#child-server-helper-crateshandfest-httptestssupportserverrs): `--bind=127.0.0.1:0`, address read from the child's own listening socket; `cli_args` refusal kept; one payment, sent only on `Listening` | Child start delayed 2 s | Loopback listen (child refuses to bind) |
| I-12 `hf903_http_tests`, P3, repaired | Probe, drop, bind: another program or another test takes the port, so the client meets it (reset at line 251, unexpected answer at line 456), and a connect before the listen can meet itself | Same helper; bounded upstream with a final nonblocking accept after shutdown | Another listener takes the probed port before the child binds | Each case's refusal or charge, one at a time |
| I-13 `free_address` in `hf212_capture_tests`, `trust_http_tests`, P3, repaired | Port derived from the process ID; two copies choose one (refused at `hf212_capture_tests.rs:180` with eight copies). The child of a neighbouring test can also hold a copy of the probe listener until `exec`, and is then taken for the server (`Connection reset by peer`) | Same helper; `free_address` removed. `domain_profile_refusal_tests` has the same probe and changes too | Two copies with equal port bases | Each file's refusal guard |
| I-14 `poll_upstream_eof_detects_write_failure_…_in_fifo_order`, P4, already repaired | Signal before the queueing. `bf5bb3f` waits for `buffered_events` | Already observed. No change | Sleep before the queueing on the parent of `bf5bb3f` | Error on a failed write behind a notification |
| I-15 `mapping_denials_chain_…`, P4, repaired | [MCP cause](#cause-of-the-missing-mcp-replies) | Input stays open until the five expected frames arrive, then closes; output read to its end | [Schedule E](#schedule-e) | Denial receipt of one mapping refusal |
| I-16 `subprocess_binary_smoke_test` (`mcp_bin_tests.rs`), P4, repaired | Same. The writer drops stdin at once | Keep stdin; read four frames; drop; read to end; bounded wait and kill | Schedule E | Forwarding of the permitted call |
| I-17 `tools_call_permit_forwards_verbatim_…`, P4, repaired | Same, in `run_proxy_session` | Held input; upstream call count and verbatim bytes kept | Schedule E | Verbatim forwarding |
| I-18 `pending_request_observes_cancellation_and_client_eof_on_silent_upstream`, P4, repaired | The 5 s limit starts before the process does (6.9 s recorded) | The upstream stub writes a marker after it has read the ping; stdin then closes and only shutdown is timed (same 5 s), with bounded wait and kill | 6 s delay before the proxy starts | Shutdown deadline after client EOF |
| I-19 `round8_eof_behind_64_notifications_…`, P4, already repaired | `6aa4083` publishes upstream end of input before the reader is released | Already observed. No change | Sleep between signal and publication on the parent of `6aa4083` | Abort of the queued `tools/call` |
| I-20 `hot_reload_fifo_at_startup_and_live_replacement_…`, P4, repaired | The 2 s startup watchdog also covers `SqliteLedger::open`; the live watchdog covers two receipt syncs | Ledger opened before the startup watchdog starts; the live harness uses an in-memory ledger. Both bounds stay 2 s and cover the FIFO step | Each `fdatasync` delayed (`strace -e inject`) until the old form fails | Regular-file check on the chain file |
| I-21 `readers_beside_an_upgrade_wait_and_see_one_whole_format`, P5, repaired | The readers' real 5 s covers a 400 ms sleep and the whole upgrade: reconcile, retained copies, commit syncs | [Reader clock](#ledger-fixtures): each reader's first pause replaces the sleep; same `HOLD <= waited < WRITER_WAIT`, on that clock | `fdatasync` delayed until the old form is busy | Read gate (reader does not wait) |
| I-22 `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_…`, P5, repaired | Two causes. Readers must win a gap in 40 unbroken transactions; the journal helper clears after a 30 ms sleep against a 500 ms grace | [Rounds](#ledger-fixtures), moved into the crate. The journal helper moves with them: the journal is removed at the reader's first pause, and the pause is asserted | `fdatasync` delayed 200 ms (10 of 10 failed, `p256-conformance.md`); 600 ms delay before the removal | `audit_snapshot` reads count and record in two transactions; recovery grace (refuse at once) |
| I-23 `audit_snapshot_stays_consistent_under_concurrent_writes`, P5, repaired | Same burst, 30 transactions, 10 s limit on the loop | [Rounds](#ledger-fixtures), moved into the crate; hang bound per round | 200 ms sync delay | `audit_snapshot` reads count and record in two transactions |
| I-24 `concurrent_connections_enforce_delete_journal_and_atomic_quota_…`, P5, repaired | A thread waits behind the other's open and both transactions | Both handles open concurrently; a barrier before each evaluation | Sync delay until the old form is busy | Exclusive transaction around the quota check |
| I-25 `opens_and_audits_during_back_to_back_transactions_stay_consistent`, P5, repaired | 40 unbroken transactions and no reader queue. The first failure text was not kept; the series then showed a lock wait beside syncs of up to 5.4 s | [Rounds](#ledger-fixtures) with back-to-back writes, moved into the crate under [the I-25 rule](#i-25) | Declared load on disk; 200 ms sync delay | Read gate's wait |
| I-26 `hf108_concurrent_mixed_chains_charge_one_permit`, P5, repaired | Eight writers queue behind each other's syncs (six of eight locked at load above 30) | Two waves of four (two of each leaf) per rig, five rigs; a call waits behind at most three transactions; all assertions and totals kept | Sync delay until the old form is locked | Quota charge inside the transaction |
| I-27 resource targets and `write_resource_tests`, P6, no dependency | Search finds one concurrent case, `a_write_from_the_clock_of_the_commit_finds_the_ledger_busy`, whose busy answer is the intended expiry of the 5 s wait | No change. Repeated on the delivered revision (FR-020); a failure changes the disposition | none | none |

The HF-911 and HF-203 records name no test outside I-02, I-03, I-12, I-15, I-18, I-21, I-22, I-26 and I-27.

### The popup split (I-01)

The real program fixes its deadline before it reads anything, so no fixture can make it consume the reply first.

| Test | Asserts | Guard removal it must fail under |
| --- | --- | --- |
| Real program, `tmux_and_auto_prompt_tests.rs`, renamed `tmux_internal_popup_binary_with_a_waiting_yes_and_15ms_times_out_without_a_result` | 15 ms budget; `yes\n` waits in the pipe (`FIONREAD == 4`) before the start; exit 143; empty stderr; no result file. It no longer asserts consumption, and name and comments claim nothing more | `dispatch` in `tmux_managed.rs` maps `TimedOut` to status 0 instead of `EXPIRED_STATUS`; separately, expiry files a result. Both fail on every schedule |
| New `popup_direct_waiting_yes_with_under_25ms_left_times_out`, `tmux_ownership_tests.rs`, `DirectRun::decide` | The whole reply was written and waits (`Ok(4)`, `FIONREAD == 4`); a watched clock moves to 24 ms before the limit on the first sample after the pipe is empty; `TimedOut`; `FIONREAD == 0`; the clock never reached the limit; no result file; restoration verified | `QUIET_WINDOW` set to zero: the outcome is `Approved` with `approved\n`, which shows that the reply was read as affirmative |

With no reply given, the second test fails on "reply was not consumed": a hang bound moves its clock so that it cannot hang. That control is run and recorded. The late case (the budget ends before a reply) and no-input expiry belong to the real child in `tmux_internal_popup_binary_enforces_timeout`, once S-24 has made its checks count; expiry at each controlled observation stays with `popup_direct_expiry_wins_at_every_observation`. Neither is duplicated. Approval, unambiguous denial and ambiguous denial keep their real-child tests (`…approves_clean_eof_and_open_pty`, `…denies_every_other_terminal_reply`, `…rejects_two_separate_stdin_writes_yes_then_no`, and the NUL table), with input in place before the answer is read; their durations under load are recorded against their budgets. **For review (FR-002):** the consumption check that HF-907 (SC-006, finding position 12) placed on the real child moves to the controlled test. HF-907's behavior and 25 ms window do not change, and its focused tests run on the delivered revision.

### Cause of the missing MCP replies

The spec's Terms divide every missing reply in two. A **lost reply** stops the work with `security-hold`. **Delivery left uncertain** is listed and reported: the session ends with a typed error for a named cause.

**Recorded failures.** From `session.rs` and `transport.rs`, `McpProxy::run` returns `Ok` only after the client's input ended: `check_client_eof` with nothing outstanding; `RecvOutcome::Timeout`, whose deadline only `check_client_eof` sets; and a disconnected channel with no active request, which needs the client reader to have ended. After that end one 500 ms deadline (`DEFAULT_SHUTDOWN_TIMEOUT`, `proxy.rs`) covers the whole backlog: queued requests, receipt syncs and the upstream reply. The recorded failures passed `res.expect` (I-15, I-17) or exit status 0 (I-16) and then failed on the count. So they took an `Ok` end, and all three fixtures end input at once. By reading, a reply later than that limit after EOF explains them. The trace below has to confirm it.

**Every way found, by reading, for a reply to go missing while the client has not ended its input** (FR-007):

| Way | What the client is sent | Permitted and charged call left without its reply | Class, with the cause that the spec names |
| --- | --- | --- | --- |
| A write to the upstream fails (`poll_writer_error`, `take_writer_error`), also in the liveness check of `ensure_upstream_alive` after the permit committed. A reply already received and not yet handled is dropped | Nothing | Yes | Uncertain: failed stream to the upstream |
| The upstream read fails with an I/O error (`fail_upstream_line_read`) | Nothing | Yes | Uncertain: failed stream from the upstream |
| The client input fails with an I/O error (`on_client_read`) | Nothing | Yes | Uncertain: failed client input |
| Upstream end of input, a protocol violation, a frame error or an oversized upstream line. Replies still buffered for cancelled requests are dropped | One error with the active id, else for end of input the first queued id | The active call gets the error. A cancelled call can be left without its reply | Uncertain: upstream closes or breaks the protocol |
| A client frame over the size limit; more than 1,024 queued client frames, unanswered cancellations or interleaved upstream messages; the pending upstream queue over its limit | One error, or nothing for the pending queue | Yes, except where the error carries its id | Uncertain: exceeded frame or queue limit |
| Upstream stdin already closed when a frame is sent | Nothing | Yes | Uncertain: failed stream to the upstream |
| A ledger error, a capture fault that stops the program, or another gate error | An error for the failing request, or nothing for another gate error | The failing call had no permit. Queued requests had none | Uncertain: failed ledger or gate |
| The client output fails | Nothing more | Yes | Uncertain: the client no longer listens |
| The session goes on, or returns `Ok`, and an owed reply or refusal does not arrive | - | - | **Lost.** No such path was found by reading |

The binary writes a `runtime_error` line to stderr for each error end and exits with failure. A stored receipt and charge stay stored. A permit records the authorization before the upstream operation finishes ([044](../044-mcp-invocation/spec.md)), and the [paper, Gates](../../docs/paper/handfest-ricardian-mandates.tex) says that a later writer or flush failure leaves upstream delivery uncertain with the receipt and the charge already stored. The specification states that this reading of the commission is its own and that no operator has ruled on it; the record repeats the table so that one can.

**Trace and stop rule.** Before any fixture changes, P4 records on a disposable copy an event trace of I-15 to I-17: each request read, response written, EOF, deadline and the session's result.

- **Stop with `security-hold`, fixture unchanged:** a lost reply. That includes an error end that no row explains, and, as the spec's Terms require of a test of this story, an end with an error that the fixture did not provoke. The upstream stubs of I-15 to I-17 do not fail and their frames are far below every limit, so **any** error end there stops the work.
- **List and go on:** delivery left uncertain elsewhere. The record lists each end with what it leaves unanswered. No test is changed so that such an end lets it pass.

### Schedule E

On a disposable copy, three edits:

1. `DEFAULT_SHUTDOWN_TIMEOUT` is zero.
2. In `transport.rs` the client reader raises a flag **after** it has sent the client's end of input into the event channel. The upstream reader holds an **answer** until that flag is raised, for at most 100 ms, and only if the client reader has read at least one frame since the last hold. One hold uses up all frames read before it, however many they are, so 1,024 replies in a row wait 100 ms together. An answer is whatever can end the wait for an owed reply: a reply, a line that is no valid frame (blank, malformed, not UTF-8 or too long), a read error or the end of the upstream's output. It never holds a notification or a server request, the JSON objects with a `method`.
3. When a session with the default limit ends at it with an active or queued request, it appends one line with the number of owed replies to the file that `HF103_OWED` names. It writes nothing to the output or error stream, which some tests compare.

The event channel keeps its order. So where a fixture ends its input within the hold, the end is handled before the answer, the zero limit has passed at the next receive, and what the client is owed is lost on every run, whatever the scheduler does.

- **A fixture belongs to the family (S-14) when the copy reports an end with owed replies and the fixture's upstream gives an answer in any form, or would give it if the session went on,** also if the fixture asserts nothing about it and passes. Where the answer is no valid reply, the client is owed the proxy's error frame, and that is the frame for which the held client waits. The cancellation limit case, whose upstream is silent and whose owed frame is a refusal of the proxy itself, is no member: S-23 repairs it.
- **Expected reports.** Where the upstream never answers on purpose, an end with an owed reply is what the test is about. Such a test is no member, gets no held client and keeps its early end of input. By reading there is one with the default limit: the child process part of `pending_request_observes_cancellation_and_client_eof_on_silent_upstream` (I-18), whose upstream reads one line and then sleeps. It reports before and after its own repair and passes both times. A further test joins this list only if the record quotes the lines of its upstream that show it. The `session_tests` cases with a silent upstream set their own limits and do not report.
- Each program runs with one test at a time and a file of its own, so a line names its test. A failure without a report is no member: it is examined and recorded.
- **Proof 1** for such a fixture is the report, and the failure where the test asserts the replies. **Proof 2** is a pass without a report. An expected report belongs to neither.
- A fixture that keeps its input open waits at most 100 ms for each group of frames that it sends between two answers, not for each frame or upstream line.

| Test with many upstream lines | Expected |
| --- | --- |
| `full_waiting_queue_with_interleaved_upstream_notifications_does_not_reparse_quadratically` | Reported, and repaired: it closes its input with 1,024 requests owed. Its 1,024 notifications are not held, so its 5 s limit on them is not touched and stays. It then reads and counts the 1,024 replies before it closes its input |
| `round8_eof_behind_64_notifications_…` (I-19) | Passes and is not reported. Its one reply is held for 100 ms against waits of 2 s. The end of its upstream is not held, because no client frame is read in between, and neither are its notifications, and its session ends with `UpstreamEof`. No member |
| `a_new_proxy_waits_500_ms_for_owed_replies` ([below](#the-default-drain-limit)) | Fails, because it owns the default that this schedule sets to zero. It is the only failure that is expected on the delivered tree. The only reports there are the expected ones |

Schedule E finds the family that takes the default limit and is the old-fails, new-passes proof for it. It does not reach a fixture that sets its own limit with `with_shutdown_timeout`; each of those is listed in the search findings (S-11, S-20, and the kept rows). The brief's 700 ms delayed final reply is also run for I-15 to I-17.

### The default drain limit

After the repair no fixture meets an early end of input by accident, and the dedicated EOF tests set limits of their own, or, as I-18, pass with any limit below 5 s, zero included. So nothing would fail if the product's default of 500 ms were removed. `session_tests.rs` gets one case, `a_new_proxy_waits_500_ms_for_owed_replies`: a proxy from `McpProxy::new` holds a shutdown limit of exactly `Duration::from_millis(500)`, written as a number and not as the constant. Guard: the default set to zero. What the limit does stays with the dedicated tests. Owner P4 (FR-010, FR-016).

### The managed popup's expiry (S-21)

`tmux_managed_binary_reports_expiry_without_a_diagnostic` gives the real program 900 ms, once as `--timeout-ms` and once as the deadline in the attempt name, and requires that its question was shown before they end. The program reads the system clock and fixes both bounds at or before its start, so no fixture can make it show the question first. As in I-01 the test is split:

| Test | Asserts | Guard removal it must fail under |
| --- | --- | --- |
| Real program, same name and file, started without waiting for the question | Exit 143, empty stderr, no `result.txt` and no `confirmed.v1`, for each bound, and the end within `AMPLE_MS / 3` while the other bound stands at `AMPLE_MS`. These hold wherever the budget ends: before the claim, before the question or at it | `dispatch` ignores the relative timeout: its row fails on the elapsed limit. Separately, `dispatch` ignores the attempt deadline: its row fails on the exit status, because recovery refuses a limit behind that deadline (`Prelude::decode`) and the program ends with status 1 and a diagnostic |
| New `tmux_managed_expiry_at_the_question_restores_and_leaves_nothing`, `tmux_expiry_tests.rs` | All three roles on one frozen clock and a disposable terminal. The clock moves to the limit after the question was read from the terminal. Status 143 without a diagnostic, no proposal and no role entry, state `Z`, the terminal settings as before, and a registration of 21 bytes | `RoleFailure::status` gives an expiry the status 1; separately, the foreground leaves its role entries. An expiry that `withheld` reports as a cancellation is not reached here, because every role finds the limit itself; the unit case in `main.rs` owns that |

The second one takes over the last section of `tmux_timely_cancellation_is_not_expiry` in `tmux_exec_tests.rs`, which holds this case without the settings and the registration. The section moves and runs once, and that file (1,998 lines) shrinks.

The same file has three starts without a confirmed admission (state `W` or a closed one):

- **`W` with 400 ms** stays as it is. The deadline must pass, and the status, the state and the missing registration are the same at whatever step it passes.
- **`W` with 2,000 ms, then closed by the caller,** must start and acknowledge before its deadline. It misses rule (a) by its threshold only and has the same cause, so it is repaired. It moves to `tmux_expiry_tests.rs` as `tmux_waiting_job_acknowledges_a_late_refusal`: the clock is frozen; the fixture writes `X` under the state lock only after the job has taken 20 further clock samples while the state is still `W`; status 1 with the registration refusal, state `Y`, no entry left, the settings as before, and a registration of 21 bytes. Guard: the refusal is not acknowledged. That the real program acknowledges a refusal stays asserted by the first two starts of the same test, whose attempts are closed before it starts.
- **Schedule.** The program starts its other roles from the same executable, so the delay must not reach them: a 3 s sleep in `dispatch` for the foreground role alone, after its limit is taken and before `run_foreground`. Both rows of the old expiry test then fail on the question that never comes, and the old 2,000 ms start fails with status 143 in place of 1. The new real-program rows end after about 3 s, within their limit of 5 s. For the cases on the frozen clock the same sleep stands before the call of the foreground.

**For review (FR-016):** both moves keep the assertions as exact as before, in tests that control their premise.

### Ledger fixtures

- **Reader clock** (I-21, S-12, S-13). While the fixture holds the writer, the reader's clock stands at its start; at the first pause it moves to start + `HOLD`; after the writer has returned the reader's own pauses move it on, so a stall of the host costs the reader nothing. The fixture observes the second pause, which shows that the reader looked again at `HOLD` and waits on. The assertion `waited < WRITER_WAIT` is made on that clock. Busy cases run on a stepped clock.
- **Where the rounds live.** I-22, I-23 and, under its rule, I-25 move to `handfest-ledger/src/read_rounds_tests.rs`. Only the read gate's test override can show that a reader has met a writer: a refused attempt leaves no trace that an integration target can see, and a reader that only announces its call can make its first attempt after both writes. The moved cases call the same public functions. The mandate and request builders that they share with their old files move to `tests/support/contention.rs`, which both sides include.
- **One round.**
  1. A raw connection holds a read transaction.
  2. The writer thread starts its first write. Its transaction is `BEGIN EXCLUSIVE` (`write.rs`), so it waits there, before it has read or evaluated anything. The fixture observes that a zero-wait probe is refused (probe: `probe-pending.txt`).
  3. The reader thread, with the override installed, makes its read call. The gate is refused and pauses.
  4. The fixture releases the hold only after that pause. A reader that returns without having paused fails the round. So in every round a pending write has refused a read, whatever the scheduler does.
  5. The second write. In I-22 and I-23, at the round's second gate entry of an audit (`ReadCaller::Reader`), the override has the writer make it and waits for it, on the reader's thread, which holds no lock there. With the product unchanged that entry is the next audit, so every snapshot agrees with itself. With `audit_snapshot` split into two transactions it lies between them, so count and record differ in the first round. If the second of them does not pass the gate, the write comes where it begins to read (added after the landing review). In I-25 the writer instead makes its second write straight after the first, and the reader audits until both are done.
  6. Both sides meet. A hang bound ends the other side when one fails.
- **Kept.** I-22 runs 20 rounds (41 receipts) with two audits or more in each (at least 25 snapshots); I-23 runs 15 rounds (31 receipts). Monotonic counts and agreement of summary and count stay. A split of the transaction inside `run_audit` stays owned by the unchanged `sqlite_tests` hook case.
- **Real time left.** The product's 5 s waits. The first write's wait spans one reader thread waking, one open and one pass.
- **I-24, I-26, S-02.** I-24 opens both handles concurrently and meets at a barrier before each evaluation. I-26 runs two waves of four (two of each leaf) per rig over five rigs, with all assertions and totals. S-02 puts a barrier before each step of its three writers; its reader thread is unchanged.
- **No longer exercised:** a reader trying to get in during an unbroken run of 30 or 40 writes, which SQLite does not queue for; in I-22 and I-23 a second write that contends with a read; in I-26 eight writers at once; in S-02 a writer behind more than two writes. Interleavings beyond the forced refusal still happen but are not asserted, and S-02's reads overlap its writes by scheduling, as before. The record says so, with the observed overlap (FR-022, SC-012).
- **Evidence gate (FR-011, FR-022).** For each of I-21 to I-24 and I-26 the old fixture's failure is reproduced with its error text and the measured sync times. If it fails under the declared load while syncs stay below HF-910's slow-disk limit of about 100 ms, and the product promises that call success (HF-910 US1 for reads beside short transactions), that is a product defect: test unchanged, reported.

### I-25

The test changes only if the unchanged test fails under the declared load on disk (200 whole-program runs, then 200 under 32 busy loops and two sync writers), its error text is a lock wait, and the measured syncs show a slow disk. If no such run occurs, the cause stays unestablished: the test is left as it is, I-25 is reported open, and SC-007 is reported not met for it. A failure under injected delay alone does not establish what the reviewer saw. A failure with fast syncs is a product defect.

**Outcome.** 3 of 200 runs under L1 failed in one stall of the disk, each with `could not be read within the 5 s wait for writers` and a median sync of 408 or 473 ms. Under the second load 7 of 200 failed in the same way, one of them beside syncs of 31 ms at the median and 120 ms at most. With a fixed delay in shared memory the test never failed at 0 or 30 ms, failed at 60 ms only under 32 busy loops, and at 100 ms under both loads ([record](../../docs/reference/test-determinism-delivery.md)). The rule is met, so the test moved to rounds: 20 rounds of two writes without a pause (41 receipts). The reader meets the waiting first write in every round, by turns with a new open and with the handle that stays open, and audits until both writes are done and once more. Its ledger is in shared memory where the system has it, as for the other six cases.

### Source of the interrupted read

What the source shows for the test program of the approver library, in which I-07 runs:

- It has no signal handler. `Dismissal::register` lives in `tmux_managed_cleanup.rs`, which `main.rs` compiles and the library does not (`tmux.rs` lists no such module).
- No test in it signals the test process. `tmux_tests.rs` kills the process ID that its own script recorded, `tmux_retirement.rs` sends signal 0, and no code calls a `setuid` or `setgid` function.
- `SIGCHLD` and `SIGWINCH` at default action do not interrupt a socket read with a timeout, and `SIGSTOP` then `SIGCONT` does, with no handler (kernel probe, `logs/probe-eintr.txt`).

So no neighbouring test is found to be the source, which contradicts the suspicion in the commission; a wake-up from outside the program (job control, a freezer or a tracer) fits but is not observed. P2 checks this before editing: the old test program, repeated under `strace -f -e trace=recvfrom,read -e signal=all`. If a signal from a test shows, its sender is named and examined. If nothing shows, the source is recorded as not established. In both cases the product is safe: its two callers, `client.rs` and `daemon.rs`, read through `FrameReader`, whose `read_frame_line` and `drain_oversized_line` retry `Interrupted`, and `DeadlineStreamReader::read` sets the remaining time again on each attempt.

### Search findings (FR-014)

Searched: all files under `crates/*/tests` and all in-crate test modules for `sleep`, `recv_timeout`, `elapsed`, `from_millis`, `try_wait`, counted attempts, finite client input and short budgets; delivery records for named failures. A finding is repaired if it failed, or if one of these applies, whether or not it has been seen failing:

- (a) a real budget under 2 s that the product judges and that must not expire, while it covers file system work, a process, an injected delay or a step that the test takes on another thread;
- (b) a single upper limit on elapsed time, also as a least count of steps within a time, with under 1 s to spare, where a fixture can observe the state or control the clock that the limit stands for;
- (c) a delay standing for an event, where a late schedule turns the test red;
- (d) writers or readers queued behind a run of syncing transactions that the fixture does not hold to three or fewer.

A finding is kept only when none applies, and its row says why. An elapsed limit is replaced by the same bound asserted exactly on a controlled clock, else by the observed state that the limit stood for, under a hang bound. The record lists each old limit, its replacement and the guard removal that the replacement catches.

| Repaired | Owner | Cause and replacement |
| --- | --- | --- |
| S-01 `at_max_cancelled_in_flight_1024_tools_list_is_not_evicted` (`UpstreamEof`, `hf-110-evidence.md`) | P4 | Client and upstream close together. Close the client, join the proxy, then close the upstream |
| S-02 `concurrent_writers_preserve_contiguous_checkpoint_chain_…` (`database is locked`, `p256-conformance.md`) | P5 | (d). A barrier before each writer step; reader unchanged; same evidence gate. Guard: the checkpoint is published after the writer's lock is released, with a pause between |
| S-03 `tmux_prompt_passes_millisecond_timeout_never_exceeding_remaining_budget` | P1 | (a). Moves to `tmux_outcome_tests.rs`; discovery advances the clock 60 ms; forwarded value exactly `1440` |
| S-04 `tmux_ownership_tests`: held streams and the 150 ms held-buffer case | P1 | (a), (b). Clock armed at the held step, as I-10 |
| S-05 `tmux_terminal_tests`: 80 ms limit that must cover setup before the question | P1 | (a). `Talk::start_on` a controlled clock, advanced after `at_question` |
| S-06 `tmux_observation_time_decides_expiry`: a 500 ms timer moves the clock | P1 | (c). Move it when the decision has returned; hang bound only |
| S-07 `tmux_denial_waits_for_exclusion_and_for_the_registered_process`: `started` read after the sleeper is spawned | P1 | (c). Read the instant before the spawn; the 50 ms lower bound stays |
| S-08 backlog (`< 250 ms`; 100 ms stands for "full") and overflow (`< 200 ms`) cases, `socket_and_client_tests` | P2 | (b), (c). Fill until a nonblocking connect would block; assert return with the backlog still full; overflow asserts no connection reached a listener |
| S-09 `daemon_tests`: 30 ms sleep after a silent client; a drip that can end before the daemon reads | P2 | (c). Await the answer to a following request; drip without a newline until the daemon closes |
| S-10 `tmux_tests` `run_bounded` limits of 1000 and 500 ms | P2 | (b). `TimedOut` with the script's end marker absent and the process gone |
| S-11 elapsed limits in `client.rs` (250 ms), `reloader.rs` (500 ms), `transport_tests` (250 ms), `session_transport_tests` (1 s) | P2 (client), P4 | (b). Connect still blocked; pipe writer still running; writer still gated; upstream still emitting |
| S-12 `must not wait` limits of 500 ms in `read_gate_tests` and `journal_of_a_writer_killed_after_its_commit_hides_nothing` | P5 | (b). The call makes no pause on its `Timing` |
| S-13 `readers_wait_for_the_publication_…`, `readers_beside_a_repair_…`, the failed-commit case: shared `Readers` helper | P5 | Same window as I-21 |
| S-14 other MCP fixtures that end input while a reply is owed: in `mcp_tests`, `denial_receipt_tests`, `case_collision_tests`, `round7_tests`, `round10_tests`, `round11_tests`, `session_transport_tests`, `mcp_bin_tests`, `hot_reload_tests`, `hf903_mcp_tests` | P4 | Same cause as I-15. A text search names up to 56 functions, helpers and local refusals among them (`logs/mcp-reply-before-eof-candidates.txt`); Schedule E decides the set. [Held client](contracts/README.md#held-client-crateshandfest-mcptestssupportheld_clientrs). Each repaired test must fail under one of a few guard removals (forwarding, `tools/list` filtering, upstream frame refusal, id spelling, cancellation id check, denial receipt), or its own |
| S-15 `subprocess_kills_blocked_upstream_without_hanging_on_client_eof_and_error` | P4 | As I-18: the 5 s limit includes process start. Time from a marker written by the running upstream; the fixture writes nothing and keeps the input open until the marker exists, since the oversized frame ends the proxy at once |
| S-16 `reader_polls_often_enough_to_meet_short_gaps_between_writers` (`read_gate_tests`): at least 10 attempts in 200 ms | P5 | (b). A controlled `Timing` for `begin_with`: each pause advances the clock by the span that the gate asked for, and the writer is released after 200 ms of that clock; still at least 10 attempts. Schedule: each attempt delayed 30 ms. Guard: `POLL_INTERVAL` raised to 100 ms |
| S-18 `handfest_mcp_emits_structured_json_for_ledger_spawn_and_runtime_errors` (`round12_tests.rs`) | P4 | The cause of I-18: a 5 s limit that starts before the process does, and covers chain verification, a file-backed ledger open and the start of a second `handfest-mcp` as upstream. The upstream becomes a shell stub that writes a marker, then one line that is not JSON, and stays until its input ends; the same 5 s start at the marker, whose own hang bound is 10 s. The `runtime_error` code and message assertions stay. `cfg(unix)`; other hosts keep the present form, unverified. Schedule: the proxy starts 6 s late. Guard: a malformed upstream line is ignored instead of refused |
| S-21 `tmux_managed_binary_reports_expiry_without_a_diagnostic` and the 2,000 ms start of `tmux_preclaim_retirement_still_acknowledges` (`tmux_managed_binary_tests.rs`) | P1 | (a), and the cause of I-01: a budget that the product judges covers the start of the program. [Split and moved](#the-managed-popups-expiry-s-21) to a frozen clock |
| S-22 Four programs that expect the start file of the upstream: the control of `v1_ledger_stops_the_proxy_before_its_upstream` (`transition_required_tests`), the control of `the_binary_never_spawns_the_upstream_on_a_chain_with_a_profiled_hop` (`domain_profile_refusal_tests`), `binary::start` (`trust_mcp_tests`) and `Session::forwarded` (`hf212_capture_tests`), all in `handfest-mcp` | P4 | (a). When the input ends, the proxy gives its upstream about 200 ms (20 polls of 10 ms) and then kills it. An upstream that starts later leaves no file. The capture fixture reads the file right after an answer that the proxy gave itself. Each fixture waits until the file exists, with a hang bound of 10 s, and only then ends the input or counts its lines. The two controls get a piped input that stays open until then; their refused runs keep an empty input, and still show no file after the exit. In the trust fixture only a run that answered waits, because a refused start has no upstream. No assertion changes and no product time changes. Schedule: the upstream script sleeps 1 s before its first command. Guards: the upstream is not started, for the two controls; a denied call is forwarded, for the other two |
| S-23 `exceeding_max_cancelled_in_flight_at_1025_fails_closed_without_leaking_tools` (`session_transport_tests`) | P4 | (c). It expects the limit error alone, which needs an upstream writer that has kept up. If the writer is behind when the last cancellation is read, that frame is queued, the reused id 1 is answered first as a duplicate, and two frames come out. The client sends the first 2,049 frames, waits with a hang bound of 5 s until the upstream has received the last of them, the request with id 1025, then sends the last cancellation and the reused id in one write, and keeps its input open until `run` has returned or a hang bound has passed. Frames reach the upstream in order, so nothing is pending then and the cancellation meets the limit at once. All assertions stay. Schedule: after 512 frames the upstream writer waits until the client reader finds no further frame, and 500 ms more. Guard: the limit on cancelled requests is removed |
| S-24 `tmux_internal_popup_binary_enforces_timeout` (`tmux_and_auto_prompt_tests`) | P1 | (a), and checks that nobody reads. The status and the diagnostic are asserted on the worker thread of `ScriptedRunner::run_bounded`, which is never joined. The caller stops waiting at the same 1 s limit, before the child ends, so a wrong status, a diagnostic or a missing child does not fail the test, and a slow scripted client list fails it. It starts the real program directly through `DirectFiles::command` with a budget of 1 s and an empty pipe whose writer stays open. The test thread waits for the exit and the reap with `wait_bounded` under `CASE_LIMIT`, and then asserts exit 143, empty stderr and no result file. That a silent 143 becomes the timeout denial stays with `tmux_outcome_uses_typed_cleanup_and_transport_evidence`; the moved assertion is recorded for review. Schedule: the scripted client list returns after 1.2 s; the new form has no such step and passes also if the program starts 1.2 s late. Guards: `dispatch` maps an expiry to status 0, which the old form passes; separately, expiry files a result |
| S-25 `tmux_command_observations_share_absolute_cutoffs` (`tmux_capture_tests`) | P1 | (b). `run` moves the clock one step for each 1.5 ms and four samples of any thread, and then allows the caller 25 steps after the deadline, so a stall of the caller of about 50 ms reports a missed deadline. Samples are counted for each thread through `Clock::watched`, and the 1.5 ms go. Its hook runs before the clock is read, so a count shows that a sample has begun, and the next one of the same thread that it was taken. The clock moves on only when the caller, and every fixture and capture thread that waits, has sampled the present step or has ended. A capture thread counts as waiting from the hand-over of the child until it has ended, because the caller learns of its result only by the send after the stamp, and the thread ends right after that send. A thread-local value that the hook sets shows the end when it is dropped. So the clock also stands still at a step at which something happens until its effect is recorded: after the launch until the caller has the child and both capture threads have taken a sample, and after the end of a stream until its result was sent. The 20 s hang bound of the fixture covers each such wait. All outcomes and the 25 steps stay. Schedules: 100 ms of sleep in the caller at its first sample at or after the deadline, where the old form fails; and in the cases that expect output, 100 ms in a capture thread before its first sample and, separately, in the hook of its stamp before and after that sample is counted, where the new form must pass. Guard: the second stream gets a fresh wait after the first, so that the (425, 950) case fails on the window of 25 steps; its outcome stays a timeout, because `OrdinaryCommand::run` admits the finished outcome only before the same deadline |
| S-26 `Timeline::observe` for a broken wait (`tmux_command_tests`) | P1 | (c). It takes 20 samples of any thread as proof that a reported wait error was stamped. The caller alone stamps it, while the launch thread goes on sampling every 5 ms, so a stall of the caller of more than about 100 ms lets the clock move on before the stamp. The fixture waits instead for the second sample that the caller begins after the error was reported, which shows that the first was taken, or for its return, under the same hang bound. The other uses of `observe` need no repair and take the same wait: the stamp of a stream precedes the closed descriptor that the fixture sees, and after a normal exit only the caller samples. Schedule: 300 ms of sleep in the caller between the reported error and its stamp. Guard: `CommandEvidence::select` counts a wait error as an unsuccessful exit, so that the diagnostic of the client replaces the fallback and the broken case with the exit last fails on its outcome. S-25 and S-26 are kept or dropped each on its own result |
| S-20 `round10_post_eof_drain_surfaces_broken_pipe_from_upstream_writer` | P4 | (a). Its own 80 ms drain limit must outlast the test thread's release of the writer, and Schedule E does not reach it. It moves to `session_tests.rs`, where [the held order is controlled](#the-drain-test-s-20). Schedule: 200 ms sleep before the release. Guard: the writer-failure event ends the session with `Ok` |
| S-17 `auto_prompt_spends_detection_time_from_its_own_deadline`: a real 500 ms budget with a 60 ms detection, and `< slow + 200 ms` | P1 | (a), (b). `run_on` a stepping controlled clock; the detector advances it 60 ms. Late case (40 ms): timed out and nothing launched. In time (500 ms): discovery receives exactly 440 ms. The elapsed limit becomes: the clock reads start + 60 ms at return, so nothing waited. Desktop case unchanged. Schedule: 450 ms sleep after detection. Guard: the limit is taken after detection |
| S-27 `tmux_recovery_settles_an_activation_that_its_deadline_overtakes` (`tmux_recovery.rs`), found by the series | P1 | (c). The test moves the clock to the deadline and then waits for one more sample, which may have been the last. The next sample itself brings the deadline, through `Clock::watched`. Schedule: 20 ms before the look at the number of samples. Guard: the look at a received submission |
| S-28 Limits of 1 s above the 5 s wait in `read_gate_tests` and `read_gate_v2_tests`, found by the series in `blocking_writer_with_a_journal_is_busy_without_a_lock_table` | P5 | (b). They were kept because they had 1 s to spare. A stepped clock, which only the pauses of the call move, now shows a wait of exactly 5 s. The lock wait of writable handles (`wait_for_lock`) takes the same clock in unit tests and is otherwise unchanged. `read_beside_writer_tests` measures the public calls and has no such clock, so its limit now tells one wait from two. Schedule: 1,200 ms before a refusal returns. Guards: each bound one poll late, a lock wait of 7 s, no lock wait, and a new bound for a second wait |
| S-29 `tmux_approval_needs_time_behind_its_disposal` (`tmux_outcome_tests`), found by the eighth review | P1 | (c). Its last case gave the owner 100 samples of the caller, about 25 ms, for its reply. The deadline now stays away until the result is there. Schedule: 60 ms before each reply of an owner |
| S-30 `tmux_expiry_preserves_timeout_through_failed_cli_completion` (`tmux_command_tests`), found by the eighth review | P2 | (c), the cause of S-10. The clock moved to the deadline once the client was gone, although the caller might not have taken it over yet. The fixture now waits until the caller has asked for its status. Schedule: 300 ms before the caller takes the client |
| S-31 Every test of `tmux_command_tests` that ends a popup through `finish_job`, found by the stalls that followed the eighth review | P1 | (c). The fixture ended the client when the admission stood in the record, but the caller learns of it later. A client that ends in between is refused, as `tmux_success_needs_its_program_status_and_time` requires. The fixture now waits until the caller has seen the admission. Schedule: random stalls of 60 ms at clock samples and around the work of each owner thread |

| Failed once, cause to establish | Owner | What decides |
| --- | --- | --- |
| S-19 `concurrent_multi_thread_open_on_fresh_database_initializes_schema_cleanly` (`hardening_and_denial_tests.rs`) | P5 | `p256-conformance.md` records it failing on disk and, in 1 of 6 runs, with syncs delayed by 300 ms beside its whole program; both before HF-910. Of its eight openers the first writes and syncs, the others wait for the lock. The same program runs under the same delay and load on the base and on `89f3662`, the last revision before HF-910. **Already repaired** if the old one fails and the base passes there and in the repetitions; the test is not changed. A lock wait on the base goes through the evidence gate of the [ledger fixtures](#ledger-fixtures) and returns to this plan, since a change would touch its subject. If neither fails, the cause is not established and the item is reported open |

**Outcome of S-19, and one change to the ledger fixtures.** With 300 ms added to each sync, `89f3662` and the base both pass, so HF-910 did not repair it. The unchanged test failed in the series on the base's code, in a stall in which one sync took 4,394 ms, and I-22 failed in its new form in the same stall. Both are lock waits beyond the slow-disk limit, so the evidence gate finds no product defect. No meeting point can bound a stall of the disk. The cases of I-22, I-23, I-24, I-25, I-26, S-02 and S-19 therefore make their ledger with `off_the_disk` in shared memory where the system has it, as the later tests of HF-204, HF-206 and HF-207 do. S-19 keeps its eight openers. Schedule: 1,200 ms added to each sync of a disk. Guard of S-19: the layout is made in a deferred transaction.

### The drain test (S-20)

Through the public `run`, nothing lets a fixture see that the writer's failure was published before the product's drain limit passed. The moved case, with its name, keeps the premise and drives the same steps as `post_eof_armed_deadline_timeout_surfaces_broken_pipe` beside it: `on_client_read` with a `ping`, then with end of input; `check_client_eof` arms the deadline, which is asserted; the writer fails with `BrokenPipe` and the fixture waits until its drop shows that the failure was published; `recv_event(None)` returns `UpstreamWriteFailed`, and `handle_recv_outcome` must give `Finish(Err(Io(BrokenPipe)))`. No limit can expire. The existing case covers the other branch, the expired deadline. **For review (FR-016):** the assertion moves from a `run` call to the session's own steps, with the same error variant and kind.

| Kept, with reason | Owner |
| --- | --- |
| Polls of observed state with short steps under `PATIENCE`/`LIMIT`/`CASE_LIMIT` hang bounds | P1 |
| Real expiry that any load satisfies: daemon 20 ms under an 80 ms prompt; 50 ms silent client; the 2 s of `live_lock` and `live_process` (`tmux_outcome_tests`), which must pass because the release is missing: before the popup step they cover only the preparation of a private directory in the same process, without a disk sync, and, unlike the 2,000 ms of S-21, no start of a program; anchors stall trial; ledger busy cases and the gate's busy commit (the 5 s wait itself) | P2 |
| Three approver requests with 1 s (`socket_and_client_tests`: the invalid draft and the two missing sockets): the draft is refused before any connect, and the other two budgets cover only the client's own connect worker, none of what rule (a) names. A 1 s wait there for a peer thread to accept a connected stream is a hang bound over one thread wake-up | P2 |
| Real-deadline tests with at least 1 s to spare: `tmux_ownership` `< LIMIT/2`; managed binary `< AMPLE_MS/3`; ledger `< 10 s`; MCP session `< 2 s` and `< 5 s`; approver requests of 2 to 5 s; MCP trust and window fixtures with their own 60 s bound for an answer (the start file of the trust fixture is S-22) | P2 |
| Real budgets of 10 s and more in the approver's unit tests (`AMPLE`, `LIMIT`, `PATIENCE`): they only end a case that hangs, over work inside one process or on one private terminal. An attempt that a test drives itself has a clock that stands still (`Paced::standing`), unless the case waits for an interval of the product. The cases that go through the public prompts keep their real 10 s, because those take no clock | P1 |
| `tmux_native_tests` `budget + 400 ms`: the only deadline check against a real popup. The built program reads its own clock, so no fixture can control it without changing the program | P2 |
| The cutoff of 250 ms in `tmux_first_revocation_reaches_managed_cleanup` (`tmux_managed_binary_tests`): that the real worker ends in time is its subject. The kernel notes when the cleanup was recorded, so the test thread does not count, and one of up to ten jobs has to be in time | P1 |
| Real time of one product call, the shortest of up to 20, so that a pause which no controlled clock sees is found: `a_blocked_connect_is_left_at_the_deadline_in_real_time` (`client_tests`, `< 250 ms` for 50); the silent and the dripping peer (`< 200 ms` for 80), the refused timeout (`< 200 ms`) and the full backlog (`< 250 ms` for 60) in `socket_and_client`; the stalled read and write (`socket_tests`, `< 160` and `< 200 ms`); a command and a held pipe (`tmux_tests`, `< 1,000` and `< 500 ms`); a hung listing and popup (`tmux_and_auto_prompt`, `< 800 ms` for 120) | P2 |
| The time that a public prompt forwards, the most of 20 calls with one hour each: `public_prompts_give_no_command_more_time_than_the_request` (`tmux_and_auto_prompt`), added after the ninth review. The tests that moved to the inner caller no longer held it. Nothing in it can expire, and load only lowers the value | P1 |
| The time until a caller learns of its admission, the shortest of up to 20 on each route: `tmux_caller_learns_of_its_admission_without_a_pause` (`tmux_admission_tests`, `< 20 ms`), added after the ninth review because the fixture of S-31 waits for the caller | P1 |
| The same on a controlled clock, which itself takes hardly any real time: held owners and held streams (`< 100 ms`), and the detection of a display (`< 200 ms`); the waits of the read gate and the lock (`< 1 s`) | P1, P5 |
| The same without a wait: a frame beside a full queue (`< 250 ms`), a pipe that is refused (`< 500 ms`), a chatty upstream (`< 1 s` for 80 ms), a missing descriptor and an audit that must not wait (`< 500 ms`) | P4, P5 |
| `blocked_handles_take_the_lock_soon_after_it_is_free` (`read_beside_writer_tests`, `< 40 ms`): the real delay of the two product waits is its subject, and controlling their sleeps would stop measuring it. It takes the fastest of up to 20 rounds, so it fails only if all are late. The read gate's interval is also checked without real time (S-16). It runs in the I-25 program: its result is recorded under its own name and never counts for or against I-25, and a failure under a declared load makes it a repair that returns to this plan. It failed twice when ten ledger programs ran at once, which held up every file lock of the host; the delay that it measures was real, so it stays ([record](../../docs/reference/test-determinism-delivery.md#many-ledger-programs-at-once)) | P5 |
| `tmux_managed_binary_tests` start in state `W` with 400 ms: the deadline has to pass, and every step at which it can pass gives the same status, state and records | P1 |
| Negative observations that lateness cannot turn red: `daemon_tests`, `case_collision`, `witness_rollback` 80 ms; `daemon.rs` 60 ms; `sqlite_tests` 50 ms; `tmux_command_tests` 5 ms; handle registry 500 ms; `read_gate_v2_tests` until the second pause of each reader (S-13) | P2, P1, P5 |
| Delays that only decide how much is exercised, or that precede a release which a lower bound follows: attempt 600 ms; exec 20 to 300 ms; managed binary 300 ms; daemon prompt 40 ms; `write_tests` 200 ms; `read_beside_writer_tests` 300, 600 and 700 ms, and its 50 ms before it checks that a commit still waits, which lateness cannot turn red; `read_gate_tests` sleeps of the recovery grace between lookups; `tmux_capture_tests` 20 ms before a trial that is repeated if its reply was late; `tmux_recovery.rs` ten poll intervals before the streams open; `tmux_foreground.rs` steps of 1 ms, for 10 s at most, that hold the regular probe; the 400 ms hold of `read_gate_v2_tests` under the 5 s wait of the product | P1, P5 |
| Hang bounds of 2 s or more over memory, thread and pipe work (MCP barriers and `recv_timeout`, the in-process approver peers, the `cli_tests` wait for a FIFO writer after the program has ended, the ledger preflight FIFO probes, `handfest-pep` secret and trust readers, anchors rendezvous of 3 and 5 s): no product budget, and no process start or disk sync inside | P4 |
| MCP fixtures that set a drain limit and expect it to pass (80 and 120 ms in `session_transport_tests`), and the `session_tests` limits of 20 and 50 ms, which only a deadline that the test observed or waited out can reach: lateness cannot turn them red. Their upper elapsed limits are S-11 | P4 |
| `round12_tests` compares two measurements, minimum of three: a ratio | P4 |
| Measured or short, and judged by nothing real: `window_cost_tests` prints its times; `tty_exchange_tests` and the monotonic steps of `wait_gate_revocation_tests` run on controlled clocks; the 250 ms of `prompt_and_signer_tests` only become a command argument; the 150 ms stall in the anchors `shared_fixtures` starts once the child was seen and is meant to pass | P2 |
| Races of two to four single ledger calls (`four_writer_races`, `hf205`, `hf206`, transition, repair, run-broker claims): each waits behind at most three | P5 |
| Injected clocks, no real wait: `handfest-pep` wait-gate tests | P6 |

## House rules

- `cargo fmt --all -- --check`, Clippy with all targets and `-D warnings`, `cargo test --locked`, default and all features.
- No `unsafe`, no new dependency, functions of at most 100 lines, exact error variants asserted. `tmux.rs` (720 lines) and `main.rs` (745) stay below 800.
- Test files stay below 2,000 lines, production files below 800. Close: `tmux_exec_tests.rs` (1998, only shrinks), `round11_tests.rs` (1931, only call changes), `witness_tests.rs` (1907), `session_transport_tests.rs` (1874), `proxy_e2e_tests.rs` (1789), `socket_and_client_tests.rs` (1708), `hardening_and_denial_tests.rs` (1691). The HTTP and MCP helpers are new files for that reason.
- Every child, thread, watchdog, socket and temporary file in a fixture that this change adds or edits is bounded and joined or reaped on every path, assertion failure included. No FIFO writer is added. In HTTP tests every accept, in edited and unedited files listed in `repos.yaml`, is bounded.
- Synthetic data and disposable keys only. No network service, signing or publication.
- Coverage: no production statement or branch is added outside `cfg(test)`; `run_on` and `keeps_waiting` hold the moved statements and are run by the existing and repaired cases.

**Exceptions requested:** the `cfg(test)` override in `read_gate.rs` (a fixture cannot otherwise observe or hold a waiting reader); the private `keeps_waiting` in `sqlite.rs` (a fixture cannot otherwise control the clock of the lock wait); the private `run_on` in `tmux.rs` (a fixture cannot otherwise control the clock that `AutoPrompt` judges by); the private `single_command_clock` in `tmux_command.rs` and `await_worker` in `client.rs` (a fixture cannot otherwise control the clock of a single command or see the span of the connect wait); the `cfg(test)` note in `tmux_submission.rs` (a fixture cannot otherwise see when the caller knows its admission); one real wait in each test listed as kept.

## Verification

### Declared load and repetitions

Declared before measuring. Load and tests are confined with `taskset` to the CPUs of the run (eight here).

- **L1:** eight busy shell loops and one loop that writes and syncs 32 MiB on the disk under test.
- **L2 (HTTP):** 32 busy shell loops.
- Each series starts its own load, sized to outlast it. The load is checked before and after every run. A run without its load is void: the whole series is measured again and both series are recorded, failures included.
- Every log is kept, passing ones too, compressed.
- Each repaired or moved test: 50 passes under L1 (HTTP: L2). A repetition runs the **whole test program**, so one series serves every item in it. Ledger programs: 50 with `TMPDIR` on disk and 50 in memory.
- Port-using programs: eight copies started together, 20 rounds.
- I-27: each target and the ledger library, 50 passes under L1.
- Rechecks that other stories ask of this one ([Parallel work](#parallel-work)): 50 passes of each named target under L1.
- Workspace: three times with default features and three times with all features, beside L1.

### Four proofs per repaired item

(1) the old fixture fails under the schedule, (2) the new one passes under it, (3) the repetitions pass, (4) the new one fails with the guard removed and passes with it restored. Copies have their own `CARGO_TARGET_DIR` outside the checkout's target and are deleted. Already repaired items (I-08, I-14, I-19) take (1) on the parent of the repairing commit, (2) and (3) on the delivered tree, and (4). For I-01 both tests pass under the schedule and each removal is shown on its owning test.

### Record

P6 writes `docs/reference/test-determinism-delivery.md`: per item the cause as reproduced, schedule, totals, every failure, assertion text of each guard removal and its restored pass, host and platform limits, unverified checks, HF-907's focused results, the I-27 totals and the recheck list. Full logs stay in `.brokkr/state/hf103/logs`.

### Requirements

| ID | Where it is met | Measurable check |
| --- | --- | --- |
| FR-001 | I-01 to I-10, S-21, S-24 to S-26: controlled clock or observed peer; reader events told apart from bytes written | Proofs 1 and 2 |
| FR-002 | [The popup split](#the-popup-split-i-01), S-24 | Exact status and bytes or absence in all repetitions; HF-907 focused tests |
| FR-003 | I-04 to I-07; both `DeadlineStreamReader` callers checked | Schedules of I-04 and I-07 |
| FR-004 | Address read from the child's own socket | Eight-copy rounds |
| FR-005 | One readiness decision, `Listening`, `Exited` or `Expired`; the payment closure runs only on `Listening` and is counted; upstream hit once; `cli_args` kept | [Controls](contracts/README.md#child-server-helper-crateshandfest-httptestssupportserverrs) |
| FR-006 | Bounded upstream: stop flag, fresh nonblocking accept after stop, worker result on success and unwind | Controls: no connection, queued connection, panicking worker |
| FR-007 | [MCP cause](#cause-of-the-missing-mcp-replies): each way for a reply to go missing, classed as lost or uncertain; stop rule and event trace | Trace and classed list in the record |
| FR-008 | I-15 to I-17, S-14: held input; ids, order, counts, bytes, reasons, hashes, quota, diagnostics kept; output read to end | Schedule E; an injected extra frame fails |
| FR-009 | I-14, I-19 already repaired; S-01 and S-20 act on observed states; 64-frame backlog, FIFO order, terminal error, zero receipts untouched | Proofs on the two commits |
| FR-010 | I-18, I-20, S-15, S-18 time one step; S-22 and S-23 wait for the state that they assert; the 500 ms limit is unchanged and [has an owner](#the-default-drain-limit); dedicated EOF tests untouched | Delayed-start and sync-delay schedules; zeroed default |
| FR-011 | I-21 to I-26, S-02, S-19: evidence gate; no busy accepted; 5 s unchanged; HF-910 FR-012 assertions kept (journal check moved) | Reproductions with sync times |
| FR-012 | One owner per child and thread; first cleanup result checked, the owner keeps the child and recovers, real wait status recorded | Forced first-cleanup failure control |
| FR-013 | Helper timestamps each completed status check; a failed check is an error; a stale sample leads to a second scan within the same budget | Three controls in [contracts](contracts/README.md#child-server-helper-crateshandfest-httptestssupportserverrs) |
| FR-014 | [Search findings](#search-findings-fr-014) | Search and Schedule E repeated on the delivered tree |
| FR-015 | One owner and disposition per row | Record table |
| FR-016 | No retry, ignore, serialization or longer product budget; moved tests leave the old place; moved and replaced assertions listed | Diff review; test and ignored counts compared |
| FR-017 | [Load and repetitions](#declared-load-and-repetitions) | Record complete |
| FR-018 | [Earlier review record](#earlier-review-record) | Every entry answered |
| FR-019 | [Stale sentences](#stale-sentences-and-what-hf-111-must-refresh) | Search repeated on the final diff |
| FR-020 | [Parallel work](#parallel-work) and I-27 | Lists regenerated from the final diff; HF-203 totals |
| FR-021 | In the last section of `docs/security-model.md`: a single ledger call reads its clock before it waits for the writer lock, so a grant whose validity ends during that wait can still be permitted, for at most the length of the wait, 5 s; the resource gate reads its clock under the lock | Text search; document checks |
| FR-022 | [Ledger fixtures](#ledger-fixtures), [I-25](#i-25) | Evidence, overlap and losses in the record |

| ID | Evidence |
| --- | --- |
| SC-001 | Four proofs for I-01 to I-07, I-09, I-10 and the approver findings; I-08 already repaired; I-01 per owning test |
| SC-002 | The six popup outcomes exact in every repetition; HF-907 focused tests pass |
| SC-003 | Four proofs for I-11 to I-13; eight-copy rounds |
| SC-004 | HTTP 200 `{"relayed":true}`, one hit; early-exit, expiry, payment-count and zero-unreaped controls |
| SC-005 | A final reply delayed past 500 ms is missed by each old fixture and received by each new one; causes and the classed list recorded |
| SC-006 | Four proofs for I-15 to I-18, I-20, S-01, S-14, S-15, S-18, S-20, S-22, S-23; dedicated EOF tests unchanged; the default limit has its own case |
| SC-007 | Cause and disposition for I-21 to I-26 on disk and memory; busy past 5 s still reported. I-25 may be reported not met. S-02, S-12, S-13 and S-16 take the same proofs; S-19 takes its row's disposition and may be reported open |
| SC-008 | One owner per row; ignored and serialized counts not higher |
| SC-009 | fmt, Clippy, three plus three workspace runs, line counts |
| SC-010 | Failure record, stale table, recheck list; no tracked text on how a corrected prompt defect could be used |
| SC-011 | `grep -n "writer lock" docs/security-model.md` |
| SC-012 | Record entry per changed contention fixture |

### Earlier review record

| Entry | Severity | Answer |
| --- | --- | --- |
| `popup-ambiguous-input-approval` | High | Corrected by HF-907. Its tests stay and run on the delivered revision |
| `popup-split-input-proof` | Medium | The two-write real-child case stays; event order is owned by `tmux_input_tests` scripts on a controlled clock; consumption is observed (I-01) |
| `upstream-shutdown-drain` | Medium | Fresh nonblocking accept after shutdown before counting |
| `probe-peer-unbounded-accept` | Medium | Every accept is nonblocking with a stop flag and hang bound |
| `readiness-payment-observation` | Medium | Payment counted in the branch the real fixture dispatches from, and at the upstream |
| `child-cleanup-recovery` | Medium | The owner keeps the child until a wait status is recorded |
| `stale-fd-exit-proof` | Medium | Exit during a stale sample, then a second scan; persistent stale samples to the budget |
| `observer-fifo-writer-lifetime` | Medium | No FIFO writer is added; watchdogs and helper threads are bounded and joined |
| `observer-exit-evidence` | Medium | Timestamp on completion; a failed check never counts as pending |
| `upstream-unwind-worker-result` | Medium | Worker panic reported during unwinding, re-raised otherwise |
| `http-startup-test-file-size` | Low | Helper in its own file; line counts checked |
| `delivery-proof-record` | Low | Delivery record and full logs |

### Stale sentences and what HF-111 must refresh

Searched `docs`, `specs`, `scripts` and source comments for `HF-103`, the inventory names and "load".

| Place | Sentence | What happens |
| --- | --- | --- |
| Popup test comment and name; `socket_tests` "after writing and sleeping 60ms"; drip comment "spaced 25ms apart … < 200ms"; `read_beside_writer_tests` "fixed number of transactions without a pause" and "Only the public API is used" (only if I-25 changes and moves); `AutoPrompt` test comments; hardening "retry loop actually observes" comment; `free_address` doc comment; hot-reload watchdog comments | Source comments of edited tests | Rewritten or removed with the test |
| `docs/reference/wait-gate-delivery.md:94`, `revocation-field-encoding.md:189`, `specs/130-hf-907` quickstart and tasks (C12) | Name the popup test by its old name | Dated records, not edited; the new record maps old to new name |
| `docs/reference/revocation-field-encoding.md:197`; `terminal-prompt-`, `run-broker-`, `resource-gate-`, `wait-gate-`, `grant-selection-`, `windowed-limits-`, `decision-replay-delivery.md`; `docs/research/hf-110-evidence.md` | HF-103 is queued; these tests are load-sensitive or for HF-103 to judge | True when written; some are pinned by document checks; the new record answers them |
| `docs/reference/windowed-limits-`, `run-broker-`, `decision-replay-delivery.md`, `revocation-authentication.md`, `p256-conformance.md`, `p256-dependency-decision.md`, `docs/research/hf-110-evidence.md` | Name moved ledger tests under their old files | Dated records, one pinned by `check-hf211-documents.py`; not edited. The new record maps old to new place |
| `docs/research/hf-110-evidence.md`, the list of base test names | Names the drain test (S-20) under `round10_tests`, and the moved ledger tests under their old targets | A dated record of its base; not edited. The new record maps old to new place |
| `docs/product-brief.md` lines 19, 20, 324, 325, 333 | Line links into `daemon_tests.rs`, `session_transport_tests.rs` and `witness_tests.rs` | Lines can move with the edits. HF-111 refreshes |
| `specs/133-hf-910` | The back-to-back test stays unchanged | Superseded only if I-25 changes; recorded |
| `docs/product-brief.md` lines on HF-103, HF-907, HF-911 | HF-103 proposed or waiting | HF-111 refreshes |

Also stale for HF-111, and left alone here: test names that move or change, the workspace test count, any list of load-sensitive tests, and whatever in the CI checks, packaging script and P-256 review packet relies on them.

### Parallel work

At `refs/operator/hf-207` (`2705785`) HF-207 changes one test file of this story: **`crates/handfest-ledger/tests/resource_ledger_tests.rs`** (I-27, not edited here). It also changes `docs/security-model.md` (merge the FR-021 sentence by hand) and ledger production files, including `write.rs`, `sqlite.rs`, `schema.rs` and `upgrade.rs`, but not `read_gate.rs`.

A recheck "here" runs on this story's delivered revision. The others are for whoever merges second.

| Story | Recheck | Run here |
| --- | --- | --- |
| HF-204 (being built) | New HTTP tests use the helper; no `free_address` returns; new MCP tests hold their input | No: no ref |
| HF-206 (on the base) | Ledger rounds against its transaction code; `hf206_concurrent_last_slot` | Yes, within the ledger program repetitions |
| HF-207 (in review) | `resource_ledger_tests`, `security-model.md`; `audit.rs`, `sqlite_read.rs`, `write.rs`: a snapshot still enters the gate once and a write still starts `BEGIN EXCLUSIVE`; repeat I-21 to I-26, S-02, S-12, S-13, S-16 | No: not merged |
| HF-208 (on the base) | Its [record](../../docs/reference/wait-gate-delivery.md) asks for the barrier tests: the six `wait_gate_*_tests` targets of `handfest-pep`, `revocation_read_tests` of `handfest-ledger` and `wait_gate_ledger_tests` of `handfest-cli` | Yes, 50 passes each under L1 |
| HF-210 (being built) | MCP fixtures that end input early; moved approver test names | No: no ref |
| HF-211 (on the base) | Its [record](../../docs/reference/run-broker-delivery.md) asks to repeat the two tests of concurrent calls, `two_claims_at_once_take_the_one_entry_once` and `a_run_is_held_from_before_its_observation_until_after_its_change` in `run_broker_tests`; it also names I-10 and I-23 | Yes: 50 passes of `run_broker_tests` under L1; I-10 and I-23 in their own series |
| HF-212 (on the base) | `hf212_capture_tests` in HTTP and MCP | Yes, within their program repetitions |

A failure in one of these unedited targets is recorded; if it has a cause of the search rule, it returns to this plan.

## Open items

No requirement defect is open, and no choice waits for the operator. Three results could end open by rule: I-25, S-19 and the source of the interrupted read. The series settled the first two. The class of each error end in the [MCP table](#cause-of-the-missing-mcp-replies) follows the specification, which says that no operator has ruled on that reading; an operator who counts one of them as a lost reply places a hold on behavior of `main` that this change does not touch.
