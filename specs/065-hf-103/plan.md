# Plan: HF-103, deterministic timing-sensitive tests

Base `53731fd`. Companion files: [research](research.md), [states](data-model.md), [interfaces](contracts/README.md), [quickstart](quickstart.md), [paths](repos.yaml).

**Nothing here was built or run as a Rust test.** The design sandbox has no `cargo`. Causes below come from reading the source, `git log`, the delivery records and three small kernel probes (`.brokkr/state/hf103/logs/probe-*.txt`). Each cause is a hypothesis until its controlled schedule reproduces it; that is the first task of every item. If a schedule does not reproduce it, stop that item and report back.

**One requirement conflict and one superseded decision are open** (see [Open requirement questions](#open-requirement-questions)). The design follows the recommended answer to both.

## Approach

One rule for every item: the fixture states its premise as something it observes or controls, never as something the host is fast enough to do.

| Technique | Used for | Why it is not a longer timeout |
| --- | --- | --- |
| Test-controlled `Clock` (exists: `Clock::controlled`, `watched`) | approver deadlines | No product value changes. The bound is asserted exactly on the clock the product reads |
| Observed peer, process or channel state | sockets, HTTP, MCP | The fixture acts after the event, not after a delay |
| Reader clock held while the fixture holds the writer (new `cfg(test)` override) | in-crate ledger readers | The 5 s budget is unchanged and runs from the moment the writer is gone |
| Bounded writer rounds | ledger tests through the public API | One call waits behind at most three other transactions |

No production behavior, deadline, message, order or public interface changes. The only production-file edits outside test modules are one `cfg(test)` override in `handfest-ledger/src/read_gate.rs` and the `FR-021` sentence in `docs/security-model.md`.

A bound that only stops a hung test is called a **hang bound** below. The product does not judge it, and it is at least 10 s wherever it covers a process or a disk.

### Work packages

Each item and finding has exactly one owner: P1 approver on a controlled clock, P2 approver sockets and peers, P3 HTTP, P4 MCP, P5 ledger, P6 record and documents.

### Inventory

"Schedule" is the disturbance, made only in a disposable copy, under which the old fixture must fail and the new one pass. "Guard" is what is removed there so that the new fixture must fail.

| Item, owner, disposition | Cause and evidence | Observed state that replaces the wait | Schedule | Guard removed |
| --- | --- | --- | --- | --- |
| I-01 `…yes_arrives_with_less_than_25ms_remaining`, P1, split | `DirectRun::begin` fixes the deadline before the child reads its display file, and each setup step refuses once it has passed (`tmux_stream_owner.rs`). A slow child expires before its first read: `Ok(4)` for `Ok(0)` (`wait-gate-delivery.md`) | Real-program test keeps exit 143, empty stderr, no result file. New test in `tmux_ownership_tests.rs` runs `DirectRun::decide` on a pipe holding `yes\n`, on a watched clock that moves to 24 ms before the limit once the retained descriptor shows the pipe empty. It asserts `TimedOut`, `FIONREAD == 0`, no result file. A second, late case moves the clock to the limit before the reply is read and asserts the same outcome with no result file | 100 ms sleep before the popup's display read | Quiet-window requirement (an affirmative line approves at once) |
| I-02 `tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent`, P1, move | A 250 ms budget that the product judges covers preparation and a runner thread | Same name in `tmux_outcome_tests.rs`: `CallerFlow` on a frozen clock, budget 250 ms, client list unchanged. Asserts `/dev/pts/4`, forwarded `--timeout-ms` exactly `250`, approval, disposal before return | 400 ms sleep in the discovery step | Control-mode and read-only filter |
| I-03 `tmux_handed_off_attempt_stays_charged`, P1, repair | `conclude()` requests disposal only while the clock is before C. A stall leaves the pass unfinished or never asked, and the test reads the directory at once (`.ownership` with `.retired` seen) | Frozen clock on `trial_on`; a watched hook moves it to C once the publication tree is gone, or after a hang bound, so the assertion then fails. Charge and pending client assertions unchanged | 400 ms sleep in the file owner before its disposal pass | Disposal while the client is unreaped |
| I-04 `bound_socket_enforces_permissions_symlink_safety_and_stale_cleanup`, P2, repair | A neighbouring test forks while the listener is open; the child holds it until `exec` (strace record in the brief). The product refuses correctly | The stale file is made with `socket` and `bind` and no `listen`. Probe: connect is refused although the descriptor is open | A forked child that keeps every descriptor open across the check | Stale-socket removal |
| I-05 `client_enforces_overall_request_deadline_against_slow_drip_peer`, P2, repair | Upper limit 200 ms on an 80 ms deadline; a finite drip races the deadline | The peer drips without end until the client hangs up (hang bound); the test asserts the timeout error and that the peer was still sending when the client returned. New virtual-clock drip case in `socket_tests.rs` asserts each remaining timeout exactly | 300 ms sleep in the client before its first read | Overall deadline (fresh timeout per read) |
| I-06 `client_shared_deadline_bounds_silent_peer_write_plus_read`, P2, repair | Upper limit 200 ms; the peer's 250 ms sleep races the client | The peer holds the connection until the client has returned; asserts error and "still held" | 300 ms sleep in the client before its read | Deadline on the read |
| I-07 `deadline_stream_writer_and_reader_share_single_overall_budget`, P2, repair | Raw `read` returned `Interrupted`, upper limits 160 and 200 ms. Both product callers, `client.rs` and `daemon.rs`, read through `FrameReader`, which retries `Interrupted` in both of its loops. See [the source](#source-of-the-interrupted-read) | Read through `FrameReader` over `DeadlineStreamReader` with a controlled `DeadlineClock` and a recording stream: remaining read timeout exactly 40 ms after 60 ms of 100; write timeout exactly 60 ms | A stream wrapper that returns one `Interrupted` first; `SIGSTOP`/`SIGCONT` for the old form | Shared deadline (read gets the full budget) |
| I-08 `…rejects_nul_and_missing_display`, P2, closed | Write to a child that had ended. Commit `0451828` fills the pipe before the child exists | Already observed: `preloaded()`. No change | Child ends before the write, on the parent of `0451828` | The missing-display refusal |
| I-09 `tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup`, P1, move | Upper limit 800 ms; 1.84 s recorded. A 120 ms budget must also survive until the popup call | Same name in `tmux_outcome_tests.rs`: the runner records the timeout it gets (exactly 120 ms on a frozen clock), moves the clock past the limit and reports `TimedOut`; exact errors and call counts for both hung steps. In the integration file one new case, `prompt_with_timeout(0)`: the runner receives exactly zero, so the call's budget replaces the default | 1 s sleep in the hung step | The caller's budget is replaced by the default |
| I-10 `tmux_caller_returns_by_cutoff_with_held_owner`, P1, repair | Shared setup unwraps `prepare` under a real 120 ms budget (`Option::unwrap()` on `None`); 100 ms allowance on the bound | Clock frozen during setup and armed after `hold_owner`: each sample by the caller then advances 5 ms. Asserts the controlled clock at return is at most limit + `CLEANUP_GRACE` + one step, while the owner is still held; a hang bound releases it | 200 ms sleep in `prepare` | Cutoff on the wait (wait for the owner) |
| I-11 `cli_binary_rejects_non_loopback_and_serves_loopback_requests`, P3, repair | Probe port dropped before the child binds; 50 polls of 20 ms; child killed only on success | Shared child helper: `--bind=127.0.0.1:0`, address read from the child's own listening socket; early exit, expiry and listening are distinct; kill and reap on every path. `cli_args` refusal kept | Child start delayed 2 s | Loopback listen (child refuses the bind) |
| I-12 `hf903_http_tests`, P3, repair | Probe-bind-drop port: another program can take it, so the client meets that program (reset, empty answer, other status) | Same helper; bounded upstream with a final nonblocking accept after shutdown | Another listener takes the probed port before the child binds | The refusal or charge that each case asserts, one at a time |
| I-13 `free_address` in `hf212_capture_tests`, `trust_http_tests`, P3, repair | Port derived from the process ID; two copies choose one port (refused at `hf212_capture_tests.rs:180` with eight copies) | Same helper; `free_address` removed. `domain_profile_refusal_tests` has the same probe and changes too | Two copies with equal port bases | Each file's refusal guard |
| I-14 `poll_upstream_eof_detects_write_failure…`, P4, closed | Signal before the queueing. `bf5bb3f` waits for `buffered_events` | Already observed. No change | Sleep before the queueing on the parent of `bf5bb3f` | Error on a failed write behind a notification |
| I-15 `mapping_denials_chain…`, P4, repair | See [MCP cause](#cause-of-the-missing-mcp-replies) | Client input stays open until the five expected frames have arrived, then closes; output is read to its end | Last upstream reply delayed 700 ms | Denial receipt of one mapping refusal |
| I-16 `subprocess_binary_smoke_test`, P4, repair | Same. The writer drops stdin at once | Keep stdin; read the four lines; drop; read to end; bounded wait and kill | Upstream reply delayed 700 ms | Forwarding of the permitted call |
| I-17 `tools_call_permit_forwards_verbatim…`, P4, repair | Same, in `run_proxy_session` | Held input as in I-15; upstream call count and verbatim bytes kept | Upstream reply delayed 700 ms | Verbatim forwarding |
| I-18 `pending_request_observes_cancellation_and_client_eof_on_silent_upstream`, P4, repair | The 5 s limit starts before the process does (6.9 s recorded) | The upstream stub writes a marker after it has read the ping; stdin is then closed and only shutdown is timed (same 5 s), with a bounded wait and kill | 6 s delay before the proxy starts | The shutdown deadline after client EOF |
| I-19 `round8_eof_behind_64_notifications…`, P4, closed | `6aa4083` publishes upstream end of input before the reader is released | Already observed (`drop(upstream_out)` before the send; drop signal in the fixture) | Sleep between signal and publication on the parent of `6aa4083` | Abort of the queued `tools/call` |
| I-20 `hot_reload_fifo_at_startup_and_live_replacement…`, P4, repair | The 2 s startup watchdog also covers `SqliteLedger::open`; the live watchdog covers two receipt syncs | Open the ledger before the startup watchdog; this test's live harness uses an in-memory ledger. Both bounds keep 2 s and cover only the FIFO step | Each `fdatasync` delayed (`strace -e inject`) until the old form fails | Regular-file check on the chain file |
| I-21 `readers_beside_an_upgrade_wait_and_see_one_whole_format`, P5, repair | Readers' real 5 s covers a 400 ms sleep, the upgrade's reconcile, retained copies and commit syncs | Reader clock held until the upgrade has returned; each reader reports its first pause; none may have finished when the upgrade goes on; each finishes less than 5 s after it returned | `fdatasync` delayed until the old form is busy | The read gate (reader does not wait) |
| I-22 `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals…`, P5, repair | Two causes. Readers must win a gap in 40 unbroken transactions; and the journal helper clears after a 30 ms sleep against a 500 ms grace | Bounded rounds, k = 2. The helper moves to `read_gate_v2_tests.rs`: clock held, journal removed after the reader's first pause | `fdatasync` delayed 200 ms (10 of 10 failed, `p256-conformance.md`); 600 ms delay before the journal removal | Receipt count and checkpoint check in the snapshot; the grace (refuse at once) |
| I-23 `audit_snapshot_stays_consistent_under_concurrent_writes`, P5, repair | Same writer burst, 30 transactions, with a 10 s limit on the whole loop | Rounds, k = 2; hang bound per round | 200 ms sync delay | Single-transaction snapshot read |
| I-24 `concurrent_connections_enforce_delete_journal_and_atomic_quota…`, P5, repair | A thread waits behind the other's open and both transactions | Both handles open concurrently; a barrier before each evaluation, so a call waits behind one transaction | Sync delay until the old form is busy | Exclusive transaction around the quota check |
| I-25 `opens_and_audits_during_back_to_back_transactions_stay_consistent`, P5, repair (question 2) | 40 unbroken transactions and no reader queue; error text of the failure not kept, so the cause is to be reproduced | Rounds, k = 2; every open and audit assertion kept | 200 ms sync delay | Same as I-23 |
| I-26 `hf108_concurrent_mixed_chains_charge_one_permit`, P5, repair | Eight writers queue behind each other's syncs (six of eight locked at load above 30) | Two waves of four (two of each leaf), five rounds; a call waits behind at most three transactions | Sync delay until the old form is locked | Quota charge inside the transaction |

Where k bounds a round: the writer makes at most k transactions, then waits until the reader has finished one open-and-audit that started with that round. Totals stay as today and the audit minimum of 25 holds by round count.

### Cause of the missing MCP replies

From `session.rs` and `transport.rs`: while the client's input is open, every exit of the loop writes a response or returns an error (writer failure, upstream end with an error response per ID, protocol error, limit). Only the client's own cancellation withholds a reply. After client EOF, `check_client_eof` sets one deadline of 500 ms for the whole backlog: queued requests, receipt commits and the upstream reply. All three fixtures end input at once. So by reading, client EOF is the only silent loss, and no product defect is shown. Before the fixtures change, P4 records an event trace for I-15 to I-17 on a disposable copy (each request read, each response written, EOF, deadline). **A response lost while input is open is a product defect: keep the fixture, report it, and stop with `security-hold` if a charge or a permit is affected.**

### Source of the interrupted read

A search finds no test in that program that installs or sends a signal. A kernel probe shows that a socket read with a timeout is not interrupted by `SIGCHLD` or `SIGWINCH` under default action, and is interrupted by `SIGSTOP` then `SIGCONT` without any handler. A tracer or a cgroup freezer acts the same way. So the reading points outside the program, not to a neighbouring test. P2 confirms this before editing: the old test binary, repeated under `strace -f -e trace=recvfrom,read -e signal=all`, with every delivered signal recorded. A handled signal from a neighbour would be recorded as the source and that sender examined.

### Search findings (FR-014)

Searched: every file under `crates/*/tests` and every in-crate test module for `sleep`, `recv_timeout`, `elapsed`, `from_millis`, `try_wait` and short budgets; production files for the same inside test modules; the delivery records for named failures. A finding is repaired if it failed, or if it shares a cause: (a) a real budget under 2 s that the product judges must not expire, (b) an elapsed limit with less than 1 s to spare where the state can be observed or the product's clock controlled, (c) a delay standing for an event where a late schedule turns the test red, (d) writers or readers queued behind an unbounded number of syncs.

| Repaired | Owner | Cause and replacement |
| --- | --- | --- |
| S-01 `at_max_cancelled_in_flight_1024_tools_list_is_not_evicted` (`UpstreamEof`, `hf-110-evidence.md`) | P4 | Client and upstream close together. Close the client, join the proxy, then close the upstream |
| S-02 `concurrent_writers_preserve_contiguous_checkpoint_chain…` (`database is locked`, `p256-conformance.md`) | P5 | (d). A barrier per writer step, reads in rounds |
| S-03 `tmux_prompt_passes_millisecond_timeout_never_exceeding_remaining_budget` | P1 | (a), 1500 ms with a 60 ms sleep. Moves to `tmux_outcome_tests.rs`; the discovery step advances the clock 60 ms; forwarded value exactly `1440` |
| S-04 `tmux_ownership_tests`: held streams and the 150 ms held-buffer case | P1 | (a), (b). Clock armed at the held step, as I-10 |
| S-05 `tmux_terminal_tests`: 80 ms limit that must cover setup before the question | P1 | (a). `Talk::start_on` a controlled clock, advanced after `at_question` |
| S-06 `tmux_observation_time_decides_expiry`: a 500 ms timer moves the clock | P1 | (c). Move it when the decision has returned; hang bound only |
| S-07 `tmux_denial_waits_for_exclusion_and_for_the_registered_process`: `started` read after the sleeping thread is spawned | P1 | (c). Read the instant before the spawn; the 50 ms lower bound stays |
| S-08 backlog case (`< 250 ms`, a 100 ms timeout stands for "backlog full") and overflow case (`< 200 ms`) in `socket_and_client_tests` | P2 | (b), (c). Fill until a nonblocking connect reports would-block; assert return with the backlog still full; overflow asserts no connection reached the listener |
| S-09 `daemon_tests`: 30 ms sleep after a silent client; a drip that can end before the daemon reads | P2 | (c). Await the answer to a following request; drip without a newline until the daemon closes |
| S-10 `tmux_tests` `run_bounded` limits of 1000 and 500 ms | P2 | (b). Assert `TimedOut` with the script's end marker absent and the process gone |
| S-11 elapsed limits in `client.rs` (250 ms) and `reloader.rs` (500 ms) test modules, `transport_tests` (250 ms), `session_transport_tests` (1 s) | P2 (client), P4 (others) | (b). Assert the state the limit stands for: connect operation still blocked; pipe writer still running; writer still gated; upstream still emitting |
| S-12 `read_gate_tests` `must not wait` (`< 500 ms`) | P5 | (b). Count the pauses of the `Timing` the call runs with: zero |
| S-13 `readers_wait_for_the_publication…`, `readers_beside_a_repair…`, same `Readers` helper | P5 | Same window as I-21; the shared helper changes |

| Kept, with reason | Owner |
| --- | --- |
| Polls of observed state with 1 ms or shorter steps and `PATIENCE`/`LIMIT`/`CASE_LIMIT` hang bounds (approver tests) | P1 |
| Real expiry that must happen, where any load satisfies it: popup 1 s with open input; daemon 20 ms under an 80 ms prompt; 50 ms silent client; anchors 150 ms stall trial | P2 |
| Real-deadline tests with at least 1 s to spare: `tmux_ownership` `< LIMIT/2`; managed binary `< AMPLE_MS/3`; `read_gate_tests` and `assert_all_busy` `< 6 s`; session tests `< 2 s` and `< 5 s`; approver requests with 1 to 2 s budgets | P2 |
| `tmux_native_tests` `budget + 400 ms`: the only deadline check against a real popup; no clock can be injected; not recorded failing | P2 |
| `auto_prompt_spends_detection_time_from_its_own_deadline` (500 ms budget, `slow + 200 ms`): 440 ms and 140 ms to spare, not recorded failing. `AutoPrompt` offers no clock, and a seam only to control time is not added | P1 |
| Negative observations that a late schedule cannot turn red: daemon 80 ms; `case_collision` 80 ms; `witness_rollback` 80 ms; `sqlite_tests` 50 ms; handle registry 500 ms; `cli_tests` FIFO writer 2 s | P2 |
| Delays that only decide how much is exercised: attempt 600 ms; exec 20, 100, 300 ms; managed binary 300 ms; daemon prompt delay 40 ms; `write_tests` 200 ms (no sync inside the reader's window) | P1 |
| Hang bounds of 2 s over memory-only work: MCP `StepWriter`, `WaitOnNthWrite`, round 7, round 10, session transport and `recv_timeout(2 s)` elsewhere; not recorded failing | P4 |
| `round12_tests` compares two measurements, minimum of three: a ratio, not a wait | P4 |
| `concurrent_multi_thread_open_on_fresh_database…`: each caller waits behind one schema creation, and concurrent first open is its subject. It failed 1 of 6 only with 300 ms sync delay before HF-910. If it fails under the declared load, it becomes a repair and returns to this plan | P5 |
| Injected clocks, no real wait: `handfest-pep` wait-gate tests | P6 |

## House rules

- `cargo fmt --all -- --check`, Clippy with all targets and `-D warnings`, `cargo test --locked`, default and all features.
- No `unsafe`, no new dependency, functions of at most 100 lines, exact error variants asserted.
- Files stay below 2,000 lines for tests and 800 for production. Close to it: `tmux_exec_tests.rs` (1998, not edited), `tmux_command_tests.rs` (1935, not edited), `witness_tests.rs` (1907), `session_transport_tests.rs` (1874), `proxy_e2e_tests.rs` (1789), `socket_and_client_tests.rs` (1708), `hardening_and_denial_tests.rs` (1691). The HTTP helper is a new file for that reason.
- Every child, thread, socket, FIFO writer and temporary file is bounded and joined or reaped on every path, assertion failure included.
- Synthetic data and disposable keys only. No network service, signing or publication.
- Coverage: no production statement is added outside `cfg(test)`.
- Commit each finished package; mark a task only when its four proofs exist.

**Exceptions requested:** one `cfg(test)` override in `read_gate.rs` (the fixture cannot otherwise observe that a reader is waiting); one real wait each in the real-deadline tests listed as kept.

## Verification

### Declared load and repetitions

Declared before measuring. All load and test processes are confined to the CPU set of this run (`taskset`).

- **L1:** eight busy shell loops and one loop that writes and syncs 32 MiB on the disk under test.
- **L2 (HTTP):** 32 busy shell loops.
- Each repaired or moved test: 50 consecutive runs under L1 (HTTP: L2). Ledger items: 50 with `TMPDIR` on disk and 50 in memory.
- Port-using programs: eight copies started together, 20 rounds.
- Workspace: three times with default features and three times with `--all-features`, beside L1.

### Four proofs per repaired item

(1) old fixture fails under the schedule, (2) new fixture passes under the same schedule, (3) the repetitions pass, (4) the new fixture fails with the guard removed and passes with it restored. Disposable copies have their own `CARGO_TARGET_DIR` outside the checkout's target and are deleted afterwards. Closed items (I-08, I-14, I-19) take (1) on the parent of the repairing commit, (2) and (3) on the delivered tree, and (4).

### Record

P6 writes `docs/reference/test-determinism-delivery.md`: per item the cause as reproduced, the schedule, totals, every failure, the assertion text of each guard removal and its restored pass, host and platform limits, unverified checks, and the HF-907 focused tests run on the delivered revision. Full logs stay in `.brokkr/state/hf103/logs`.

### Requirements

| ID | Where it is met | Measurable check |
| --- | --- | --- |
| FR-001 | I-01 to I-10: controlled clock or observed peer; input events distinguished from bytes | Proofs 1 and 2 per item |
| FR-002 | Real-child approval, denial, two-write ambiguous denial and open-input expiry stay; near-deadline on `DirectRun` (I-01); late case on `DirectRun` beside it; HF-907 focused tests rerun | Exact exit status and result bytes in all repetitions |
| FR-003 | I-04 to I-07, both `DeadlineStreamReader` callers checked | Schedules of I-04 and I-07 |
| FR-004 | Child helper reads the address from the child's own socket | Eight-copy rounds |
| FR-005 | One readiness decision: listening, exited or expired; payments counted at the real upstream, sent once; `cli_args` refusal kept | Controls in [contracts](contracts/README.md) |
| FR-006 | Bounded upstream with stop flag, final accept after shutdown, worker result surfaced on success and unwind | Controls: no connection, queued connection, panicking worker |
| FR-007 | [MCP cause](#cause-of-the-missing-mcp-replies) and event trace | Trace in the record |
| FR-008 | I-15 to I-17 held input; IDs, order, counts, bytes, reasons, hashes, quota kept; output read to end | Delayed-reply schedule; an injected extra line fails |
| FR-009 | I-14, I-19 closed; 64-frame backlog, FIFO order, terminal error, zero receipts untouched | Proofs on the two commits |
| FR-010 | I-18, I-20 time one step; 500 ms untouched | Delayed-start and sync-delay schedules; dedicated EOF tests unchanged |
| FR-011 | I-21 to I-26, S-02: evidence per item; no busy accepted; 5 s unchanged; HF-910 FR-012 assertions kept | Sync-delay schedules |
| FR-012 | One owner per child, thread, watchdog, FIFO writer; first cleanup result checked, recovery keeps the child, real wait status recorded | Forced first-cleanup failure control |
| FR-013 | Readiness helper timestamps completed status checks; a failed check is an error, never pending; a vanished `/proc` entry is skipped and an exit during sampling reported within the budget | Control with a child that exits while sampled |
| FR-014 | [Search findings](#search-findings-fr-014) | Search commands repeated on the delivered tree |
| FR-015 | One owner and disposition per row; I-08, I-14, I-19 closed without change | Proofs of closed items |
| FR-016 | No retry, ignore, serialization or longer product budget; an elapsed limit is replaced only by an exact clock bound or the observed state it stood for; moved tests are deleted from the old place | Diff review; test count and ignored count compared |
| FR-017 | Load, storage, repetitions above; record and logs | Record complete |
| FR-018 | [Earlier review record](#earlier-review-record) | Every entry answered |
| FR-019 | [Stale sentences](#stale-sentences-and-what-hf-111-must-refresh) | Search repeated |
| FR-020 | [Recheck list](#parallel-work) | Regenerated from the final diff |
| FR-021 | Sentence in `docs/security-model.md`, limits section: a grant can still be permitted for the length of a single ledger call's wait for the lock, at most 5 s | Text search finds it |

| ID | Evidence |
| --- | --- |
| SC-001 | Four proofs for I-01 to I-07, I-09, I-10 and P1, P2 findings; I-08 closed |
| SC-002 | Popup outcome cases exact in every repetition; HF-907 focused tests pass |
| SC-003 | Four proofs for I-11 to I-13; eight-copy rounds |
| SC-004 | HTTP 200 `{"relayed":true}`, one upstream hit; early-exit, expiry, payment-attempt and zero-unreaped controls |
| SC-005 | Delayed reply loses a response on each old fixture and none on the new; causes recorded |
| SC-006 | Four proofs for I-15 to I-18, I-20, S-01; dedicated EOF tests unchanged |
| SC-007 | Cause and disposition for I-21 to I-26; disk and memory proofs; the busy cases past 5 s still pass |
| SC-008 | One owner per row; ignored and serialized counts not higher; no assertion removed or widened |
| SC-009 | fmt, Clippy, 3 + 3 workspace runs; line counts |
| SC-010 | Failure record, stale table, recheck list; no tracked text on how a corrected prompt defect could be used |
| SC-011 | `grep -n "wait for the lock" docs/security-model.md` |

### Earlier review record

| Entry | Severity | Answer |
| --- | --- | --- |
| `popup-ambiguous-input-approval` | High | Corrected by HF-907. Its tests stay, and are run on the delivered revision (FR-002) |
| `popup-split-input-proof` | Medium | Separate events are distinguished from bytes: the two-write real-child case stays, and event order is owned by `tmux_input_tests` scripts on a controlled clock |
| `upstream-shutdown-drain` | Medium | Final nonblocking accept after shutdown before counting |
| `probe-peer-unbounded-accept` | Medium | Every accept loop is nonblocking with a stop flag and a hang bound |
| `readiness-payment-observation` | Medium | Payments counted at the upstream that receives them; readiness sends no payment |
| `child-cleanup-recovery` | Medium | Helper keeps the child until a wait status is recorded |
| `stale-fd-exit-proof` | Medium | Vanished descriptor skipped, exit during sampling reported, control included |
| `observer-fifo-writer-lifetime` | Medium | FIFO writers and watchdogs bounded and joined on every path |
| `observer-exit-evidence` | Medium | Status check timestamped on completion; failure never counts as pending |
| `upstream-unwind-worker-result` | Medium | Worker panic reported during unwinding, re-raised otherwise |
| `http-startup-test-file-size` | Low | Helper in its own file; line counts checked |
| `delivery-proof-record` | Low | Delivery record and full logs |

### Stale sentences and what HF-111 must refresh

Searched `HF-103`, the inventory's test names and "load" in `docs`, `backlog`, `scripts`, `specs/133-hf-910` and source comments. Source comments inside edited tests change with them; none outside them becomes false.

| Place | Sentence | What happens |
| --- | --- | --- |
| `docs/product-brief.md` rows and notes on HF-103, HF-907, HF-911 (about lines 116 to 249) | HF-103 proposed, waiting, or following | Stale. HF-111 refreshes; not edited here |
| `docs/reference/revocation-field-encoding.md:197` | HF-103 is queued to make the deadline test deterministic | Stale. Dated record; listed for HF-111 |
| `terminal-prompt-delivery.md`, `run-broker-delivery.md`, `resource-gate-delivery.md`, `wait-gate-delivery.md`, `hf-110-evidence.md` | These failures are for HF-103 to judge | True when written. Dated records, some pinned by `scripts/check-hf*-documents.py`; not edited. The new record answers them |
| `grant-selection-delivery.md`, `windowed-limits-delivery.md`, `decision-replay-delivery.md`, `wait-gate-delivery.md` | `hf903_http_tests` is load-sensitive | Same treatment |
| `specs/133-hf-910` (`plan.md`, `research.md`, clarification on slow disks) | The back-to-back test stays unchanged and depends on disk speed by intent | Superseded for that test only if question 2 is answered yes; recorded in the new record |

HF-111 also: the CI checks, packaging script, product brief and P-256 review packet are not touched. Stale for it: the test names that move to `tmux_outcome_tests.rs`, the workspace test count, and any list of load-sensitive tests.

### Parallel work

At `refs/operator/hf-207` (`2705785`), no test file that this plan edits is changed by HF-207. It changes `handfest-pep/tests/hf212_capture_tests.rs`, which is a different file from the HTTP one here. It does change `docs/security-model.md` and ledger production files (not `read_gate.rs`), so the FR-021 sentence is merged by hand and I-21 to I-26 and S-02 are repeated after it lands.

| Story | Recheck |
| --- | --- |
| HF-204 | New HTTP tests use the child helper; no `free_address` returns |
| HF-206 | Ledger rounds against its transaction changes |
| HF-207 | `security-model.md`, ledger rounds, sync-delay schedules |
| HF-208 | Wait-gate tests unchanged; run them beside the new ledger fixtures |
| HF-210 | Any use of `tests/common` in MCP or approver test names that moved |
| HF-211 | `tmux_caller_returns_by_cutoff_with_held_owner` and `audit_snapshot…`, which its record names |
| HF-212 | `hf212_capture_tests` in HTTP |

## Open requirement questions

Both belong to specify and clarify, not to this design.

1. **The popup deadline test cannot keep every assertion.** The clarification says "The assertions of the existing real-program test stay." FR-001 and US1 say child startup must not decide the case. The real program fixes its deadline before it reads anything, so under any budget below the 25 ms window a slow child expires before reading `yes`, and `FIONREAD == 0` fails. A longer budget would approve and is excluded; a seam in the binary would change behavior. **Recommended wording:** "The real-program test keeps its exit, diagnostic and result assertions; the assertion that the reply was consumed moves with the near-deadline case to a test that controls the popup's clock."
2. **HF-910 kept the back-to-back test as it was** ("No test, assertion or timeout is changed to hide this", operator decision 3). This story is asked to establish the cause of its failure and to make it deterministic. **Recommended answer:** bounded rounds of two back-to-back transactions; the slow-disk limit stays documented and the busy cases still test it.
