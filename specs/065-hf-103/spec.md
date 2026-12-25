# HF-103 · Make timing-sensitive tests deterministic

Source story: [HF-103 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-103.md) (v0.1), with the records it links and the commission of this run. It is the last story before HF-111. The planning base is `53731fd`, which holds the [HF-907](../130-hf-907/spec.md) and [HF-911](../134-hf-911/spec.md) corrections. An earlier run of this story ended in a security hold. Its specification and implementation give this change no authority, and all its planning artifacts are new.

## Outcome

A release reviewer can trust a workspace test result on a loaded machine: a failure shows a fault in the product or its guard, and a pass shows that the case named by the test really happened.

## Scope

In scope are the tests and test fixtures of this workspace whose result depends on real time, scheduling or a resource that another process can take; the evidence for each of them; one sentence in `docs/security-model.md` (FR-021); and the planning and proof records of this change.

Non-goals:

- any change of a production deadline, refusal, message, order, wire format, command line or public interface;
- repair of a product defect that a test shows. It is reported, and its test stays as it is;
- a change of the clock that single ledger calls read before they wait for the lock;
- the CI checks, the packaging script, `docs/product-brief.md` and `docs/reference/p256-review-packet.md`, which belong to HF-111. What this change makes stale there is listed and left alone;
- the code of HF-204, HF-207 and HF-210, which is developed in parallel;
- live signing, network services, publication and pushes.

A test seam in production code is allowed only where a fixture cannot observe the state that it needs. It changes neither behavior nor the public interface.

## Terms

- **Inventory item:** one test, or one fixture shared by tests, whose result can depend on time, scheduling or a shared resource.
- **Disposition:** how an item ends. Exactly one of: **repaired** (the fixture changed), **already repaired** (a later story removed the cause, shown by evidence, no change), **product defect** (reported with evidence, test unchanged), **kept** (a real wait that tests a real deadline, with its reason) or **no dependency** (nothing in it was found to depend on time, scheduling or a shared resource, and no failure is recorded; shown by search and repeated runs, no change).
- **Observed state:** a fact that the test sees and that establishes its condition, such as input consumed, an event queued, a reply frame received or a process reaped. An elapsed duration is not one.
- **Controlled schedule:** a repeatable arrangement that forces the order behind a failure, without relying on load.
- **Guard removal:** the product check that a test covers, taken out on a disposable copy, after which the test must fail.
- **Delivery left uncertain:** a call is left without its reply because the session ends with a typed error for one of these: a failed stream to or from the upstream, a failed client input, an upstream that closes or breaks the protocol, an exceeded frame or queue limit, or a failed ledger or gate. A stored receipt and charge stay stored. A client whose output fails no longer listens, and its case belongs here too.
- **Lost reply:** a reply that the upstream sent, or a refusal that the proxy owes, does not reach a client that has not ended its input, and delivery is not left uncertain. So the session goes on, ends successfully, or ends with an error for none of the reasons above. In a test of this story, an end with an error that the fixture did not provoke is a lost reply too.

## Inventory

Each item is an observation from the brief, its records or the delivery records. None of them is a proven cause. The plan gives each item one owner, its cause with evidence, the observed state that replaces the wait, and the guard removal.

| Item | Test | What was seen or reported | Story |
| --- | --- | --- | --- |
| I-01 | `tmux_internal_popup_binary_times_out_when_yes_arrives_with_less_than_25ms_remaining` (`handfest-approver`), the deadline test of the story | Reported failed once under load; in an instrumented run the child ended before it had consumed the reply | US1 |
| I-02 | `tmux_prompt_skips_control_and_readonly_clients_and_selects_most_recent` | An approval gets 250 ms of real time, and timed out | US1 |
| I-03 | `tmux_handed_off_attempt_stays_charged` | Reads the publication directory directly after a cutoff; found it not yet disposed | US1 |
| I-04 | `bound_socket_enforces_permissions_symlink_safety_and_stale_cleanup` | A process forked by a neighbouring test briefly holds the open listener; the product refuses correctly | US1 |
| I-05 | `client_enforces_overall_request_deadline_against_slow_drip_peer` | Named by the commission as timing-sensitive | US1 |
| I-06 | `client_shared_deadline_bounds_silent_peer_write_plus_read` | Named by the commission as timing-sensitive | US1 |
| I-07 | `deadline_stream_writer_and_reader_share_single_overall_budget` | Got `ErrorKind::Interrupted` from a read | US1 |
| I-08 | `tmux_internal_popup_binary_rejects_nul_and_missing_display` | `BrokenPipe` on a write to a program that had ended | US1 |
| I-09 | `tmux_prompt_enforces_caller_side_deadline_on_hung_list_clients_and_popup` | 1.84 s against an upper limit of 800 ms | US1 |
| I-10 | `tmux_caller_returns_by_cutoff_with_held_owner` | Shared setup failed under a 120 ms budget | US1 |
| I-11 | `cli_binary_rejects_non_loopback_and_serves_loopback_requests` (`handfest-http`) | Loopback readiness is polled for a fixed count of short sleeps; the child is reaped only on success | US2 |
| I-12 | `hf903_http_tests` | About one run in six fails beside 32 busy loops: reset connection, empty answer, unexpected status, port taken by another program | US2 |
| I-13 | `free_address` in `hf212_capture_tests` and `trust_http_tests` | The port comes from the process ID, so two copies of a test program can choose one port, and a test then talks to the other copy's server | US2 |
| I-14 | `poll_upstream_eof_detects_write_failure_behind_buffered_notification_in_fifo_order` (`handfest-mcp`) | The fixture signals before the notification is queued | US3 |
| I-15 | `mapping_denials_chain_with_permits_preserve_quotas_and_exact_reasons` | Four of five responses | US3 |
| I-16 | `subprocess_binary_smoke_test` | Two of four responses | US3 |
| I-17 | `tools_call_permit_forwards_verbatim_relays_response_and_persists_receipt` | Two of three responses under a delayed reply; failed once under load | US3 |
| I-18 | `pending_request_observes_cancellation_and_client_eof_on_silent_upstream` | The process ended successfully after 6.9 s against a limit of 5 s | US3 |
| I-19 | `round8_eof_behind_64_notifications_aborts_tools_call_in_o1_without_burning_quota` | Wrong second response, or one receipt where none was expected | US3 |
| I-20 | `hot_reload_fifo_at_startup_and_live_replacement_fail_promptly_without_hanging` | A 2 s startup limit that also covers database setup timed out | US3 |
| I-21 | `readers_beside_an_upgrade_wait_and_see_one_whole_format` (`handfest-ledger`) | Busy ledger within the 5 s wait | US4 |
| I-22 | `concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors` | Busy ledger within the 5 s wait; on disk once a journal that needs recovery | US4 |
| I-23 | `audit_snapshot_stays_consistent_under_concurrent_writes` | Busy ledger within the 5 s wait | US4 |
| I-24 | `concurrent_connections_enforce_delete_journal_and_atomic_quota_without_race` | Busy ledger within the 5 s wait | US4 |
| I-25 | `opens_and_audits_during_back_to_back_transactions_stay_consistent` | Failed once at a load of 30 to 40; the error text was not kept | US4 |
| I-26 | `hf108_concurrent_mixed_chains_charge_one_permit` | `database is locked` for six of eight writers | US4 |
| I-27 | The targets `resource_ledger_tests`, `resource_gate_tests`, `resource_gate_order_tests`, `resource_example_tests` and `resource_gate_ledger_tests` and the module `write_resource_tests` | HF-203 records no failure; [HF-203](../../docs/reference/resource-gate-delivery.md) asks this story to repeat them with concurrent gates and a busy ledger under its changes | US4 |

State at the base, from reading only, with nothing run:

- HF-907 replaced the timed writes of the popup tests with input placed in the pipe before the child starts. This may already close I-08, and it changes what remains of I-01. Its program has a 15 ms budget, fixed before it reads anything. When that budget ends before the reply is read, the program times out correctly and leaves the reply in the pipe, so the last assertion of the test fails ([recorded](../../docs/reference/wait-gate-delivery.md): `Ok(4)` for `Ok(0)`). Neither is closed here.
- I-13 still derives both ports from the process ID.
- For I-07, the two product callers of `DeadlineStreamReader::read` found so far read through a frame reader that retries an interrupted read. The plan confirms this for every caller and names the source of the interruption before it changes the test.
- At `refs/operator/hf-207` (`2705785`), HF-207 changes no test file that holds I-01 to I-26. It does change `resource_ledger_tests`, one of the targets of I-27.

## User scenarios

### US1 Approval deadlines and approver sockets (P1)

A reviewer runs the approver tests on a busy machine and each approval, denial, timeout and socket refusal comes out as the test names it.

Given an affirmative reply that a popup on a controlled clock has observably consumed with less than 25 ms of its budget left, when the popup decides, then it times out with no result file. Given the real program with an affirmative reply waiting in its input and a budget shorter than 25 ms, when it runs, then it ends with the timeout status, no diagnostic and no result file, however far it got before the budget ended. Given an approval that the test expects, when the host delays the prompt, then the delay alone cannot turn it into a timeout. Given an unambiguous denial, no input before expiry, or ambiguous input, when each runs under controlled timing with a real child, then each yields its own exact outcome. Given a stale socket file whose listener no process can have inherited, when the socket is bound, then every existing permission, symlink and cleanup assertion holds.

### US2 HTTP startup and server identity (P1)

A reviewer runs the HTTP tests, also several copies at once, and each request reaches the server that its own test started.

Given the real CLI configured for loopback, when it becomes ready, then one permitted payment is sent once and reaches the upstream exactly once. Given several copies of one test program started together, when each starts its server, then no test talks to the server of another copy. Given a child that ends early, or stays alive without serving, when the test waits, then it reports which of the two happened and leaves no child behind.

### US3 MCP replies, ordering and shutdown (P1)

A reviewer can tell a lost reply or a charge after termination from a test client that left too early.

Given a client that keeps its input open, when the upstream reply is delayed, then every expected response arrives and only then does the client end its input. Given a notification that the transport has queued, when the write then fails, then the consumer receives the notification first and the failure second. Given a published upstream termination behind 64 queued notifications, when the next call arrives, then it is refused and nothing is charged. Given a client that ends its input while a reply is pending, when the documented shutdown limit passes, then the dedicated EOF tests still see the proxy end.

### US4 Ledger reads beside writers (P1)

A reviewer can tell an integrity or quota fault from a fixture that asks for more than the product promises.

Given writers that hold the ledger in a state the test has observed, when readers and other writers contend with them within the product's 5 s wait, then every quota, format and audit assertion holds. Given a lock held past that wait, when a caller needs it, then the product still reports the ledger busy.

### US5 A complete and checkable record (P2)

The operator can see every timing dependency, what was done about it, and what parallel work must check again.

Given the finished change, when the operator reads its records, then every item has one owner and one disposition, every document sentence that became false is listed, and the files to recheck for HF-207 and other parallel stories are named.

## Failure cases

- A test fails because the product is wrong: the test is not adapted; the defect is reported with its evidence. If the defect can approve, charge, lose or hide something it must not, work stops with `security-hold`.
- A reply is lost (Terms): that is a product defect which stops the work with `security-hold`, not a fixture to extend.
- Delivery is left uncertain (Terms): the record lists the end and what it leaves without a reply. It does not stop the work, and no test is changed so that such an end lets it pass.
- A cause cannot be established: the item stays open and is reported as such. A passing repetition count does not close it.
- A readiness wait, accept, FIFO open, thread or child exceeds its bound: the test fails with a diagnostic that names the step, and cleanup still completes.
- An assertion fails halfway: children, threads, sockets and temporary files are still ended, joined and removed, and a worker's own failure is not discarded.
- A process cannot be reaped, or a status check fails: it is reported; a failed check never counts as "still running" or as success.

## Functional requirements

- **FR-001** (US1) Each approver timing test must establish its case by observed state. Child startup, sleeps between writes and host scheduling must not decide which case runs. Events that the reader sees separately are distinguished from bytes written into an input pipe.
- **FR-002** (US1) The popup's approval, unambiguous denial, ambiguous-input denial and no-input expiry must each be exercised through a real child under controlled timing, with exact exit status and result bytes or absence. The brief's near-deadline case (an affirmative reply consumed with less than 25 ms of the budget left) and late case (the budget ends before a reply) each time out with no result file. The near-deadline case is proven where the popup's clock is controlled, on the decision code that the real program runs, and there it asserts that the reply was consumed. That case also shows that the whole reply was written, fails when no reply is given, and under its guard removal shows that the reply was read as affirmative. The existing real-program test keeps its 15 ms budget, its check that the reply waits in the pipe before the program starts, and its exit status, diagnostic and result assertions. It no longer asserts that the reply was consumed, and its name and comments claim only what it asserts. The record reports for review that this moves a check which HF-907 placed on the real child. HF-907's behavior and its 25 ms window are preserved. The second integration check that HF-907 asks of this story is made: its focused tests run on the delivered revision and the result is recorded. Any conflict is reported.
- **FR-003** (US1) The socket, client and stream deadline tests must not depend on what neighbouring tests do to the shared process: inherited descriptors and delivered signals must not change their result, and every existing assertion stays. For an interrupted read, every product caller is checked first.
- **FR-004** (US2) Every HTTP test must establish that the server which answers is the one it started, or choose addresses so that no two processes can obtain the same one.
- **FR-005** (US2) HTTP readiness must be one bounded decision that tells early exit from expiry. Payment attempts are counted where the real fixture sends them, a payment is sent once, and the non-loopback `cli_args` refusal stays.
- **FR-006** (US2) Test peers, upstreams and workers must end within a bound even when no connection arrives. A final count of upstream connections must include connections that queued before shutdown, and a worker failure must surface on success and during unwinding.
- **FR-007** (US3) Before any change, the cause of each missing MCP reply in I-15 to I-17 must be established, including whether the client ending its input is the only way for a reply to go missing. Every way for one to go missing while the client has not ended its input is listed and classed as a lost reply or as delivery left uncertain (Terms). A lost reply stops the work with `security-hold`, its test unchanged.
- **FR-008** (US3) Reply-count fixtures must keep the client's input open until the expected complete response frames have arrived, within a bound, and keep all response IDs and order, exact counts, upstream call counts, verbatim forwarding, denial reasons, receipt hashes, quota and diagnostics assertions. Output is collected to its end, so an unexpected extra reply still fails the test.
- **FR-009** (US3) The notification and termination tests must observe the queueing or publication that they depend on before they act, keeping the 64-message backlog, FIFO order, terminal error and zero-receipt assertion.
- **FR-010** (US3) Process-end and startup limits in I-18 and I-20 must measure only the step they claim to bound, with setup and cleanup bounded separately. The production shutdown limit after client EOF and its dedicated tests are unchanged.
- **FR-011** (US4) For each item I-21 to I-26, evidence must decide whether the fixture or the product's read or write path is at fault. A corrected fixture must stay within what the product promises and keep every consistency, format, quota and audit assertion, including those that [HF-910](../133-hf-910/spec.md) FR-012 preserves. It does not accept a busy ledger where the test asserts success. The 5 s wait is unchanged.
- **FR-012** (US1) Every path that starts a child, thread, watchdog or FIFO writer must bound it and join or reap it, with an owner that can still recover an unreaped child after the first cleanup failed. The first cleanup result is checked before recovery, and the real wait status is recorded.
- **FR-013** (US2) Where a test observes another process, a completed status check must be timestamped when it completes and a failed check must never count as pending. Where it samples process state that can go stale, a stale sample, an exit during sampling and the second scan that follows are handled within the original budget and exercised by a control.
- **FR-014** (US5) The workspace must be searched for sleeps used as synchronization, short timeouts that must not expire, and elapsed-time upper limits. Each finding is listed with its disposition. Those that failed, or share a cause with one that did, are repaired. A test of a real deadline may keep one real wait with a reason.
- **FR-015** (US5) Each item has one owner and one disposition. A failure already repaired by a later story is proven repaired and closed in the record without a change. No assertion is owned twice.
- **FR-016** (US5) No repair may add a retry, widen what is accepted, ignore or serialize a test, remove an assertion, or lengthen a timeout as the cure. A check of a real program's completion stays a check of that program. A test or an assertion that moves keeps its coverage and is not executed twice. An assertion that moves to a test which controls its premise is not removed, provided that it is asserted there as exactly as before and the move is recorded. One exception (operator, 2026-12-25): in `read_beside_writer_tests`, a read beside a live writer that lets readers in may be refused once, with the recovery error and after its whole grace of 500 ms, and is then made once more. It is the limit that HF-910 states and that was accepted there, and no fixture can keep the real lock table complete. An old limit on the elapsed time of every call may become two checks: the exact limit on a controlled clock, and one of up to 20 real calls that ends below the old limit. That is not a retry of a failed test, because load can only lengthen a call, but a fault that delays only some calls passes it; the record lists each such limit.
- **FR-017** (US5) Load, temporary storage and repetition counts must be declared before measuring. Totals, every failure, the assertion failure of each guard removal and its matching restored pass are recorded in the change; full logs are kept under `.brokkr/state/hf103/logs`. Where a failure was seen in a whole test program and not alone, or needs a neighbouring test, each repetition runs the whole program; a focused run alone does not show such a repair. Host and platform limits and unverified checks are named.
- **FR-018** (US5) The earlier review record below is kept, with its severities, and each entry is answered in the plan.
- **FR-019** (US5) One table in the plan lists every document sentence and source comment that this change makes false, found by search, and what HF-111 must refresh.
- **FR-020** (US5) Shared test helpers must stay compatible with parallel work. The record names every test file of this change that HF-207 also changes, and the places to recheck for HF-204, HF-206, HF-207, HF-208, HF-210, HF-211 and HF-212. The recheck that HF-203 asks of this story (I-27) is made on the delivered revision, and its totals and every failure are recorded.
- **FR-021** (US4) `docs/security-model.md` must say that a grant can still be permitted for the length of a single ledger call's wait for the lock, at most 5 s, unless a page already says so.
- **FR-022** (US4) The way a ledger fixture makes readers and writers contend may change only where evidence shows that the old way asks for more than the product promises. The changed fixture keeps every assertion and count, still observes reads beside back-to-back transactions where that is its subject, and still fails under its guard removal. The record says what it no longer exercises. A failure where the product does promise success is a product defect. For I-25 that promise is [HF-910](../133-hf-910/spec.md) US1: short back-to-back transactions within a declared load, on syncs faster than the slow-disk limit, do not exhaust the wait. The slow-disk limit stays documented and the 5 s wait is unchanged.

## Success criteria

- **SC-001** (US1) For every repaired item of US1, the old fixture fails under its controlled schedule, the new one passes under the same schedule, all declared repetitions under load pass, and the test fails under its guard removal. Where the assertions of an item are split between two tests (I-01), both pass under the schedule, and each guard removal is shown on the test that owns the assertion it breaks.
- **SC-002** (US1) The approval, unambiguous denial, ambiguous-input denial, no-input expiry, near-deadline and late cases of FR-002 yield their exact outcomes in every declared repetition, no case is decided by child startup time, and HF-907's focused tests pass on the delivered revision.
- **SC-003** (US2) For every repaired item of US2, the same four proofs as SC-001 hold, and eight copies of a port-using test program started together pass in every declared round.
- **SC-004** (US2) The loopback payment returns HTTP 200 with body `{"relayed":true}` and one upstream hit; controls show the distinct early-exit and expiry reports, a counted payment attempt, and zero unreaped children after success, failure and forced assertion failure.
- **SC-005** (US3) With the final reply delayed past 500 ms, each old reply-count fixture misses a response and each new one receives all of them; the causes recorded for I-15 to I-17 explain every observed missing reply or name what stays unexplained; and the record holds the classed list of FR-007.
- **SC-006** (US3) For every repaired item of US3, the same four proofs as SC-001 hold, and the dedicated EOF tests pass unchanged.
- **SC-007** (US4) Every item I-21 to I-26 has an established cause and a disposition; repaired ones meet the four proofs of SC-001 with temporary files on disk and in memory, and a lock held past 5 s is still reported busy.
- **SC-008** (US5) Every inventory item and every search finding has exactly one owner and one disposition, and the number of ignored tests and serialized runs has not grown. No assertion is removed or widened, apart from the exception and the limits on elapsed time that FR-016 names.
- **SC-009** (US5) `cargo fmt --all -- --check` and workspace Clippy with all targets and warnings denied pass. The workspace tests pass three times with default features and three times with all features beside the declared load, on the CPUs of this run. Each file that this change adds or edits ends with fewer than 2,000 lines for a test file and 800 for a production file, and no file of the workspace goes over those ceilings.
- **SC-010** (US5) The change records contain the failure record, the table of FR-019, the recheck list and HF-203 recheck result of FR-020; no tracked file says how a corrected prompt defect could be used.
- **SC-011** (US4) A search of the documents finds the statement of FR-021.
- **SC-012** (US4) For every ledger fixture whose contention changed, the record holds the evidence that FR-022 asks for, the observed overlap that remains and what is no longer exercised.

## Earlier review record

Review 3175 of the earlier run, and the observations the brief keeps from it. They stay on record. The original refusal stands, and no severity is lowered.

| ID | Severity | What this change owes |
| --- | --- | --- |
| `popup-ambiguous-input-approval` | High | Corrected by HF-907. Verify it in the combined revision and keep its tests (FR-002) |
| `popup-split-input-proof` | Medium | Causal order of popup input (FR-001, FR-002) |
| `upstream-shutdown-drain` | Medium | Final connection count after shutdown (FR-006) |
| `probe-peer-unbounded-accept` | Medium | Bounded peers without a connection (FR-006) |
| `readiness-payment-observation` | Medium | Payment observed where it is sent (FR-005) |
| `child-cleanup-recovery` | Medium | Recovery of an unreaped child (FR-012) |
| `stale-fd-exit-proof` | Medium | Stale sample and exit during sampling (FR-013) |
| `observer-fifo-writer-lifetime` | Medium | Bounded and joined writers and watchdogs (FR-012) |
| `observer-exit-evidence` | Medium | Timestamp and failed status check (FR-013) |
| `upstream-unwind-worker-result` | Medium | Worker failure during unwinding (FR-006) |
| `http-startup-test-file-size` | Low | File size limit (SC-009) |
| `delivery-proof-record` | Low | Failure record and full logs (FR-017) |

## Assumptions

- "The client still listens" means that the client has not ended its input. The limit after the client's EOF is intended product behavior that the brief keeps, so a reply later than that limit after EOF is not a lost reply.
- The commission of this run is later than the brief. Where the brief asks for every named passing line in the record, the tracked record holds totals and every failure, and the full logs hold the passing lines.
- The gate keeps temporary test files in memory. Ledger failures were seen on disk, so their proofs use both.
- The linked records measured older trees. Their line numbers and rates are leads, and the plan establishes the present state.
- The host is Linux. Other platforms stay unverified unless the plan says how they are checked.

## Clarifications

No question needs a ruling from the operator. Each answer below comes from the commission of this run, the brief and its records, or the repository at `53731fd`. These are readings of the code and documents. No test was run in this phase.

Checked: actor and authority, trust inputs, normal and refusal paths, boundaries, concurrency, compatibility, delivery prerequisites and measurable success.

**Are the delivery prerequisites met?** Yes. The base is `main` at `53731fd`. It holds HF-907, merged at `01a31c3`, and HF-911. HF-207 is not a prerequisite: it is read and its code is not copied. The [HF-907 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-907.md) asks for a second integration check in this story before its downstream waits are lifted, so FR-002 and SC-002 now require it.

**Who may approve or change what here?** The change grants no authority and adds no trust input. Proofs use synthetic data and disposable keys. There is no live signing, network service, publication or push. A product defect is reported and not repaired, and a test seam meets the two conditions under Scope. Sources: the commission and the delivery section of the [brief](../../.brokkr/state/tasks/handfest-roadmap/HF-103.md).

**Which popup timing outcomes must be shown?** The brief's acceptance criteria name early, near-deadline and late outcomes, and its added observations name approval, unambiguous denial, no-input expiry and ambiguous input. The draft's requirement listed only the second group, so FR-002 and SC-002 now hold both. How the near-deadline state is observed is a design decision within FR-001 and the seam rule. Which assertions the real program can carry is answered next.

**Can the existing real-program popup test keep every assertion?** No. An earlier version of this answer kept them all, and design showed that this contradicts FR-001. The program [fixes its deadline before it reads its display file](../../crates/handfest-approver/src/tmux_stream_owner.rs), so from then on scheduling decides whether it reaches the reply. With a budget below 25 ms it can never approve, but it can time out before it reads, which is the [recorded failure](../../docs/reference/wait-gate-delivery.md). With a longer budget it can approve. A fixture does not control the clock of that program, and the commission excludes a longer timeout, a wider acceptance, a removed assertion and a seam that changes behavior. So the assertion that the reply was consumed moves, with the near-deadline case, to a test that controls the clock (FR-002, FR-016). Exit status, diagnostic and result stay asserted on the real program. HF-907's [SC-003](../130-hf-907/spec.md) asks for exact outcomes of the near-deadline case and names the real child only for the expiry without input.

The move does conflict with other HF-907 text. Its [SC-006](../130-hf-907/spec.md) asks that short-budget cases check that the answer was written, flushed and parsed, and position 12 of its finding table asks that the 15 ms child case fail on a timeout without input. After this change the real program's case keeps its checked write and no longer fails on a timeout without input; the controlled case carries that check (FR-002). No operator ruled on this. It follows from the commission, which asks for this test to be deterministic and excludes each way of keeping the check on the real program. HF-907's behavior does not change. The brief asks that such a conflict be reported for review, so the record reports it. Sources: the commission; the brief's acceptance criteria, its single owner for each assertion and its instruction on HF-907; HF-907 SC-006.

**Which tests do HF-203 and HF-911 name for this story?** [HF-911](../../docs/reference/terminal-prompt-delivery.md) names I-02, I-03, I-15 and I-18. [HF-203](../../docs/reference/resource-gate-delivery.md) names I-12, I-21, I-22 and I-26, and in its recheck table the resource targets and module, which the draft left out. They are now I-27, with the recheck in FR-020. HF-203 records no failure of them, so one that shows no dependency ends as **no dependency**; a failure or a dependency found gives it another disposition. Source: the commission, which puts the tests that both stories name in the inventory.

**Do focused repetitions prove every repair?** No. The [full-target comparison](../../.brokkr/state/tasks/handfest-roadmap/HF-103-TARGET.md) passed every single-test run while the whole program failed, and I-04 needs a neighbouring test. FR-017 now says when a repetition runs the whole program.

**May a larger time budget repair a test whose approval must not expire?** No. The commission excludes a longer timeout as the cure and any wider acceptance. This holds for a budget that the product judges, such as the 250 ms of I-02, whose [forwarded value is also asserted](../../crates/handfest-approver/tests/tmux_and_auto_prompt_tests.rs#L453). A bound that only stops a hung test from running for ever is a different thing, is not judged by the product, and is required by FR-006 and FR-012.

**When is a missing MCP reply a product defect?** When it is a lost reply (Terms). The commission says that a response which the proxy loses while the client still listens would be a product defect, and orders a hold for a defect that can lose something which it must not. A session can also end with an error and leave a call without its reply while the client still listens. The [session loop](../../crates/handfest-mcp/src/session.rs) returns a failed upstream write before it handles waiting upstream events, so even a reply that has arrived can be dropped. The base promises no delivery there. A permit records authorization before the upstream operation finishes ([044](../044-mcp-invocation/spec.md)). The [paper](../../docs/paper/handfest-ricardian-mandates.tex), under Gates, says that a reply is relayed only if it is received and processed before session shutdown, that a later writer or flush failure leaves upstream delivery uncertain (whether the call reached the tool) with the permit receipt and charge already durable, and that these transport outcomes leave the ledger commit intact. So such a reply is not one that the proxy must not lose: nothing is approved or hidden, and the session ends with a typed error instead of going on without the reply. Another reading would count each of these ends as a lost reply and order a hold on behavior of `main`, which this change neither touches nor repairs. This specification does not take that reading, and no operator has ruled on it. The record lists the ends, so that the operator can rule otherwise. After the client has ended its input, the proxy gives outstanding work [500 ms](../../crates/handfest-mcp/src/proxy.rs#L37), [starting when it finds work pending](../../crates/handfest-mcp/src/session.rs#L212), and the brief keeps this limit.

**What do a reported defect or an unestablished cause do to the success criteria?** Nothing is relaxed. The commission forbids adapting such a test and forbids wider acceptance, so a run in which it fails is recorded as failed, and a criterion that it breaks is reported as not met.

**What does the ledger promise a caller that waits?** A writer and a reader each wait at most 5 s and are then refused as busy ([writer](../../crates/handfest-ledger/src/sqlite.rs#L36), [reader](../../crates/handfest-ledger/src/read_gate.rs#L20), [command reference](../../docs/reference/cli.md)). The wait includes the time other writers spend syncing, and [HF-910](../133-hf-910/spec.md) FR-003 records that healthy contention can exceed it on a slow disk. Success under every load is therefore not promised. Whether a particular fixture asks for more is decided from evidence under FR-011. The 5 s wait stays.

**Are tests that the commission's inventory does not list by name in scope, such as I-20?** Yes, when they failed or share the cause of one that did (FR-014). The brief's records hold I-19 and I-20. Older delivery records also name ledger tests under HF-910, for example in the [P-256 conformance record](../../docs/reference/p256-conformance.md#failed-attempts). The search of FR-014 takes each of them and gives it a disposition; an earlier record alone does not show that it still fails or that it is repaired.

**May this story change the back-to-back transactions test (I-25), which HF-910 left unchanged?** Yes, within FR-022. HF-910 recorded that [no test, assertion or timeout is changed to hide](../133-hf-910/spec.md) its slow-disk limit, and kept this test unchanged. Its record says that the operator's decisions name no test and that keeping this one followed from them for that story. The commission of this run is later. It names this test, asks for the cause of its failure and asks for an observed state in place of each wait. The operator's decision stands in substance: the limit stays documented, the wait is not raised, and a lock held past it is still reported busy. The change hides nothing, because the record says what the test no longer exercises. It applies only if the cause is established as more than the product promises; an unestablished cause leaves the test as it is. Sources: the commission; [HF-910](../133-hf-910/spec.md) US1, FR-003 and its clarifications.

**Does a page already state the effect of the lock wait that FR-021 names?** None was found by a text search of the documents. [Windowed limits](../../docs/reference/windowed-limits.md#clocks) says that the wait is part of the clock error of a limit over a period, and nothing about a grant permitted during the wait. So the sentence is added to `docs/security-model.md`, and the clock behavior is not changed.

**Which files does parallel work touch?** At `refs/operator/hf-207` (`2705785`), HF-207 changes none of the test files of I-01 to I-26, and changes `resource_ledger_tests` of I-27. It also changes ledger production code, including the schema, the upgrade and the read and write paths, so I-21 to I-26 are on its recheck list. The list of FR-020 is made again from the files that this change finally touches.

**What do the line ceilings cover?** The [house rules](../../docs/house-rules.md) allow up to 2,000 and 800 lines, and the commission asks for files under those numbers. One untouched test file, `crates/handfest-anchors/tests/verified_evidence/assertions.rs`, has exactly 2,000 lines. SC-009 therefore holds added and edited files below the numbers and the whole workspace within the ceilings.

A second clarify pass, over the correction `84ae16f`, checked that `refs/operator/hf-207` is still `2705785` and that, from its merge base, it changes no test file that holds I-01 to I-26; it changes `resource_ledger_tests`, which is in I-27. It also checked that the popup program fixes its deadline before it reads its display file, the two product callers of `DeadlineStreamReader::read`, and that no Rust file under `crates` was found over a line ceiling. It added the points above on HF-907, HF-203 and whole-program repetitions, and the second scan of FR-013 from the brief. Nothing was compiled or run. No question needs a ruling from the operator.

A third clarify pass, over the correction `7633fff`, read the [session loop](../../crates/handfest-mcp/src/session.rs), the [transport](../../crates/handfest-mcp/src/transport.rs) and the error paths of the [proxy](../../crates/handfest-mcp/src/proxy.rs). By reading, each error end of a session falls under a cause that Delivery left uncertain names (a capture fault that stops the program counts as a failed gate), and `McpProxy::run` ends successfully only after the client's input has ended. This does not replace the list and the trace that FR-007 requires before a fixture changes. FR-007, SC-005, the failure cases and the assumption on the listening client use the two terms consistently. `refs/operator/hf-207` is still `2705785` and changes no test file that holds I-01 to I-26. Nothing was compiled or run. No question needs a ruling from the operator.
