# HF-911 design

## Approach

`handfest-approver --prompt tty` stops reading `/dev/tty` through a buffered line reader. The terminal opener builds a prompt that runs one bounded exchange on the terminal for each request, in a new module. The exchange reuses HF-907's reply rule, reply and quiet-window observation, terminal snapshot, mode images, restoration proof, output-flow check, bounded writer and ownership slot. It adds only what the standalone terminal needs: admission of a controlling terminal, a foreground check, the hold, the second clear around the question, the end-of-input key and the outcome line.

[research.md](research.md) records the simpler alternative and why it does not meet the requirements. [data-model.md](data-model.md) gives the state, and [contracts/README.md](contracts/README.md) the output, outcomes and compatibility.

### Current behavior

- `TtyPrompt::open_dev_tty` in `crates/handfest-approver/src/prompt.rs` returns the same generic prompt as `TtyPrompt::new`: a buffered reader and a writer. It reads and changes no terminal setting and clears no input.
- `read_tty_approval_reply` and `drain_ambiguous_tail` judge only the bytes that the reader has returned.
- `TtyPrompt` keeps the default `ApprovalPrompt::prompt_with_timeout`, so the remaining request time that `ApproverDaemon::handle_request_with_start` passes is not used. The daemon rechecks the time only after the prompt returns.
- `main.rs::build_prompt` is the only product caller of the opener.

### Before takeover

The limit is fixed first, from the given timeout or 60 seconds. An unrepresentable limit is a prompt failure. Then, in this order:

1. Take the process's terminal slot without waiting. A held or closed slot refuses.
2. Require the approver's process group to be the foreground group of the terminal.
3. Duplicate the two descriptors.
4. Capture flags and attributes of both. This admits a terminal with the ordinary line discipline and changes nothing.
5. On Linux, require that the terminal takes output, with HF-907's check.

A refusal in steps 2 to 5 cancels the reservation, so the slot is free for the next request. None of these steps changes, discards or writes anything on the terminal.

### The exchange

6. Takeover: apply the faithful image, read it back and discard unread input once. This proves that the terminal can be cleared before anything is shown.
7. Write the mandate view and the notice.
8. Hold for 1 second. Discard unread input. Require 25 ms of silence with the popup's window observation.
9. Write the question up to its colon. Discard unread input (the last clear). Write the final space.
10. Run the popup's `observe_reply`: one reply line, then 25 ms of silence after `yes`.

Steps 6 to 10 run under `catch_unwind`, so a panic also reaches the ending. The ending's settings recheck and its clear each run under it too.

### The ending

Every exchange that began the takeover ends in this order, whatever ended it. A panic in step 1 or 2 is a prompt failure like any failed call there, and the next step still runs, so restoration is always reached. A panic in restoration itself or while an outcome line is written is not caught: nothing is approved and the dropped reservation closes the slot.

1. Unless the result is already a failure, require the faithful image once more. A difference is a prompt failure, after an approval, a refusal or a timeout alike.
2. Discard unread input.
3. Restore and verify. An unverified restoration is a prompt failure that keeps any earlier cause in its detail.
4. An approval or a refusal that is not still before the limit becomes the timeout denial.
5. Write the outcome line. The accepted line is bounded by the request's limit; a not-approved line by `CLEANUP_GRACE`, 250 ms.
6. If the accepted line did not complete, the result becomes the failed write (prompt failure) or the timeout denial. Then attempt the not-approved line, bounded by `CLEANUP_GRACE`. Its own failure changes nothing.
7. Settle the slot with the restoration: free only when it was verified. Until here the exchange holds the terminal.
8. Return. An approval is returned only if the accepted line was written before the limit.

### Design questions

**1. When the question counts as asked.** When the terminal device has accepted the question text and the clear that follows it has returned. The final space is written after that clear, so a question that looks complete is listening. Input that had reached the terminal by that clear is discarded with `tcflush(TCIFLUSH)` or refuses the request, and is never classified as a reply. Output is not drained, because a drain has no bound.

One clear is not enough for a paste that is still arriving, so the clear before the question is followed by a window that must stay empty. If the terminal cannot be cleared or read, the exchange refuses. Three things remain possible:

- input that arrives between the last clear and the first read is read as the answer, although it can precede the final space, and that interval lasts while the terminal does not take the space;
- input that the other end sent earlier but that reaches the terminal after that clear is read as the answer;
- a paste that pauses longer than a window can continue as new input.

**2. The window after the first line.** 25 ms, HF-907's `QUIET_WINDOW`, observed by the same code, because it is the same situation: one reply line on a terminal that is still open. It cannot see a line that comes later, or tell a typed `yes` from a pasted or injected one. A later line is discarded if it arrives before the next request's last clear.

The differences from the popup:

| Difference | Reason |
| --- | --- |
| 1 second hold before the question | The next queued request can appear at once on the same screen |
| Silence required before the question | A paste can still be arriving when the next request starts |
| A second clear after the question text | A line that lands while the question is being written must not answer it |
| Character size and parity are left as found | A serial line with other framing must stay readable |
| The output-flow check runs on Linux only | Elsewhere a readiness call on `/dev/tty` is not proven, and it could refuse a usable terminal |
| End-of-input key ends the reply | The standalone prompt already reports end of input, and keeps those reasons |
| Interrupt key honored whatever signal mode the terminal started in | The approver must stay interruptible at its own question |

**3. One reply grammar.** `ReplyBuffer` in `tmux_reply.rs` stays the only definition of an exact answer, and `observe_reply` in `tmux_input.rs` the only terminal line rule. No code is copied. The changes to shared code are listed under Shared code.

Other callers were checked from the sources. `TtyPrompt::new` reads as before; no product code gives it a terminal, and it is documented as giving no terminal guarantee. `DesktopPrompt` takes the result of a default-deny dialog, has no terminal queue and does not use the reply rule; the same fault was not found. `AutoPrompt` never selects the terminal prompt. The popup ends its terminal with its request, so the reported fault does not apply; only the closing read of its quiet window changes. No other reader of a `yes` answer exists under `crates/`. No desktop dialog was run.

**4. Terminal modes.** The image is HF-907's: no echo, no line editing, no signal keys, no input translation, no software flow control, output translation limited to newline, one byte per read. The starting mode therefore does not matter.

| Situation | Behavior |
| --- | --- |
| Canonical or noncanonical start | Same exchange; the saved attributes come back |
| Pasted text, bracketed paste | Any line other than exact `yes` is refused, and so is any byte after the line. The prompt sends no escape sequences and does not switch paste mode |
| End of input, partial line, oversized reply | The existing reasons; a partial or unterminated oversized reply ends at the deadline |
| Hangup | A zero-length or failed read is a prompt failure. If `SIGHUP` ends the process first there is no response and nothing is signed |
| Interrupt key | A byte, not a signal: it ends an open reply with "operator interrupted prompt" |
| Quit and suspend keys | Ordinary bytes from the mode change to restoration |
| Output already stopped when the request arrives | Linux: prompt failure before takeover. Takeover would resume a stop made with the stop key, which restoration does not put back |
| Output stopped during the exchange | The stop key is a byte then. A stop made by a program blocks writing until the deadline |
| `SIGSTOP` and continue | Settings changed meanwhile fail a readback and the request is refused. Input that another program read is not seen. A process continued in the background is stopped again by the kernel when it next reads or changes the terminal |
| Other signals, `SIGKILL` | The process ends and signs nothing. Echo, line editing and signal keys can stay off; `stty sane` or `reset` recovers the terminal. The nonblocking flag belongs to the process's own descriptors and ends with them |
| Terminal shared with another process | It can take bytes, write to the screen or change settings. A changed setting is refused; the rest is not detected. Its blocked write does not block the settings or clear calls on Linux |

**5. Several requests.** Every request runs the whole exchange again, hold included. A person sees the mandate, the notice, the question one second later and then one outcome line. After extra input the line is `Not approved: ambiguous multi-line TTY input rejected. Nothing was signed.` That request is over; the caller submits again.

**6. Deadline.** One `Tick` limit covers takeover, writes, hold, both windows, reply, restoration and the accepted line. Each step either takes the limit or is a single immediate system call followed by a clock check. No approval is returned unless the clock is still before the limit after restoration and the accepted line was written before it. After expiry only restoration and the not-approved line remain.

### Choices that change what users see

The specification records its own under `## Clarifications`. The design adds one:

| Choice | Taken | Not taken |
| --- | --- | --- |
| Terminal whose output is stopped when a request arrives | Refuse before takeover, as HF-907 does: the principal's stop is not undone and nothing is shown | Take over; clearing software flow control then resumes a stop made with the stop key and the question is asked |

This refusal is the specification's case of a terminal that cannot be written, found before takeover.

### Shared code

All files are in `crates/handfest-approver/src` and exist.

| File | Change | Popup effect |
| --- | --- | --- |
| `tmux_input.rs` | `InputSource::end_of_input` with a default of none, honored next to the interrupt byte. The window observation becomes `keep_quiet`, callable from the new module; it returns only success or a refusal, so a silent window cannot be read as an approval. `observe_reply` calls it and classifies the source as before. The window closes only on a read that begins at or after its end (added by review) | One, and it only refuses more: after a stall near the end of the window the popup reads once more before it accepts. Its sources keep the default |
| `tmux_modes.rs` | A `Surface` value on the snapshot: the noun of its diagnostics, the name in its write failure and whether the image keeps character size and parity. The restoration detail takes the noun when the snapshot finishes the faults, so `Faults` and its callers stay. A capture entry that takes surface and admission. One accessor for an enabled special code, used by the interrupt lookup too | None. `capture` passes the popup surface and `admit_streams`; messages and image stay the same |
| `tmux_stream_identity.rs` | `Endpoint::of` visible inside the crate | None |
| `tmux_terminal.rs` | `write_bounded` delegates to an entry that takes the failure name. `require_flowing` takes its noun from the snapshot | None |
| `tmux_stream_owner.rs` | `QUESTION` and `Conversation` with `admit` and `show` visible; `show` writes under the snapshot's surface name; the host policy moves from the struct to a parameter of `hold`. `StreamSlot::try_acquire` with a typed refusal, used by `acquire`. `UnusedStreams::cancel` visible, and a new `UnusedStreams::settle`, used by `run` | None |

`main.rs` builds these files again without the terminal prompt, and an unused item would fail its warning gate. So each new item also has a user in the shared files. `Surface` is a struct for that reason: its popup constant is in the shared file and its terminal constant in the new module.

### Modules and seams

| Path | State | Responsibility |
| --- | --- | --- |
| `crates/handfest-approver/src/tty_exchange.rs` | Proposed | `TerminalChannel`, two private descriptors that are nonblocking from their opening; `Exchange` with adapter, clock, slot and foreground query; admission; the input source; the steps and the ending; the mapping of decisions to outcomes and errors |
| `crates/handfest-approver/src/tty_exchange_tests.rs` | Proposed | Admission, conversation and input guards on real pseudoterminals |
| `crates/handfest-approver/src/tty_exchange_ending_tests.rs` | Proposed | Ending, restoration, deadline and slot guards, with the same fixtures |
| `crates/handfest-approver/tests/tty_prompt_binary_tests.rs` | Proposed | The built approver on a controlling pseudoterminal with disposable keys |
| `crates/handfest-approver/src/prompt.rs` | Existing | `TtyPrompt` holds either the caller's streams or a `TerminalChannel`; `open_dev_tty` opens the latter on `/dev/tty` and keeps its two errors; a crate-private constructor takes a channel, for the opener and G1; the ambiguity reason gets one constant; the type's comment is corrected |
| `crates/handfest-approver/src/tmux.rs` | Existing | Mounts the new module and its tests, in the library only |

The new module sits under `tmux` to reach the shared private items and the existing test fixtures. No file at its size limit is touched. `main.rs`, `Cargo.toml` and every existing test file stay as they are.

`TtyPrompt` stores only the channel, two `OwnedFd` values and the function that builds the exchange of a call, so the public type keeps the same auto traits. The exchange and its seams are built for each call. Tests build an `Exchange` with their own adapter, clock, slot and foreground answer, as `StreamAccess` does for the popup. There is no flag, environment variable or product test mode.

The nonblocking opening is what keeps the outcome line bounded: restoration puts back the flags that the channel was opened with. The input source reports a zero-length read as its own disconnect failure, so the popup's message for that case cannot appear. It waits by pausing the clock, not by `poll`.

### Requirement coverage

| ID | How it is met | Proof |
| --- | --- | --- |
| FR-001 | `observe_reply` with `ReplyBuffer`; approval needs the line end and a full window before the limit | G10, G12, existing popup and reply tests |
| FR-002 | The exchange receives one view, writes it and returns the decision for that call only | Binary test compares the signed words with the shown ones |
| FR-003 | Clears at takeover, after the hold and after the question text | G4, G6, G8, G14 |
| FR-004 | Final space after the last clear | G9 |
| FR-005 | Hold, clear, window that must stay empty | G5, G6, G7, G23 |
| FR-006 | The popup's window after `yes` | G10 |
| FR-007 | Faithful image with readback; byte reads; output translation off | G3, G20, G24 |
| FR-008 | Interrupt and end-of-input bytes of the saved image, unless disabled; signal keys off | G11, G24, binary keys test |
| FR-009 | Zero-length or failed read, failed write and failed terminal calls are errors; the image is rechecked on every ending | G16, G18, G22, G25 |
| FR-010 | One limit; default 60 s; check after restoration; bounded accepted line | G12, G13, G21, G26 |
| FR-011 | Restore and verify on every path, a panic in the conversation or the ending checks included, before return | G16, G17, G18 |
| FR-012 | Slot, foreground, capture and flow check before any change; reservation cancelled; slot settled after the last line | G1, G2, G22, G27, G28 |
| FR-013 | Ending clear, outcome line, second line after a failed or late accepted line | G15, G19, G25, G26 |
| FR-014 | Admission by terminal attributes and ordinary line discipline, not by device number; framing kept | G20, binary tests; consoles and serial lines are not exercised |
| FR-015 | One reply rule, shared code, terminal nouns in diagnostics | Existing popup tests unchanged; G19 |
| FR-016 | Public types and signatures, reasons and startup errors stay; `new` documented | Existing tests unchanged |
| FR-017 | Documents and delivery record below | SC-007 check |
| SC-001 | Built approver, canonical and noncanonical start | Binary tests |
| SC-002 | Built approver, every row of the story's table, two requests each | Binary tests; base reproduction as local evidence |
| SC-003 | Queued, hold-time, post-answer and oversized paste input | G6, G7, G14, G23 and binary tests |
| SC-004 | Each row of the specification's failure table has a test; only an approval reaches the signer | G1 to G28, existing daemon tests |
| SC-005 | Each guard removed on a disposable copy fails its test | Guard table |
| SC-006 | Gates with default and all features; no test changed; new and changed lines covered | Quickstart |
| SC-007 | No open-defect statement outside the excluded and historical records | Quickstart |

### Guard tests

The library tests use real pseudoterminals and a controlled clock. They order their steps by what the other end shows, by the queued byte count of the terminal, by clock samples or by a hook in the adapter. Time limits are only large guards against a hang.

Where a test must know what was written before an adapter call, the hook writes a marker of its own to the terminal and reads the other end up to it; output is delivered in order, so everything written earlier has then arrived. Input that a hook types shows in the queued count before the call returns. `tty_exchange_tests.rs` holds G1 to G15, G19, G20, G23, G24 and G28; `tty_exchange_ending_tests.rs` holds the others.

| Guard | Observation | Removal that must fail it |
| --- | --- | --- |
| G1 foreground | A false answer refuses with settings unchanged and nothing written, and the next exchange on the same slot is asked and approves. The real check, through `TtyPrompt::prompt`, refuses a terminal that is not the controlling one. Binary: an approver in a background group answers prompt-failed, is not stopped, and after it is brought forward the next request is asked and signed | Skip the check; make it accept any terminal; drop the reservation instead of cancelling it |
| G2 slot | With a zero timeout, a held slot refuses as held with the terminal untouched | Skip the acquisition |
| G3 line mode off | From a canonical start, `yes` and a partial line refuse | Leave line mode on |
| G4 takeover clear | A failing first clear refuses with nothing shown | Remove that clear |
| G5 hold | At 999 ms of clock after the view, with the approver seen waiting, no question | Remove the hold |
| G6 clear after the hold | Input typed during the hold neither refuses nor answers | Remove that clear |
| G7 silence before the question | Input that the hook types right after that clear refuses and no question appears | Remove the window |
| G8 clear after the question text | A `no` typed by the hook when the text shows without its final space does not answer; a later `yes` approves | Remove that clear |
| G9 listening signal | The hook is the only typer: it sends `yes` at the first call where the whole question shows, and that approves | Write the space before the clear |
| G10 window after `yes` | A further byte, a partial line or a blank line, sent after the queued count shows the line read and with the clock stopped, refuses | Approve at the line end |
| G11 keys | Interrupt and end-of-input on empty and partial replies, from a start with signal keys off; disabled characters are ordinary bytes | Drop `end_of_input`; require the original signal mode |
| G12 deadline | No input; a partial line; `yes` whose window does not fit; expiry during a blocked display, the hold and the silent window | Remove the limit of that step |
| G13 default timeout | An exchange without a timeout waits at 59 999 ms and is timed out at 60 000 ms | Another default, or none |
| G14 next request | A second line after an accepted answer signs nothing for the next request, which shows its question and takes only its own answer | Remove the clears of the next exchange |
| G15 ending clear | A line that the hook types at the ending's readback is gone after the call | Remove that clear |
| G16 restoration and settings | A failing restore is a prompt failure and the next call is refused. A foreign settings change before an approval, and before a refusal, is a prompt failure | Approve without the proof; drop the ending recheck; recheck only after an approval |
| G17 panic | A panicking adapter call in the conversation, at the ending's recheck and at the ending's clear leaves the saved settings, returns an error and leaves the slot free. The hook types the reply when the whole question shows; the first settings call that finds it read is the recheck, and the next clear is the ending's | Remove the protection of that step, one of the three at a time |
| G18 hangup | Closing the other end while waiting, with the hangup observed complete before the next read, is a prompt failure with the disconnect detail, not end of input or a timeout | Treat a zero-length read as no data |
| G19 outcome line | Exact line for each ending; no diagnostic contains "popup" | Remove the line; use the popup surface |
| G20 framing | With a substituted terminal that reports 7 bits and parity, the applied terminal image keeps them and the popup image does not | Change framing for both |
| G21 late restoration | A clock moved past the limit during restoration turns an approval and a `no` into the timeout denial, and no accepted line appears | Remove the check after restoration |
| G22 terminal call failures | Failure of each read, write, set and clear call, and of capture and of duplication under a lowered limit in its own process. After a failure before takeover the next exchange is admitted | Ignore that failure; drop the reservation |
| G23 large paste | A paste larger than the terminal's buffers, still arriving, is refused with no question shown | Remove the window before the question |
| G24 bytes as typed | Bracketed-paste markers, high-bit, flow-control, quit and suspend bytes from a fully translating start are refused. An oversized reply is refused with its reason at its line end, and at the deadline without one. A readback that reports a translation still on refuses with nothing shown | Skip the faithful input image; skip its comparison |
| G25 accepted line fails | The other end is closed at the last readback of the restoration and the hangup observed complete before the hook returns: the result is a prompt failure | Approve whatever the write returned |
| G26 accepted line late | Output is stopped at that readback; once the blocked write is seen the clock passes the limit and output resumes. The result is the timeout denial and the last line shown is the not-approved line | Write the accepted line without the request's limit; drop the second line |
| G27 slot through the line | While the outcome line is blocked, a second exchange with a zero timeout on another terminal and the same slot is refused as held | Settle the slot before the line |
| G28 stopped output | With output stopped by the stop key, seen as no room for output, and a stepping clock, a request is a prompt failure with nothing changed or written; after the start key, the next one is asked. Without the check the takeover resumes that stop, so the request runs to its end | Skip the flow check |
| G29 closing read of the window (review) | A stall carries the clock past the window's end while a second line arrives: refused as ambiguous | Close the window on the time taken after an earlier read |
| G30 bound of the not-approved line (review) | With output stopped it waits 249 ms after the restoration and is given up at 250 ms | No bound, or the request's limit |
| G31 one slot for the process (review) | While that slot is held the public prompt refuses and the terminal is untouched | A slot for each call |
| G32 settings between takeover and ending (review) | A setting is changed in the hold and put back when the question text shows, or changed when the whole question shows and put back once the answer is read: prompt failure | Remove the check before, or the check after, a written text |
| G33 public call without a time (review) | Denied as timed out after 60 seconds of its clock | Pass another time |

**Hangup.** A child that a neighbouring library test is starting holds a copy of the other end until it executes its program, so closing it is not yet a hangup. G18 and G25 therefore wait, inside the hook that closes it, until a settings read on a retained descriptor of the terminal fails. The hangup event alone is not enough: it can be reported while a read still fails with an I/O error instead of returning the end. The observation is Linux's, so these two cases are compiled for Linux. They start no process.

**A removed guard ends in a failed assertion.** A stepping clock ends only the waits that pause. A blocked write does not pause, so a test that stops output with a program's call drives the clock itself and resumes output before it joins the approver, passed or not. A case that expires a step before restoration first drives the clock exactly to the limit, requires the exchange to leave that step there, seen by its restoration, and only then drives it further. After its observation a test drives the clock to the limit or uses the stepping clock, so that an exchange that should have ended does end. A test of a panic catches an unwinding call and fails on that. Every wait for the approver, a response of the built approver included, has a large wall-clock guard that fails an assertion.

A removal in shared code can also break a popup test. Its terminal test must still fail.

The binary tests cover one `yes` from canonical and noncanonical starts, every row of the story's table with two requests each, input queued before a request is submitted, the interrupt, suspend and quit keys at a question, and the background case. That case runs the approver as a job of a controlling `/bin/sh` with job control on. The test brings it forward through the shell and observes the foreground group from the terminal's other end before it submits again. The second request of a table row is ended by the end-of-input key after its question, so the empty-reply reason shows that nothing earlier was read. No binary case depends on beating the hold, a window or a short timeout.

### Documents

Replace the open-defect sentence with what the prompt guarantees in `README.md`, `ARCHITECTURE.md`, `docs/status.md`, `docs/guides/quickstart.md` (both places) and `docs/guides/folder.md` (both places). `docs/reference/cli.md` gets the full behavior and limits under `### Terminal prompt`, and `docs/security-model.md` corrects the sentence that closes its first security guarantee (line 92) and replaces its HF-911 entry with the same limits. The promise about earlier input is the contract's: by a request's last clear, and no wider.

The new `docs/reference/terminal-prompt-delivery.md` records:

- stale and left alone in `docs/product-brief.md`: the limit at line 35, the open-limit row at line 72, the HF-103 row at line 116, the HF-907 and HF-911 rows at lines 218 and 227, the owner question at line 249 and the approver row at line 279;
- `docs/reference/p256-review-packet.md`: no statement about the terminal prompt, and none of its pinned files is edited. Its digest block already differs from this base in files that this story does not touch;
- `docs/paper2/handfest-systems-ceremony.tex` and its PDF describe commit `33e9605`, including an unbounded terminal read. They are a dated account and stay;
- to correct again on a tree that holds HF-904 (`refs/operator/hf-904`, read at `cc90a34`): `docs/guides/quickstart.md`, the only file that conflicts in a trial merge. At that revision its lines 212 and 740 carry the terminal sentence together with the older popup sentence, and lines 229, 247, 318, 744, 753 and 810 carry the older popup sentence alone: keep main's popup wording and this story's terminal wording. Main's two terminal sentences in that guide, at its lines 135 and 674, meet HF-904's at 212 and 740. HF-904 does not change `README.md`, `docs/guides/folder.md`, `docs/security-model.md` or `docs/status.md`, and its changes to `ARCHITECTURE.md` and `docs/reference/cli.md` are on other lines than the prompt sentences. Those files merge cleanly and are read once.

Line numbers are those of the named revisions; the implementer re-reads them on the delivered tree.

### Order of work

1. Reproduce every row of the story's table on the unchanged code, with the built approver, a real pseudoterminal and disposable keys. Keep the method and output under `.brokkr/state/hf911`. Tracked files, the task list included, name this step and point to that evidence; they do not describe the method. A row that does not reproduce stops the work.
2. Make the shared-code changes. All existing tests pass unchanged. Commit.
3. Add the exchange, its source and the guard tests. Commit in finished groups.
4. Add the binary tests. Commit.
5. Correct the documents and write the delivery record. Commit.
6. Run the guard removals, the gates and the coverage check.

## House rules

- **Seams and DRY.** The daemon still sees only `ApprovalPrompt`. Reply rule, observation, modes, flow check and restoration keep one home each.
- **No speculation.** Each widened item has a consumer. No flag or setting for the intervals.
- **Ceilings.** The exchange is split by step to stay within 100 lines per function, seven parameters and the complexity limit. `prompt.rs` stays under 800 lines; the library tests are in two files, each under 2,000.
- **Safety.** No `unsafe`, no new dependency, no `#[allow]`. `Cargo.toml` is unchanged.
- **Fail closed.** Every new branch ends in a refusal or an error except the one proven approval. Matches on the shared decision are exhaustive; the cancelled variant, which this source never produces, shares the arm of the failure.
- **Tests.** No existing test, assertion or timeout changes. New child-starting tests go only into the new binary target, apart from the one isolated descriptor-limit case of G22 in the library tests, which follows the existing `isolated_in` pattern. A failure outside the story is recorded with its owner, not repaired.
- **Exception.** A branch that no test can reach is named with its reason in the delivery record. The only expected ones are compiled for other hosts.
- **Public repository.** Tracked files state guarantees and refusals. Reproduction steps stay in local evidence.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-features --locked
python3 scripts/check-hf202-documents.py
```

[quickstart.md](quickstart.md) gives the focused runs, the guard removals and the document check. Measurable results:

- SC-001 to SC-003: the binary tests report one signature for one `yes` in both starting modes and none for every other input.
- SC-004 and SC-005: G1 to G28 pass, and each listed removal makes its test fail on a disposable copy.
- SC-006: all commands above exit 0; a coverage report, or a line-by-line reading where no coverage tool is installed, shows every added or changed line exercised. The record says which was used.
- SC-007: the document check prints only the excluded files and dated records.

FR-001 to FR-017 are traced in the coverage table above.

Not verified by this run: macOS, a virtual console, a real serial line and any terminal emulator. On macOS the exchange uses nonblocking reads, no readiness call for input and no flow check; a blocked output there can spin until the deadline.
