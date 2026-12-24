# HF-911 · Require one unambiguous answer at the standalone terminal prompt

The principal who runs `handfest-approver --prompt tty` can sign only the request on screen, and only with one exact `yes` line given to it. Source story: [HF-911 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-911.md), after [HF-907](../130-hf-907/spec.md). Existing contract: [027](../027-approval-display/spec.md), FR-003, US2 and SC-002.

## Outcome

The standalone terminal prompt signs only after one exact `yes` line that it read for the request on screen. Extra input is a refusal. Input that reached the terminal before a request's last clear, which follows its written question text, never answers that request.

## Scope

In scope are the standalone terminal prompt as the executable and the library's terminal opener provide it, the reply and terminal code it shares with the tmux popup, the tests of `crates/handfest-approver`, and the documents that this change makes false.

Non-goals:

- signing, mandate, receipt, ledger, wire format, command line and dependency changes;
- product test modes, flags or settings for the intervals below;
- any change of behavior of the tmux popup or the desktop prompt, except that the popup also closes its quiet window with a read that begins at or after its end, as its own design (HF-907) asks;
- the general repair of timing-sensitive test fixtures (HF-103);
- `docs/product-brief.md` and `docs/reference/p256-review-packet.md`, which are refreshed once before the release rehearsal;
- the content of HF-904, which is neither copied nor merged here.

## The exchange

One request on the terminal has these steps, in this order. All of them count against the request's one deadline.

1. The prompt checks that no other exchange of the process holds the terminal and that the approver runs in its foreground, and reads the settings that it will restore. A refusal up to here changes, discards and writes nothing. It then takes the terminal over, which begins with its first attempt to change it: it turns off echo, line editing, signal keys and the input and output translations that the popup turns off, takes each byte as it arrives, confirms that these settings read back and discards unread input once. Every ending from the takeover on goes through step 7.
2. It writes the complete mandate view and says that typing is not shown and that one answer is read.
3. It holds for 1 second. Then it discards all unread input and requires the terminal to stay silent for the quiet window.
4. It writes the question text, discards unread input again (the last clear), and only then completes the question line. Whatever arrives from the last clear on is read.
5. It reads one line and classifies it with the exact reply rule that the popup uses.
6. After `yes`, the terminal must stay silent for the quiet window.
7. It discards unread input, restores the saved settings, confirms that they read back and writes one line that states the outcome. Then it returns the decision, an approval only if that line was written before the deadline. Signing starts only after this.

The quiet window is the popup's 25 ms, the same constant, because step 6 is the same situation: one reply line on an open terminal. The 1 second hold has no counterpart in the popup. A popup lives for one request and takes its terminal with it. The standalone terminal stays and can show the next queued request at once, so the answer is not accepted in the moment the next mandate appears.

Two more differences have the same cause. The popup clears input once, directly before its question. This prompt also clears after the question text and before it completes the line, and it refuses input seen in a quiet window before the question, because a paste can still be arriving on a terminal that outlives the request.

## User scenarios

### US1 Sign the displayed request with one answer (P1)

As a principal, I want one `yes` line to sign the request I am looking at, and nothing else.

**Given** the mandate and the completed question on a terminal in canonical mode, **when** I type `yes`, press Enter and type nothing more, **then** exactly that request is signed, the terminal says the answer was accepted, and the terminal settings are as before.

**Given** a terminal that another program left in noncanonical or raw mode, **when** the same exchange runs, **then** the outcome is the same and the settings it had before are restored.

### US2 Refuse extra or earlier input (P1)

As a principal, I want pasted, repeated or earlier input to sign nothing that I did not answer for.

**Given** the question on screen, **when** `yes` arrives together with any further byte, whether a second line, a partial line or a blank line, **then** the request is refused, nothing is signed and the terminal says why.

**Given** input that reached the terminal before a request's last clear, **when** that request is asked, **then** none of that input counts as its answer.

**Given** two queued requests and one `yes` for the first, **when** a second line arrives after the first request was accepted and before the second request's last clear, **then** the second request is not signed by it.

**Given** input still arriving in the quiet window before the question, **when** the prompt observes it, **then** the request is refused without asking.

### US3 Refuse when the answer cannot be established (P1)

As a principal, I want an interrupted, broken or expired exchange to leave the grant unsigned and my terminal usable.

**Given** an open question, **when** I press the terminal's interrupt key, send end of input, or give no complete line before the deadline, **then** the request is refused, nothing is signed and the saved settings are restored.

**Given** a terminal that cannot be cleared, observed, set or restored, or an approver that is not in the terminal's foreground, **when** a request arrives, **then** it is refused and the signer is not called.

### US4 Keep the other prompts and record what holds (P2)

As a maintainer, I want one definition of an exact answer and documents that match the delivered prompt.

**Given** the corrected tree, **when** the existing tests run, **then** every popup test and every earlier prompt test passes unchanged in its assertions.

**Given** a reader of the guides, **when** they look up `--prompt tty`, **then** they find what the prompt guarantees and what it cannot tell apart, and no statement that the old defect is open.

## Failure cases

Each row refuses and calls no signer. Reasons in quotes are existing strings unless marked new.

| Case | Result |
| --- | --- |
| Further input read together with the reply line, any byte within the quiet window after `yes`, or input during the quiet window before the question | Denied, "ambiguous multi-line TTY input rejected" |
| Line other than exact `yes`, including bracketed-paste markers around it | The existing denial of the shared reply rule |
| Reply longer than the existing limit | Denied at its line end, "operator input exceeded maximum reply length"; without a line end, at the deadline |
| Interrupt key on an open reply line, read after the last clear | Denied, "operator interrupted prompt" |
| End-of-input key, empty or partial line | Denied, the two existing end-of-input reasons |
| Partial line and no Enter, or no input, up to the deadline | Denied, "terminal prompt timed out" (new) |
| Deadline reached at any other step, including display, hold, quiet window or restoration | Denied, "terminal prompt timed out" (new) |
| Terminal cannot be opened, read, written, set, cleared or observed, or hangs up | Prompt failure, the existing prompt-failed response. If the hangup signal ends the process first, there is no response and nothing is signed |
| Approver not in the terminal's foreground, another exchange of the same process holds the terminal, or its descriptors or settings cannot be obtained before takeover | Prompt failure. Nothing on the terminal is changed, discarded or written, and a later request can be asked |
| Settings changed by someone else during the exchange, whatever the answer, or restoration not confirmed | Prompt failure. After an unconfirmed restoration the process refuses further terminal prompts until it restarts |
| The accepted line cannot be written, or the deadline passes while it is written | Prompt failure, or Denied "terminal prompt timed out". The not-approved line is attempted |

## Functional requirements

- **FR-001** (US1) The terminal prompt MUST approve only one line that is exactly `yes` under the one reply rule shared with the popup, with its line end, followed by a complete quiet window that ends before the deadline. The line ends the popup accepts, including CR LF, are accepted and no others.
- **FR-002** (US1) After an approval the signer MUST run only for the mandate whose complete view and question were written in that same exchange.
- **FR-003** (US2) After the terminal has accepted the complete mandate view and question text, the prompt MUST discard unread input once more (the last clear). Input that had reached the terminal by the last clear MUST NOT answer the request and MUST NOT be classified as a reply.
- **FR-004** (US2) The prompt MUST show that it is listening only after the last clear: input sent after the question line appears complete MUST NOT be discarded.
- **FR-005** (US2) Before the question, the prompt MUST hold for 1 second, discard unread input, and then require a silent quiet window. Input in that window MUST refuse the request. One clear alone MUST NOT be taken as proof that a continuing paste has ended.
- **FR-006** (US2) After the reply line, any byte beyond that line end observed within the quiet window MUST refuse the request, whether or not it ends a line.
- **FR-007** (US3) The prompt MUST behave the same whether the terminal starts in canonical or noncanonical mode, and MUST observe every unread byte, a partial line included. If the terminal cannot be cleared or observed, it MUST refuse. Reply bytes MUST reach the reply rule as typed and the mandate view MUST be rendered as written: the terminal translations that the popup turns off, case folding, bit stripping, line-end translation and software flow control included, MUST be off and read back, or the prompt MUST refuse.
- **FR-008** (US3) In input read after the last clear, the interrupt and end-of-input characters of the saved settings, unless disabled there, MUST end an open reply line with the existing reasons, whatever line or signal mode the terminal started in. Earlier they are input like any other (FR-003, FR-005), and after the reply line FR-006 applies. From the mode change to restoration no key may stop or end the approver, and a reply containing the suspend or quit character MUST NOT approve.
- **FR-009** (US3) Hangup and every terminal error up to the return of the decision MUST refuse. Settings that the prompt finds changed by someone else during the exchange MUST end as a prompt failure, whatever the answer was.
- **FR-010** (US3) One deadline, the remaining time of the request, MUST cover every step, clearing, display, holding, observation and restoration included. No step may wait past it. After expiry only restoration and the outcome lines remain, each bounded, and an expired deadline MUST NOT become an approval. A call of the library's terminal opener that supplies no timeout MUST use the same 60 second default as the desktop and popup prompts.
- **FR-011** (US3) On every exit that the process controls, errors and panics included, the prompt MUST restore the settings and descriptor flags it changed, confirm them, and do so before any signer runs. A decision without that confirmation MUST NOT approve.
- **FR-012** (US3) The prompt MUST refuse, before changing or clearing the terminal, when the approver is not in its foreground or the terminal is already held by an exchange of the same process. It MUST NOT stop the approver through job control in the background case. A refusal before takeover, whatever its cause, MUST change, discard and write nothing on the terminal, and MUST NOT keep a later request from being asked. An exchange holds the terminal until its last outcome line is written or given up.
- **FR-013** (US2) On every ending after takeover the prompt MUST discard unread input before it restores the terminal, and MUST then write one line, as far as the terminal still takes it within its bound, that names the outcome: accepted, or not approved with the reason and that nothing was signed. A refusal ends that request. Writing a line never turns a refusal into an approval. No approval is returned unless the accepted line was written before the deadline: a failed write is a prompt failure and expiry is the timeout denial. When the prompt refuses after it began the accepted line, it MUST also attempt the not-approved line, within the bound of a refusal, so that a terminal that still takes output does not end on "accepted".
- **FR-014** (US1) The prompt MUST keep working on every controlling terminal that it can clear and observe, such as a pseudoterminal, a virtual console or a serial line. The popup's narrower admission of its own streams stays as it is.
- **FR-015** (US4) There MUST be one definition of the exact reply, and the terminal handling shared with the popup MUST NOT be copied. The popup keeps its behavior but for that closing read, its messages and all its tests. Diagnostics of the terminal prompt MUST NOT name the popup.
- **FR-016** (US4) The command line, the wire formats, the existing refusal reasons and the existing startup errors for `/dev/tty` MUST stay. The library's constructor for a caller-supplied reader and writer keeps its classification and MUST be documented as giving no terminal guarantee.
- **FR-017** (US4) Every document that this change makes false MUST be corrected, except the two excluded ones, whose stale rows and files are listed in the delivery record. The places to correct again after HF-904 merges MUST be listed there too.

## Success criteria

- **SC-001** (US1) On a real pseudoterminal with the built approver and disposable keys, one `yes` signs the displayed request only, in canonical and in noncanonical starting mode.
- **SC-002** (US2) On the same setup every row of the story's input table other than a single `yes` signs nothing, for both requests, and no request is signed before its question is complete.
- **SC-003** (US2) Input queued before a request, input arriving during the hold, a second line after an accepted answer, and a paste larger than the terminal's buffers never sign a request whose last clear that input had already reached.
- **SC-004** (US3) Every row of the failure table has a test that shows the stated result, no signer call and, where the process is alive and the terminal remains, the original settings.
- **SC-005** (US2) Each guard of FR-001 to FR-013 has a deterministic test on a real pseudoterminal that fails when the guard is removed on a disposable copy. Steps are ordered by observed terminal state or barriers, never by sleeps or short time limits.
- **SC-006** (US4) Formatting, all-target Clippy and all workspace tests pass with default and all features. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. Code added or changed by this story is covered.
- **SC-007** (US4) No tracked file states that the standalone prompt's input defect is open, other than the two excluded documents and dated historical records.

## What the prompt cannot tell apart

The promise about earlier input is this and no wider: input that had reached the terminal by a request's last clear never answers that request. The delivered documents state it and these limits in the same terms.

- A single `yes` line that was pasted, sent by a program, or injected into the terminal's input looks the same as a typed one.
- Input that someone sent before seeing the question, but that reaches the terminal after the last clear, for example over a slow link, counts as an answer.
- Input that arrives between the last clear and the completion of the question line is read as the answer, although the question does not yet look complete. That interval lasts as long as the terminal does not take the last character of the line, at most until the deadline.
- A second line typed after the quiet window does not undo an accepted answer. It is discarded if it arrives before the next request's last clear. If it arrives after that, it answers the next request.
- A paste or script that pauses longer than the windows above can deliver its later part as if it were new input.
- Another process that reads the same terminal can take bytes before the approver sees them. Another process that writes to it can change what is on screen.
- Input still in transit when the approver gives the terminal back reaches whatever reads it next.
- The accepted line reports the answer, not a signature. Signing comes after it and can still fail, or the daemon can find the request's time over. The caller's response says which.

A process that is killed, or ended by a signal it does not handle, signs nothing and can leave the terminal without echo, without line editing and without signal keys. `stty sane` or `reset` recovers it.

## Assumptions

- The host is Unix. Linux pseudoterminals carry the proof. macOS keeps compiling and must refuse, not approve, where the guarantee cannot be established. It is not exercised by this run.
- One approver process uses a terminal at a time. Two approvers on one terminal are not detected.
- The story's table records the operator's reproduction on the unchanged base. Before any product change, the first task repeats every row with the built approver on the pinned base, a real pseudoterminal and disposable keys, and keeps the output as local run evidence. A row that does not reproduce stops the work and is reported.
- Step-by-step reproduction stays in local run evidence, outside tracked files and commit messages.
- Tests that start child processes are not added to the integration target that holds `bound_socket_enforces_permissions_symlink_safety_and_stale_cleanup`.
- A request timeout that does not exceed the hold and the two quiet windows can only refuse at this prompt. The command line accepts it as before.

## Clarifications

### Session 2026-12-23

No question blocks design. Where more than one answer was defensible, the safer one is chosen. Checked against the brief, the commission, contract 027, HF-907 and the approver sources: actor and authority, what the terminal input can be trusted for, approval and refusal paths, the deadline and window boundaries, concurrent requests and shared terminals, compatibility of command line, wire and library, prerequisites (HF-907 is in this tree) and the success criteria.

Rechecked after the analysis correction of the admission refusals and of the boundary for earlier input. No new question blocks design.

| Question | Answer | Alternative not taken | Source |
| --- | --- | --- | --- |
| Hold before the question | 1 second on every request | No hold, as in the popup. A repeated `yes` could then answer the next request the moment it appears | Story outcome; operator rule to choose the safer answer |
| Echo and line editing | Both off while the question is open, as in the popup. A typed correction refuses | Canonical mode with echo, which cannot observe a partial line | Story criteria 2 and 3 |
| Input during the quiet window before the question | Refuse | Discard until silent, and then ask | Same |
| Late or missing answer | Denied with a timeout reason, as desktop and popup do. Before, a `yes` after the deadline was reported as the request timeout error, and with no answer the prompt waited without limit | Report the request timeout error | Story criterion 4; sibling backends |
| Terminal hangs up | Prompt failure. An unfinished read was reported as end of input before | Keep the end-of-input denial, although restoration cannot then be confirmed | Story criterion 3; popup rule |
| Approver in the background | Refuse at once | Let job control stop it until it is brought forward | Operator rule to choose the safer answer |
| A stop signal from another process | Neither blocked nor handled. A stopped approver signs nothing. When it continues, the deadline (FR-010) and the settings check (FR-009) still rule. Input that another program read meanwhile is not seen | Detect every stop and refuse the request, although FR-009 and FR-010 already refuse a changed terminal and an expired request | Commission design question 4; FR-009; FR-010 |
| Refused request | One ruling per request. The caller submits again | Ask again on the same request | 027 US2 |
| A second line that arrives after the next request's last clear. Criterion 2 says later input must not answer the next request | It answers the question on screen. A line that arrives before that clear never does, and the hold keeps at least 1 second between an accepted answer and the next question | A code of each request in the answer, which would replace the exact `yes` rule | Story criterion 4 keeps the rule; commission design question 1 decides by arrival before or after the question |
| When the question is written and flushed | When the terminal device has accepted the question text. The last clear follows, and the line is completed after it. What a remote screen has drawn cannot be observed | Wait for the output to drain, which has no bound | Story criterion 3; HF-907 FR-001 |
| Where the last clear falls within the question line | After the question text, up to its colon, and before the space that completes the line. The space only shows that the prompt is listening | Clear after the whole line. No input from before the complete line could then answer, but an answer given as soon as the line looks complete could be discarded without any sign, and the existing terminal test, which answers at that moment, would depend on timing | Story criterion 2; FR-004; commission rule against timing-dependent tests; the existing `/dev/tty` binary test |
| Terminal translations | Off, as in the popup, so that only a typed `yes` reads as `yes` | Keep the settings the terminal had | HF-907 FR-001 and FR-006 |
| Interrupt and end-of-input keys | Honored in input read after the last clear, also when the terminal started with signal keys off. The popup treats the interrupt byte as ordinary input then | The popup rule, which waits for Enter or the deadline on such a terminal | Story criterion 3 |
| Interrupt key at the question | Refuses that request and the approver keeps running. Before, the signal of the key ended the process. A key pressed before the last clear is discarded or refused as other input | Keep the signal, which ends the process without restoring the terminal | Story criteria 3 and 4; popup rule |
| Caller that supplies no timeout | 60 seconds. Only a library caller can do this, since the daemon always supplies the remaining time | Wait without limit | Commission design question 6; desktop and popup default |
| Request timeout of 1 second | Accepted by the command line as before. This prompt can then only refuse | Shorten the hold for short timeouts, or reject the value | Commission boundary: no command line change |
| Outcome line of a refusal before takeover | None. The caller still receives the prompt failure | Write the line there too. A background writer can be stopped by job control, and a held terminal belongs to the other exchange | FR-012 |
| Refusal after the accepted line was begun | Attempt the not-approved line as well | Leave "accepted" as the last line and let the response alone say otherwise | Commission: choose the safer answer |
| The exact answer | `yes` alone. A comment on `TtyPrompt` that describes a code after `yes` is wrong and is corrected | None | 027 FR-003; current reply rule and its tests; story criterion 4 |

### Other callers checked for the same fault

Read from the sources. No desktop dialog was run.

- The terminal opener used by `handfest-approver --prompt tty` has the fault that this change corrects.
- The constructor for a caller-supplied reader and writer reads the same way. No product code gives it a terminal. It keeps its behavior without a terminal guarantee (FR-016).
- The desktop prompt takes the result of a dialog that defaults to deny. It has no terminal input queue and does not use the reply parser. The same fault was not found.
- The automatic selection uses the desktop prompt or the popup and never the terminal prompt.
- The popup shares the reply parser and observes input after the line in a popup that ends with its request, so a later request starts on a new popup. It keeps HF-907 FR-001, which opens its answer interval at the one clear before the question. Only the closing read of its quiet window changes here.
- No other reader of a `yes` answer exists in the workspace sources.
