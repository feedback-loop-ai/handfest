# HF-911 terminal prompt contract

## Interface

### Inputs

The canonical `WysiwysPromptView`, the remaining request time and the bytes of the controlling terminal. The command line is unchanged.

### Terminal output

In order: a blank line, the view as `format_display` renders it, the notice, a blank line and the question, then one outcome line.

```text
Typing is not shown. Only one answer is read, and only yes approves.

Approve and sign this mandate? [yes/N]: 
```

The final space appears only when the prompt is listening.

The outcome line starts on a new line and ends one:

```text
Accepted. The mandate above is approved for signing.
Not approved: <reason>. Nothing was signed.
```

"Accepted" reports the answer, not the result of the signer. `<reason>` is the denial reason, or the detail of the prompt failure. If the accepted line cannot be completed in time, the not-approved line is attempted after it, and it is the one that holds.

### Outcomes

| Case | `ApprovalPrompt` result |
| --- | --- |
| Exact `yes`, silent window, verified restoration, accepted line written in time | `Approved` |
| Any byte after the reply line, or input in the window before the question | `Denied`: `ambiguous multi-line TTY input rejected` |
| `n` or `no`; empty line; any other line, pasted markers included | `Denied` with the existing reason of the reply rule |
| Reply over 1024 bytes with a line end | `Denied`: `operator input exceeded maximum reply length` |
| Interrupt key on an open reply | `Denied`: `operator interrupted prompt` |
| End-of-input key on an empty or partial reply | `Denied`: `operator closed prompt (EOF)` or `operator closed prompt before newline (EOF)` |
| Deadline at any step, restoration and the accepted line included | `Denied`: `terminal prompt timed out` (new) |
| Not in the terminal's foreground; terminal held or left unrestored earlier; descriptors or settings unobtainable; on Linux, output stopped | `PromptError::Io`, nothing changed, discarded or written |
| Terminal cannot be read, written, set, cleared or restored, hangs up, or its settings changed, whatever the answer | `PromptError::Io` |
| A panic from the takeover to the restoration, the ending checks included | `PromptError::Io` after restoration |
| A panic in restoration or while an outcome line is written | It reaches the caller. Nothing is approved and the process refuses further terminal prompts until it restarts |

A failed or unconfirmed restoration wins over every other result and is always an error. The daemon maps results as before: `Denied` with the reason, or the prompt-failed error code. Only `Approved` reaches the signer, after the terminal is restored.

Opening `/dev/tty` keeps the errors `failed to open /dev/tty for reading` and `failed to open /dev/tty for writing`. New diagnostics name the terminal prompt, never the popup.

### Library

| Item | Contract |
| --- | --- |
| `TtyPrompt::open_dev_tty` | Same signature. Returns the terminal exchange |
| `prompt` on it | 60 s limit |
| `prompt_with_timeout` on it | The given limit |
| `TtyPrompt::new` | Same classification as before, no timeout. Gives no terminal guarantee: no clearing, no window, no mode or deadline handling |

### Guarantee and limits for the documents

The delivered text says that the prompt signs only after one exact `yes` line that it read for the request on screen, that extra input is a refusal, and that input which had reached the terminal by a request's last clear, after its written question text, never answers that request. It claims no more about earlier input. It also says:

- a `yes` that was pasted, sent by a program or injected looks typed;
- input sent before the question was seen but arriving after the last clear counts;
- input that arrives between the last clear and the completion of the question line is read as the answer, although the question does not yet look complete. That lasts while the terminal does not take the last character, at most until the deadline;
- a second line after the 25 ms window does not undo an accepted answer. It is discarded if it arrives before the next request's last clear, and answers that request if it arrives later;
- a paste that pauses longer than the windows can continue as new input;
- another process on the same terminal can read input or change the screen;
- input still in transit when the prompt ends reaches whatever reads the terminal next;
- the accepted line reports the answer; signing can still fail or find the request's time over, and the caller's response says which;
- a killed process can leave the terminal without echo, line editing and signal keys; `stty sane` or `reset` recovers it.

## Compatibility

No change to the command line, socket protocol, signed formats, existing reasons, public types or dependencies. No migration. The desktop prompt behaves as before. So does the popup, except that it reads once more at the end of its quiet window and refuses input that arrived in a stall there.

Visible changes at `--prompt tty`:

- typing is not shown and cannot be corrected;
- each question appears one second after its mandate;
- the interrupt key refuses the request instead of ending the approver; before the question it is discarded or refused like other input;
- a missing answer is refused at the request timeout, and a late `yes` is a denial and no longer the request-timeout error;
- a hangup is a prompt failure and no longer an end-of-input denial;
- an approver in the background refuses instead of being stopped;
- on Linux, a terminal whose output is stopped refuses the request;
- a request timeout of 1 second can only refuse;
- one outcome line follows each exchange that took the terminal.

A caller that typed or piped its answer ahead of the question must now wait for the completed question.
