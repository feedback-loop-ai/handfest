# HF-911 research

## Decision

Run a bounded exchange on the controlling terminal, in a new module, on top of HF-907's reply rule, observation, terminal snapshot, flow check and restoration proof. `TtyPrompt::open_dev_tty` keeps its signature and returns a prompt whose channel is that exchange.

### Evidence

Read from the tree at the pinned base plus this change's planning commits:

- `prompt.rs`: the opener and the caller-stream constructor share one buffered reading path; no terminal call is made; the timeout is ignored.
- `tmux_input.rs`: `observe_reply` already decides one reply line, the CR and LF forms, the interrupt byte, the window after `yes` and the deadline, over an `InputSource` trait. Its quiet window ends in the same value as an approval.
- `tmux_modes.rs`: `StreamSnapshot` captures, applies, reads back, restores and verifies; only a verified restoration yields its proof.
- `tmux_stream_identity.rs`: admission requires a native pseudoterminal slave by device number.
- `tmux_stream_owner.rs`: `StreamSlot` frees a reservation only through `cancel` or a restoration proof, so a second user of the type needs both.
- `tmux_terminal.rs`: `require_flowing` refuses a terminal whose output is stopped, before any mode change.
- `daemon.rs`: requests are served one at a time and the prompt receives the remaining request time.

Observed on Linux 7.0 pseudoterminals with throwaway scripts, not with the approver, whose toolchain the design seat does not have:

| Observation | Consequence |
| --- | --- |
| Both opens of `/dev/tty` report one identical device, which is not a pseudoterminal slave number | The popup's admission cannot be reused; admit by terminal attributes |
| Queued input survives the switch from line mode to byte mode, and an input flush removes it, unfinished lines included | Switch modes first, then clear |
| A clear directly after a write by the other end left nothing behind in 5000 trials | No added settling delay; the window before the question covers later delivery |
| A read after the other end closed returns zero bytes | Zero length is a disconnect |
| With a second copy of the other end still open elsewhere, closing one is no hangup. When the last one closes, the hangup event can precede the end: the read after it failed with an I/O error in 68 of 4000 trials. After a settings read had failed, the next read returned zero bytes in 4000 of 4000 | A hangup test waits for a failing settings read before it lets the approver read |
| Asking for the foreground group of a terminal that is not the controlling one fails | The check refuses such a terminal |
| A pseudoterminal does not accept 7-bit or parity framing | The framing guard needs substituted attributes in its test |
| A terminal with stopped output reports no room for output. Clearing software flow control resumes a stop made with the stop key and leaves one made by a program | Check before takeover; takeover alone would undo the first. The guard test uses it, so that a removed check cannot block |
| Setting attributes and flushing input return while another process sleeps in a write to a full terminal; a nonblocking write reports that it would block | No step needs a second thread to stay bounded |
| `/bin/sh` with job control starts a job in the background and brings it forward, and the foreground group can be read from the terminal's other end | The background case of the binary test is ordered by observed state |

Still unproven: that the built approver shows the story's table on the unchanged base. The operator observed it; the first implementation task repeats it before any product change.

## Alternatives

| Alternative | Gain | Why not |
| --- | --- | --- |
| **Simpler: keep the buffered reader and line mode, clear the input queue before the question and poll briefly after the line** | A few dozen lines; echo and line editing stay | Line mode hides an unfinished line, so extra input cannot be observed (FR-006, FR-007). It bounds no wait (FR-010) and controls no terminal translation |
| Run the popup's whole conversation on `/dev/tty` | Least new code | Its admission refuses `/dev/tty`, consoles and serial lines (FR-014). It has one clear, no hold, its own thread and result files, popup diagnostics and no end-of-input key. Changing those would change the popup |
| A second terminal module written for this prompt | No change to shared files | Copies the mode image, restoration and line rule (FR-015) |
| A retained stream thread with a monitor, as in the popup | Survives a system call that never returns | Every call here is nonblocking or immediate; the thread would add ownership states without a case to bound |
| Run the two hangup guards in processes of their own, as one popup test does | Portable, and no other holder can exist | Adds two child-starting cases to the library tests. An observed complete hangup orders the same step without them |
| Wait with `poll`, as the popup does | Wakes on arrival | `poll` does not serve `/dev/tty` on every Unix. The popup already wakes every 5 ms, so a plain pause costs the same |
| A new public type for the terminal prompt | No variant inside `TtyPrompt` | Changes the signature of `open_dev_tty` for library callers |
| Keep the exchange and its test seams inside `TtyPrompt` | One object to test | Trait objects would change which auto traits the public type has. The prompt stores only two descriptors |
| Take over a terminal whose output is stopped | The request is asked instead of refused | Resumes a stop that the principal made and that restoration does not put back |
| Free the slot before the outcome line | A second library caller waits less | That caller's mandate could appear before this exchange's outcome line |
| Reset character size and parity, as the popup does | One image | A serial line with other framing would become unreadable (FR-014) |
| Keep line mode and echo for typing comfort | Corrections work | Cannot observe an unfinished line. Recorded in the specification |
| A code from each request in the answer | A late line cannot answer another request | Replaces the exact `yes` rule, which the brief keeps |
| Drain the output before the question counts as asked | Closer to what is on screen | Unbounded wait |

The chosen design costs a visible change: typing is not shown, a mistyped answer cannot be corrected, each request takes at least one second, and a process killed during a question can leave the terminal to be reset.
