# HF-911 data model

## State and constraints

Nothing is persisted. No request, response, mandate, receipt or ledger field changes.

### Prompt channel

`TtyPrompt<R, W>` holds exactly one of:

| Channel | Built by | Terminal guarantee |
| --- | --- | --- |
| Caller's reader and writer | `TtyPrompt::new` | None |
| `TerminalChannel`: two owned descriptors, and the function that builds the exchange of a call, which only a test can replace | `TtyPrompt::open_dev_tty`, and tests inside the crate | This design |

The channel's descriptors are opened nonblocking, without becoming a controlling terminal and closed on exec, so no signer helper inherits them. Restoration puts these flags back, so every write after it stays nonblocking.

An `Exchange` is built for one call. It holds the descriptor adapter, the clock, the ownership slot and the foreground query. Production uses the system adapter, the monotonic clock, one static slot and the foreground group query.

### Ownership slot

The static terminal slot is a `StreamSlot`, separate from the popup's.

| State | Entered by | A new request |
| --- | --- | --- |
| Free | Start; a refusal before takeover (reservation cancelled); a verified restoration, after the last outcome line is written or given up | Takes it |
| Held | A running exchange, its outcome lines included | Refused |
| Lost | Restoration failed, unconfirmed or terminal gone; a reservation dropped by a panic in restoration or while an outcome line is written | Refused until the process restarts |

A refusal because the slot is held or lost does not change it.

### One exchange

| Value | Constraint |
| --- | --- |
| Limit | One monotonic `Tick`, fixed on entry from the given timeout or 60 s. An unrepresentable limit is an error. Equality is expired |
| Snapshot | Original flags and attributes of both descriptors, taken before any change. Ordinary line discipline required. On Linux the output must be flowing |
| Image | HF-907's faithful input and output image, echo off, one byte per read; character size and parity as found |
| Interrupt and end-of-input bytes | From the saved attributes, absent when disabled there. Signal mode of the start is not consulted |
| Reply | `ReplyBuffer`, at most 1024 bytes |
| Result | Approved, a refusal with its reason, timed out or a failure. It leaves the exchange only after restoration and the outcome line |

Order of states: reserved, admitted, taken over, view shown, holding, silent, question shown, listening, answered, checked, cleared, restored, announced, settled. A step cannot be skipped. A refusal before takeover ends at once and cancels the reservation. A refusal or failure after it goes to the check, clear and restoration.

A later cause replaces an earlier result only as follows:

| Cause | Replaces |
| --- | --- |
| Restoration not verified | Every result, with a failure that keeps an earlier failure's detail |
| Settings differ from the image at the ending, or the ending clear fails | A decision or a timeout, with a failure |
| Limit reached after restoration | An approval or a refusal, with the timeout |
| Accepted line not completed | The approval, with a failure or the timeout |

A failed not-approved line replaces nothing.

Approval requires all of: exact `yes` with its line end; a full window without a further byte, ending before the limit; settings still equal to the image; the ending clear; verified restoration; the clock still before the limit; the accepted line written before the limit.

### Constants

| Name | Value | Origin |
| --- | --- | --- |
| Hold before the question | 1 s | New |
| `QUIET_WINDOW` | 25 ms | HF-907, unchanged |
| Poll pause | 5 ms | HF-907 `POLL_INTERVAL` |
| Bound of a not-approved line | 250 ms from its start | HF-907 `CLEANUP_GRACE` |
| Timeout without a given one | 60 s | `DEFAULT_DESKTOP_TIMEOUT_SECS` |

None of them is configurable.
