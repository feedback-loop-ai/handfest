# Data model: HF-103

No stored data, schema, format or migration changes. The model is the state that fixtures observe or control.

## State and constraints

| Fixture state | Order | Constraint |
| --- | --- | --- |
| Controlled approver clock | frozen, then armed or moved by an observed event | It never goes back except where an existing test sets it. Arming happens only after setup returned |
| Popup reply | `written` (4 bytes), then `consumed` (0 bytes), then `decided` | The clock moves to 24 ms before the limit on the first sample after the pipe is empty and never reaches the limit |
| Stale socket | `bound`, never `listening` | No process can connect, whatever inherits the descriptor |
| Peer of a client deadline | `dripping` or `holding`, then `client returned`, then `released` | The peer ends at the client's hang-up, its release or the hang bound; which came first is asserted |
| Child server | `started`, then exactly one of `listening(address)`, `exited(status)`, `expired`; then `killed` if needed; then `reaped(status)` | `reaped` is reached on every path. A failed status check is an error. The address comes only from the child's own sockets |
| Address sample | `checked(at)`, `scanned`, then `found`, `stale` or `none` | `stale` leads to another status check and scan within the original budget |
| Bounded upstream | `accepting`, `stopped`, `drained`, `joined` | Connections queued before the stop are counted |
| Held client input | `script sent`, `expected frames received`, `closed`, `output drained` | A missing frame ends at the hang bound with the frames received so far. An extra frame fails |
| Timed child step | `ready observed`, `trigger`, `ended` | Only trigger to ended is under the 5 s limit |
| Ledger reader clock | `at start`, `first pause` (start + `HOLD`), `writer returned`, `running` | Once the writer returned, only the pauses of the reader move it. It never reads the system clock, so a stall of the host takes nothing of the 5 s |
| Ledger round | `read held`, `write pending` (waiting at `BEGIN EXCLUSIVE`; new reads refused), `reader refused` (a pause seen), `released`, `second write`, `both met` | `released` follows only `reader refused`. At most two writes a round: the second at the reader's next gate entry (I-22, I-23) or straight after the first (I-25). A failed side ends the other at the hang bound |
| Managed popup clock (S-21) | `frozen`, then either `question shown` and `at the limit`, or `waiting observed` (20 further samples in state `W`) and `closed` | The fixture moves the clock or the state only after what it waits for was seen. In the second case the clock never moves |
| `AutoPrompt` clock | `limit taken`, `detection advances`, `discovery` or `expired` | Only the detector advances it. A read after return equals start plus the detection |
| Proxy session end | `Ok` (after client EOF only) or a typed error | With input open, a missing owed reply is *lost* (the session goes on, ends `Ok`, ends for no named cause, or ends with an error that the fixture did not provoke): the work stops. Otherwise delivery is *left uncertain* and is listed |
| Drain test (S-20) | `request`, `end of input`, `deadline armed`, `writer failure published`, `event received`, `step` | The event is received without a deadline, so no limit can expire |
| Timed `round12` and `S-15` child | `spawned`, `upstream marker`, `trigger`, `ended` | The fixture writes nothing before the marker; the marker wait has its own hang bound |

## Proof record

One entry per item: `item`, `disposition`, `cause as reproduced`, `schedule`, `old result`, `new result`, `load`, `storage`, `runs`, `failures`, `guard removed`, `assertion text`, `restored result`, `log file`. Contention changes add `evidence`, `overlap` and `no longer exercised`. No entry holds personal data, a key or a host path beyond the repository-relative log name.
