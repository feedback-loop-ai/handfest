# Data model: HF-103

No stored data, schema, format or migration changes. The model is the state that fixtures observe or control.

## State and constraints

| Fixture state | Order | Constraint |
| --- | --- | --- |
| Controlled approver clock | frozen, then armed or moved by an observed event | It never goes back except where an existing test already sets it. Arming happens only after setup returned |
| Reply consumption | `preloaded` (4 bytes), then `consumed` (0 bytes), then `decided` | The clock moves to 24 ms before the limit on the first sample after the pipe is empty |
| Stale socket | `bound`, never `listening` | No process can connect, whatever inherits the descriptor |
| Peer of a client deadline | `dripping` or `holding`, then `client returned`, then `released` | The peer ends at the client's hang-up, its release or the hang bound; which came first is asserted |
| Child server | `started`, then exactly one of `listening(address)`, `exited(status)`, `expired`; then `killed` if needed; then `reaped(status)` | `reaped` is reached on every path. A failed status check is an error. The address comes only from the child's own sockets |
| Bounded upstream | `accepting`, then `stopped`, then `drained`, then `joined` | Connections queued before the stop are counted |
| Held client input | `script sent`, then `expected frames received`, then `closed`, then `output drained` | A missing frame ends at the hang bound with the frames received so far. An extra frame fails |
| Timed child step | `ready observed`, then `trigger`, then `ended` | Only trigger to ended is under the 5 s limit |
| Ledger reader clock | `held`, `first pause reported`, `writer returned`, `running` | Once running it is the system clock from that instant, so a reader cannot wait more than 5 s after the writer |
| Ledger round | `both at start`, then at most k writer transactions and one reader open-and-audit, then `both at end` | k = 2 for reader tests. A call waits behind at most three transactions. A failed side ends the other at the hang bound |

## Proof record

One entry per item: `item`, `disposition`, `cause as reproduced`, `schedule`, `old result`, `new result`, `load`, `storage`, `runs`, `failures`, `guard removed`, `assertion text`, `restored result`, `log file`. It holds no personal data, key or host path beyond the repository-relative log name.
