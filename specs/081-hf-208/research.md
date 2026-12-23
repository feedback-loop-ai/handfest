# HF-208 research · Choices and rejected alternatives

[Plan](plan.md) · [Specification](spec.md)

## Decision

A wait gate in `handfest-pep` owns one resource gate and an in-memory table. A delivery is one whole resource gate call with one more judgment of its committed inputs before the use. An idle check reads revocations without the exclusive lock and writes only to record an ending.

### The simpler alternative

The server keeps its own loop and calls `ResourceGate::enforce` for each event. It adds no library code. It already gives a decision, a receipt and a charge for each delivery, and sees every revocation recorded in the ledger before the commit.

It is not enough for the commissioned outcomes:

| Need | With `enforce` alone |
| --- | --- |
| End an idle wait after revocation | No call runs, so nothing ends. A call for each waiter would record and charge. |
| Bound the age of the revocation state | None. A slow commit can be followed by a use after expiry. |
| A revocation source outside the ledger | Set once per gate, with no time and no failure. |
| A failed fact source for grants without facts | The use runs. |
| Bounds, lifetime, cancellation, clocks | Each server writes its own, with no tests. |
| A handoff attempted once | Not expressed. |

The design keeps what the simple form does well: the order and the judgment are the gate's.

## Alternatives

| Question | Alternative | Why not, and its cost |
| --- | --- | --- |
| Step 6 needs the committed inputs | A ledger wrapper and shared cells capture them, leaving `resource.rs` untouched | State passes through side channels, with an ordering between wrapper and closure that the types do not show, and the wait gate still needs its own way to the ledger for registration and checks. |
| Same | The wait gate calls the four ledger methods itself | A second copy of the order, which the next change to the gate can miss. |
| Same (chosen) | Move the body of `enforce` into `run_order` | Edits a function that other stories may edit; a merge conflict is visible and the existing tests cover it. |
| Reading stored revocations | Require `ReceiptLedger` as a whole | No new trait, but a resource backend and every test double must implement unrelated writers. |
| Reading stored revocations | A new method on `ResourceLedger` | Breaks every implementation of a public trait and edits the record path. |
| Registrations | Store them in the ledger | Survives restart and can be audited. Needs a ledger schema change and a migration, an operator decision; no delivery would rest on the record. |
| After the commit | A second exclusive transaction before the use | Moves the start of the window and leaves it open; one more exclusive lock per event. |
| After the commit | Hold the ledger lock through the use | Closes the window but runs server effects under the lock and blocks every writer, the revoker included. |
| Idle check | `screen_resource` in the ledger for each entry | One exclusive lock per waiter per round. |
| Idle check | A thread and timer in the library, with a waker | A thread of its own and a callback into server code; outside the commission. |
| Idle check | End waits only at the next event | A revoked caller keeps waiting. |
| Later events | A cheaper check of revocations only | A second judgment that misses expiry, facts and limits. |
| Latency | Default zero, or finer than a second on the monotonic clock | No delivery meets zero; a monotonic clock alone can stand still across a suspend. |
| Source answers | Use only the latest answer | A source that loses an entry would restore a revoked grant. Remembering costs memory in proportion to real revocations. |
| A refused answer (too old, or a later stated time) | Forget its revocations, as it counts as unreadable | A later answer that omits one could then restore a revoked grant. Keeping them can only refuse. |
| Clock on which an answer is judged | The reading taken before asking | An honest source that states the time of its answer would be refused when the second turns, and a slow answer would pass as young. |
| Step 6 causes | Stop at the first one, as a chain of early returns | An expired grant behind an old reading would keep its registration. |
| Reporting endings | Build the list inside each call only | A panic in server code after an ending would lose it, and the server could not wake that caller. |
| Check with two failures | One `failure` field | A failed source and a failed record can occur together, and one would be hidden. |
| Check without its source | Judge nothing | A revocation that the ledger holds would wait for another system to return. |
| Panic in a handoff before the gate is asked | Keep the registration, as nothing was asked | The specification closes a handoff on a panic. |
| Failed record in a check | Try every other refused entry too | Keeps more evidence, and a locked ledger then costs one bounded wait for each waiter before the server can wake anyone. |
| A clock that went back | Withhold until it has caught up | Keeps waits over a small correction and trusts the later readings. |
| Refused handoff | Keep the registration | "At most once" would then depend on knowing that no use ran. |

### Choices that embedders see

The safer side was taken in each. A trust refusal ends a registration and an event refusal keeps it, also at step 6, where the ledger then holds no denial for the ending. A check judges on the ledger while the revocation source is away. The revocations of a refused answer count. A wall clock that jumps forward and is then corrected leaves the wait gate refusing until real time passes the mark; the server can build a new one. The revocation source cannot withdraw a revocation. An exhausted call counter ends a registration, which would also hold for a window of HF-206. A check that cannot record still ends.

### What needs an operator decision

Nothing in this design. A later wish for audit of registrations, cancellations or withheld permits needs a new record or receipt field. That changes the ledger layout or evidence bytes, and the [clarifications](spec.md#clarifications) list it as not shown.
