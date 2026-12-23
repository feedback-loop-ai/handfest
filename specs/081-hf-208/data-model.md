# HF-208 data model

[Plan](plan.md) · [Contracts](contracts/README.md)

## State and constraints

Nothing new is persisted. The ledger layout, the receipt format and the stored rows are unchanged. All state below lives in one wait gate and ends with it.

### Registration entry

| Member | Constraint |
| --- | --- |
| ID | Number of the wait gate in this process and a sequence. Never reused by that gate; unknown to any other |
| Caller | Actor key and optional tenant, compared whole |
| Chain | Owned copy of the verified grants, in the order presented |
| Action, resource kind | Fixed |
| Watched resource | One ID. Ending in `/`, it covers every ID with that byte prefix; else only itself |
| Opened | Wall and monotonic reading |
| In use | True from the end of step 6 to the end of the use |

It holds no permit, view, fact, event, content or lock.

### Transitions

| From | Event | To |
| --- | --- | --- |
| none | `register` passes bounds, source and rows 1 to 8 | open |
| open | Event refusal, lost contact, or a withholding for another reason than below | open |
| open | Permit that passed step 6 | in use, then open |
| open or in use | Cancellation, or the end of the wait gate | gone |
| open | Standing refusal; lifetime; a clock that went back | gone |
| open | A handoff reached the resource gate | gone once the attempt ends, on every way out |

While a handoff runs, its entry can still be cancelled. No other delivery can start, because `deliver` and `handoff` take the wait gate exclusively. A guard object settles the entry on return and on unwinding.

### Bounds

| Value | Constraint | Default |
| --- | --- | --- |
| Open registrations in total | 1 or more | None |
| Open registrations per caller | 1 or more | None |
| Lifetime | Whole seconds, 1 or more. Ends when elapsed time **reaches** it | None |
| Maximum revocation age | Whole seconds, 1 or more. Withholds when an age **is over** it | 1 |

A lapsed entry is removed before a bound is counted.

### Time

A reading is wall seconds and a monotonic duration. Elapsed since an earlier point is the greater of the two differences. The gate keeps the highest wall and highest monotonic value seen. A reading below either is a clock that went back: every entry ends, and no registration opens and no use starts while a clock reads below its mark.

| Age | Counted from |
| --- | --- |
| Stored revocations | The reading that the clock function takes inside the committing transaction |
| Source reading, wall | The time the source states. Later than the wall clock: unreadable |
| Source reading, monotonic | The moment the wait gate asked |

### Revocations

| Set | Life |
| --- | --- |
| Stored | Read and authenticated anew by each transaction and each check |
| `with_revocations` of the gate | As today, for the gate's life |
| Remembered source answers | Union of every answer, for the wait gate's life |
| Judged set of one delivery | Union of the three |

### Concurrency

The table is behind one mutex, held only for map operations: never across a ledger call, a clock, the source or server code. A `Canceller` shares only the table. Everything else is reached through `&mut WaitGate`.
