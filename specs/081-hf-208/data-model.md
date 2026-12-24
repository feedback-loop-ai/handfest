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
| open | Standing refusal, recorded or at step 6; lifetime; a clock that went back | gone |
| open | A handoff reached the resource gate, or panicked at any point | gone once the attempt ends, on every way out |

While a handoff runs, its entry can still be cancelled. No other delivery can start, because `deliver` and `handoff` take the wait gate exclusively. A guard object settles the entry on return and on unwinding.

### Bounds

| Value | Constraint | Default |
| --- | --- | --- |
| Open registrations in total | 1 or more | None |
| Open registrations per caller | 1 or more | None |
| Lifetime | Whole seconds, 1 or more. Ends when elapsed time **reaches** it | None |
| Maximum revocation age | Whole seconds, 1 or more. Withholds when an age **is over** it | 1 |

A lapsed entry is removed before a bound is counted.

### Endings not yet reported

A list in the table of `(ID, cause)`. Every ending other than a cancellation and the end of the wait gate appends to it. `register`, `deliver`, `handoff` and `check` take the whole list into their result. It holds at most one item for each entry that was opened and not yet reported, so a panic leaves it for the next call. A cancelled entry is never listed.

### Time

A reading is wall seconds and a monotonic duration. Elapsed since an earlier point is the greater of the two differences. The gate keeps the highest wall and highest monotonic value seen, from a first reading when it is built. A reading below either is a clock that went back: every entry ends, and no registration opens and no use starts while a clock reads below its mark. The reading may be taken inside a ledger transaction, so it only sets a flag; the flag stays until a call has ended every entry for it.

| Age | Counted from |
| --- | --- |
| Stored revocations | The reading that the clock function takes inside the committing transaction |
| Source reading, wall | The time the source states. Later than the wall clock: unreadable |
| Source reading, monotonic | The reading taken just before the wait gate asked |

Stated time and age of an answer are judged first on a reading taken after the source answered. A source reading's age is taken again at step 6.

### Revocations

| Set | Life |
| --- | --- |
| Stored | Read and authenticated anew by each transaction and each check |
| `with_revocations` of the gate | As today, for the gate's life |
| Remembered | The `with_revocations` set and every answer of the source, one refused for its age or time included, for the wait gate's life |
| Judged set of one delivery or check | Union of the stored and the remembered |

### Concurrency

The table is behind one mutex, held only for map operations: never across a ledger call, a clock, the source or server code. A `Canceller` shares only the table. Everything else is reached through `&mut WaitGate`.
