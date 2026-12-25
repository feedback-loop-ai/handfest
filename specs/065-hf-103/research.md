# Research: HF-103

## Decision

Make each premise observed or controlled. Keep every product value. Details per item are in the [plan](plan.md#inventory).

### Evidence gathered for this design

No Rust target was built or run: the sandbox has no toolchain. What was run, with output under `.brokkr/state/hf103/logs`:

| Probe | Result | Use |
| --- | --- | --- |
| C program, socket read with `SO_RCVTIMEO`, a child sends signals | `SIGCHLD`, `SIGWINCH` at default action: no interruption. `SIGSTOP`, `SIGCONT`: `EINTR` | I-07 |
| Python, `AF_UNIX` socket bound and never listening, descriptor open | `connect` refused | I-04 |
| Python, child listening on port 0; parent matches `/proc/<pid>/fd` socket inodes with `/proc/<pid>/net/tcp` listeners | The child's port found | I-11 to I-13 |
| Python SQLite 3.46.1: one connection holds a read, a second starts `BEGIN EXCLUSIVE` | A zero-wait third read is refused while the writer waits; no journal file exists yet; the writer commits after release | Ledger rounds observe the refusal, not the journal |
| `strace -e inject=fdatasync:delay_exit=200000` | 14 ms sync became 202 ms | Sync-delay schedules |
| Text search for MCP tests that end client input and expect a reply | Up to 56 functions, helpers and local refusals among them | S-14 |
| `python3 -I scripts/check-hf2*-documents.py` | Seven pass at the base | Regression check for FR-021 |

For the revision that follows the spec's definition of a lost reply, only source and records were read: the error ends of `session.rs`, `transport.rs` and `proxy.rs`; the signal handlers that the approver library compiles (none); the explicit drain limits of the MCP fixtures; and the recorded failures of `p256-conformance.md`.

From history and records: `bf5bb3f`, `6aa4083` and `0451828` repaired I-14, I-19 and I-08. `e4b2960` changed the popup deadline test and left its budget race. `p256-conformance.md` reproduced ledger failures with delayed syncs before HF-910; those runs do not show the present state.

## Alternatives

### The simpler alternative: more time and less parallelism

Raise each budget and limit and run the workspace with `--test-threads=1`. It is a few lines. It hides faults instead of naming them, is excluded by the commission, leaves every outcome dependent on the host, and fixes none of the port collisions, the inherited descriptor, the early client EOF or the signal. Rejected.

### Popup deadline (I-01)

| Option | Why not |
| --- | --- |
| Longer child budget | Excluded; above 25 ms the popup approves |
| `SIGSTOP` and `SIGCONT` the child | Still a timing window |
| Preloaded clock library or debugger injection | External tooling in a gate; the clock is read through direct calls |
| Environment variable or feature in the binary | A test seam that changes behavior |
| Accept `Ok(0)` or `Ok(4)` | Wider acceptance |
| **Chosen:** split | The real program proves what holds on every schedule; `DirectRun` on a controlled clock proves consumption. Cost: consumption is proven on the production pipeline, not in a separate executable |

### Approver budgets (I-02, I-09, I-10)

A controlled clock already reaches `CallerFlow`, `DirectRun`, `Attempt` and `StreamTask`. Tradeoff: assertions move from the integration target to unit tests and no longer pass through the public constructor. One public case (`prompt_with_timeout(Duration::ZERO)`) keeps the per-call override visible there. `AutoPrompt` builds its own clock and fixes its limit before detection, which `CallerFlow` cannot show.

| Option for `AutoPrompt` | Tradeoff |
| --- | --- |
| Keep the real 500 ms, since it has not failed | Same cause as I-02; FR-014 repairs it |
| A larger budget | A longer timeout as the cure |
| Assert the remainder through `CallerFlow` only | Never catches a limit taken after detection |
| **Chosen:** a private `run_on(clock, …)` | One production function is split. No public change and no new branch |

### HTTP addresses

| Option | Tradeoff |
| --- | --- |
| Port from the process ID, or bind and drop (today) | Collides |
| Retry on a bind failure | A retry |
| A loopback address per process | Not available by default on macOS; still a choice that can collide |
| Print the bound address from the product | Changes output |
| **Chosen:** the child binds port 0 and the fixture reads it from `/proc` | No choice to collide and no identity question. Linux only; other Unix hosts keep the present probe, named as a limit and unverified |

### MCP replies

| Option | Tradeoff |
| --- | --- |
| A longer shutdown window in the fixtures, as the trust and window fixtures already do | A longer timeout as the cure, which the commission excludes |
| Repair only the three fixtures that have failed | Leaves the same cause in the rest of the family |
| **Chosen:** hold client input until the expected frames arrive | Matches a client that listens. Cost: many fixtures change, and they no longer meet early EOF by accident. The dedicated EOF tests own what a limit does. They set limits of their own or, as I-18, pass with any limit below 5 s. The default of 500 ms had no owner but those accidents, so it gets [one case](plan.md#the-default-drain-limit) |

[Schedule E](plan.md#schedule-e) was chosen over delaying each fake upstream: it is one disturbance for the whole family, including the binary tests, and needs no edit of a fixture.

| Form of the delay | Tradeoff |
| --- | --- |
| Every upstream line, 100 ms (earlier draft) | A fixture with 1,024 notifications needs 102 s and fails for the delay alone, so neither proof can be made for it |
| The first upstream line only | A fixture that ends its input after an early reply is left to chance |
| **Chosen:** an answer of the upstream is held until the client's end of input is in the channel, or 100 ms, once for all client frames read since the last hold | The order in the channel decides, not the time. Membership starts from what the session reports, so a fixture that asserts nothing about a lost reply is found too. Tests of a silent upstream report as well and are listed as expected |

### Start of the upstream (S-22) and the cancellation limit (S-23)

| Option | Tradeoff |
| --- | --- |
| A longer grace for the upstream after the end of input | A product time changed for a test |
| Accept a missing start file | The controls would no longer show that an accepted run starts the upstream |
| **Chosen (S-22):** the fixture waits for the file with its input open | The proxy does not end while its client is there, so no budget covers the start |
| Hold the input of the limit case open until the limit error arrives | Without effect: the reused id is answered first when the last cancellation is queued |
| **Chosen (S-23):** send the last two frames after the upstream has received all earlier ones | Nothing is pending, so the outcome does not depend on the speed of the writer |

### Expiry of the managed popup (S-21)

| Option | Tradeoff |
| --- | --- |
| A longer budget | A longer timeout as the cure; the start of a process has no bound that a budget can promise to outlast |
| Accept more states from the real program | Wider acceptance |
| A clock argument of the program | Product surface for a test |
| **Chosen:** the real program keeps what holds at every step, the rest moves to the existing three-role fixture on a frozen clock | One more test file, because the present one is full |

### Drain test (S-20)

| Option | Tradeoff |
| --- | --- |
| A longer or unlimited drain limit on the `run` call | A longer timeout as the cure |
| Deliver the client's end of input only after the writer failed | The failure is then before the end of input, which is another case |
| A new production hook or clock | A seam where the session's own steps already let a test hold the order |
| **Chosen:** move to the session's unit tests and receive the event without a deadline | Exact and without time; it no longer goes through `run`, whose loop the neighbouring cases cover |

### Ledger

| Option | Tradeoff |
| --- | --- |
| Temporary files in memory only | Removes the disk from the proof, not from the fixture |
| Retry on busy, or accept busy | Excluded |
| A writer clock override, with writer tests moved into the crate | Independent of the disk; a second seam and a copied integration rig |
| Barriers only at the ends of each round | Simple, but whether a read overlaps a write is left to scheduling |
| Release the pending write when the reader announces its call (earlier draft) | The same fault: a reader descheduled there can first try after both writes, and removal of the wait then passes |
| **Chosen:** release it only after the read gate's override saw the reader refused; rounds move into the crate | Overlap is observed in every round. I-22, I-23 and I-25 leave the integration targets, but call the same public functions. They still need a transaction or two to finish within 5 s, which the product documents as busy on a slower disk. They stop asking a reader to get in during an unbroken run of 30 or 40 writes |

For the snapshot subject (I-22, I-23) the second write is made at the reader's next gate entry rather than back to back. Back to back, a split snapshot is caught only if the write falls between the two halves by chance.

The override is not a longer timeout: the wait stays 5 s, and the fixture states when the writer releases.

### Source of a lost MCP reply

A product defect is a lost reply in the sense of the specification. Reading `session.rs` shows none behind the recorded failures, which all took an `Ok` end. It does show error ends that leave a permitted and charged call unanswered while input is open. They leave delivery uncertain, and are listed, not repaired; the [plan](plan.md#cause-of-the-missing-mcp-replies) holds the list and the stop rule, and requires a trace before any fixture changes.

### Source of a lost reply: what decides the class

The specification, not this design, separates a lost reply from delivery left uncertain. The design's part is the list of ways in the [plan](plan.md#cause-of-the-missing-mcp-replies) and the trace that checks the three recorded failures before a fixture changes. The simpler reading, that every reply missing with input open stops the work, would hold this story on documented behavior of `main` that it does not touch; the specification rejects it and says that no operator has ruled.
