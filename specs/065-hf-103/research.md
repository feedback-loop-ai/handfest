# Research: HF-103

## Decision

Make each premise observed or controlled. Keep every product value. Details per item are in the [plan](plan.md#inventory).

### Evidence gathered for this design

No Rust target was built or run: the sandbox has no toolchain. What was run:

| Probe | Result | Use |
| --- | --- | --- |
| C program, socket read with `SO_RCVTIMEO`, child sends signals | `SIGCHLD`, `SIGWINCH` by default action: no interruption. `SIGSTOP`, `SIGCONT`: `EINTR` | I-07 |
| Python, `AF_UNIX` socket bound and never listening, descriptor open | `connect` refused | I-04 |
| Python, child listening on port 0; parent matches `/proc/<pid>/fd` socket inodes with `/proc/<pid>/net/tcp` listeners | The child's port found | I-11 to I-13 |
| `strace -e inject=fdatasync:delay_exit=200000` on a small program | 14 ms sync became 202 ms; injection works here | P5 schedules |

From history and records: `bf5bb3f`, `6aa4083`, `0451828` and `e4b2960` already changed I-14, I-19, I-08 and the popup test. `p256-conformance.md` reproduced four ledger tests with delayed syncs before HF-910. Those runs do not show the present state.

## Alternatives

### The simpler alternative: more time and less parallelism

Raise each budget and limit, and run the workspace with `--test-threads=1`. It is a few lines. It hides faults instead of naming them, is excluded by the commission, keeps every outcome dependent on the host, and would not fix the port collisions, the inherited descriptor, the early client EOF or the signal. Rejected.

### Popup deadline (I-01)

| Option | Why not |
| --- | --- |
| Longer child budget | Excluded; above 25 ms left the popup approves |
| `SIGSTOP` and `SIGCONT` the child | Still a timing window; loses the quiet-window detection |
| Name the absolute deadline in a managed attempt path | Still a real window, and expiry is polled before the read |
| Preloaded clock library or debugger injection | The clock is read through the vDSO or direct calls; external tooling in a gate |
| Environment variable or feature in the binary | A test seam that changes behavior |
| Accept either `Ok(0)` or `Ok(4)` | Wider acceptance |
| **Chosen:** split | The real program proves what holds on every schedule; `DirectRun` on a controlled clock proves consumption. Cost: consumption is proven on the production pipeline, not in a separate executable |

### Approver budgets (I-02, I-09, I-10)

A controlled clock exists and reaches `CallerFlow`, `DirectRun`, `Attempt` and `StreamTask`. Tradeoff: three assertions move from the integration target to unit tests, so they no longer go through `TmuxPrompt`'s public constructor. One new public case (`prompt_with_timeout(0)`) keeps the budget override visible there. A clock parameter for `AutoPrompt` was not added: its one test has not failed.

### HTTP addresses

| Option | Tradeoff |
| --- | --- |
| Port from process ID, or bind and drop (today) | Collides |
| Retry on bind failure | A retry |
| A different loopback address per process | Not available by default on macOS; still a choice that can collide |
| Print the bound address from the product | Changes output |
| **Chosen:** child binds port 0, fixture reads it from `/proc` | No choice to collide and no identity question. Linux only; other Unix hosts keep the present probe, named as a limit and unverified. CI tests run on Linux |

### MCP replies

Raising the 500 ms limit was excluded and would still race. Holding client input open until the expected frames arrive matches a client that listens. Tradeoff: these fixtures no longer exercise early EOF by accident; the dedicated EOF tests own it on purpose.

### Ledger

| Option | Tradeoff |
| --- | --- |
| Temporary files in memory only | Removes the slow disk from the proof, not from the fixture; SC-007 asks for disk |
| Retry on busy, or accept busy | Excluded |
| A writer clock override too, and move writer tests into the crate | Fully independent of the disk. Adds a second production seam and copies a large integration rig |
| **Chosen:** reader clock override in-crate; bounded rounds through the public API | Readers in-crate do not depend on the disk at all. Public-API tests still need up to three transactions to finish within 5 s; a disk slower than that is reported busy, which the product documents. They no longer ask a reader to get in during an unbroken run of 30 or 40 writes, which the product does not promise |

The override must not be read as a longer timeout. The budget stays 5 s; the fixture states when the writer releases, which the test is about, instead of hoping the syncs finish in time. The busy cases keep the real clock.

### Source of a lost MCP reply

A product defect would be a reply missing while the client still listens. Reading `session.rs` shows none; the plan requires a trace before any fixture changes and names the stop rule.
