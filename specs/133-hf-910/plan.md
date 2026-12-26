# HF-910 plan: read a ledger beside a healthy writer

## Approach

### State of the checkout

Run `hf-910-residual-correction-make--f463a9a4` implemented the first design. Run `hf-910-residual-correction-make--a8f04dd6` finished its 26 tasks and was reviewed at `26f7d9c`. Later runs wrote and checked the six changes below, through `70e066e`, and ended when main was merged into the checkout.

That code, with main `c529404` merged, is the starting point (`4a4277b`), and none of the six changes is in it. `writer_lock.rs` still answers `Unknown`, `decide` (`read_gate.rs`) still accepts it for an open reader at once, `preflight.rs` still holds `ACTIVE_HANDLES` across disk calls, and `handle_registry.rs` does not exist. The design pass of `1f4d3da` compared the six changes with the merged source, kept their mechanism and added what the merge changed ([Integration](#integration)). Later passes added the [list of the cases that become refusals](#cases-that-become-refusals), an open reader whose [ledger file is moved or removed](#an-open-reader-after-its-file-is-moved-or-removed), and the tests for them.

This pass follows the specification as of `f2075dd`, which carries the four points the operator settled after the analysis of `d401525` (G to J) and the merge of main `0be4a67`. The ledger crate has not changed since `4a4277b`. One mechanism is added, [a descriptor check after a required rollback](#a-required-rollback-under-a-descriptor-shortage) (G). H, I and J add assertions and correct text. No planned path changes.

The analysis of `de0f08a` returned that draft to design with one low and three info findings. The descriptor check now refuses for a shortage only, and two statements now carry their conditions ([findings](#findings)). The fourth finding is about task order and belongs to the tasks phase ([research](research.md#findings-of-the-analysis-of-de0f08a)).

| Change | Finding | Requirement |
| --- | --- | --- |
| [An inconclusive lookup no longer decides](#writer-lookup-and-what-one-call-has-shown) | A, D | FR-002, FR-006, FR-015 |
| [Lookups are spaced 1 ms apart, the passes are not](#lookup-cost) | F (cost) | FR-017 |
| [The report at the bound follows SQLite's answer](#the-report-at-the-bound) | clarification of the specification | FR-005 |
| [No disk call under the process-wide lock](#descriptor-registry-without-disk-calls) | B | FR-016 |
| [Descriptor shortage and journal header reads](#descriptor-shortage-and-journal-header-reads) | E, F | FR-005, FR-009 |
| [A required rollback counts only while a descriptor can be opened](#a-required-rollback-under-a-descriptor-shortage) | G | FR-005 |
| [Two test premises](#test-premises) | C, F | FR-018 |

### Current behaviour (base `4e64623`)

- `open_read_only` (`crates/handfest-ledger/src/sqlite.rs`) calls `open_read_only_guarded`, which calls `check_rollback_journal_sidecar_in` (`crates/handfest-ledger/src/preflight.rs`) before SQLite opens. That check calls a journal hot when any of its first 28 bytes is non-zero, ignores locks and refuses after 500 ms.
- The same open then runs two autocommit reads (`PRAGMA journal_mode` and the `sqlite_master` probe), each with its own 5 s SQLite busy wait.
- Read operations on an open reader (`crates/handfest-ledger/src/audit.rs`, and the revocation reads in `sqlite.rs`) run no journal check. They wait with SQLite's default busy handler, whose sleeps grow to 100 ms.
- Writable handles (`SqliteLedger::init` in `sqlite.rs`) wait with the same handler, through a 5 s `busy_timeout`.

### Causes

| ID | Cause | Standing |
| --- | --- | --- |
| C1 | A live uncommitted writer holds a journal whose magic is zeroed and whose remaining header is not. Preflight refuses it as requiring recovery. | Confirmed on the base by the Rust controls. |
| C2 | A reader or writer misses the short gaps between back-to-back transactions because it sleeps up to 100 ms between attempts. | Confirmed on the instrumented base. |
| C3 | With a writable handle in the process, `maybe_defer_fd` keeps every probed journal descriptor, so journal generations exhaust the cap of 64. | Confirmed on the base by a failing test. |
| C4 | An open reader meeting a persisted hot journal reports `Storage`, or reads through it when the magic is zeroed. | Confirmed on the base by the Rust controls. |
| C5 | At `26f7d9c`, `decide` (`read_gate.rs`) accepts `UnprovenShared` for an open reader on the first such pass and clears the recovery record. `/proc/locks` is read about a page at a time, so one lookup can miss the reader's own lock on a host that can prove absence. | Confirmed by the campaign logs and the source. The page-at-a-time cause is as far as established. |
| C6 | At `26f7d9c`, `ACTIVE_HANDLES` is held across journal and header stat, open, read and close, the retained-descriptor `fstat`s and both `open_conn`s. | Confirmed from `preflight.rs`. A proven contributor to the ceiling overruns, not shown to be the only cause. |
| C7 | At `26f7d9c`, `decide` names every `Unheld` pass at the deadline busy, also one on which SQLite granted the read and the recovery record is young or absent. | Confirmed from `read_gate.rs` and the test `deadline_reports_what_the_last_pass_saw_and_never_shortens_recovery`. |

### Design kept from the first design

1. **Structural preflight first.** `open_read_only_guarded` runs the journal probe before SQLite opens, so symlinked, non-file, unreadable and database-header journals are refused at once. The gate runs the same probe on every pass, so an open reader refuses them too.
2. **Gate.** `read_gate.rs` loops under one deadline, entry plus 5 s. Each pass probes the journal, tries SQLite's SHARED lock in a deferred transaction with a zero busy timeout, [checks for a free descriptor](#a-required-rollback-under-a-descriptor-shortage) if SQLite requires a rollback and, for a hot journal and when a [lookup is due](#lookup-cost), asks `writer_lock.rs` who holds it. A transaction that is not accepted rolls back before the pause.
3. **Recovery established.** Two observations count, each with the same journal stamp probed before and after: SQLite answers `SQLITE_READONLY_ROLLBACK` and no writer is listed, or SQLite grants SHARED and the lookup proves absence. `Integrity` "requires recovery" needs 500 ms between the first and a later one with nothing against it. The deadline never shortens this.
4. **Deadline.** A pass at or after it that neither returns a transaction nor completes item 3 names the result by [SQLite's answer on that pass](#the-report-at-the-bound).
5. **Scope.** `open_read_only` passes the gate as a new open and every read on its handle as an open reader. Writable handles skip it.
6. **Poll interval.** Every retry asks again after 50 µs, the operator's decision 1 of 2026-12-22.
7. **Descriptor rules.** Which raw descriptors are retained, the cap, the second set for open readers and the release of unlinked files are in `data-model.md`.

The pass table is in `data-model.md`. `decide` stays a pure function of one pass, the caller kind, what the call has shown, the instant and the deadline.

### Writer lookup and what one call has shown

`writer_of(file, shared_held)` in `writer_lock.rs` splits today's `Unknown` into the reasons the specification separates.

| Answer | Condition | Kind in the specification |
| --- | --- | --- |
| `Held` | a granted `WRITE` line in SQLite's lock bytes | conclusive |
| `Absent` | no writer line, the initial PID namespace, and the same read lists this process's SHARED lock | conclusive (proof of absence) |
| `Unprovable` | no file identity, no table or namespace link (not found or not permitted, every non-Linux target), or another namespace | permanently unavailable by environment |
| `OwnLockMissed` | provable environment, `shared_held`, own lock in none of three reads | inconclusive, counts toward repetition |
| `NoReadLock` | provable environment, `shared_held` false, own lock not listed | inconclusive, never counts |

Per read: a missing table gives `Unprovable`; a writer line gives `Held`; an unprovable environment gives `Unprovable`; the own lock gives `Absent`; without SHARED, `NoReadLock`; otherwise read again, then `OwnLockMissed`. Errors other than not found and permission denied stay `Storage`.

The gate keeps one value per call, `Shown`, which only moves forward:

| `Shown` | Meaning | Set by |
| --- | --- | --- |
| `Nothing` | no lookup has counted | start |
| `MissedSince(t)` | only `OwnLockMissed` has counted, first at `t` | `OwnLockMissed` while `Nothing` |
| `Writer` | a lookup listed a writer | `Held`, unless already `Absence` |
| `Absence` | a lookup proved no writer existed | `Absent`, even if the journal then changed |

An **open reader** given a hot journal, a granted SHARED lock and no listed writer now accepts only when:

- the answer is `Unprovable` and `Shown` is not `Absence` (at once, the base result); or
- the answer is `OwnLockMissed` and `Shown` is `MissedSince(t)` with `now - t >= 500 ms`, which takes at least two lookups.

Otherwise it waits, and at the deadline it fails as writer not established. A new open never accepts such a pass, as before.

The **recovery record** gets two added rules. An inconclusive granted pass keeps the record of the same stamp if `Shown` is `Absence`, and clears it otherwise: a granted lock contradicts a record that rests only on SQLite's rollback answer, and then no proof of absence exists to be lost. Only an unheld pass (item 3) can report recovery, so a kept record never produces a report by itself. Clean, busy, listed and changed-journal passes clear it as before. A pass that [made no lookup](#lookup-cost) follows the same rule by its answer: granted, it is treated as an inconclusive granted pass; refused with a required rollback, it keeps the record of the same stamp and starts none.

So the abandoned journal of finding A, on a host that can prove absence, is refused 500 ms after the first proof however the misses fall. A healthy writer that a lookup lists with SHARED granted is accepted at once. A healthy writer that lookups sometimes miss is reported as needing recovery only if every conclusive lookup across 500 ms missed it, at least two of them.

**What remains.** A table that omits the reader's own lock from every lookup of the grace cannot be told from one that never lists it, and an open reader then returns the snapshot. With lookups 1 ms apart a grace holds at most 501 of them, each of up to three reads. That still holds where the reads miss the own lock. Where they do not, the [later change](#later-change-the-table-is-read-more-rarely) leaves about 20 reads of the table in a grace, and direct questions beside them. A wait whose passes and lookups do not stall is expected to make close to one a millisecond, because passes follow each other every 50 µs plus their own cost. That is an expectation from the design, not a measurement; SC-013 records the measured rate. Stalled lookups or passes can leave as few as two, and so can a stretch that SQLite answers busy, because a busy pass makes no lookup: a miss before the stretch and one after it, 500 ms apart, meet the rule, although only the second may concern the journal then on disk. Restarting the count after a busy pass or on a new journal was not chosen. The specification counts the evidence over the call, and a reader on a filesystem with permanently unavailable evidence would then be refused beside back-to-back writers, against FR-007. No probability is claimed.

The `begin` wiring becomes observable (finding D). If the gate passed `false` for a held lock, the answer would be `NoReadLock`, which never counts, and an open reader beside a table without its own lock would fail at 5 s instead of returning the snapshot after 500 ms. Passing `true` for a lock not held only costs two extra reads and changes no verdict: it is an equivalent mutation.

### Lookup cost

A lookup is one `readlink` and one to three reads of `/proc/locks`. At `26f7d9c` every hot pass made one, with 50 µs sleeps between passes, and the review saw lookups stall for up to 230 ms under load.

The lookup is rate-limited and the pass is not. A call records when its last lookup began. A pass with a hot journal and a granted or rollback-required answer asks only if the call has made no lookup yet or 1 ms has passed since that instant. Otherwise the pass is `Unasked`, with the journal stamp and whether SQLite granted the read. So a call makes at most one lookup per millisecond waited, plus the first, and every retry still follows after 50 µs (FR-017, operator decision 1).

An `Unasked` pass observes no writer. It carries no transaction, so it cannot accept by construction; it does not change `Shown`, cannot report recovery, and treats the recovery record as said [above](#writer-lookup-and-what-one-call-has-shown). A later pass with a clean probe and a granted read is accepted without any lookup, so a waiting reader meets the gaps between back-to-back transactions as often as at `26f7d9c`. Recovery is reported at most about 1 ms later.

A longer interval than 1 ms was not chosen, because fewer lookups widen what remains above. Sleeping until the next lookup is due (the design of `ff48fed`) was not chosen: it makes a reader that SQLite refuses with a required rollback, and a new open waiting on a journal with unprovable evidence, ask for the lock every 1 ms ([research](research.md#alternatives)).

### Later change: the table is read more rarely

Each read of `/proc/locks` holds up every file lock of the host. A waiting call still makes a lookup when 1 ms has passed since the last one began, and none while a lookup is running: a read of the table can block it for 15 ms and longer. The lookup now asks direct questions about the one file, and reads the table only when that is due. They are asked in this order.

1. **Does another process write?** `F_GETLK` for a read lock on SQLite's lock bytes, at every lookup. Only a write lock blocks it. The answer covers every PID namespace and cannot omit a lock that is held. The registry keeps the one descriptor of the ledger that this needs, because closing it would drop SQLite's locks. A handle whose path once named another file asks no more, so a replaced ledger costs it at most one descriptor, and that only if the path changes between the check and the open.
2. **The table**, as before. It alone can prove absence, so the direct answers only ever establish a writer.
3. **Does this process write?** `F_GETLK` does not report locks of its own process. `/proc/self/fdinfo` lists them, one descriptor at a time, so the answer takes about 8 µs for each descriptor that the process has open. It is asked only after a read of the table that names no writer and would let the table wait. A read that misses the own lock, and every read where the first question has no answer, is repeated after 1 ms instead, so this cost never thins out the evidence there.

The time between two reads of the table doubles from 1 ms to at most 32 ms while the journal stays the same. It stays at 1 ms where a direct question has no answer, and after `OwnLockMissed`, because an open reader is admitted when every read of a grace misses its own lock. Recovery still needs two reads of the table 500 ms apart. The read that can confirm it is made as soon as the grace is over, and the table is asked at once when a writer that the kernel named is gone.

A read of the table takes longer when the last one is some time ago, so the wait for recovery grew by the time of one or two reads. An interrupted writer is therefore named a little less late in a call. With a writer that blocked readers and was killed during the 5 s, eight calls each: at 4,480 ms all were told `requires recovery` before the change and got the storage error of the 5 s after it; at 4,470 ms all were told `requires recovery` on both, and at 4,490 ms none. The next call reports the recovery.

The longer interval alone was measured and rejected, for the reason given above: beside a live writer and under heavy lock traffic it refused more healthy reads than the 1 ms did ([figures](../../docs/reference/test-determinism-delivery.md#the-repair-of-this-limit)).

### The report at the bound

At or after the deadline a pass that neither returns a transaction nor reports recovery is named by what SQLite answered on it (FR-005).

| SQLite on the last pass | Passes | Result |
| --- | --- | --- |
| refused: busy | `CleanBusy`, `HotBusy` | `Storage`, `ledger busy:` |
| refused: rollback required | `CleanRollback`, `ListedRollback`, refused `Unheld`, refused `Unasked` | `Storage`, `ledger busy:` |
| granted | `UnprovenShared` (new open), granted `Unheld` (young record, no record or changed stamp), granted `Unasked` | `Storage`, `writer not established:` |

`Unheld` therefore says whether SQLite granted the read. An absence of writers seen for less than the grace establishes nothing, so a call whose proof arrives late ends as writer not established, not as busy and not as recovery.

### Descriptor registry without disk calls

The protection stays: **no raw descriptor of a file is closed while a handle registered for that file exists.** Today the global mutex enforces it by being held across the disk calls. In the new form that mutex guards memory only. Each file identity with a retained descriptor, or with a raw access, close or first registration in progress, has its own mutex, the **slot**, which owns the retained descriptors of that file.

The revision of `57d8826` used a claim per inode and shared (`Arc`) descriptors. The tasks phase showed that it could close a descriptor after its claim had ended and so drop SQLite's lock (T1), that its drain held every inode at once (T2) and that it misstated the cap (T3). A descriptor now never leaves its slot and is never shared, so it can be reached and closed only through the slot's guard.

| Level | Holds | Rule |
| --- | --- | --- |
| Registry, one mutex per process | counts, `active_writers`, the number of descriptors each inode retains in each set, reservations, the slot map | memory only |
| Slot, one mutex per inode | the retained descriptors, both sets | taken for that file's disk calls |

- **Path resolution.** Every canonicalize, `stat` and `symlink_metadata` runs with no registry lock: both inspections of the ledger path in the read-only open, and the canonicalize and metadata read of the writable open.
- **Lock order.** A thread may take the registry mutex while it holds a slot. It never waits for a slot while it holds the registry mutex, and never holds two slots.
- **Slot lifetime.** A slot reference is cloned only under the registry mutex. After unlocking, a thread removes the slot when it is empty and `Arc::get_mut` shows no other reference, so one inode never has two slots in use and journal generations leave none behind.
- **Raw access.** Stat the path with no lock; for a journal, run the release below; lock the slot of that inode; reuse a retained descriptor or open a new one, in the order of the [raw-open table](data-model.md#descriptor-registry). An access that the capacity check applies to (a ledger header, or a journal probed by a new open) meets the check where that table puts it and, if it will retain, reserves a place before it opens; an open reader's journal probe checks and reserves nothing. Then `fstat` the new descriptor. If that fails, its inode and so its slot are unknown, and closing it could drop SQLite's locks on a counted ledger: leave it open for the life of the process, give back any reservation and return the existing `Integrity` error of that site, `failed to stat open read-only ledger '<path>': <error>` for a header and `cannot stat open rollback journal '<path>': <error>` for a journal. The category and text are the base's; only the close is removed, which the base made. If it names another inode (a swapped path, or no inode was known before the open), release the first slot and lock the slot of the descriptor's own inode; the descriptor stays open in between, owned by this thread. Read, decide under the registry mutex, and close (if so) after releasing that mutex and before releasing the slot. Every path after a successful open and `fstat` reaches that decision under the slot of the descriptor's own inode, so a read error is returned after it. A guard gives back the reservation on every path, and on the deciding path in the same critical section as the decision, before the cap is compared. Reads of a retained descriptor keep their seek and read: one thread at a time holds the slot.
- **Registration.** A further count of an already counted ledger is added under the registry mutex alone, since no close of a counted inode can be pending. A first count is added while holding the inode's slot, so a close decided before it finishes before SQLite takes a lock, and one decided after it sees the count and retains.
- **Read-only open.** The path is inspected first. A ledger already counted is then counted again in the critical section that found it, and skips header inspection. Otherwise the header is inspected and the ledger then registered. `open_conn` and the post-open identity check run with no lock held; a failure drops the connection, then the handle guard.
- **Writable open.** `PendingWriterGuard` increments `active_writers` under the registry mutex and releases it before `open_conn`, so raw descriptors stay retained during the open. It then registers under the slot. Opening a connection takes no file lock ([research](research.md#findings-of-the-tasks-phase)); `init` takes the first one after registration. Its failure path drains like a dropped handle.
- **Release of unlinked files.** Before a journal raw open, list under the registry mutex the inodes on that journal's device (where its stat gave one) that retain a descriptor and that no handle counts. Take them one at a time: try the slot and skip it if busy; `fstat` its descriptors; if none has a link, check again that no handle counts the inode, take them and hand them to the closing thread (next point); unlock. No path reaches such a file.
- **Closing thread** (operator's amendment, below). One thread per process, `ledger-close`, started by the first release that has a deleted file. It takes files from a queue of 64, one at a time: lock the slot of the inode; if a handle has counted the inode since, retain the descriptors again, also past the cap; otherwise close them; unlock. If the thread cannot be started or the queue is full, the releasing call closes the file itself, under the slot it already holds.
- **Drain.** When a handle drop or a failed pending writer leaves no writer and no count, take the slots one at a time: try the slot and skip it if busy; check under the registry mutex that there is still no writer and no count, and stop if either exists; take the descriptors; close them; unlock. A skipped slot keeps its descriptors until a later drain. The dropping thread closes everything it takes itself, deleted files included. It does not wait for files that the closing thread already has.
- **Cap.** An access that the capacity check applies to and that will retain reserves a place under the registry mutex, so concurrent probes cannot pass the check together. No other access reserves. An open reader's journal probe retains only outside the cap, so a reservation by it would refuse a new open that the base accepts. The retained pool is at most 64 plus the raw accesses in flight: a path swapped during an access, or a writer that became pending between an access's check and its decision, can each add one. That access retains its descriptor and fails with the cap error. Files handed to the closing thread have left the pool and the cap does not count them: at most 64 wait and one is being closed. A file can bring more than one descriptor.

The decision rules (`should_defer_inode`, `maybe_defer_fd`, `retain_regular_file`, the capacity check) are unchanged, except that a failed `fstat` no longer drops the file (Raw access). `maybe_defer_fd` hands back the file it used to drop, so that the close happens outside the registry mutex, and the `fstat` comes before it. Platforms without retained descriptors have no slots. The registry moves to a child module of `preflight`, `handle_registry.rs`, declared with `#[path]`, which also keeps `preflight.rs` under 800 lines. Its tests and the held-call tests of FR-016 go in `handle_registry_tests.rs`, declared from it the same way: `preflight_tests.rs` has 1,655 of its 2,000 lines and also takes the injected shortage and header tests. The comment on `open_read_only_guarded` is rewritten to say what is held.

Limits:

- A disk call that does not return holds its slot. Calls that need the same file wait; so does a later `open` or audit of that ledger. The deadline is checked between passes, so a call's own slow disk can still carry it past the bound.
- The release calls `fstat` on descriptors that other ledgers on the same filesystem left retained. On a local filesystem that reads an inode already in memory. On a network filesystem it can block, and the probing call then waits on it, holding only that inode's slot. Releasing only the probed journal's own path was not chosen: an existing retention test releases one journal by probing another, and a ledger never probed again would keep its old descriptor.
- The drop of the process's last handle closes every ledger's retained descriptors on the dropping thread, so that drop waits for those closes. No other call waits for it unless it needs the slot being closed.

- The closing thread keeps a probe from waiting for the last close of a *retained* deleted file. Three last closes can still fall inside a call and carry it past the 5 s bound and the one second above it, because the deadline is checked between passes only:
  - A refused `open_read_only` drops its handle before it returns. If that was the process's last handle, the drop drains inside the call. The review simulated 6.30 s; a real drain close took up to 0.69 s under load.
  - With no writable handle in the process a probe does not retain the descriptor it opens and closes it itself. If the writer deleted the journal meanwhile, that is the last close. The review simulated 5.24 s.
  - A release without a thread or with a full queue closes its file in the call.

**Amendment of 2026-12-23, by the operator.** The design above first said that the release closes unlinked files itself and that the pool is the only bound. The implementation moved those closes to a thread after ceiling overruns in which the last close of a deleted file took most of a probe, as the [ceiling-overrun rule](#where-each-check-runs) asks. The review of `a9a2d3a` found that the plan and the data model did not say so (`closer-thread-plan-drift`). This amendment records the design as built and names the closes that stay in a call (`failed-open-drains-deleted-files-in-call`, `probe-closes-own-deleted-journal-in-call`). It changes no code.

### Descriptor shortage and journal header reads

- `preflight_open.rs` gains `is_descriptor_shortage(&io::Error)`: raw OS error 23 or 24 (`ENFILE`, `EMFILE`) on Unix, 4 on Windows. `std` has no stable kind for it, and no dependency is added. The journal open and the ledger header open test it before every other arm, including the symlink arm, and return `Storage` with the existing message text. Every other open failure keeps its category.
- The journal header read becomes a small function over a read closure. It resumes on `Interrupted`, stops at end of file or 28 bytes, and returns any other error as `Integrity` "cannot read non-empty rollback journal" on first occurrence. The base and `26f7d9c` took a failed read for a hot journal, which a listed writer would then excuse.
- Both platforms read in order through the same function. A retained descriptor is first rewound, as today. The ledger header uses an exact read, which `std` already resumes after an interruption.
- A short zero-filled journal stays `Hot` and gains an assertion of the refusal: with proven absence it is recovery required at a new open and on an open reader.
- A shortage met by the probe ends the pass there, before SQLite is asked and before any lookup, so nothing is concluded about the journal (FR-005).

An open reader that reuses a retained descriptor of the journal needs none for the probe. That does not mean it needs none at all. SQLite opens the journal itself where no writer holds the RESERVED lock, and a lock lookup opens the table. Under a shortage, on a target with a lock table, such a reader reads on only where its probe is clean and SQLite grants the read: the lookup of a hot journal fails for the same shortage and is `Storage`, `cannot read lock evidence` (FR-009 (e)). Where the lookup opens nothing, on every non-Linux target, it answers `Unprovable`, so a reader that SQLite lets read beside a hot journal returns the snapshot, as where the evidence is permanently unavailable. A required rollback is the next section.

### A required rollback under a descriptor shortage

With no free descriptor, SQLite cannot open the journal, assumes it is hot and answers `SQLITE_READONLY_ROLLBACK`. It does so for journals it reads through when a descriptor is free: a zeroed magic, 28 zero bytes and ten zero bytes (repeated on the bundled 3.54.1, [research](research.md#a-required-rollback-without-a-descriptor)). Where the probe reused a retained descriptor, nothing else notices. A zeroed magic can then end as recovery required where there is no lock table, and 28 zero bytes, which probe clean, as busy after 5 s.

`preflight_open.rs` gains `require_free_descriptor(journal, null_device)`. It opens the platform's null device (`/dev/null`, `NUL` on Windows) and closes it at once:

| The open | Result |
| --- | --- |
| succeeds | the pass goes on as before |
| fails for lack of descriptors | `Storage`, `no file descriptor is free to open rollback journal '<journal>': <error>` |
| fails otherwise | the pass goes on as before: SQLite's answer stands and the error is not reported |

`try_shared` (`read_gate.rs`) calls it when SQLite's answer is a required rollback, so a refusal leaves the gate on first occurrence.

- **Every required rollback is checked.** The ruling names two conditions: the probe reused a retained descriptor, or the journal is one SQLite would read through. Both are covered without the probe having to report either. The one further case is a journal with a real magic that the probe opened itself; under a shortage it is now refused for the shortage, which is FR-005's first rule, and not named as needing recovery.
- **What the check opens.** The null device is no ledger and no journal, so closing it drops no SQLite lock and adds nothing to the retained set. A new open file also meets the system-wide limit, which duplicating a descriptor would not. No lock of the crate is held (FR-016).
- **Only a shortage refuses.** The ruling asks for `Storage` on a shortage. Another failure to open the null device says nothing about the ledger or its journal, so it changes no report: where the device is absent or denied, as in a chroot or a restrictive sandbox, a new open beside a persisted synced journal is still `Integrity`, requires recovery. Dropping the error cannot admit a read, because no pass with a required rollback returns a transaction. On Linux such an error also shows that a descriptor was free, which is what FR-005 asks: with none free, an absent path, a mode 000 file and a path under a file all failed with `EMFILE`, and with one free with `ENOENT`, `EACCES` and `ENOTDIR` ([research](research.md#findings-of-the-analysis-of-de0f08a)). That the system-wide limit and other targets order these errors the same way is recalled, not probed. Where they do not, the shortage goes unseen and the pass counts as it would without the check.
- **Order within the pass.** Probe, SQLite's answer, this check, then the lookup and the second probe. A pass that the check refuses updates neither `Shown` nor the recovery record.
- **What remains of the window.** The check runs after SQLite's answer and cannot show why SQLite gave it. A shortage that SQLite met and that ended before the check goes unseen, and the pass counts as before. A recovery report then needs that on every counted pass of 500 ms, because a granted read in between clears a record that has no proof of absence; where absence is provable, the abandoned journal is refused as recovery required in any case. A busy report needs it on the last pass before the bound. A shortage that starts between SQLite's answer and the check turns a sound rollback answer into the storage refusal, which fails closed.

### Cases that become refusals

FR-009 lists the cases the base accepted that are now refused. None needs a mechanism beyond the ones above. SC-005 asks for an exact assertion of each.

| FR-009 | Case | What refuses it | Asserted by |
| --- | --- | --- | --- |
| (a) | Open reader beside an established persisted hot journal | the gate on every read | killed-writer controls, public and supplied tables |
| (b) | Open reader at its bound with neither a writer nor permanently unavailable evidence | `decide` at the deadline | one proof then only misses; late proof |
| (c) | Open reader beside a symlinked, non-file, database-header or unreadable journal, or one it cannot inspect | the structural probe in the gate | `invalid_journals_are_refused_at_open_and_on_an_open_reader_with_and_without_a_writer`; `every_read_operation_of_a_read_only_handle_checks_the_journal`; for "cannot inspect", a ledger directory replaced after the open |
| (d) | Open reader that has to open the journal with no descriptor left | the shortage arm of the probe | real shortage in a child process, beside a live writer |
| (e) | Unreadable lock evidence, either caller | the existing `Storage` mapping in `writer_lock.rs`, now reached by every read that consults it | unreadable table through the public handle |
| (f) | New open over separate lock waits longer in total than one bound | the gate's single deadline; one lock attempt covers both of the open's queries | a new open whose two waits follow one another |
| (g) | Overlapping accesses at the descriptor cap | the reservation and the capacity check | reservation test; skipped-slot assertion of the held-release test |
| (h) | Open reader whose ledger file was moved away or removed; with a journal SQLite would read through, only where absence can be proven | the journal is probed at the path, the writer looked up for the held file | replaced-ledger test, with provable and unprovable evidence |

An open reader whose account can read the ledger but not its journal falls under (c): it needs read permission on the journal. Permission removed after a descriptor of the journal was retained is one of the [exceptions](#exceptions). The [descriptor check](#a-required-rollback-under-a-descriptor-shortage) adds no case to this list: the base reports SQLite's rollback answer on an open reader as `Storage`, and refuses a new open that cannot open the journal.

The "cannot inspect" test puts a regular file where the ledger's directory was, so the inspection fails for every user; an unsearchable directory reaches the same arm, but a privileged user passes it.

The cases that must stay accepted keep their tests: a journal that clears within the grace (`journal_that_clears_within_the_grace_is_accepted_and_a_stuck_one_is_refused`) and a ledger reached through a symlink (`symlinked_ledger_resolves_canonical_sidecar_and_rejects_symlink_or_fifo_sidecars`, not edited).

### An open reader after its file is moved or removed

An open reader's connection holds the file it opened. The gate probes the journal at the ledger's path and looks up the writer of the held file's identity, which `ReadGate` takes from the handle's registry guard. That stays as it is. A probe with the bundled SQLite 3.54.1 ([research](research.md#a-ledger-moved-or-removed-under-an-open-reader)) informs this table:

| After the open | Journal at the old path | Candidate |
| --- | --- | --- |
| Another file written at the path | zeroed magic, no writer of the held file | `Integrity`, requires recovery, after 500 ms where absence is provable; where the evidence is permanently unavailable, the held file's snapshot; the base returned the snapshot |
| Another file written at the path | real magic | SQLite requires a rollback: `Integrity` after 500 ms, as for any open reader (the base gave `Storage`) |
| File removed, nothing written at the path | non-empty | SQLite fails with `SQLITE_IOERR_FSTAT`: `Storage` on first occurrence, as on the base |
| Either | none | the held file's snapshot, as on the base |

The probe did not run the moved-away case, for which FR-009 (h) says only "may". No check for a replaced file is added: FR-009 does not ask for one, and it would refuse reads that have no journal to judge.

### Test premises

Both changes are in `tests/read_beside_writer_tests.rs` and keep every case, assertion and bound.

- `blocking_writer_that_releases_before_the_bound_is_waited_for`: its writer runs `PRAGMA synchronous = OFF;` before the existing SQL. A spilled writer still takes the exclusive lock and leaves a journal with real magic, and its `ROLLBACK` then makes no sync ([research](research.md#release-without-a-sync)). The release no longer waits for a sync; page-cache writeback can still delay writes. Other tests use the same constants without the prefix.
- The same test and `opens_and_audits_during_back_to_back_transactions_stay_consistent` run their helper threads in `std::thread::scope`, so a failing assertion joins the thread before the temporary directory is removed. The back-to-back writer still runs its fixed 40 transactions.

### Why a missing lock is trusted only under these conditions

- **PID namespaces.** `/proc/locks` omits a lock whose owner is not visible in the namespace of that `/proc`. Only the initial namespace sees every local process.
- **Identity mismatch.** btrfs subvolumes and some overlay mounts list a different device than `stat` returns, and a sandbox can supply an empty table. The reader holds SHARED during the lookup, so its own entry must be there.
- **Non-atomic table.** One read returns about a page, so an entry can be skipped while locks change. A lookup reads up to three times for the own lock, and no single lookup decides against an abandoned journal.
- **Other hosts.** A writer on another host is not local. A reader may refuse its journal, which fails closed.

The constant `4026531836` was checked against `linux/nsfs.h`. The kernel's namespace filtering was not confirmed ([research](research.md#behaviour-relied-on)). A wrong constant yields `Unprovable`, never a false recovery report.

### Writer side

Unchanged and in the checkout. `SqliteLedger::init` installs a `busy_handler` that sleeps 1 ms and gives up after 5 s of measured time, because the declared writer-side run showed writers missing free moments ([research](research.md#writer-side-evidence)). The error, category and bound are the base's.

### Slow disks

The 5 s includes the time other writers spend syncing. Where one sync takes about 100 ms or more, healthy contention can exceed it and is reported as busy. The rustdoc of `SqliteLedger` states this (FR-003, SC-010); the text is in the checkout.

### Exceptions

- **Unavailable by environment** (`Unprovable`). A healthy writer is read by an open reader at once and waited for by a new open. An abandoned zero-magic journal is refused at a new open as writer not established after 5 s, and an open reader reads through it, as on the base. A journal SQLite requires rolled back is recovery required at both.
- **Unavailable by repetition** (identity mismatch, empty table). The same, except that an open reader returns the snapshot only after 500 ms, unless the journal clears or a writer is listed first.
- **Proof then silence.** A call that had one proof of absence and then only misses fails at 5 s as writer not established, also for a healthy writer. The next call starts afresh.
- **Late proof.** A call that SQLite lets read, whose first proof of absence comes with less than 500 ms left, fails at 5 s as writer not established. The next call reports recovery.
- **Lock evidence errors.** Not found and permission denied mean unavailable. Any other error, a descriptor shortage at the table's open included, is `Storage` on first occurrence.
- **No null device.** Where the descriptor check cannot open it for another reason than a shortage, SQLite's answer stands, as if the check had passed.
- **Journal permission removed after retention.** A check that reads a retained descriptor, at either caller, does not notice that the journal has since lost read permission. SQLite cannot open it and, unless a writer holds its lock, requires a rollback, so the [pass table](data-model.md#pass-table) names the result: busy at the bound for 28 zero bytes, and for a hot journal with no listed writer recovery required after 500 ms. Losing the permission never turns a refusal into a snapshot. FR-009 (c) speaks of a journal the reader cannot open or read; this check reads it through the descriptor it holds, and the call reports what SQLite answers. Noticing the change would take a second open of the journal on a required rollback, which the retention rules do not allow ([research](research.md#findings-of-the-analysis-of-de0f08a)).

### Files

Existing files that change, in `crates/handfest-ledger`: `src/preflight.rs`, `src/preflight_tests.rs`, `src/preflight_open.rs`, `src/read_gate.rs`, `src/read_gate_tests.rs`, `src/writer_lock.rs`, `src/sqlite.rs` and `src/sqlite_read.rs` (rustdoc for the open reader's wait), and `tests/read_beside_writer_tests.rs`.

Two proposed files: `crates/handfest-ledger/src/handle_registry.rs`, a child module of `preflight` holding the registry, its slots, the release, the drain and the two guards; and `crates/handfest-ledger/src/handle_registry_tests.rs`, its test module.

`src/lib.rs`, `src/audit.rs` and `src/anchored.rs` already differ from the base and need no further change; they stay listed in `repos.yaml`. `sqlite_tests.rs`, `ledger_tests.rs`, `witness_tests.rs` and `hardening_and_denial_tests.rs` are not edited, and `preflight` keeps exporting the helpers that `sqlite_tests.rs` imports.

Tests of this story and of `preflight` change where a signature or an enum changes. `inspect_sqlite_header_locked` and `_with_opener` become `inspect_sqlite_header` and `_with_opener` over `&Mutex<ActiveHandleRegistry>`, so their call sites stop holding the guard across the call. `deferred_fds` and `reader_journal_fds` in the registry become per-inode numbers, so `.len()` of one inode's entry becomes the number itself, and tests that push a descriptor do it through a test helper that takes the slot. The helpers `sqlite_tests.rs` imports keep their signatures. `WriterLock::Unknown` becomes the exact new variant. `decide` tests pass what the call has shown with the record. SC-012 allows call signatures and the way a test places or counts retained descriptors to change, and nothing else in those tests. No assertion is dropped or weakened: the existing expectations that an unproven open reader accepts at the deadline and that an unproven pass clears a record stay, for `Unprovable` without a proof of absence. The deadline test's `Unheld` cases (young record, no record, changed stamp) keep their busy value as refused passes and gain the granted case, which the specification makes writer not established.

### Requirement coverage

| Requirement | How the design meets it |
| --- | --- |
| FR-001 | The gate returns a committed snapshot beside a non-blocking writer and waits out a blocking writer up to the deadline. An open reader that needs repeated lookups spends that time inside the same bound. A descriptor shortage, an unexpected storage error and a structural refusal are reported beside a live writer too. |
| FR-002 | A listed writer excuses its journal and clears any record. A missing entry counts only with proven visibility. Recovery needs two observations 500 ms apart with no listing between. A writer of a file that has replaced the reader's is not a writer of the reader's ledger ([moved or removed](#an-open-reader-after-its-file-is-moved-or-removed)). |
| FR-003 | The rustdoc of `SqliteLedger`, `open_read_only`, each read method and the two witness audits states the 5 s per call. `SqliteLedger` and `open_read_only` state when a writer is not established, including the open reader's 500 ms wait for repeated misses, and the slow-disk limit. |
| FR-004 | 5 s and 500 ms keep their values. The one added wait, an open reader's 500 ms after repeated misses, is inside the bound. The operator measures the longest successful wait on the campaign host ([method](#wait-measurement)); this run prepares it and records it as open. |
| FR-005 | Busy and writer not established are `Storage`, recovery is `Integrity`. At the bound SQLite's last answer picks between the two storage reports ([table](#the-report-at-the-bound)). Descriptor shortage at the journal or ledger open is `Storage` on first occurrence, returned before SQLite is asked or a lookup is made. A required rollback counts only once a descriptor [can be opened](#a-required-rollback-under-a-descriptor-shortage). No new variant. |
| FR-006 | The gate runs at open and before every later read. Reader locks never count as a writer. An inconclusive lookup neither establishes recovery nor discards a proof. |
| FR-007 | A new open refuses at the bound; an open reader returns the snapshot only where the evidence is permanently unavailable. A blocking writer is busy from SQLite's answer. |
| FR-008 | The reader stays `SQLITE_OPEN_READ_ONLY` with `query_only`. The gate and the registry only stat and read. |
| FR-009 | Structural refusals run before and inside the gate. [Cases that become refusals](#cases-that-become-refusals) covers (a) to (h) and the cases that stay accepted; the changed reports are in `contracts/README.md`. An interrupted header read is resumed. Other unexpected errors leave on first occurrence. |
| FR-010 | The recorded base campaign and three controls ([Base reproduction](#base-reproduction-and-cause)). |
| FR-011 | The guard table, including the real `begin` to lookup connection. |
| FR-012 | This story edits none of the four named test files; main did ([Integration](#integration)), and no assertion of the base is missing. No test, assertion or timeout is removed, relaxed, ignored, serialized or retried. |
| FR-013 | The campaign in `quickstart.md`, declared before it runs, base and delivered revision alternating, on disk and in memory. Every failure is reported. The workspace gate's memory-backed files are no evidence about disks. |
| FR-014 | Every listed path is in `crates/handfest-ledger`. Local disposable data, no network or signing. |
| FR-015 | [Writer lookup](#writer-lookup-and-what-one-call-has-shown). |
| FR-016 | [Descriptor registry](#descriptor-registry-without-disk-calls): path resolution, header and journal access, connection opens and closes run with no process-wide lock. |
| FR-017 | [Lookup cost](#lookup-cost): lookups at least 1 ms apart, the 50 µs pause unchanged. |
| FR-018 | [Test premises](#test-premises). This story's other tests were read: their writers release without a sync or their assertion is about the wait itself, except the back-to-back test, whose assertion depends on disk speed by intent. |

### Findings

| Finding | Disposition |
| --- | --- |
| A | Corrected by `Shown`, the kept record and the spacing. The first design's "omitted own lock" limit is withdrawn. |
| T1, T2, T3 (tasks phase) | Corrected by the per-inode slot: no shared descriptor, one inode closed at a time, the cap bound restated. |
| B (`m1-ceiling-overrun-recurred`) | Lock corrected. The overrun is not claimed closed: the two tests are rerun under declared load, and a recurrence falls under the ceiling-overrun rule. |
| C (`l1`) | Premise made independent of sync speed. |
| D (`l2`) | Bound through `NoReadLock`. |
| E (`adv1`) | Storage category, still refused. |
| F: interrupted read, short journal, writer thread, lookup cost | Read resumed, refusal asserted, threads scoped, lookups spaced and measured. |
| F: patches (`i5`) | Regenerated and handed to the operator. |
| Analysis of `9b92b16`: FR-009 did not list every accepted case the design refuses | The specification now lists (a) to (h); the design maps and asserts each. |
| G (`retained-fd-shortage-misreported`) | Corrected by the [descriptor check](#a-required-rollback-under-a-descriptor-shortage), on the operator's ruling. The statement that a reader with a retained descriptor needs none is withdrawn. |
| H (`successive-waits-case-not-asserted`) | A gate test with two waits that follow one another; its guard is the single deadline. |
| I (`journal-inspect-failure-unasserted`) | The existing error "cannot inspect rollback journal" is named and tested. |
| J (`replaced-ledger-refusal-overstated`) | The condition is stated here, in the data model and in the contract, and the unprovable case is asserted. |
| Analysis of `de0f08a`: `null-device-failure-seventh-report` | Corrected: the descriptor check refuses for a shortage only, so no report beyond those of FR-009 changes. |
| The same: `retained-fd-unreadable-journal-report` | The condition is stated in the [exceptions](#exceptions) and the contract. |
| The same: `shortage-hot-journal-claim-overstated` | Limited to targets with a lock table, and the other outcome is named. |
| The same: `public-test-file-two-authors` | Belongs to the tasks phase. |

Earlier findings stay on record and none is waived.

## House rules

- **Seams and ownership.** Journal probing stays in `preflight.rs`, descriptor bookkeeping in `handle_registry.rs`, waiting policy in `read_gate.rs`, lock evidence in `writer_lock.rs`, platform error numbers in `preflight_open.rs`. No trait is added.
- **Fail closed.** Accepting a hot journal needs SQLite's SHARED lock and a listed writer or, on an open reader, permanently unavailable evidence. Faking a `WRITE` lock needs a descriptor open for writing.
- **No new dependency, no `unsafe`, no suppression.** `Arc` and `Mutex` are in `std`.
- **Typed errors.** SQLite results are matched by code, OS errors by raw number, never by message.
- **Ceilings.** The `Shown` update is its own function, so `decide` stays within complexity 15; the hot-journal arms of `observe`, with the due check, are another. Production files stay under 800 lines.
- **Coverage.** Every new branch has a named test below. Non-Linux answers `Unprovable`.
- **Deterministic.** The only time inputs are the deadline, the grace, the pause and the lookup spacing. No randomness or heuristic.

## Verification

Declare each load and repetition count before running it. Report every failure. Every added load is stopped, and shown stopped, before the next run or gate. Commands are in `quickstart.md`. Record the PID namespace and CPU set of each run.

### Where each check runs

| Place | Runs | Leaves open |
| --- | --- | --- |
| Implementation run, development host | Deterministic controls, guard removals, workspace gates, the SC-012 rerun, one round of the campaign scripts, the measurement patches | SC-002, SC-003 and the FR-004 figures |
| Campaign host, by the operator, at the delivered revision | SC-002, SC-003 and FR-004 | Nothing; the merge waits for it |

Before any change to the crate, by any track of the work, the implementation run records the passing ledger test names of this merged checkout with default and all features. It is the baseline for the retention tests and for every adapted test.

The development host is outside the initial PID namespace, so the public-API killed-writer test takes its unprovable branch there. The provable path is proven there by the gate tests with supplied tables.

On the development host, two failures are reported with their logs, do not stop the run and meet no criterion: a preserved test that fails only because a lock wait exceeded the bound (`ledger busy` or `database is locked`), and, on disk only, the same for `opens_and_audits_during_back_to_back_transactions_stay_consistent`. Every other failure is a defect on either host.

**Ceiling overrun.** A right error one second or more after the bound is a defect on either host. Keep the log, call, elapsed time and load, and seek the cause in the crate. A later pass does not replace it. Without a cause in the crate the run stops and reports to the operator.

### Base reproduction and cause

The base campaign and controls are done and are not repeated ([research](research.md#results-recorded-by-the-earlier-runs)). Stage A recorded disk failures and none in memory. The controls separate an exclusive lock without a journal, a live writer's nonempty journal (C1) and a journal left by a killed writer (C4). The implementation run copies these results into its run notes (FR-010, SC-006).

### New deterministic tests and their guards

"Supplied tables" are real files read by `writer_of` through `LockSource`: a copy of the system table taken while a ledger read held SHARED (lists the own lock), an empty file (misses it), and a copy taken while a writer held its lock. Scripted tests rewrite the supplied file before each lookup.

| Test (file) | Guard removed on a disposable copy |
| --- | --- |
| Abandoned zero-magic journal, misses and proofs interleaved, miss first and proof first, new open and open reader: recovery required, never a snapshot, bytes unchanged (`read_gate_tests.rs`) | The open reader's accept rule, replaced by acceptance of any unproven pass; then the kept record |
| Live writer in another process; tables that list the own lock and omit the writer, miss everything, then list it: snapshot, no recovery (same) | The accept on a listed writer |
| Table that never lists the own lock, through the real `begin`: an open reader gets the snapshot no earlier than 500 ms (same) | `shared_held` in `begin` forced to `false`; then the repetition accept |
| One proof, then only misses, both callers: `writer not established:` no earlier than 5 s (same) | `Absence` blocking the accept |
| A writer listed once on a rollback answer, then misses past 500 ms: no snapshot (pure `decide`) | `Writer` ending the repetition path |
| `Unprovable` without a proof accepts an open reader on its first pass (pure `decide`) | The immediate environment accept |
| A record from a rollback answer is cleared by a granted miss; a record with a proof is kept (pure `decide`) | The `Absence` condition on keeping |
| A kept record older than 500 ms with a miss does not report recovery (pure `decide`) | Recovery limited to unheld passes |
| Lookups counted over a 500 ms wait and a 5 s wait: more than one, at most one per millisecond elapsed plus one (`read_gate_tests.rs`) | The 1 ms spacing |
| The pause after a lookup: a new open whose first lookup removes the journal and answers unprovable returns under 1 ms after that lookup began, in the fastest of 50 rounds (same) | The single 50 µs pause, replaced by a sleep until the next lookup is due |
| At the bound, a young record, no record, a changed stamp and an `Unasked` pass: granted is writer not established, refused is busy (pure `decide`) | The granted condition, replaced by busy for every unheld and unasked pass |
| New open, scripted misses until less than 500 ms remain and then absent: `writer not established:` between 5 s and 6 s (`read_gate_tests.rs`) | The same |
| An `Unasked` pass keeps the record of its stamp when refused, or granted after a proof; a granted one without a proof clears it (pure `decide`) | The clearing on a granted unasked pass without a proof |
| `OwnLockMissed`, `NoReadLock` and `Unprovable` each from its own inputs, with read counts (`writer_lock.rs`) | Each branch in turn |
| Journal open held back on ledger A; ledger B, with a clean 28-zero-byte journal, is opened and verified through the public API while A is still held (`handle_registry_tests.rs`) | The registry mutex released across the raw access, restored to held |
| Writable open of A held in `open_conn`; then an `open_conn` waiting on a real writer lock of A; B completes in both (same) | The mutex released across the writable `open_conn` |
| Read-only `open_conn` of A held; B completes (same) | The same on the read-only opener |
| A raw access in flight: a first registration of that inode waits for it, one of another inode does not (same) | The slot around a first count |
| A drain's close of A held: a thread registers A and takes SQLite's RESERVED lock only after the close is resumed, and another process then sees the lock; ledger B opens while the close is held (same) | The slot held across the close; then the registry mutex released across it |
| The release's `fstat` of A held during a probe of C: ledger B, with a 28-zero-byte journal, opens and then drops the last handle, neither waiting, and A keeps its descriptor, still counted toward the cap; a first registration of A waits, and its lock is seen by another process afterwards (same) | The release's try on the slot, replaced by a wait; then the drain's; then the slot held across the `fstat` |
| The `fstat` of a new raw descriptor of counted ledger A fails, through a supplied closure, at a header open and at a journal open: the call returns `Integrity` with that site's existing text, the reservation is given back, and a RESERVED lock that A holds is still seen by another process (same) | The rule that leaves the descriptor open, replaced by dropping it |
| A handle registered from inside the drain's first close stops the drain, and the next inode keeps its descriptor (same) | The drain's recheck |
| A path swapped to database A while an access holds A: the swapped access decides only after that access ends (same) | The move to the descriptor's own slot |
| 70 journal generations beside a writable handle leave at most one slot; a slot with a second reference is not removed (same) | The removal of empty slots; then its reference check |
| At 63 retained entries with one reserved in flight, a second new-open probe gets the cap error (same) | The reservation |
| Beside a writable handle, at 63 retained entries with an open reader's journal probe held in flight, a new open of another ledger, with no journal, succeeds while the probe is still held (same) | The limit of reservations to accesses that the capacity check applies to |
| The same place, with a new open's probe held in flight that reads the journal through an open reader's descriptor: a new open of another ledger succeeds (same; added 2026-12-23) | The limit of reservations to accesses that open a file |
| Release with another device number keeps an unlinked descriptor; with its own it closes (same) | The device limit; then the release |
| A deleted file whose close is held on the closing thread: the release returns, and the file keeps no place under the cap (same) | The hand-over, replaced by a close in the caller |
| A journal probe leaves a deleted file to the closing thread (same) | The same, in the release of the probe |
| A file counted after it was handed over is retained again, and the last drop then closes it (same) | The closing thread's check of the count; then its slot and check together |
| The close of a handed-over file waits while another thread holds that inode's slot (same) | The slot around the close |
| Without a thread, and with 64 files waiting, the caller closes the file at once (same) | The hand-over that does not wait, replaced by one that blocks; then the close of a refused file, replaced by a leak |
| A handle registered after the release listed its inode keeps the descriptor (same) | The release's second check of the count |
| Journal generations beside a pending writable open, both callers, never reach the cap (same) | The release while a writer is pending |
| The drain closes every retained file itself, deleted ones included (same) | The drain's own close, replaced by a hand-over; then by a leak |
| Injected raw errors 23 and 24 at the journal open, at a symlinked journal and at the header open are `Storage`; another error stays `Integrity` (`preflight_tests.rs`) | The shortage arm |
| Real shortage beside a live uncommitted writer in another process: a child test process under `sh -c 'ulimit -n 64 && exec ...'` opens a reader, takes every free descriptor, then reads through that reader and opens anew. Both are `Storage` starting `cannot read non-empty rollback journal`; bytes unchanged; the reader audits after the descriptors are freed. The parent asserts that the child ran (`read_beside_writer_tests.rs`) | The shortage arm |
| Lock table that is a directory, through the public handle: a reader opened with no journal reads; with a zeroed-magic journal planted, its next read and a new open are `Storage` starting `cannot read lock evidence`, before the bound (`read_gate_tests.rs`) | The error mapping of lock evidence, replaced by "unavailable" |
| Another ledger, whose rows differ, renamed over an open reader's file and a zeroed-magic journal planted: with a table copied while that file was held SHARED, the reader gets recovery required no earlier than 500 ms; with the journal removed it returns the held file's snapshot (same) | The identity from the handle, replaced by the path's current identity |
| A header read interrupted once leaves 28 zero bytes `Clean`; another error is `Integrity` (same) | The resume; then the error arm |
| Ten zero bytes abandoned, proven absence: recovery required at a new open and an open reader (`read_gate_tests.rs`) | The `Hot` result for a short journal |
| Retained descriptor, zeroed-magic journal, no free descriptor: `Storage`, `no file descriptor is free` ([below](#shortage-with-a-retained-descriptor)) (`read_gate_tests.rs`) | The descriptor check: the read is then recovery required after 500 ms |
| The same with 28 zero bytes (same) | The same: the read is then busy after 5 s |
| Both again at a new open, whose probe reads through a descriptor that the process retains (same; added 2026-12-23) | The descriptor check, limited to an open reader: recovery required after 500 ms, and busy after 5 s |
| The check passes, given a path that does not exist and given the null device (`preflight_tests.rs`) | The limit to a shortage, replaced by refusing every failed open |
| Two waits that follow one another: one new open is busy between 5 s and 6 s from entry ([below](#two-waits-in-one-open)) (`read_gate_tests.rs`) | The single deadline: a copy that restarts it on the first pass without a hot journal |
| Ledger directory replaced by a regular file after the open: the reader gets `Integrity` starting `cannot inspect rollback journal`, and the moved files are unchanged (`read_beside_writer_tests.rs`, Unix) | The error arm of the inspection, replaced by `Clean` |
| Replaced ledger, zeroed-magic journal, no lock table: the reader returns the held file's snapshot (in the replaced-ledger test, `read_gate_tests.rs`) | The immediate environment accept |

The closing thread's rows were added with the amendment of 2026-12-23. Their guards were removed and restored in the implementation runs up to `a9a2d3a`, and `handle_registry.rs` has not changed since. The two rows marked as added were checked on the merge of main `0501436`: each test fails with its guard removed and passes restored.

The first design's guard table ([below](#guards-kept)) still applies; its mutations are reapplied to the changed code. A mutation that survives is strengthened against or reported with the reason.

The pause test is the one new timing assertion with a margin of its own; the two-waits test is held to the ceiling of SC-004. A correct build fails the pause test only if all 50 rounds are delayed past 1 ms, and a sleep until the next lookup cannot pass it.

SC-012 and lock tests release the held call on every path and wait on channels with a time limit, so a missing correction fails the test instead of hanging it. A call is held through a closure: the opener of the existing `_with_opener` functions, `open_conn`, and the `links` and `close` closures that the release and the drain take (production passes `fstat` and `drop`). Where a test asserts that a thread waits, it waits 500 ms for no signal; a slow machine cannot make that fail a correct build. The lock that must survive is probed from another process.

#### Shortage with a retained descriptor

A child copy of the unit test binary runs under `sh -c 'ulimit -n 64 && exec ...'`, and the parent asserts that it ran. It keeps one idle writable handle open on a disposable ledger, which holds no lock and makes the probe retain the journal descriptor. It opens a plain read-only connection with busy timeout 0, plants the journal and passes the gate once as an open reader, with a lookup that answers `Unprovable`: that read succeeds and retains the descriptor. It then takes every free descriptor and passes the gate again. The scripted lookup stands for a platform with no lock table and opens nothing; the system table would itself fail for the shortage. The journal bytes are unchanged, and the gate reads again once the descriptors are freed. The exact message shows that the check fired and not the probe, so a run in which no descriptor was retained fails.

#### Two waits in one open

A gate test of a new open plants a zeroed-magic journal and scripts the lookup to answer `Unprovable`. On its first call at least 2 s after entry, the lookup removes the journal, starts a thread that runs `BEGIN EXCLUSIVE` on another connection with a long busy timeout, and waits until a third connection's read is busy. The gate holds SHARED at that moment, so the writer holds the pending lock and no new reader gets in; once the gate's pass rolls back, the writer gets the exclusive lock and holds it until the open has returned. So the second wait follows the first with no sleep to tune ([research](research.md#two-waits-in-one-call)). The open must be `ledger busy:` with 5 s <= elapsed < 6 s. A wait that restarts would end after 7 s or more.

### Guards kept

| Test | Guard removed |
| --- | --- |
| Exclusive lock, no journal: busy not before 5 s and within 6 s | The deadline; the busy message |
| Live uncommitted writer held past 500 ms | The listed-writer acceptance |
| Blocking writer with a journal and no table: busy | The busy row |
| Recovery observation, long busy, same stamp again: no refusal | The reset of the record |
| Killed writer, zeroed magic, proven visibility: `Integrity` | The recovery refusal; the gate on open readers |
| Killed writer, synced magic: `Integrity` | The `SQLITE_READONLY_ROLLBACK` mapping |
| Killed writer, zeroed magic, no table: not established at open, snapshot on a reader | The not-established result; the open-reader acceptance |
| Other namespace value; own lock under another device | The namespace and own-lock conditions |
| Live writer, no table | The clean-journal acceptance; the not-before-deadline condition |
| One recovery observation then a listed writer; journal replaced between probes | The 500 ms grace; the second probe |
| Deadline with a young or cleared record | The deadline rule |
| Lock table lines and filters; reread; not found, permission denied, directory | Each filter and mapping |
| Release on the first busy answer; attempts in a busy window; lock taken soon after release | The retry and the 50 µs poll; the writer handler and its limit |
| Invalid journals on an open reader | The structural probe in the gate |
| Journal generations beside a writable handle; full cap with an open reader; retention until unlinked | The release, the second set, the retention |

### Ceiling rerun under load

After the FR-016 correction, run the whole `read_beside_writer_tests` binary 50 consecutive times per feature set on ext4, 24 test threads on six CPUs, with 24 busy loops on those CPUs and two synced writers on the same disk. Keep every log, passes included, and list the elapsed values of `killed_writer_journal_with_zeroed_magic_follows_what_the_reader_can_prove` and `blocking_writer_with_a_journal_is_busy_at_open_and_on_an_open_reader`. This is the SC-012 declaration; a run that changes it declares the new figures first.

### Campaign host

The operator runs the quickstart blocks on a clean checkout of the delivered revision and records the revision, the tree hash of `crates/handfest-ledger`, the `libsqlite3-sys` version of each revision, the Rust version, host facts, load, counts and every failure log. The delivered revision needs Rust 1.89 or newer (the repository pins 1.98.0). The base bundles SQLite 3.46.0 through `libsqlite3-sys` 0.30.1 and the delivered revision 3.54.1 through 0.39.1, so a difference between them is not this story's effect alone. The base has seven ledger test binaries and the merged checkout nine; the script lists each revision's own. The merge waits for zero failures. The record counts only while `crates/handfest-ledger` is byte-identical at the measured and the merged revision. The campaign at `26f7d9c` is evidence for that revision only.

### Wait measurement

Load declared here: 20 rounds of every ledger test binary per feature set on ext4, 24 threads on six CPUs, under the quickstart competing load, base and delivered revision alternating.

The implementation run regenerates `.brokkr/state/hf910/fr004-base.patch` and `fr004-candidate.patch` for the delivered code and leaves them uncommitted for the operator. The base patch still applies to `4e64623`. The candidate patch applies to `26f7d9c` but no longer to the merged checkout: main changed lines beside its hunk in `witness_tests.rs`. The regenerated patch must apply to the delivered revision, with the new `read_gate.rs` and test file and, on `rusqlite` 0.41, a busy handler set through `&mut self`. A merge can move the timed statements again: main `0501436` (HF-108) moved the exclusive transaction to `sqlite_eval.rs`, and main `89f3662` (HF-903) moved the reads of the base. The operator then adjusts both patches to the revisions compared, keeps them outside the repository as `fr004-base-903.patch` (for `89f3662`) and `fr004-candidate-903.patch` (for the merge with it), and records their hashes. A patch that does not apply stops the measurement. Each patch gives every measured test's ledger a file name beginning `measured-` and changes no assertion. Only those lines count. Each line holds the revision label, process ID, ledger file name, figure, outcome and value.

| Measured test | Revisions |
| --- | --- |
| The four preserved tests of SC-003 | both |
| `concurrent_multi_thread_open_on_fresh_database_initializes_schema_cleanly` | both |
| `concurrent_connections_enforce_delete_journal_and_atomic_quota_without_race` | both |
| `opens_and_audits_during_back_to_back_transactions_stay_consistent` | delivered only, reported apart |

| Figure | Base `4e64623` | Candidate | Bound |
| --- | --- | --- | --- |
| Read-only call | Preflight journal loop plus each statement that takes SHARED | `ReadGate::begin_with` entry to the returned transaction | 5 s per call |
| Writable lock wait, every write | `BEGIN EXCLUSIVE` of the four write paths | same | 5 s per wait |
| Writable lock wait, writable open | `BEGIN IMMEDIATE` of the schema check, `PRAGMA journal_mode = DELETE`, that `COMMIT` | same | 5 s per wait |
| Writable lock wait, read on a writable handle | First reading statement of its transaction | same | 5 s per wait |
| Recovery record | not applicable | Longest life of a record that was then cleared | 500 ms grace |
| Lookups per call; longest lookup | not applicable | Count and longest duration, per call that made one | 1 per ms plus 1 |

A base writable figure is the whole statement and is an upper bound. The candidate logs it too and beside it the busy handler's longest elapsed time, which is the wait figure. A wait that gave up is listed as failed. A healthy call or writer that fails as busy under this load refutes the 5 s; a live writer reported as needing recovery refutes the grace.

### Success criteria

| Criterion | Check |
| --- | --- |
| SC-001 | Live-writer and release-before-bound tests pass on ext4, including held past 500 ms and separate process. None reports recovery. |
| SC-002 | The operator runs 20 rounds per feature set on ext4 and tmpfs, 24 threads on six CPUs, fresh `TMPDIR` per process, with zero failures before the merge. This run shows with one round that the script builds, runs every binary and reports a failure, and records the campaign as open. |
| SC-003 | The operator runs the four named tests 100 times each per feature set under load. This run shows that each runs and that a skip is reported, and records the campaign as open. |
| SC-004 | Busy and hot-journal tests assert category, elapsed time, unchanged bytes and a later audit, with the one-second ceiling unchanged. The two-waits test asserts the same ceiling. |
| SC-005 | One named test and exact outcome per refusal and accepted case, the [cases that become refusals](#cases-that-become-refusals) included: the short zero journal, descriptor shortage at a new open and on an open reader beside a live writer, unreadable lock evidence at both, the interrupted read and both reports at the bound. Also the journal that cannot be inspected, the two shortage cases with a retained descriptor, each shown failing without the check, and the two waits of FR-009 (f). |
| SC-006 | The recorded stage A, three controls, cause table and every development-host failure; campaign items recorded as open with no result claimed. |
| SC-007 | A removed-guard failure and restored pass for every row of both guard tables, including the `shared_held` wiring. |
| SC-008 | Format, locked Clippy and locked tests with default and all features pass; diff limited to listed paths and task marks; no medium or higher finding open. |
| SC-009 | The unprovable, namespace, empty-table, other-device and killed-writer controls, with unchanged bytes. The record names each condition and its test. |
| SC-010 | `grep -n '100 ms' crates/handfest-ledger/src/sqlite.rs` and a reading of the section. |
| SC-011 | Controls (1) to (5): the first four supplied-table rows and the decision rows after them; control (1) is shown failing without the correction. Control (6): the decision row and the late-proof row at the bound. |
| SC-012 | The held-access, held-open and held-close tests, the retention tests with every case and value kept, and the ceiling rerun with every value and log saved. |
| SC-013 | The lookup-count test prints count and elapsed, and the pause test binds the unchanged 50 µs; the run records that rate and the longest lookup it saw, and the campaign patch logs count and longest lookup. |

### Integration

Main `c529404`, with HF-105, HF-107, HF-109, HF-908 and SQLite 3.54.1, is merged into this checkout, and main `0be4a67` after it (`fec7bdd`). The dependency changes belong to main. The [specification](spec.md#integration) records what the merges changed and what was checked. For this design:

- The second merge adds HF-909's two tests in `handfest-anchors` and two corrected timing tests in `handfest-approver` and `handfest-mcp`, one with a three-line change to `handfest-mcp/src/transport.rs`. `git diff 4a4277b fec7bdd` shows nothing in `crates/handfest-ledger`, `Cargo.toml` or `Cargo.lock`. Against `0be4a67` the story changes only the ledger crate and this change directory.

- `preflight.rs`, `read_gate.rs`, `writer_lock.rs` and `sqlite_read.rs` are unchanged by the merge (`git diff 70e066e 4a4277b`), so the current behaviour described above holds. No merged story adds a read operation, writable open or lock wait.
- In `rusqlite` 0.41 `Connection::busy_handler` takes `&mut self`, so a test that sets a handler owns its fixture mutably, and `is_readonly` takes `MAIN_DB`.
- The observations of the bundled library that the design rests on were repeated on 3.54.1 and match ([research](research.md#repeated-on-the-merged-checkout)). The Rust controls repeat them in the implementation run.

Main `0501436`, with HF-108 and HF-902, was merged on 2026-12-23 (`d219108`). The [specification](spec.md#integration) records the check. The ledger crate differs from `a9a2d3a`, so point 1 below applies.

Recheck at a later merge, against main as it then stands:

1. `git diff --exit-code <measured> <merged> -- crates/handfest-ledger`. Any difference voids the campaign record: repeat SC-002, SC-003 and FR-004 at the merged revision. If a difference is known beforehand, measure the merged revision.
2. Run format, Clippy and tests with default and all features at the merged revision, with HF-105's fixtures and test dependencies.
3. Every read a merged story adds or changes on a read-only handle starts through `begin_read`; a writable open goes through `open_writable_guarded` and `SqliteLedger::init`; any new raw open of a ledger or journal goes through the slot of its inode. No new disk call under the registry mutex.
4. The four preserved test files keep their assertions and the SC-003 tests their names. A storage-error retry helper, as in the HF-107 candidate `5c1d37e`, is forbidden by FR-012.
5. Check new ledger error variants, schema or receipt changes and command-line error classification against the changed reports and new refusals in [contracts](contracts/README.md#compatibility).
6. A change of the bundled SQLite, `rusqlite` or the minimum Rust version. After a library change, repeat the [observations](research.md#repeated-on-the-merged-checkout) and the controls of SC-001, SC-004 and SC-009.

No Rust was compiled or run for any of these design passes; no toolchain was available. Statements about the checkout come from reading the source and the earlier runs' logs. Python probes ran against the bundled 3.54.1: on [the library's behaviour](research.md#repeated-on-the-merged-checkout), on a [moved or removed ledger](research.md#a-ledger-moved-or-removed-under-an-open-reader), and in this pass on [a rollback without a descriptor](research.md#a-required-rollback-without-a-descriptor) and [the lock order of two waits](research.md#two-waits-in-one-call).
