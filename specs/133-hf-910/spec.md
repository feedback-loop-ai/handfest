# HF-910 · Read a ledger reliably beside a healthy local writer

## Scope

An auditor can open or audit a ledger read-only while a healthy local writer is using it, and either receives a verified snapshot or is told accurately why not. Source story: [HF-910 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-910.md), with the [earlier measurements and controlled cases](../../.brokkr/state/tasks/handfest-roadmap/LEDGER-OBSERVATIONS.md). The base is upstream `4e64623`.

Today a new read-only open reports a live writer's journal as needing recovery once the writer holds it for about half a second. Concurrent audit tests have also stopped with "database is locked" on disk. The controlled cases reproduce both responses. They leave the cause of each earlier intermittent failure open.

The correction covers read-only opening and auditing in `crates/handfest-ledger`, and its tests. A measured cause on the writer side of a preserved concurrency test may also be corrected inside that crate. Non-goals are changes to the storage schema, receipt format, quotas, policy or dependencies, removal of public API, recovery of a damaged ledger, and changes to other crates. The MCP and tmux intermittents belong to HF-103. Charge commitments and migration belong to HF-110. If the correction needs either, work stops for another scoped specification.

### Terms

- **Live writer.** A process or connection that currently holds a writer's lock on the ledger, in the reader's process or another local process.
- **Persisted hot journal.** A rollback journal left with no live writer, such as by an interrupted writer. The base refuses two kinds at a new open: one that SQLite itself requires rolled back, and one with a zeroed or short header start that SQLite would read through.
- **Recovery established.** SQLite itself requires the journal rolled back, or the reader can see every local writer's lock and none holds a journal the ledger refuses. A momentary or incomplete observation establishes nothing.
- **Writer not established.** The reader can determine neither that a live writer holds the journal nor that none does, for example where lock state is unavailable or a local writer may be invisible to it.
- **Busy.** A live writer kept the read waiting beyond the documented bound.

## User scenarios

### US1 Get a verified snapshot beside a healthy writer (P1)

**Given** a writer with an uncommitted change and a nonempty journal that does not yet block readers, **when** an auditor opens the ledger read-only and audits it, however long the writer has held that journal, **then** the audit returns the last committed snapshot and no recovery is reported.

**Given** a writer whose transaction blocks readers and ends within the documented bound, **when** a new or already open reader audits, **then** it waits and returns a verified snapshot.

**Given** a writer committing many short transactions under the declared load, **when** a reader repeatedly opens and audits, **then** every call succeeds, counts never decrease and each summary agrees with its receipt count.

### US2 Tell a busy writer from a ledger that needs recovery (P1)

**Given** a live writer that blocks readers beyond the documented bound, with or without a journal on disk, **when** an auditor opens or audits, **then** the call fails as busy in the storage error category and does not ask for recovery.

**Given** a persisted hot journal whose recovery is established, **when** an auditor opens the ledger or audits through an already open reader, **then** the call fails in the integrity error category, says recovery is required, returns no snapshot and leaves the database and journal unchanged.

**Given** a journal that SQLite would read through and whose writer is not established, still present at the documented bound, **when** an auditor opens the ledger, **then** the call fails in the storage error category, says the writer could not be established, returns no snapshot and changes nothing. A reader that was already open returns the committed snapshot.

Failure cases that must still be refused:

- A persisted hot journal whose recovery is established, while another reader holds a read lock. A reader is not a live writer.
- At a new open, a journal whose writer is not established.
- A symlinked, non-file or unreadable journal, a journal holding a database header, or a nonempty or invalid WAL sidecar.
- A truncated or non-SQLite file, a ledger path replaced or turned into a link during the open, and any schema, hash chain, quota or revocation integrity error.

### US3 Check the reliability claim (P2)

**Given** the unchanged base and a candidate, **when** a reviewer repeats the declared campaign and controls, **then** the records show the base failure and its cause, every candidate result, and a new test that fails for each removed guard.

## Functional requirements

- **FR-001** (US1) A read-only open and an audit on an open reader, beside a live writer in the same or another process, must complete with a verified committed snapshot whenever the writer does not keep the call waiting beyond the documented bound. A new open beside a journal whose writer is not established waits for that journal to clear, within the same bound (FR-007).
- **FR-002** (US1) A live local writer's rollback journal must never be reported as requiring recovery, whether or not the writer's lock can be observed. This holds at any journal age or size, when the writer commits or rolls back while the reader is inspecting, and across back-to-back transactions.
- **FR-003** (US1) The public documentation of the read-only operations must state how long one call can wait for writers, counting every wait inside that call, and what a read reports when the writer is not established.
- **FR-004** (US1) A changed waiting bound must be justified by recorded measurements. A longer wait must not be the only correction.
- **FR-005** (US2) Busy must be reported in the existing storage error category and recovery required in the integrity error category, each with a message naming its condition. A caller must not need message text to tell the two apart.
- **FR-006** (US2) A persisted hot journal whose recovery is established must be refused as requiring recovery, both at a new open and on an already open reader. Recovery must not be reported when it is not established. Locks held only by readers must not suppress the refusal.
- **FR-007** (US2) Where the writer is not established for a journal that SQLite does not itself require rolled back, a new open must not accept it. If it is still there at the documented bound, and not before, the open fails in the storage error category with a message saying that the writer could not be established and that the journal may need recovery. It claims neither busy nor recovery required. A writer that blocks readers is not covered by this requirement: SQLite's busy answer establishes it, whether or not its lock can be listed, and it is reported as busy (FR-005). An already open reader must not refuse on account of that journal and returns the committed snapshot, as on the base.
- **FR-008** (US2) A read-only open or audit must never recover, write, truncate, rename or delete the database or any sidecar.
- **FR-009** (US2) Every existing refusal of a condition other than a live writer must be preserved, including those listed under US2, and so must every accepted case but one: an open reader beside a persisted hot journal whose recovery is established is now refused (FR-006). The base refusal of a live writer's journal as requiring recovery is removed (FR-001, FR-002). Two other refusals change their report: an open reader beside a journal that SQLite requires rolled back moves from the storage to the integrity category (FR-006), and a new open with the writer not established follows FR-007. A ledger reached through a symlink that resolves to a regular file stays accepted. A journal with no live writer that clears within the existing short grace period stays accepted. Unexpected storage errors must be reported on first occurrence.
- **FR-010** (US3) The failure must be reproduced on the unchanged base with a disk-backed temporary directory, recording load, repetitions and every result. Cause must be established with controls whose event order is enforced by signals, separating an exclusive lock without a journal, a live writer's nonempty journal and a persisted hot journal left by an interrupted writer.
- **FR-011** (US3) Each separated case, including the persisted hot journal refusal, must have a deterministic test that fails when its guard is removed on a disposable copy and passes after restoration.
- **FR-012** (US3) The original assertions in `hardening_and_denial_tests.rs`, `ledger_tests.rs`, `witness_tests.rs` and `sqlite_tests.rs` must be preserved, including the transient-journal check, at least 25 snapshots, monotonic counts and exact final totals. No test may be ignored, serialized or removed, and no failed assertion may be retried.
- **FR-013** (US3) The complete ledger test binaries must be repeated on base and candidate, on disk and in memory, with default and all features, under repetitions and load declared before running. Every failure must be reported. Memory-backed results must not support a reliability claim.
- **FR-014** (US3) Production and test changes must stay in `crates/handfest-ledger`, within the non-goals above and the [house rules](../../docs/house-rules.md). Work uses local disposable data, with no publication, live signing, hardware or network calls, and preserves unrelated changes.

## Success criteria

- **SC-001** (US1) In every deterministic control with a live writer that does not block readers, or that releases before the bound, open and audit succeed with the expected committed snapshot. This includes a journal held past the 500 ms grace period and a writer in a separate process. The one exception is a new open where the writer is not established and its journal outlasts the bound (SC-009). None reports recovery.
- **SC-002** (US1) The candidate has zero failures in at least 20 rounds of every ledger test binary for each feature set on disk and in memory, with 24 test threads restricted to six CPUs and a fresh temporary directory per process.
- **SC-003** (US1) On the candidate, each of the four preserved concurrency tests (`concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors`, `audit_snapshot_stays_consistent_under_concurrent_writes`, `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit` and `audit_snapshot_isolates_concurrent_writer_between_verify_and_track_record`) passes at least 100 consecutive runs on disk for each feature set under a declared competing load, with zero failures.
- **SC-004** (US2) A held exclusive lock without a journal and a blocking writer with a journal each yield the storage category, never before the five-second lock wait (or its measured replacement under FR-004) and, in controls without competing load, within one second after the documented per-call maximum. A persisted hot journal whose recovery is established yields the integrity category at a new open and on an open reader, with and without a concurrent reader. After each refusal the database and sidecar bytes are unchanged, and a releasing writer's ledger audits successfully afterwards.
- **SC-005** (US2) Every refusal listed under US2 and every accepted case in FR-009 has a passing assertion on its exact outcome.
- **SC-006** (US3) The record holds the declared base campaign with at least one observed disk failure, the three separated controls and the stated cause. If a declared campaign shows no base failure, a stronger one is declared before it runs and both are reported.
- **SC-007** (US3) Every new test has recorded failure with its guard removed and success after restoration.
- **SC-008** (US3) Workspace formatting, locked Clippy with warnings denied and locked tests with default and all features pass. The implementation changes only `crates/handfest-ledger` and task completion marks, with evidence recorded for each brief criterion and no unresolved medium or higher review finding.
- **SC-009** (US2) Deterministic controls with the writer not established show the following. An open reader beside a live uncommitted writer that does not block readers returns the committed snapshot. A new open returns it when the writer ends before the bound, and otherwise reports the FR-007 storage error no earlier than the bound. A killed writer's journal that SQLite would read through gets that same error at a new open, and the base result on an open reader. A killed writer's journal that SQLite requires rolled back yields the integrity category at both. Database and journal bytes are unchanged, and no live-writer control reports recovery. The record names each condition treated as not established and has a test that it is detected.

## Assumptions

- The distinct busy report uses the existing error categories. A new public error variant would require matching changes in the command-line crate, which this scope excludes. The command line already reports the two categories under different codes.
- The existing five-second lock wait and 500 ms grace period remain unless measurements justify a change under FR-004.
- "Healthy" means a writer that is running and will commit or roll back. Back-to-back short transactions within the declared load must not exhaust the bound. A report of busy is accurate if the total wait does exceed it.
- The preserved concurrent tests must pass as a whole. A writer step that fails inside one of them counts against SC-002 and SC-003. If its cause cannot be corrected within this scope, work stops upstream.
- A candidate failure that appears unrelated to this story is still reported and goes to the operator. It is not discounted or retried away.
- Disk evidence comes from ext4 and memory evidence from tmpfs on Linux. The behaviour with the writer not established is proven on Linux with the lock evidence withheld. No run on another platform is claimed.
- A new open accepts no journal on the strength of information it cannot establish.
- A writer on another host, as over a network filesystem, is not a local writer. This story promises nothing for it. An open reader may now refuse its journal as a persisted one where the base returned the snapshot, which fails closed.

## Clarifications

No question needed an operator ruling. The analysis of `d7bf073` showed that the earlier answer on an unestablished writer contradicted FR-002 and SC-001; that answer and the compatibility answer are revised below. A later pass over `7101ab7` aligned FR-007, FR-009, SC-009 and the assumption on remote writers with those answers. Each point below is answered by the commission ([HF-910 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-910.md), criteria cited as AC1 to AC5) or by repository evidence at base `4e64623`.

- **Q: Which calls does "open or audit" cover?** A: `SqliteLedger::open_read_only` and every public read operation on the handle it returns, including snapshot, track record, listing, revocation and chain hash reads and the witness audits built on them. Writable handles keep their recovery behaviour. Sources: brief Outcome; `src/sqlite.rs` and `src/anchored.rs`.
- **Q: Who has authority over recovery?** A: A read-only caller only verifies or refuses. It never recovers or changes a file. Source: AC2.
- **Q: Which report does a read get when the writer's state cannot be established?** A: An unexpected storage error met while establishing it is reported unchanged on first occurrence. A lock held past the bound is busy. A journal that SQLite itself requires rolled back is recovery required. For a journal that SQLite would read through, a new open still refuses, in the storage category and without claiming recovery, and an open reader keeps the base behaviour. This keeps the brief's "never" and every base refusal together: at the base, open readers run no journal check. Sources: brief Outcome and AC2; `src/audit.rs`; the controls in [research.md](research.md), where SQLite read through the zeroed journal and refused the synced one; [house rules](../../docs/house-rules.md), section 7.
- **Q: Does "never" hold where the lock cannot be observed?** A: Yes, for local writers. The brief does not limit it by platform, and `.github/workflows/release.yml` ships macOS builds. A healthy writer there is read by an open reader, waited for by a new open, and after the bound reported as not established. Sources: brief Outcome; the release workflow.
- **Q: May that new open wait past the 500 ms grace period?** A: Yes, up to the documented bound, because the brief allows an error for a healthy writer only when its transaction outlasts that bound. Journal lifetimes of 2.91 s have been observed. The bound itself does not change. Sources: brief Outcome; LEDGER-OBSERVATIONS, journal timing; FR-004.
- **Q: Does a live writer excuse any other sidecar refusal?** A: No. Symlinked, non-file, unreadable and database-header journals and nonempty or invalid WAL sidecars stay refused whether or not a writer is running. Sources: AC2; `src/preflight.rs`.
- **Q: Does busy need a new public error variant?** A: No. The brief requires busy to be distinct from recovery required, which the existing storage and integrity categories give. `handfest-cli` matches `LedgerError` exhaustively (`crates/handfest-cli/src/main.rs`, `classify_existing_ledger_open_error`), so a new variant would change a crate outside the scope. Sources: AC2; brief Scope.
- **Q: May writer behaviour change?** A: Only inside `crates/handfest-ledger`, and only where measurement shows it causes a failure in a preserved concurrency test. Existing refusals, atomicity and public API stay, and FR-004 applies to any changed bound. The witness observations include a failed write, so a read-only change alone may not satisfy SC-003. Sources: AC2 ("Correct the cause in `crates/handfest-ledger`"); AC3; brief Outcome and Scope; the witness measurements in LEDGER-OBSERVATIONS.
- **Q: What is the documented bound, and may it change?** A: The five-second lock wait and 500 ms grace period stand unless measurements justify a change. Design states the per-call maximum from every wait one call can make. Sources: AC3; `src/sqlite.rs` (`BUSY_TIMEOUT_MS`); `src/preflight.rs` (`HOT_JOURNAL_RETRY_BUDGET`); FR-003 and FR-004.
- **Q: Are there delivery prerequisites or compatibility costs?** A: None outstanding. HF-107 and HF-109 are independent. No schema, receipt, dependency or public API change is allowed. Three reports change by intent. An open reader refuses an established persisted hot journal as an integrity error, whether the base reported it as a storage error or read through it. A busy writer no longer reads as recovery required. A new open with the writer not established reports a storage error at the bound, where the base reported recovery required after 500 ms; an abandoned journal of that kind is therefore still refused but no longer named as needing recovery. Sources: brief Prerequisites and Scope; FR-005 to FR-007.
- **Q: Which base refusals may be removed or re-reported, given that existing refusals stay?** A: Only those the brief asks to change. The base refusal of a live writer's journal as recovery required is the defect and is removed. An open reader's storage error for a journal SQLite requires rolled back becomes an integrity error, so that recovery is distinct from busy. A new open with the writer not established reports as above. Every other refusal keeps its condition and category. Sources: brief Outcome and AC2; `src/preflight.rs`; `src/lib.rs` (`From<rusqlite::Error>`, which makes the base open reader's answer a storage error); the controls in [research.md](research.md).
- **Q: How is a writer that blocks readers reported where its lock cannot be listed?** A: As busy once it outlasts the bound. SQLite's busy answer already shows that a writer holds the blocking lock, so the writer-not-established report applies only where SQLite grants the read. Sources: brief Outcome and AC2; the exclusive-writer control in [research.md](research.md).
- **Q: Is a writer on another host covered?** A: No. The brief concerns a healthy local writer. No acceptance is promised for a remote one, and any change for it must be toward refusal. Sources: brief Outcome; AC2.

Also checked, with no open question: actor (auditor beside a local writer in the same or another process); trust inputs (the ledger file, its sidecars and lock state, all local); normal and refusal paths (US1 and US2); boundaries (bound, grace period, journal age and size); concurrency (commit or rollback during inspection, back-to-back writes, concurrent readers); and measurable success (SC-001 to SC-009, with load to be declared before each campaign).
