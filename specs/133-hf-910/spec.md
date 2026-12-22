# HF-910 · Read a ledger reliably beside a healthy local writer

## Scope

An auditor can open or audit a ledger read-only while a healthy local writer is using it, and either receives a verified snapshot or is told accurately why not. Source story: [HF-910 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-910.md), with the [earlier measurements and controlled cases](../../.brokkr/state/tasks/handfest-roadmap/LEDGER-OBSERVATIONS.md). The base is upstream `4e64623`.

Today a new read-only open reports a live writer's journal as needing recovery once the writer holds it for about half a second. Concurrent audit tests have also stopped with "database is locked" on disk. The controlled cases reproduce both responses. They leave the cause of each earlier intermittent failure open.

The correction covers read-only opening and auditing in `crates/handfest-ledger`, and its tests. A measured cause on the writer side of a preserved concurrency test may also be corrected inside that crate. Non-goals are changes to the storage schema, receipt format, quotas, policy or dependencies, removal of public API, recovery of a damaged ledger, and changes to other crates. The MCP and tmux intermittents belong to HF-103. Charge commitments and migration belong to HF-110. If the correction needs either, work stops for another scoped specification.

### Terms

- **Live writer.** A process or connection that currently holds a writer's lock on the ledger, in the reader's process or another local process.
- **Persisted hot journal.** A rollback journal that requires recovery and that no live writer holds, such as one left by an interrupted writer.
- **Busy.** A live writer kept the read waiting beyond the documented bound.

## User scenarios

### US1 Get a verified snapshot beside a healthy writer (P1)

**Given** a writer with an uncommitted change and a nonempty journal that does not yet block readers, **when** an auditor opens the ledger read-only and audits it, however long the writer has held that journal, **then** the audit returns the last committed snapshot and no recovery is reported.

**Given** a writer whose transaction blocks readers and ends within the documented bound, **when** a new or already open reader audits, **then** it waits and returns a verified snapshot.

**Given** a writer committing many short transactions under the declared load, **when** a reader repeatedly opens and audits, **then** every call succeeds, counts never decrease and each summary agrees with its receipt count.

### US2 Tell a busy writer from a ledger that needs recovery (P1)

**Given** a live writer that blocks readers beyond the documented bound, with or without a journal on disk, **when** an auditor opens or audits, **then** the call fails as busy in the storage error category and does not ask for recovery.

**Given** a persisted hot journal and no live writer, **when** an auditor opens the ledger or audits through an already open reader, **then** the call fails in the integrity error category, says recovery is required, returns no snapshot and leaves the database and journal unchanged.

Failure cases that must still be refused:

- A persisted hot journal while another reader holds a read lock. A reader is not a live writer.
- A journal whose writer's state cannot be established.
- A symlinked, non-file or unreadable journal, a journal holding a database header, or a nonempty or invalid WAL sidecar.
- A truncated or non-SQLite file, a ledger path replaced or turned into a link during the open, and any schema, hash chain, quota or revocation integrity error.

### US3 Check the reliability claim (P2)

**Given** the unchanged base and a candidate, **when** a reviewer repeats the declared campaign and controls, **then** the records show the base failure and its cause, every candidate result, and a new test that fails for each removed guard.

## Functional requirements

- **FR-001** (US1) A read-only open and an audit on an open reader, beside a live writer in the same or another process, must complete with a verified committed snapshot whenever the writer does not keep the call waiting beyond the documented bound.
- **FR-002** (US1) A live writer's rollback journal must never be reported as requiring recovery. This holds at any journal age or size, when the writer commits or rolls back while the reader is inspecting, and across back-to-back transactions.
- **FR-003** (US1) The public documentation of the read-only operations must state how long one call can wait for writers, counting every wait inside that call.
- **FR-004** (US1) A changed waiting bound must be justified by recorded measurements. A longer wait must not be the only correction.
- **FR-005** (US2) Busy must be reported in the existing storage error category and recovery required in the integrity error category, each with a message naming its condition. A caller must not need message text to tell the two apart.
- **FR-006** (US2) A persisted hot journal must be refused as requiring recovery, both at a new open and on an already open reader. Locks held only by readers must not suppress the refusal.
- **FR-007** (US2) When it cannot be established that a live writer holds a journal that otherwise requires recovery, the read must be refused.
- **FR-008** (US2) A read-only open or audit must never recover, write, truncate, rename or delete the database or any sidecar.
- **FR-009** (US2) Every existing refusal and accepted case must be preserved, including those listed under US2. A ledger reached through a symlink that resolves to a regular file stays accepted. A journal with no live writer that clears within the existing short grace period stays accepted. Unexpected storage errors must be reported on first occurrence.
- **FR-010** (US3) The failure must be reproduced on the unchanged base with a disk-backed temporary directory, recording load, repetitions and every result. Cause must be established with controls whose event order is enforced by signals, separating an exclusive lock without a journal, a live writer's nonempty journal and a persisted hot journal left by an interrupted writer.
- **FR-011** (US3) Each separated case, including the persisted hot journal refusal, must have a deterministic test that fails when its guard is removed on a disposable copy and passes after restoration.
- **FR-012** (US3) The original assertions in `hardening_and_denial_tests.rs`, `ledger_tests.rs`, `witness_tests.rs` and `sqlite_tests.rs` must be preserved, including the transient-journal check, at least 25 snapshots, monotonic counts and exact final totals. No test may be ignored, serialized or removed, and no failed assertion may be retried.
- **FR-013** (US3) The complete ledger test binaries must be repeated on base and candidate, on disk and in memory, with default and all features, under repetitions and load declared before running. Every failure must be reported. Memory-backed results must not support a reliability claim.
- **FR-014** (US3) Production and test changes must stay in `crates/handfest-ledger`, within the non-goals above and the [house rules](../../docs/house-rules.md). Work uses local disposable data, with no publication, live signing, hardware or network calls, and preserves unrelated changes.

## Success criteria

- **SC-001** (US1) In every deterministic control with a live writer that does not block readers, or that releases before the bound, open and audit succeed with the expected committed snapshot. This includes a journal held past the 500 ms grace period and a writer in a separate process. None reports recovery.
- **SC-002** (US1) The candidate has zero failures in at least 20 rounds of every ledger test binary for each feature set on disk and in memory, with 24 test threads restricted to six CPUs and a fresh temporary directory per process.
- **SC-003** (US1) On the candidate, each of the four preserved concurrency tests (`concurrent_open_read_only_and_audit_snapshot_handles_transient_journals_without_false_integrity_errors`, `audit_snapshot_stays_consistent_under_concurrent_writes`, `concurrent_writers_preserve_contiguous_checkpoint_chain_and_consistent_reader_audit` and `audit_snapshot_isolates_concurrent_writer_between_verify_and_track_record`) passes at least 100 consecutive runs on disk for each feature set under a declared competing load, with zero failures.
- **SC-004** (US2) A held exclusive lock without a journal and a blocking writer with a journal each yield the storage category, never before the five-second lock wait (or its measured replacement under FR-004) and, in controls without competing load, within one second after the documented per-call maximum. A persisted hot journal yields the integrity category at a new open and on an open reader, with and without a concurrent reader. After each refusal the database and sidecar bytes are unchanged, and a releasing writer's ledger audits successfully afterwards.
- **SC-005** (US2) Every refusal listed under US2 and every accepted case in FR-009 has a passing assertion on its exact outcome.
- **SC-006** (US3) The record holds the declared base campaign with at least one observed disk failure, the three separated controls and the stated cause. If a declared campaign shows no base failure, a stronger one is declared before it runs and both are reported.
- **SC-007** (US3) Every new test has recorded failure with its guard removed and success after restoration.
- **SC-008** (US3) Workspace formatting, locked Clippy with warnings denied and locked tests with default and all features pass. The implementation changes only `crates/handfest-ledger` and task completion marks, with evidence recorded for each brief criterion and no unresolved medium or higher review finding.

## Assumptions

- The distinct busy report uses the existing error categories. A new public error variant would require matching changes in the command-line crate, which this scope excludes. The command line already reports the two categories under different codes.
- The existing five-second lock wait and 500 ms grace period remain unless measurements justify a change under FR-004.
- "Healthy" means a writer that is running and will commit or roll back. Back-to-back short transactions within the declared load must not exhaust the bound. A report of busy is accurate if the total wait does exceed it.
- The preserved concurrent tests must pass as a whole. A writer step that fails inside one of them counts against SC-002 and SC-003. If its cause cannot be corrected within this scope, work stops upstream.
- A candidate failure that appears unrelated to this story is still reported and goes to the operator. It is not discounted or retried away.
- Disk evidence comes from ext4 and memory evidence from tmpfs on Linux. Other platforms gain no permissiveness that rests on information they cannot establish.

## Clarifications

No question needed an operator ruling. Each point below is answered by the commission ([HF-910 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-910.md), criteria cited as AC1 to AC5) or by repository evidence at base `4e64623`.

- **Q: Which calls does "open or audit" cover?** A: `SqliteLedger::open_read_only` and every public read operation on the handle it returns, including snapshot, track record, listing, revocation and chain hash reads and the witness audits built on them. Writable handles keep their recovery behaviour. Sources: brief Outcome; `src/sqlite.rs` and `src/anchored.rs`.
- **Q: Who has authority over recovery?** A: A read-only caller only verifies or refuses. It never recovers or changes a file. Source: AC2.
- **Q: Which report does a read get when the writer's state cannot be established?** A: An unexpected storage error met while establishing it is reported unchanged on first occurrence. A lock held past the bound is busy. A journal that otherwise requires recovery, with no error and no proof of a live writer, keeps the recovery refusal in the integrity category. Sources: AC2 keeps every fail-closed refusal; the additional measurements in [LEDGER-OBSERVATIONS](../../.brokkr/state/tasks/handfest-roadmap/LEDGER-OBSERVATIONS.md) require unexpected errors on first occurrence; [house rules](../../docs/house-rules.md), section 7.
- **Q: Does a live writer excuse any other sidecar refusal?** A: No. Symlinked, non-file, unreadable and database-header journals and nonempty or invalid WAL sidecars stay refused whether or not a writer is running. Sources: AC2; `src/preflight.rs`.
- **Q: Does busy need a new public error variant?** A: No. The brief requires busy to be distinct from recovery required, which the existing storage and integrity categories give. `handfest-cli` matches `LedgerError` exhaustively (`crates/handfest-cli/src/main.rs`, `classify_existing_ledger_open_error`), so a new variant would change a crate outside the scope. Sources: AC2; brief Scope.
- **Q: May writer behaviour change?** A: Only inside `crates/handfest-ledger`, and only where measurement shows it causes a failure in a preserved concurrency test. Existing refusals, atomicity and public API stay, and FR-004 applies to any changed bound. The witness observations include a failed write, so a read-only change alone may not satisfy SC-003. Sources: AC2 ("Correct the cause in `crates/handfest-ledger`"); AC3; brief Outcome and Scope; the witness measurements in LEDGER-OBSERVATIONS.
- **Q: What is the documented bound, and may it change?** A: The five-second lock wait and 500 ms grace period stand unless measurements justify a change. Design states the per-call maximum from every wait one call can make. Sources: AC3; `src/sqlite.rs` (`BUSY_TIMEOUT_MS`); `src/preflight.rs` (`HOT_JOURNAL_RETRY_BUDGET`); FR-003 and FR-004.
- **Q: Are there delivery prerequisites or compatibility costs?** A: None outstanding. HF-107 and HF-109 are independent. No schema, receipt, dependency or public API change is allowed. The one intended change in reported category is that a persisted hot journal met by an already open reader becomes an integrity error, and a busy writer no longer reads as recovery required. Sources: brief Prerequisites and Scope; FR-005 and FR-006.

Also checked, with no open question: actor (auditor beside a local writer in the same or another process); trust inputs (the ledger file, its sidecars and lock state, all local); normal and refusal paths (US1 and US2); boundaries (bound, grace period, journal age and size); concurrency (commit or rollback during inspection, back-to-back writes, concurrent readers); and measurable success (SC-001 to SC-008, with load to be declared before each campaign).
