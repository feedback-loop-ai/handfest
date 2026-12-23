# HF-910 requirement quality

Checked against the source brief, the specification and clarifications as of f2075dd, the plan, research, data model, contract, quickstart and repository manifest as of 9d0cbfd, the operator decisions of 2026-12-22 and of 2026-12-23, the four points G to J settled after the analysis of d401525, the findings of the analysis of de0f08a and the merged checkout at 9d0cbfd, which holds main 0be4a67 and whose ledger crate is unchanged from 4a4277b. These items judge the requirements and their task coverage. They claim no implementation, test or campaign result.

- [X] FR-001 names the callers, the writer's location, the expected snapshot and the bound, and says how a new open beside an unestablished writer and an open reader that needs repeated lookups fall inside it (FR-007, FR-015), and keeps shortage, storage and structural refusals reported beside a live writer (FR-005, FR-009); it traces to AC2 and tasks cover it.
- [X] FR-002 names a forbidden report and its observation, age, size, timing and partly missed lookup cases, and agrees with FR-007 and FR-015, which give an unestablished writer a different report.
- [X] FR-003 is inspectable in public documentation and fixes what the stated wait counts, the unestablished-writer report and the slow-disk limit; tasks cover it.
- [X] FR-004 keeps the 5 s and 500 ms values, requires measurements for a changed bound, forbids a longer wait as the only correction (AC3), and names where the longest wait is measured, under which declared load and what returns the story to implementation.
- [X] FR-005 separates busy from recovery required by existing error category in the library, without new public API, and places descriptor shortage in the storage category, before anything is concluded about the journal, a rollback that SQLite requires only for lack of a descriptor included, while other unreadable journals stay integrity, and picks between busy and writer not established at the bound by SQLite's last answer; the command-line text without codes is a named residual.
- [X] FR-006 covers new opens, open readers and reader-only locks, ties the report to the defined term Recovery established, and says what one inconclusive lookup may not do.
- [X] FR-007 gives one fail-closed outcome per caller when the writer is not established, and excludes blocking writers, a momentary lack of evidence and a journal the reader cannot open or read.
- [X] FR-008 is observable through unchanged database and sidecar bytes.
- [X] FR-009 and the US2 list enumerate the refusals to preserve, the accepted cases that become refusals as (a) to (h), the re-reported refusals, the cases that stay accepted and the interrupted header read; the contract's compatibility section covers each of (a) to (h), a failed stat of a new descriptor keeps the base integrity error, (h) refuses a zeroed-magic journal only where absence can be proven, and tasks assert both of its outcomes, the journal that cannot be inspected under (c) and the successive waits of (f).
- [X] FR-010 names the base, medium, records and three separated controls (AC1).
- [X] FR-011 requires failure with the guard removed and success after restoration (AC4).
- [X] FR-012 names the preserved files, assertions and forbidden shortcuts (AC3).
- [X] FR-013 names revisions, media, feature sets and advance declaration (AC5), and assigns the full campaigns to the operator as a merge condition.
- [X] FR-014 bounds changed code, data and external effects (brief scope and delivery).
- [X] FR-015 separates permanently unavailable from repeatedly inconclusive evidence by the defined terms, fixes the outcome per caller at and before the bound, and is testable with supplied tables; its two limits are stated under Assumptions.
- [X] FR-016 names the forbidden lock, the disk calls it covers, path resolution included, and the protection that must survive; locks inside SQLite and the kernel, waits between calls on the same file and the two housekeeping calls on another ledger's files are stated limits under Assumptions.
- [X] FR-017 states a countable upper bound on lookups, keeps the 50 µs poll and asks for the rate and longest lookup in the record.
- [X] FR-018 limits disk-speed independence to premises whose assertion does not depend on it and keeps cases, assertions and bounds.
- [X] SC-001 is observable in deterministic controls, including the held-past-grace and separate-process cases, and names its one exception under SC-009.
- [X] SC-002 is measurable by rounds, threads, CPUs, media and a zero-failure count, names who runs it and where, and separates that from what the implementation run shows.
- [X] SC-003 names the four tests, the run count, the medium, a declared load, the operator and the campaign host, and keeps the full campaign open in the implementation run.
- [X] SC-004 fixes categories, elapsed limits, unchanged bytes and the follow-up audit.
- [X] SC-005 requires an exact asserted outcome for every listed case, at a new open and on an open reader where US2 names both, including the short zero journal, descriptor shortage at both callers beside a live writer, unreadable lock evidence reaching the caller, the interrupted read and the journal that cannot be inspected, and, each with its own test and removed guard, the two shortages with a retained descriptor and the two waits that follow one another; proof tasks cover each.
- [X] SC-006 is checkable from the recorded base campaign, controls and stated cause, and claims no result for the open campaigns or measurement.
- [X] SC-007 covers every new test with a removed-guard failure and restored pass.
- [X] SC-008 lists the gates and scope check; its review-finding condition is decided by the review panel.
- [X] SC-009 lists each unestablished-writer control with its outcome per caller, unchanged bytes and the record of detected conditions.
- [X] SC-010 names the documented statement, the sync figure and the busy report, and is checkable by search and reading; a task covers it.
- [X] SC-011 lists six controls with their outcomes, five on supplied lock tables and one on the reports at the bound, and requires the first to fail without the correction.
- [X] SC-012 names the held calls, the unrelated read that must complete, what may change in the retention tests (call signatures and how a test places or counts descriptors, with every case and asserted value kept) and the rerun under a declared load; the task rules carry that limit.
- [X] SC-013 is checked by a counting test, the recorded rate and the longest lookup seen.
- [X] Every user story has Given/When/Then examples, owned requirements and success criteria, and both implementation and proof tasks. Every planned path appears in a task, and the task order puts the ledger test baseline before every crate change.
- [X] The verification hand-over says which evidence comes from each host and asks for each revision's bundled SQLite, since the base and the delivered revision differ.
- [X] The Integration section keeps main's dependency changes out of this story's scope, records the later merge of main 0be4a67 as changing nothing in the ledger crate, says what was read and run on the merged checkout and what was not (the default feature set, any build at fec7bdd, any compile by the planning passes, any SQLite source for 3.54.1) and lists six rechecks for a later merge.
