# HF-910 requirement quality

Checked against the source brief, the specification and clarifications as of af3d94c, the data model and contract as of 8bb3f5b, the plan, research and quickstart as of f29cb33, the operator decisions of 2026-12-22 and the checkout at f29cb33. These items judge the requirements and their task coverage. They claim no implementation, test or campaign result.

- [X] FR-001 names the callers, the writer's location, the expected snapshot and the bound, and says how a new open beside an unestablished writer falls under FR-007; it traces to AC2 and tasks cover it.
- [X] FR-002 names a forbidden report and its observation, age, size and timing cases, and agrees with FR-007, which gives an unestablished writer a different report.
- [X] FR-003 is inspectable in public documentation and fixes what the stated wait counts, the unestablished-writer report and the slow-disk limit; tasks cover it.
- [X] FR-004 keeps the 5 s and 500 ms values, requires measurements for a changed bound, forbids a longer wait as the only correction (AC3), and names where the longest wait is measured, under which declared load and what returns the story to implementation.
- [X] FR-005 separates busy from recovery required by existing error category in the library, without new public API; the command-line text without codes is a named residual. Busy and writer not established share a category and differ by message.
- [X] FR-006 covers new opens, open readers and reader-only locks, and ties the report to the defined term Recovery established.
- [X] FR-007 gives one fail-closed outcome per caller when the writer is not established, and excludes blocking writers.
- [X] FR-008 is observable through unchanged database and sidecar bytes.
- [X] FR-009 and the US2 list enumerate the refusals and accepted cases to preserve, the two accepted cases that change on an open reader and the re-reported refusals.
- [X] FR-010 names the base, medium, records and three separated controls (AC1).
- [X] FR-011 requires failure with the guard removed and success after restoration (AC4).
- [X] FR-012 names the preserved files, assertions and forbidden shortcuts (AC3).
- [X] FR-013 names revisions, media, feature sets and advance declaration (AC5), and assigns the full campaigns to the operator as a merge condition.
- [X] FR-014 bounds changed code, data and external effects (brief scope and delivery).
- [X] SC-001 is observable in deterministic controls, including the held-past-grace and separate-process cases, and names its one exception under SC-009.
- [X] SC-002 is measurable by rounds, threads, CPUs, media and a zero-failure count, names who runs it and where, and separates that from what the implementation run shows.
- [X] SC-003 names the four tests, the run count, the medium, a declared load, the operator and the campaign host, and keeps the full campaign open in the implementation run.
- [X] SC-004 fixes categories, elapsed limits, unchanged bytes and the follow-up audit.
- [X] SC-005 requires an exact asserted outcome for every listed case, at a new open and on an open reader where US2 names both.
- [X] SC-006 is checkable from the recorded base campaign, controls and stated cause, and claims no result for the open campaigns or measurement.
- [X] SC-007 covers every new test with a removed-guard failure and restored pass.
- [X] SC-008 lists the gates and scope check; its review-finding condition is decided by the review panel.
- [X] SC-009 lists each unestablished-writer control with its outcome per caller, unchanged bytes and the record of detected conditions.
- [X] SC-010 names the documented statement, the sync figure and the busy report, and is checkable by search and reading; a task covers it.
- [X] Every user story has Given/When/Then examples, owned requirements and success criteria, and both implementation and proof tasks. Every planned path appears in a task.
- [X] The verification hand-over says which evidence comes from each host, and the Integration section lists what is rechecked for HF-109 and HF-107.
