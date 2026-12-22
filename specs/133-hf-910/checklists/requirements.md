# HF-910 requirement quality

Checked against the source brief, the clarifications, the base observations and the plan as corrected in 18e9dbf. These items judge the requirements and their task coverage. They claim no implementation, test or campaign result.

- [X] FR-001 names the callers, the writer's location, the expected snapshot and the bound; it traces to AC2 and tasks cover it. The plan lets FR-007 govern over it where the writer cannot be observed.
- [X] FR-002 names a forbidden report and its age, size and timing cases. It is read with FR-007: where the writer cannot be observed, the plan's exceptions and the contract record that a healthy writer is reported as needing recovery, including a regression for open readers. The text of FR-002 and the compatibility answer in the clarifications do not state this exception.
- [X] FR-003 is inspectable in public documentation and fixes what the stated wait counts; the contract adds the platform limit to the same documentation.
- [X] FR-004 requires measurements for a changed bound and forbids a longer wait as the only correction (AC3).
- [X] FR-005 separates the two outcomes by existing error category, without new public API.
- [X] FR-006 covers new opens, open readers and reader-only locks.
- [X] FR-007 gives the fail-closed outcome when writer state is not established.
- [X] FR-008 is observable through unchanged database and sidecar bytes.
- [X] FR-009 and the US2 list enumerate the refusals and accepted cases to preserve. The plan names the one accepted case not preserved everywhere, the open reader beside an unobservable uncommitted writer, under FR-007.
- [X] FR-010 names the base, medium, records and three separated controls (AC1).
- [X] FR-011 requires failure with the guard removed and success after restoration (AC4).
- [X] FR-012 names the preserved files, assertions and forbidden shortcuts (AC3).
- [X] FR-013 names revisions, media, feature sets and advance declaration (AC5).
- [X] FR-014 bounds changed code, data and external effects (brief scope and delivery).
- [X] SC-001 is observable in deterministic controls, including the held-past-grace and separate-process cases. The plan measures it where the writer is observable; the control with a lookup returning no evidence proves FR-007 and is not an SC-001 control.
- [X] SC-002 is measurable by rounds, threads, CPUs, media and a zero-failure count.
- [X] SC-003 names the four tests, the run count, the medium and a declared load.
- [X] SC-004 fixes categories, elapsed limits, unchanged bytes and the follow-up audit.
- [X] SC-005 requires an exact asserted outcome for every listed case.
- [X] SC-006 is checkable from the declared base record, controls and stated cause.
- [X] SC-007 covers every new test with a removed-guard failure and restored pass.
- [X] SC-008 lists the gates and scope check; its review-finding condition is decided by the review panel.
- [X] Every user story has Given/When/Then examples, owned requirements and success criteria, and both implementation and proof tasks.
