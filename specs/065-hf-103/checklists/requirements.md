# HF-103 requirements quality

A checked item records requirement quality for the specification as corrected at `4c564b8` and the design revision `1574946`: the text is consistent with the rest of the specification, has an outcome that can be observed, and has a place in the [design](../plan.md) and the [task list](../tasks/handfest.md). Items were judged by reading the specification, design, data model, contracts and brief, and by looking up the named seams and fixtures in the tree. Nothing was built or run, and no box records implementation or proof progress.

## Functional requirements

- [X] FR-001 states what may not decide a case and separates reader events from bytes written. The controlled clocks that the design uses exist in the approver; the one AutoPrompt split that hands in a clock is reachable from its unit test. The managed popup's expiry and late refusal use the frozen clock on which the program's unit tests already run all three roles. T002, T004 to T008, T011.
- [X] FR-002 gives each popup outcome, which program proves it, and the one assertion that moves, with its reporting duty. The decision code it names is reachable from a test on a controlled clock. T004 and T009.
- [X] FR-003 names the two process effects and the check that precedes a change for an interrupted read. The source of the interruption is not established; T003 traces it and reports it open if no signal from a test shows. T003, T010 to T012.
- [X] FR-004 allows two observable ways to tie a server to its test. The design meets it on Linux; other hosts keep the present probe and stay a named, unverified limit under the specification's assumptions. T014 to T017.
- [X] FR-005 requires one decision with distinct early-exit and expiry results, a counted payment and the kept refusal. T014 and T015.
- [X] FR-006 bounds peers without a connection, counts queued connections and surfaces worker failures on both exits, each with a control. T014 to T017.
- [X] FR-007 requires a cause before any change and asks whether early client EOF is the only loss. The terms lost reply and delivery left uncertain give an observable test for each end, and the design classes the ways it found by reading. That no operator has ruled on the reading is recorded. T019.
- [X] FR-008 lists what a reply-count fixture keeps and refuses an extra reply. T021, T022 and T025.
- [X] FR-009 names the observed events and the backlog, order, error and receipt assertions that stay. The drain case moves to the session tests, whose existing steps and failing writer the design relies on. T020, T024 and T025.
- [X] FR-010 limits each time bound to the step it claims and keeps the production limit and its dedicated tests. The design applies it to the startup-inclusive limit of the runtime error case as well, and gives the default limit of 500 ms, which no test would miss after the repair, a case of its own. T020, T023 and T024.
- [X] FR-011 requires evidence for fixture or product, accepts no busy result where success is asserted and keeps the 5 s wait. The concurrent schema open has its own comparison with the revision before HF-910 and may end open. T027 to T032.
- [X] FR-012 gives the ownership rule, the order of cleanup result and recovery, and the recorded status. T034.
- [X] FR-013 distinguishes completed, failed and stale checks and keeps the original budget, each exercised by a control. T014 and T018.
- [X] FR-014 names the three search classes, the repair rule and the one kept real wait. The design gives its repair rules as four conditions, tables the findings S-01 to S-25 and gives each kept wait its reason. T037.
- [X] FR-015 gives one owner and one disposition from the closed set in the specification's terms. T037.
- [X] FR-016 lists what a repair may not do and when a moved assertion is not a removed one. The design marks the popup and drain moves and both managed popup moves (S-21) and the caller's timeout result (S-24) for review; each is asserted as exactly in a test that controls its premise. T007, T024 and T038.
- [X] FR-017 requires declaration before measurement, whole-program repetition where needed, totals, every failure and full logs. The verification keeps every log and checks the load around each run. T001 and T040.
- [X] FR-018 keeps the earlier findings at their severities and requires an answer to each. T039.
- [X] FR-019 requires one table found by search. The table is in the plan, which stays as approved, so later additions go to the delivery record. T039.
- [X] FR-020 names the recheck list, the shared files with HF-207 and the HF-203 repetition with its totals. The design also lists the targets that other delivery records ask this story to repeat. T035, T036 and T039.
- [X] FR-021 gives the sentence's page, bound and condition. A text search of the security model found no such statement. T026 and T033.
- [X] FR-022 permits a changed contention fixture only on evidence, keeps counts and guard removal, records what is lost and names the product promise for I-25. The design releases a pending write only after an observed refusal of the reader. T027, T029 to T033.

## Success criteria

- [X] SC-001 is falsifiable by four named proofs, with both tests of the split popup case covered. T002, T003, T009 and T012.
- [X] SC-002 names six exact outcomes and the HF-907 focused tests. T009.
- [X] SC-003 adds eight concurrent copies to the four proofs for the HTTP items. T013 and T018.
- [X] SC-004 gives the exact status, body, hit count and controls. T014, T015 and T018.
- [X] SC-005 names the delay past which an old fixture must lose a reply, requires every loss explained or named and requires the classed list. T019 and T025.
- [X] SC-006 applies the four proofs to the MCP items and keeps the dedicated EOF tests. A test of a silent upstream is an expected report of the schedule and no member of the family. The task list names the guard removals of the two added MCP findings. T020 and T025.
- [X] SC-007 requires a cause and disposition per ledger item, both storage kinds and a busy result past 5 s. An unestablished cause of I-25 is reported as not meeting it, and the added schema open case may be reported open. T027, T028, T032 and T033.
- [X] SC-008 is countable: one owner per row, ignored and serialized counts against the base, no assertion removed or widened. T001, T037 and T038.
- [X] SC-009 gives the gates, the repetition of the workspace runs and the line ceilings. T040.
- [X] SC-010 lists the records that must exist and bars tracked text on how a corrected prompt defect could be used. T035, T036 and T039.
- [X] SC-011 is a text search for the FR-021 statement. T026 and T033.
- [X] SC-012 requires a record entry for each changed contention fixture. T027 and T033.
