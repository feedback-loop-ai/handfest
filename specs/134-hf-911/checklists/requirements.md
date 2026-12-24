# HF-911 requirements quality

The checked items record requirement quality at the planning revision. Each was read against the specification, the corrected design, data model, contract and the named source files. They record no implementation or proof progress, which the [task list](../tasks/handfest.md) carries. [Specification](../spec.md) · [Design](../plan.md) · [Contract](../contracts/README.md)

## Functional requirements

- [X] FR-001 names the one reply, the line end, the window and the deadline, and ties them to the shared rule, so no second definition is needed. T008 and T010.
- [X] FR-002 binds an approval to the view of the same exchange and is observable at the signer. T008, T010 and T014.
- [X] FR-003 fixes one boundary, the last clear after the terminal accepted the view and question text, and requires discard without classification. It claims nothing about input still in transit, and the specification says so. T006, T011 and T015.
- [X] FR-004 separates the listening signal from the question text. Its bar on discarding applies until the reply is decided; the ending discard of FR-013 comes after that. T006 and T011.
- [X] FR-005 gives the hold, the discard and the window with their order and result. T006 and T011.
- [X] FR-006 covers any byte after the line end, terminated or not, within a stated window. T006 and T011.
- [X] FR-007 names starting modes, partial lines, translations and the refusal when they cannot be turned off. macOS is stated as not exercised. T005, T010 and T012.
- [X] FR-008 states which characters act, in which input, with the disabled case and the keys that must neither stop nor end the approver. T003, T007, T013 and T016.
- [X] FR-009 covers hangup and every terminal error up to the return of the decision, and makes a foreign settings change a prompt failure whatever the answer. The hangup cases are ordered by an observed complete hangup and are compiled for Linux. T005, T007 and T012.
- [X] FR-010 gives one deadline, the steps it covers, what may remain after it and the default without a timeout. The design places the limit first, so an unrepresentable time is observable without a terminal state. T007 and T013.
- [X] FR-011 requires restoration and its confirmation on every controlled exit and before any signer. The design covers a panic in the conversation and in the ending's recheck and clear; a panic inside restoration itself is not recovered, approves nothing and closes the slot. T005 and T012.
- [X] FR-012 names both admission refusals, requires every refusal before takeover to change nothing and to leave a later request askable, and states how long an exchange holds the terminal. T005, T012 and T016.
- [X] FR-013 is testable for every exchange that took the terminal over: the ending discard, the outcome line, approval only after the accepted line was written in time, and the second line after a failed or late one. A refusal before takeover writes nothing under FR-012. T006 and T011.
- [X] FR-014 states admission by ability to clear and observe. Virtual consoles and serial lines are not exercised. T008, T010 and T014.
- [X] FR-015 requires one reply rule, no copied terminal handling, a popup that is unchanged but for one closing read, and diagnostics that do not name it. T002, T004 and T011.
- [X] FR-016 lists what stays public and compatible, with the one constructor that gives no terminal guarantee. T009 and T020.
- [X] FR-017 names the two excluded documents and what the delivery record must list. T017 and T018.

## Success criteria

- [X] SC-001 is measured by one signature for the shown request in both starting modes. T014.
- [X] SC-002 covers every row for both requests and the order of question and signature. T001 and T015.
- [X] SC-003 lists four kinds of earlier or extra input with one observable result bounded by the last clear. T011 and T015.
- [X] SC-004 asks each failure row for its result, no signer call and the original settings where the terminal remains. T013 and T016.
- [X] SC-005 asks for a removal per guard and names how steps are ordered. The design's table maps G1 to G28 to the removals each must fail on, and the tasks add the opener's time passing and nonblocking open. The stopped-output, hangup and panic guards are ordered so that a removal fails an assertion instead of blocking. T011, T012 and T019.
- [X] SC-006 names the gates, the unchanged tests and the coverage scope of added or changed code. T020.
- [X] SC-007 is checked by a search that excludes only the two named documents and dated records. T018.
