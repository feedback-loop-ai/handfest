# HF-909 requirement quality

Each item checks the wording, traceability and feasibility of a requirement by reading, Git queries and text edits on disposable copies. No Rust code was built or run, because this seat has no Rust toolchain. Delivery results are tracked in the [task list](../tasks/handfest.md).

- [X] FR-001 names the obligations for both acts and their contract sources, and requires them to be stated before comparison with production. T002 covers it.
- [X] FR-002 names the comparison base 552f666 and forbids generated or unjustified expected text. The data model lists 7 removed and 5 added entry lines, which match the Git diff. T003 and T004 cover it.
- [X] FR-003 asks for four observations per existing control. The quickstart text edits for all four apply once to a copy of the baseline, and the pre-join early bypass edit applies for the build refusal. T005 covers it.
- [X] FR-004 names three defects on two acts. The quickstart early-success condition matches an anchor ID that existing fixtures use, so T009 adds trials with an unused ID to meet the last sentence. Both script cases apply to disposable copies with such an ID. T007 to T009 cover it.
- [X] FR-005 bounds any addition to defects found uncaught by trial and states the outcome when none is found. T006 and T007 cover it.
- [X] FR-006 has a yes or no answer per act and separates the attachment checks from its callers. The evidence source confirms the helpers are private to the crate. T010 covers it.
- [X] FR-007 is checkable per trial by a diff, a command, a message and a paired unaltered run. Every defect case in the quickstart script applies to a disposable copy. T005, T006 and T008 to T010 cover it.
- [X] FR-008 is checkable from the diff and test listings. The planned change only appends to the SSH test file, which has 1624 lines against a ceiling of 2000. T013 covers it.
- [X] FR-009 names both inventory parents, both feature sets and the listing method. Both parents are ancestors of the joined merge. T011 covers it.
- [X] FR-010 names each check family. The five HF-105 selectors and the MCP revocation selector exist in the baseline. T012 covers it.
- [X] FR-011 names each gate, memory-backed temporary files and separate reporting against both parents. T013 covers it.
- [X] FR-012 lists the record content and the four unmerged stories that trigger a recheck. T001 and T014 cover it.
- [X] SC-001 is measurable as zero unexplained lines. T003 and T004 cover it.
- [X] SC-002 is measurable as four complete control rows. T005 covers it.
- [X] SC-003 is measurable as six cells, each with a failing check and a passing original, with baseline gap cells marked. T006 and T008 cover it.
- [X] SC-004 is measurable as one answer and one observed pair of results per act. T010 covers it.
- [X] SC-005 is measurable as zero unnamed differences. A text search finds its three entries at the stated revisions, and T011 requires runner listings to confirm them.
- [X] SC-006 states counts that agree with the pinned suite denominators: 15, 262, 5, 4 and 6 cases plus 5 summaries give 297. T012 covers it.
- [X] SC-007 is measurable as recorded results on one revision, zero failed or newly ignored tests and no production file in the diff. T013 and T014 cover it.
