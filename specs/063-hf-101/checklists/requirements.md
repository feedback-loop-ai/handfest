# HF-101 requirement quality

These checks record requirement quality and traceability for 063-hf-101 at evidence revision 874c7a7547d9f02f287d8737d0e2ba544aa1bf7b. Implementation and delivery proof stay open in the [task list](../tasks/handfest.md).

On 23 December 2026 the tasks phase ran the document check and the section check from the quickstart on the current documents, and tried their guards in disposable copies under .brokkr/state/hf101. It had no Cargo, so no product test or gate ran, and it did not run the packaging suite.

- [X] FR-001 names the three audiences, the edition and evidence revision, the README entry point and one request traced from grant to decision and receipt. T001 implements it and T013 proves it. The brief exists and still names da3579c. [Specification](../spec.md#functional-requirements)
- [X] FR-002 lists the trust assumptions, each open limit with its story ID and all six forwarded MCP messages, so a missing one is observable. T002 implements it and T013 reads each against source.
- [X] FR-003 fixes the five headings, the 61-story membership, the delivered marks, HF-908's two dependants, HF-911's ordering, the supplements outside the counts and the dated HF-111 record, with no release dates. The tracked index lists HF-908 for HF-111 and HF-206. T005 and T006 implement it and T012 proves it.
- [X] FR-004 requires one nine-row source-linked matrix, named source files and issues 19 and 20. T007 implements it and T015 proves it.
- [X] FR-005 names the stale claims and what the new main made stale. A search at the evidence revision found old phrases on main's pages and none on the current pages. The current pages still name da3579c, and the four transaction line ranges in the research record open and close at those lines. T008 and T009 implement it and T016 proves it.
- [X] FR-006 requires reproducible evidence, disposable data and unverified marks for skipped checks. T010 records it and T017 and T018 reproduce it.
- [X] FR-007 states one refusal rule for the brief and index and one equality rule for README, each with a named diagnostic. T007 keeps the format and T011 proves it. [Document check](../contracts/README.md#document-check)
- [X] FR-008 gives a closed token set, the places it covers, the NUL rule and the story-link rule. T007 keeps the format and T011 proves it. Copies of the current brief with a NUL heading and a crossed story link passed the starting revision's check and were refused by the current one.
- [X] FR-009 fixes which sections take which note, both wordings and the removed sentences. A disposable copy with stand-in notes added passed the section check, and removing each of the 33 section and note pairs named that pair alone. T002, T003 and T004 implement it and T014 proves it.
- [X] FR-010 gives one fixed sentence and forbids links to missing pages. The relative links of the ten paths and the planning files resolve, apart from one match that is link syntax quoted as code. HF-907 has a story page and HF-910 and HF-911 have none. T002, T003 and T004 implement it and T014 reads the whole diff.
- [X] SC-001 has observable permit, refusal, receipt-count, forwarded-traffic, revocation-order and witness outcomes. The named fixtures exist in the tree. They were not run. T013 proves it.
- [X] SC-002 gives exact headings, counts, identity links and Starting points triples with per-input controls. The document check passed all seven editions with 76 controls each. T011 and T012 prove it.
- [X] SC-003 gives an exact nine-member citation rule that runs without the local index and names six Linux helper cases, each defined once in the tree. They were not run. T007 and T015 prove it.
- [X] SC-004 defines observable corrections, an empty paper diff, the two kinds of channel evidence and the restrictive-parent packaging result, whose pass lines are in the current scripts. T016, T017 and T018 prove it.
- [X] SC-005 ties each rule to a control. Disabling each of the 19 require calls and the unreadable-input refusal in turn made the run fail with all seven editions, 20 of 20. T011 proves it.
- [X] SC-006 is measurable. The script is 442 lines and the seven-edition run took 20 seconds.
- [X] SC-007 is measurable and fails on the current pages: the section check exited 1 and named the missing notes and the removed wording. T014 proves it.
- [X] US1, US2 and US3 each have open implementation and proof tasks. The tasks use exactly the ten [manifest paths](../repos.yaml), prerequisites refer to earlier tasks and independent work is stated.
- [X] The review findings map to tasks: the terminal prompt to T002, T003, T004 and T014, HF-206 to T006, the revoke order to T008, the forwarded MCP traffic to T002, the specification text to the specify phase of this run, the NUL rule to T011, and the helper case names and crossed story link to T007 and T011. [Review findings](../plan.md#review-findings)
