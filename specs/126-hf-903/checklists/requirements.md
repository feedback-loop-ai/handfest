# HF-903 requirements quality checklist

These items judge the written requirements against the brief, the design and the source at planning revision `52d5de7`, whose product tree is that of `a193aac4cb8b1d4d0c9b2a0747eec88780feac08`. They were judged by reading and Git queries. Nothing was built or run; this seat has no Rust toolchain. A checked box is not implementation or test evidence. Delivery progress stays in the [task list](../tasks/handfest.md).

## Functional requirements

- [X] CHK001 FR-001 names every ordinary-decision consumer, with and without witnessing; the two decision methods exist and the witnessed ledger delegates to the atomic one.
- [X] CHK002 FR-002 covers both other enforcing reads; early denial loads rows in its own exclusive transaction and discovery reaches load_revocations through the engine.
- [X] CHK003 FR-003 is checkable: all three loads already happen inside the transaction that produces the result, and the design's loader takes that transaction.
- [X] CHK004 FR-004 states the refused effects, and each named host has an existing boundary for a ledger error: CLI check text, MCP code -32603, HTTP ledger_error, exec runtime error and the engine's ledger variant. The MCP and HTTP code returns the error after answering, so the programs end as the corrected contracts say.
- [X] CHK005 FR-005 states behaviour with and without stored rows and requires the absence to be visible; the design meets it in the type, and merged code that names the default type cannot enforce on rows silently.
- [X] CHK006 FR-006 is checkable at one trait and adapter; the MCP proxy reading, that the caller binds its verifier to the ledger, is recorded in research as an interpretation for review. For other ledger backends the duty is written on the traits and the compiler does not enforce it, which the contracts state.
- [X] CHK007 FR-007 separates the structural operations by name from enforcing ones; list_stored_revocations and load_revocations fall on opposite sides explicitly.
- [X] CHK008 FR-008 names the precedence, tie and binding rules and forbids expectations taken from observed winners; the existing cutoff tests it preserves are in the source.
- [X] CHK009 FR-009 lists what the documentation must say, including the loss of quota counters and of revocations not recorded again.
- [X] CHK010 FR-010 gives row counts, scheme coverage, the 5 s wait and the absence of a cache; the 1 s reporting threshold is the specification's own, not an operator limit.
- [X] CHK011 FR-011 traces to named review lines and brief criteria that appear in the review files and the specification's tables.
- [X] CHK012 FR-012 names three failure classes at the host boundary; revoke --mandate already verifies the target mandate through verify_chain, so the invalid-target case has a place to be proven.
- [X] CHK013 FR-013 is observable: revoke writes --out before it opens the ledger.
- [X] CHK014 FR-014 lists the three unmerged stories and four rechecks; the three references exist and were compared with 096e087.
- [X] CHK015 FR-015 is testable with the pinned rusqlite, which existing tests already use to install a busy handler; it requires observed contention, bounded waits and reported worker failures.

## Success criteria

- [X] CHK016 SC-001 is comparable before and after reopening on all four named surfaces.
- [X] CHK017 SC-002 gives four bad-row kinds and counts of zero; the upstream count is read as tool invocations because discovery forwards tools/list before it reads the ledger.
- [X] CHK018 SC-003 names three transaction kinds, each provable with a recording authenticator and a competing writer.
- [X] CHK019 SC-004 lists the figures and their context to record; no pass threshold is implied beyond the reporting trigger.
- [X] CHK020 SC-005 has distinct outcomes for a missing and a refusing verifier.
- [X] CHK021 SC-006 lists six refusals and one acceptance, each with unchanged ledger state.
- [X] CHK022 SC-007 is observable on one ledger: structural audit passes where enforcement refuses.
- [X] CHK023 SC-008 requires a clean repeated run and a control with one named failure reason; the earlier comparison is evidence for the method, not for this revision.
- [X] CHK024 SC-009 gives both orders, the instant between cutoffs and the tie, through CLI and the combined decision snapshot.
- [X] CHK025 SC-010 is checkable by gate results and an inventory by name. witness_tests.rs has 1,999 lines against the 2,000-line ceiling, which the task list handles without touching any assertion.

## Coverage of the set

- [X] CHK026 Every user story has requirements, success criteria, implementation tasks and proof tasks, and every declared path appears in a task.
- [X] CHK027 Refusal cases, precedence and compatibility regressions, out-of-scope work, limitations and dependence on unmerged stories are stated, with no unresolved question.
- [X] CHK028 The corrections made after analysis have tasks: the trait clauses, the error texts and sources, the exact host messages and process exits, the running-host text for operators and the classifier module for the three arms no command reaches (FR-004, FR-006, FR-009, SC-002).
- [X] CHK029 Existing tests that store a row and then decide or load were searched for across the crates. The files the tasks edit cover those found by reading. In the witness rollback tests the later decisions on stored rows expect a sidecar refusal, which the witness check raises before rows are loaded. A run has not confirmed either point (FR-008, SC-010).
- [X] CHK030 The corrections made after the second analysis have tasks: the listed-pair ledger authenticator with a passing unaltered pair before each altered one, the three open statements and two consumer-map rows of the field-encoding reference, the two unchanged-caller statements of the verified-evidence reference and the revision named in the merge record. Each named line was read in the source documents (FR-005, FR-006, FR-014, SC-002). The specification still counts two open statements; the third adds to that count and contradicts no requirement.
- [X] CHK031 Three test files compile examples from the verified-evidence reference. The tasks add the new error arm inside the marked ledger example and keep the lines its refusal control removes (FR-004, SC-010).
