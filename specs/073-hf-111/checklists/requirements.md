# HF-111 requirements quality

A checked item records requirement quality: the text is consistent with the rest of the specification, has an outcome that can be observed, and has a place in the [design](../plan.md) and the [task list](../tasks/handfest.md). Items were judged against the specification and design as amended at af48da92. After the design added the unsigned package check at 1cf188b1, that change to the design, data model, contracts, research, quickstart and paths was read with the package configuration and the packaging step of the release workflow, and the items it touches were judged again. No file outside the change directory differs from the planning base b70e4a03. No test, build, rustdoc or dependency check was run in this phase, and no box records implementation or proof progress.

## Functional requirements

- [X] FR-001 lists the checks that one command repeats; the design gives each an item and the tasks build the driver before the items. T020, T023.
- [X] FR-002 gives three outcomes, a failing exit and no retry, each testable on a synthetic table. T020, T021.
- [X] FR-003 names the gate the workflow holds, so the test runs the workflow's own step text. T023.
- [X] FR-004 separates program and archive reproducibility. The design's package result stands apart from both. T026, T027.
- [X] FR-005 names what is compared between the two homes. T025.
- [X] FR-006 names six channels, synthetic inputs, refusals and placeholders. The suite's present PASS lines group several channels, so T024 adds one line for each.
- [X] FR-007 is observable and keeps the lockfile. The one known outside file is handled by a named stand-in. T029.
- [X] FR-008 has 23 rows in the brief's table, counted here. Credit for a correction waits for independent review, which the record states rather than assumes. T030, T049.
- [X] FR-009 gives the severity threshold and one verdict. A blocked verdict is a valid delivery of the record. T034, T049. The record option of the document check holds one verdict, the row counts and one result row for every matrix item. T039.
- [X] FR-010 is observable without GitHub from the job's condition and step. The present pages job refuses an unset key inside its environment, so the new behavior differs from the old. T013, T014.
- [X] FR-011 names import, signing and publication failures; publication itself is shown only by the real run. T013, T015.
- [X] FR-012 names the documents and the forbidden commands and words, so a check can decide it. T016, T048.
- [X] FR-013 keeps every recipe check with its recipe. The upgrade-warning test also reads the pages index and follows it. T016 to T019.
- [X] FR-014 is checkable from the unchanged tap job and pre-release cases. T013 to T015.
- [X] FR-015 gives three groups that can be checked for overlap and missing items. T035, T037.
- [X] FR-016 names jobs, states and the two secret cases; the six jobs match the workflow read here plus the new one. T035.
- [X] FR-017 gives a minimum list of duties. T035.
- [X] FR-018 asks for exact steps and expected lines and records the trial as not performed. T035, T038.
- [X] FR-019 names the minimum limits, each traceable to a source. T032, T037.
- [X] FR-020 is observable with a stub release tool; the publish job has no checkout today, so the checkout must precede the download. T033, T036.
- [X] FR-021 is falsifiable under two masks and two git configurations. T001 to T003.
- [X] FR-022 requires byte equality and lists platforms not shown here. T004, T005.
- [X] FR-023 names the record, the file and the unweakened checker; the record lacks that evidence on this base. T006, T009.
- [X] FR-024 allows documentation text and explicit help or about strings that keep the help bytes, and names the comparison with the planning base as the proof. The three clap comments that hold the tag were read at main.rs 67, check.rs 48 and replay.rs 32. The warning list is from reading, so a further file is a plan defect. T007, T008, T009, T022.
- [X] FR-025 fixes one crate, one version and a reason. T010, T012.
- [X] FR-026 fixes the four checks, the one ignored advisory and the triggers. T010, T011.
- [X] FR-027 fixes what is pinned by digest or commit, the toolchain by exact version, and what stays outside the pins, which agrees with the plan and the planned job. The crate digest was not available here; T011 reports a blocker if it cannot be read. T011, T012.
- [X] FR-028 names edition, evidence revision, checks and delivered states, and requires an answer to every left-over statement; the data model gives the row and its two answers. The source list is from a search and may be incomplete. T042, T045 to T047.
- [X] FR-029 keeps the packet a request for review. T046.
- [X] FR-030 names the status page, the load list and the items of the HF-103 record. T044.
- [X] FR-031 forbids claims the code does not support. T043.
- [X] FR-032 is checkable by repeating commands and searching the diff. T044 to T047.
- [X] FR-033 has 16 rows with severities in the register, counted here, and keeps partial coverage open. T030, T031, T049.
- [X] FR-034 asks for every other observation that the linked records hand to this story and allows a reasoned not run. Its list does not name the unsigned packages of the brief; its opening clause covers them, the specification's assumptions say when their reproducibility is reported, and the design gives them an item. T027, T028, T030, T049.

## Success criteria

- [X] SC-001 requires the real checks to fail on a committed defect, which a synthetic table cannot show; the design names two defects and their items. T021, T040, T041.
- [X] SC-002 is countable against the record; its two reproducibility results are programs and archives, and the package result is apart. T049.
- [X] SC-003 gives three key states and an honest fallback for the signing tools. T015.
- [X] SC-004 fails on a restored recipe and keeps earlier checks. T019, T048.
- [X] SC-005 covers every job and group and a self-contained trial. T037, T038.
- [X] SC-006 observes what the creation step would publish. T036 to T038.
- [X] SC-007 gives four combinations and a mutation for each repair. T003.
- [X] SC-008 distinguishes the new archive step from the old. T005.
- [X] SC-009 names the retrospective checks, all nine crates and byte equality of the help with the planning base, which the comparison script decides. T007, T009, T022.
- [X] SC-010 names three mutations and the unchanged lockfile. T012.
- [X] SC-011 is decided by reading the job and the installer: tool and actions by digest or commit, toolchain by exact version, runner utilities apart. T011, T012.
- [X] SC-012 names the document checks and tests. T047.
- [X] SC-013 is a review of numbers and claims and a text search of the diff. T047.
- [X] SC-014 counts 16 results with check, revision and observation before closure. T030, T049.
- [X] SC-015 requires a command and revision or a reason for each observation. For the unsigned packages the record option refuses a missing item row, and stand-in tools prove the outcome rules. T027, T028, T039, T049.
