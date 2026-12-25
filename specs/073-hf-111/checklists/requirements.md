# HF-111 requirements quality

A checked item records requirement quality: the text is consistent with the rest of the specification, has an outcome that can be observed, and has a place in the [design](../plan.md) and the [task list](../tasks/handfest.md). Items were judged by reading the specification, design, data model, contracts, research, brief, release register, release and CI workflows, dependency policy, packaging suite, packaging documents and the upgrade-warning test at planning base b70e4a03. No test, build, rustdoc or dependency check was run in this phase, and no box records implementation or proof progress.

## Functional requirements

- [X] FR-001 lists the checks that one command repeats; the design gives each an item and the tasks build the driver before the items. T019, T021.
- [X] FR-002 gives three outcomes, a failing exit and no retry, each testable on a synthetic table. T019, T020.
- [X] FR-003 names the gate the workflow holds, so the test runs the workflow's own step text. T021.
- [X] FR-004 separates program and archive reproducibility. T024.
- [X] FR-005 names what is compared between the two homes. T023.
- [X] FR-006 names six channels, synthetic inputs, refusals and placeholders. The suite's present PASS lines group several channels, so T022 adds one line for each.
- [X] FR-007 is observable and keeps the lockfile. The one known outside file is handled by a named stand-in. T025.
- [X] FR-008 has 23 rows in the brief's table, counted here. Credit for a correction waits for independent review, which the record states rather than assumes. T026, T042.
- [X] FR-009 gives the severity threshold and one verdict. A blocked verdict is a valid delivery of the record. T030, T042.
- [X] FR-010 is observable without GitHub from the job's condition and step. The present pages job refuses an unset key inside its environment, so the new behavior differs from the old. T012, T013.
- [X] FR-011 names import, signing and publication failures; publication itself is shown only by the real run. T012, T014.
- [X] FR-012 names the documents and the forbidden commands and words, so a check can decide it. T015, T041.
- [X] FR-013 keeps every recipe check with its recipe. The upgrade-warning test also reads the pages index and follows it. T015 to T018.
- [X] FR-014 is checkable from the unchanged tap job and pre-release cases. T012 to T014.
- [X] FR-015 gives three groups that can be checked for overlap and missing items. T031, T033.
- [X] FR-016 names jobs, states and the two secret cases; the six jobs match the workflow read here plus the new one. T031.
- [X] FR-017 gives a minimum list of duties. T031.
- [X] FR-018 asks for exact steps and expected lines and records the trial as not performed. T031, T034.
- [X] FR-019 names the minimum limits, each traceable to a source. T028, T033.
- [X] FR-020 is observable with a stub release tool; the publish job has no checkout today, so the checkout must precede the download. T029, T032.
- [X] FR-021 is falsifiable under two masks and two git configurations. T001 to T003.
- [X] FR-022 requires byte equality and lists platforms not shown here. T004, T005.
- [X] FR-023 names the record, the file and the unweakened checker; the record lacks that evidence on this base. T006, T008.
- [X] FR-024 limits source changes to documentation text; the design reads equal clap help strings as such. The warning list is from reading, so T007 treats a further file as a plan defect.
- [X] FR-025 fixes one crate, one version and a reason. T009, T011.
- [X] FR-026 fixes the four checks, the one ignored advisory and the triggers. T009, T010.
- [X] FR-027 requires version and digest or commit. The crate digest source was not available in this sandbox; T010 reports a blocker if it cannot be read.
- [X] FR-028 names edition, evidence revision, checks and delivered states. T038.
- [X] FR-029 keeps the packet a request for review. T039.
- [X] FR-030 names the status page, the load list and the items of the HF-103 record. T037.
- [X] FR-031 forbids claims the code does not support. T036.
- [X] FR-032 is checkable by repeating commands and searching the diff. T037 to T040.
- [X] FR-033 has 16 rows with severities in the register, counted here, and keeps partial coverage open. T026, T027, T042.
- [X] FR-034 names each handed-over observation and allows a reasoned not run. T026, T042.

## Success criteria

- [X] SC-001 is falsifiable with a broken disposable copy and an unchanged tree. T020, T027, T035.
- [X] SC-002 is countable against the record. T042.
- [X] SC-003 gives three key states and an honest fallback for the signing tools. T014.
- [X] SC-004 fails on a restored recipe and keeps earlier checks. T018, T041.
- [X] SC-005 covers every job and group and a self-contained trial. T033, T034.
- [X] SC-006 observes what the creation step would publish. T032 to T034.
- [X] SC-007 gives four combinations and a mutation for each repair. T003.
- [X] SC-008 distinguishes the new archive step from the old. T005.
- [X] SC-009 names the two checks and all nine crates. T008.
- [X] SC-010 names three mutations and the unchanged lockfile. T011.
- [X] SC-011 is decided by reading the job and the installer. T010, T011.
- [X] SC-012 names the document checks and tests. T040.
- [X] SC-013 is a review of numbers and claims and a text search of the diff. T040.
- [X] SC-014 counts 16 results with check, revision and observation before closure. T026, T042.
- [X] SC-015 requires a command and revision or a reason for each observation. T026, T042.
