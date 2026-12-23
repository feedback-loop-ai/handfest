# HF-108 requirements checklist

These checks cover the wording and traceability of the requirements, read against the specification, design and open tasks. They were first made on planning revision 66c296fc5c576d98834a63d4e45ac88495b1d6da and updated for delivery revision 98be79908159a39ff5a58b351b131c2d61ab1dfb, which merges main 874c7a7547d9f02f287d8737d0e2ba544aa1bf7b into the plan. The update covers the items under [Review findings at 49b7baf](#review-findings-at-49b7baf) and the lines that name the new tests, assumptions and unmerged stories; entries under the dated headings before it record the reading of their own date. The checklist records no implementation progress and no test result. Nothing was compiled and no Rust or hook test was run. The two external issues cited by the brief were not read. [Specification](../spec.md) · [Design contract](../contracts/README.md) · [Verification quickstart](../quickstart.md) · [Open tasks](../tasks/handfest.md)

## US1 Owner authority

- [X] FR-001 names a closed, versioned document, whole-or-nothing loading and every refused shape in the failure table. The data model gives each fault a typed variant. T002 implements it and T006 and T008 prove it. The bounded, non-blocking file load is in T012, and T013 observes the size limit, the regular-file check on the opened file and a FIFO with no writer.
- [X] FR-002 lists the only permitted sources of the policy, tenant and unpinned choice, the legal tenant pairings and exact tenant matching. T002 implements it, T006 and T013 cover pairings, and T028 covers request headers.
- [X] FR-003 defines applicability, the result of no applicable rule and order-independent combination that only tightens. T003 implements it and T006 covers overlaps in both orders.
- [X] FR-004 names the compared value and excludes names, kinds, labels and later hops, leaving actor checks unchanged, and refuses any owner entry containing *. T002 and T003 implement it, T006 covers the later-hop owner and wrong actor, and T008 names the wildcard variant and entries.
- [X] SC-001 requires matched pairs differing in one input, one to three grants, named cases and exact causes. T006 assigns every listed case.

## US2 Evidence per action and hop

- [X] FR-005 requires one of six names and one of three selectors with no default, and an explicit empty list. T004 implements it and T007 proves the matrix.
- [X] FR-006 binds requirements to resource and action at any depth and evidence to its own grant. T004 and T007 cover differing and moved evidence.
- [X] FR-007 allows only verified evidence, keeps a binding failure distinct from absence, requires every grant's attached evidence to bind whether or not a rule selects its hop, and requires propagation through reload. T004 orders the binding pass before any requirement, and T007, T013 and T026 cover these. The public inquiry it relies on was read on this revision, as RA-1 and DA-1 state.
- [X] SC-002 states the full state, selector and requirement product, requires labeled disposable verifiers for categories no shipping verifier establishes and names the refusal controls, including a result altered on each hop, selected or not, reported ahead of unmet evidence, and requires the lowest unmet hop and on it the first unmet requirement, whatever the order of rules and lists. T004 orders one sorted set, T007 assigns the matrix, the ordering cases and the lowest binding hop, and T013 carries the five altered-result shared cases.

## US3 One attributable ruling

- [X] FR-008 keeps existing verdicts, reasons and receipt hashes and orders the policy causes. T005 implements it and T008 proves it.
- [X] FR-009 requires atomic evaluation, one hash-chained denial receipt, no charge, no upstream or credential access and a passing audit. T009, T012, T015, T019, T021 and T022 implement it, and T010 and T025 to T028 observe it.
- [X] FR-010 specifies the cause fields, typed access, escaping and content-derived identity. The design reads content as the exact document bytes, which gives equal content an equal identity and any ruling change a different one. A binding cause names its hop and no requirement. T005 and T012 implement it, T008 and T013 prove it.
- [X] FR-011 names every surface, the exactly-one choice, reload behavior and the hook, and defines when discovery must omit a tool, what it need not detect and that a tool with a permitted resource is never omitted, and applies the policy in every witness setting. T005, T009, T012, T015, T017, T019, T021 and T022 implement it, and T008, T010, T013, T025 to T029 and T033 prove it. That applying the policy removes no check of a witness setting is carried by T009, which passes the policy-free call's own write steps, and by the witnessed write tests of T010 and T025.
- [X] SC-003 is measurable per denial and under concurrency, which requires exactly one permit, and in every witness setting: Disabled, SyncStrict and BatchEvery in T010, and none and witness-ots at the check command in T025. The design lists every shared case with its expected result, covering permits, each cause, one to three grants, both tenancies, each selector and existing denials. Its case reach names, per surface, the cases that surface cannot reach, including the wrong-actor chain that the MCP binary refuses at startup. T013 and T025 to T029 follow both, and each run asserts the exact names it left out. The five altered-result cases run only where a verified chain can be supplied. For each witness setting that keeps checkpoints, the restored ledger, the missing or empty sidecar and the due checkpoint have named tests in T010, and the check command has its witnessed rollback and sidecar-line proof in T025.
- [X] SC-004 requires a typed refusal before any ledger or upstream effect, identity equality and change controls and unknown-version refusal, and a typed refusal of an unrecognized hook unpinned value before the check command runs. T008, T013, T017 and T025 to T029 assign it. The hook's order, unrecognized unpinned value, then empty policy or tenant variable, then the choice, agrees across the failure table, the hook contract and T017, and T029 asserts it.
- [X] SC-006 names the gates, the line and branch coverage figure, guard removal, the acceptance trace and the residual threshold. T040 and T041 assign it, including the feature-gated check path in witness.rs. The guard table names a test for each new guard, and each hf108 test name in the design appears in a task; the other matches are a shell variable and two name prefixes. The rule that no test, assertion or timeout is removed or weakened is at the head of the task list and T040 records it. T041 carries the controls on the witnessed write path, the engine builder and usage. The toolchain and coverage tool are prerequisites of the delivery.

## US4 Single-tenant compatibility

- [X] FR-012 lists the unchanged formats, rows and entry points and the identical-history receipt condition. T009 keeps signatures, and T011, T016, T020, T023, T031 and T032 prove it.
- [X] FR-013 separates the explicit unpinned option from policy-free library calls and states what neither establishes. T034, T035 and T036 implement it, with every policy-free entry point listed in the design. T014, T016, T018, T032 and T033 prove it.
- [X] FR-014 enumerates the documentation content and states the template and installer rule, which T024 implements and T030 proves. T024 and T036 to T038 implement it, and T030 and T039 check it. T037 names each existing statement that the design says becomes false or incomplete, the folder guide and the decision-receipt and verified-evidence references included, and T039 runs the documentation checks against them, with T001 recording their failure on the parent. T037 and T039 also cover the line links of the two evidence records.
- [X] SC-005 fixes the baseline, step count, permit and denial counts, grant digest and controls. The digest matched the fixture on this revision. The twelve-step sequence was not rerun, and T001 captures it on the delivery parent before any change. T014, T032 and T033 assign the proofs.

## Existing callers and commit order

- [X] The design's hook suite edits are assigned: the environment setup to T018, the two direct MCP calls to T020 and the template rule with its self-tests to T024, which also keeps a negative case for the value bounds assert that the added flag would otherwise shift. The suite, the direct calls, the closed flag sets and the self-test lists were read on this revision. The suite was not run.
- [X] The two unit fixtures inside product source directories are assigned to the product tasks of their commits, T015 and T022, with assertions unchanged, proved by T016 and T023 and listed in TA-2. The CheckArgs literals and the Cli literal were located by text search on this revision.
- [X] The check command split that keeps run and main.rs inside their ceilings is carried in T015, and the move of the disposable ots stub to one shared file is carried in T025, which edits the witness tests after T016. The feature-gated callers that ci.yml does not run are named in T016 and TA-8.
- [X] The task list follows the design's commit order and names the two breakages that no CI gate observes: the benchmark scripts, one of which the tag-only release workflow exercises, and the shipped templates.

## Review points and unmerged work

- [X] Revoked chains on policy-bound paths (FR-009, SC-003, SC-006): the forwarding calls were read in the merged source for the check command, both ledgers, the engine, both proxy builders and the three entry files, and the planned calls follow the design. The HF-109 evaluators add none, since no surface uses them. The revocation uses in product source were listed again: the calls outside the planned policy path are the policy-free ones, pre-gate denials, the discovery status check and verification, and none of them reaches a policy-bound permit. The task list names a test for each of the eleven calls, assigns it to a proof task that can reach that code and has T041 remove each forwarding separately. The controls have not been run.
- [X] A fixed resource ID in tool listing (FR-011): T026 names one omitted and one listed tool. With the ID dropped, the omitted example of the data model would be listed.
- [X] The bounded policy read (FR-001): T012 reads through one function over any reader and T013 observes the bytes taken, so an unbounded read changes the result.
- [X] An invalid tenant beside a single-tenant policy (FR-002, SC-004): the contracts state which refusal wins and T013 requires both codes.
- [X] The evidence requirement after chain replacement (FR-007, FR-011): T013 covers replacement in the engine and T026 a file reload, each with a permit that meets a requirement. The file reload exists only in the MCP proxy, so the reload test named by the guard table is in T026.
- [X] The statements that depend on the unmerged HF-101, HF-103, HF-106, HF-110, HF-201, HF-902, HF-903, HF-904, HF-907, HF-909 and HF-910 are listed with their tasks. Their absence is the reading of the delivery recheck in the specification.

## Analysis findings at 47e9542

- [X] The missing control of the SQLite ledger's own forwarding (FR-009, SC-006): T009 names both steps from the policy method to the shared transaction, T010 starts its direct path at the non-atomic method so that both are exercised, call 11 is in the revocation control table and the HF-110 row, and T041 removes each step separately.
- [X] The order of the hook's refusals (FR-011, SC-004): T017 states it and T029 asserts missing_config for an empty policy variable with and without the unpinned setting and for an empty tenant variable, and the unpinned code beside an empty policy variable.
- [X] The other two findings ask for no task change: T025 already requires all three witnessed test names that the quickstart lists, and the stale forwarding status was a statement in the specification.

## Analysis findings at 45f7696

- [X] The reported requirement (FR-003, FR-008, SC-002): T007 names hf108_lowest_unmet_reported with its four cases and the exact hop and requirement of each, and T041 removes the sorted set and its key order as two controls.
- [X] The guards that analysis and design found without a binding test or control (SC-006): the lowest binding hop is in T007 and T041, the non-blocking open in T012, T013 and T041, each tenant pairing in T013 and T041, and both kinds of overlapping pair in T006 and T041.
- [X] The regular-file control can fail by its named test: T013 gives hf108_policy_load_bounds a file that reads without error and is not regular, since a directory fails the read with or without the check. This fixture is chosen here; none of these controls has been run.
- [X] The stale statement that analysis had not rerun is replaced below. The stale forwarding status was a statement in the specification and asks for no task change.

## Analysis findings at fb645b8

- [X] The empty chain in discovery (FR-011, SC-006): T008 names hf108_discovery_empty_chain with both resource forms, and T041 removes the guard.
- [X] The owner comparison in discovery (FR-011, SC-006): T041 removes it apart from the ruling and requires hf108_discovery_covering_rule to fail.
- [X] The operator's policy file (FR-014): T030 runs the installer over an absent and an existing file, and T041 makes it write in each state.
- [X] The stale statement on owed work was in the specification and asks for no task change.

## Prerequisite and recorded decisions

- [X] HF-107 has shipped and is in the delivery revision. The task list keeps it as the prerequisite of T001, records the operator decision that allowed planning on the unmerged revision and carries the revision assumptions (RA-1 to RA-13, DA-1 to DA-14 and TA-1 to TA-11) and their recheck on the delivery parent. Baselines, inventories and every check that needs a build are left open.
- [X] The operator ruling C of 2026-12-22 on a missing policy is carried into the failure table, FR-002, FR-011, FR-013, FR-014 and SC-005 and into the tasks without change.
- [X] The design's table of first review findings was compared row by row with the tasks: the eight rows that ask for a task change are carried, and the provenance row asks for none. Whether this resolves each finding is for the independent analysis. The headings above cover the runs through fb645b8; the run record holds the later ones and the final verdict.

## Review findings at bbf8807

- [X] The hook's own choice refusal (FR-011, SC-005, SC-006): T029 runs the hook choice, empty variables and unpinned value cases against a recording stand-in that permits, each with a positive control first, T033 uses it for the hook's neither and both starts, and T041 removes the two choice refusals separately. None of these has been run.
- [X] Line links into edited files (FR-014): the two evidence records are in the manifest, which now holds 55 existing and 24 free paths, T037 moves their links, T039 runs the link check and T001 records the parent commit it needs. A search of tracked Markdown, script, source and manifest files outside specs found no other line link into a manifest path. The five and twenty links into the CLI crate were counted, and each target line in a file that this change edits occurs once in that file, so the text comparison of the check cannot match another line there.
- [X] Binding installation controls (FR-011, SC-006): T013 and T025 to T028 name the shared-case tests, and T041 discards the binding in the engine dispatch, both proxy builders, the check command and the three entry files, each against a named test on other_owner.
- [X] Rules that differ only in list order (FR-001): T002 and T004 implement the set comparison, T008 refuses one reordered copy for each list and T041 has one control for each list.
- [X] The five points of the bbb4b0e review were read again for this pass. A search of the product source found the revocation forwarding calls 1 to 7, 9 and 10 at the lines of the design table and no other call toward a permit; 8 and 11 are planned. Chain replacement in the engine keeps the supplied set. Points 2 to 5 are carried by T026, T012 and T013, and T013 and T026.
- [X] The specification's planning-time table no longer claims an open answer to the bbf8807 findings; its row 7 names what answered them.

## Review findings at 49b7baf

- [X] Checkpoint validation before a write on the policy-bound witnessed path (FR-009, FR-011, SC-003, SC-006; medium, security-relevant): T009 passes the policy-free call's own pre-insert and pre-commit steps to the policy call. T010 requires, under strict and batched witnessing, an integrity error with the pre-write message and no receipt, charge or checkpoint for a rolled-back ledger and for a missing and an empty sidecar, and a checkpoint when one is due. T025 covers the check command. T041 removes the match and tail checks, the sidecar requirement, the staging and the commit, and the ledger that check hands on, one control each. The three messages and the pre-insert hook were read in the witnessed ledger and checkpoint store. None of these tests or controls has been written or run.
- [X] Engine builder control (SC-006): T041 makes GateEngine::with_trust_policy return the engine unchanged and requires hf108_engine_shared_cases to fail on other_owner. It also carries the two usage controls that the design added from the same reading.
- [X] Toolchain statement: this checklist and the task list now say only that nothing was compiled, as the design does.
- [X] Planning row status: the specification is corrected and the checklist line that noted it is replaced.
