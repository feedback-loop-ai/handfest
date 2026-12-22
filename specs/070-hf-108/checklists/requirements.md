# HF-108 requirements checklist

These checks cover the wording and traceability of the requirements, read against the specification, design and open tasks and against source on the planning revision. They record no implementation progress and no test result. Nothing was compiled and no test was run; only the document checks of the quickstart were run, on the unchanged tree, where they fail. Current main was not examined and the two external issues cited by the brief were not read. [Specification](../spec.md) · [Design contract](../contracts/README.md) · [Verification quickstart](../quickstart.md) · [Open tasks](../tasks/handfest.md)

## US1 Owner authority

- [X] FR-001 names a closed, versioned document, whole-or-nothing loading and every refused shape in the failure table. The data model gives each fault a typed variant. T002 implements it and T006 and T008 prove it.
- [X] FR-002 lists the only permitted sources of the policy, tenant and unpinned choice, the legal tenant pairings and exact tenant matching. T002 implements it, T006 and T013 cover pairings, and T028 covers request headers.
- [X] FR-003 defines applicability, the result of no applicable rule and order-independent combination that only tightens. T003 implements it and T006 covers overlaps in both orders.
- [X] FR-004 names the compared value and excludes names, kinds, labels and later hops, leaving actor checks unchanged. T003 implements it and T006 covers the later-hop owner and wrong actor.
- [X] SC-001 requires matched pairs differing in one input, one to three grants, named cases and exact causes. T006 assigns every listed case.

## US2 Evidence per action and hop

- [X] FR-005 requires one of six names and one of three selectors with no default, and an explicit empty list. T004 implements it and T007 proves the matrix.
- [X] FR-006 binds requirements to resource and action at any depth and evidence to its own grant. T004 and T007 cover differing and moved evidence.
- [X] FR-007 allows only verified evidence, keeps a binding failure distinct from absence and requires propagation through reload. T004, T007, T013 and T026 cover these. The inquiry it relies on exists on this revision as RA-1 and DA-1 state.
- [X] SC-002 states the full state, selector and requirement product, requires labeled disposable verifiers for categories no shipping verifier establishes and names the refusal controls. T007 assigns it.

## US3 One attributable ruling

- [X] FR-008 keeps existing verdicts, reasons and receipt hashes and orders the policy causes. T005 implements it and T008 proves it.
- [X] FR-009 requires atomic evaluation, one hash-chained denial receipt, no charge, no upstream or credential access and a passing audit. T009, T012, T015, T019, T021 and T022 implement it, and T010 and T025 to T028 observe it.
- [X] FR-010 specifies the cause fields, typed access, escaping and content-derived identity. The design reads content as the exact document bytes, which gives equal content an equal identity and any ruling change a different one. T005 and T012 implement it, T008 and T013 prove it.
- [X] FR-011 names every surface, the exactly-one choice, reload behavior and the hook, and defines when discovery must omit a tool, what it need not detect and that a tool with a permitted resource is never omitted. T005, T012, T015, T017, T019, T021 and T022 implement it, and T008, T013, T025 to T029 and T033 prove it.
- [X] SC-003 is measurable per denial and under concurrency. The design lists every shared case with its expected result, covering permits, each cause, one to three grants, both tenancies, each selector and existing denials. Its case reach names, per surface, the cases that surface cannot reach, including the wrong-actor chain that the MCP binary refuses at startup. T013 and T025 to T029 follow both, and each run asserts the exact names it left out.
- [X] SC-004 requires a typed refusal before any ledger or upstream effect, identity equality and change controls and unknown-version refusal. T008, T013 and T025 to T029 assign it.
- [X] SC-006 names the gates, the line and branch coverage figure, guard removal, the acceptance trace and the residual threshold. T040 and T041 assign it. The guard table names a test for each new guard. The toolchain and coverage tool are delivery prerequisites that this planning seat does not have.

## US4 Single-tenant compatibility

- [X] FR-012 lists the unchanged formats, rows and entry points and the identical-history receipt condition. T009 keeps signatures, and T011, T016, T020, T023, T031 and T032 prove it.
- [X] FR-013 separates the explicit unpinned option from policy-free library calls and states what neither establishes. T034, T035 and T036 implement it, with every policy-free entry point listed in the design. T014, T016, T018, T032 and T033 prove it.
- [X] FR-014 enumerates the documentation content. T024 and T036 to T038 implement it, and T030 and T039 check it. T037 names each existing statement that the design says becomes false, and T039 runs the documentation checks against them, with T001 recording their failure on the parent.
- [X] SC-005 fixes the baseline, step count, permit and denial counts, grant digest and controls. The digest matched the fixture on this revision. The twelve-step sequence was not rerun, and T001 captures it on the integrated parent before any change. T014, T032 and T033 assign the proofs.

## Existing callers and commit order

- [X] The design's hook suite edits are assigned: the environment setup to T018, the two direct MCP calls to T020 and the template rule with its self-tests to T024. The suite, the direct calls and the closed flag sets were read on this revision. The suite was not run.
- [X] The two unit fixtures inside product source directories are assigned to the product tasks of their commits, T015 and T022, with assertions unchanged, proved by T016 and T023 and listed in TA-2. The CheckArgs literals and the Cli literal were located by text search on this revision.
- [X] The task list follows the design's commit order and names the two breakages that no CI gate observes: the benchmark scripts, one of which the tag-only release workflow exercises, and the shipped templates.

## Prerequisite and recorded decisions

- [X] The HF-107 prerequisite and the operator decision allowing planning on the unmerged candidate are stated, with the revision assumptions and recheck list in the specification, design plan and tasks.
- [X] The operator ruling C of 2026-12-22 on a missing policy is carried into the failure table, FR-002, FR-011, FR-013, FR-014 and SC-005 and into the tasks without change.
