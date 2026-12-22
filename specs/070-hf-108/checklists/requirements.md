# HF-108 requirements checklist

These checks cover the wording and traceability of the requirements, read against the specification, design and open tasks and against source on the planning revision. They record no implementation progress and no test result. Nothing was compiled or run, current main was not examined and the two external issues cited by the brief were not read. [Specification](../spec.md) · [Design contract](../contracts/README.md) · [Verification quickstart](../quickstart.md) · [Open tasks](../tasks/handfest.md)

## US1 Owner authority

- [X] FR-001 names a closed, versioned document, whole-or-nothing loading and every refused shape in the failure table. The data model gives each fault a typed variant. T002 implements it and T006 and T008 prove it.
- [X] FR-002 lists the only permitted sources of the policy, tenant and unpinned choice, the legal tenant pairings and exact tenant matching. T002 implements it, T006 and T013 cover pairings, and T027 covers request headers.
- [X] FR-003 defines applicability, the result of no applicable rule and order-independent combination that only tightens. T003 implements it and T006 covers overlaps in both orders.
- [X] FR-004 names the compared value and excludes names, kinds, labels and later hops, leaving actor checks unchanged. T003 implements it and T006 covers the later-hop owner and wrong actor.
- [X] SC-001 requires matched pairs differing in one input, one to three grants, named cases and exact causes. T006 assigns every listed case.

## US2 Evidence per action and hop

- [X] FR-005 requires one of six names and one of three selectors with no default, and an explicit empty list. T004 implements it and T007 proves the matrix.
- [X] FR-006 binds requirements to resource and action at any depth and evidence to its own grant. T004 and T007 cover differing and moved evidence.
- [X] FR-007 allows only verified evidence, keeps a binding failure distinct from absence and requires propagation through reload. T004, T007, T013 and T025 cover these. The inquiry it relies on exists on this revision as RA-1 and DA-1 state.
- [X] SC-002 states the full state, selector and requirement product, requires labeled disposable verifiers for categories no shipping verifier establishes and names the refusal controls. T007 assigns it.

## US3 One attributable ruling

- [X] FR-008 keeps existing verdicts, reasons and receipt hashes and orders the policy causes. T005 implements it and T008 proves it.
- [X] FR-009 requires atomic evaluation, one hash-chained denial receipt, no charge, no upstream or credential access and a passing audit. T009, T012 and T015 to T018 implement it, and T010 and T024 to T027 observe it.
- [X] FR-010 specifies the cause fields, typed access, escaping and content-derived identity. The design reads content as the exact document bytes, which gives equal content an equal identity and any ruling change a different one. T005 and T012 implement it, T008 and T013 prove it.
- [X] FR-011 names every surface, the exactly-one choice, reload and discovery behavior and the hook. T005, T012, T015 to T018 and T028 implement it, and T008, T013, T024 to T027, T030 and T035 prove it.
- [X] SC-003 is measurable per denial and under concurrency. A surface can only reproduce causes it can reach. The binding cause cannot be produced by a binary that verifies its own chain files, so T030 covers three hook causes and library-level tasks cover the fourth. The tasks state this reading for analysis.
- [X] SC-004 requires a typed refusal before any ledger or upstream effect, identity equality and change controls and unknown-version refusal. T008, T013 and T024 to T027 assign it.
- [X] SC-006 names the gates, the line and branch coverage figure, guard removal, the acceptance trace and the residual threshold. T040 and T041 assign it. The toolchain and coverage tool are delivery prerequisites that this planning seat does not have.

## US4 Single-tenant compatibility

- [X] FR-012 lists the unchanged formats, rows and entry points and the identical-history receipt condition. T009 keeps signatures, and T011, T020 to T022, T033 and T034 prove it.
- [X] FR-013 separates the explicit unpinned option from policy-free library calls and states what neither establishes. T019, T023 and T036 implement it, and T014, T029, T034 and T035 prove it.
- [X] FR-014 enumerates the documentation content. T031 and T036 to T038 implement it, and T032 and T039 check it.
- [X] SC-005 fixes the baseline, step count, permit and denial counts, grant digest and controls. The digest matched the fixture on this revision. The twelve-step sequence was not rerun, and T001 captures it on the integrated parent before any change. T014, T034 and T035 assign the proofs.

## Prerequisite and recorded decisions

- [X] The HF-107 prerequisite and the operator decision allowing planning on the unmerged candidate are stated, with the revision assumptions and recheck list in the specification, design plan and tasks.
- [X] The operator ruling C of 2026-12-22 on a missing policy is carried into the failure table, FR-002, FR-011, FR-013, FR-014 and SC-005 and into the tasks without change.
