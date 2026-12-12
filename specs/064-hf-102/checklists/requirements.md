# HF-102 · Requirement quality

## Functional requirements

- [X] FR-001 defines an inclusive cutoff from canonical statement identity, EFFECTIVE and admitted proof starts. The specification defines what happens before activation, at activation and after the proof ends. T001 and T003 trace the rule and boundary proof.
- [X] FR-002 defines independence across source assignment, order, grouping and repetition. Ties fix the match fields, and the design specifies incumbent retention, distinct-ID ordering and authority. T001, T003, T005 and T007 trace those behaviors.
- [X] FR-003 distinguishes file authentication, proof and BY binding, stored integrity and target authority. Admission happens before same-ID selection. The contracts name the refusal shapes, and T004, T006 and T008 trace the refusal proofs.
- [X] FR-004 specifies runtime validation before revocation, mapping fallback after revocation and zero call and amount charges on a denied request. The transaction and receipt contracts support the observations in T002, T011 and T012.
- [X] FR-005 distinguishes transient evidence from explicit durable recording and specifies deterministic restart for the same evidence and clock. The clarification records the transaction snapshot and the design preserves exact replay and conflict refusal at the recording boundary. T002, T009 and T010 trace the lifecycle.

## Success criteria

- [X] SC-001 gives six fixed-clock outcomes, both target types, both file orders, both source assignments, exact match fields and a rewind with initial quotas. T003, T005 and T007 exercise the old overwrite behavior and the new outcome.
- [X] SC-002 defines the single-statement controls for ties and replay. It names unrelated, unauthorized and competing applicable evidence with observable outcomes in T003.
- [X] SC-003 names three invalid duplicate file cases in both orders and corrupt stored history with a valid file. The required failures, zero successful decisions and zero charges can be checked at the relevant admission boundaries in T004, T006 and T008.
- [X] SC-004 fixes the clock between cutoffs, specifies both assignments with and without the transient file after reopen, and requires audit of the original history. T009 and T010 cover verification and both enforcement paths.
- [X] SC-005 specifies one receipt per completed denial, exact reason precedence and zero per-hop deltas for both quota counters. T011 specifies the persisted proof and T012 specifies the mapped and unmapped wire proof and separate read-only discovery coverage for each file and ledger assignment.

## Scope and dependencies

- [X] The roadmap brief identifies HF-102 as independent. The recorded clarification selects the earliest valid cutoff and fixes authority, transaction visibility and restart behavior. [Roadmap brief](../../../.brokkr/state/tasks/handfest-roadmap/HF-102.md) · [Clarifications](../spec.md#clarifications)
- [X] Each story has implementation and proof work. All five declared paths are covered, and the task order places the core snapshot work before its independent proof suites. The checked items assess requirement quality. Delivery and proof progress are tracked in the task list. [Design scope](../repos.yaml) · [Tasks](../tasks/handfest.md#dependencies)
