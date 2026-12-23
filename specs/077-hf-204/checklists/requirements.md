# HF-204 requirements quality

Checked in the tasks phase at `5de4e51`, by reading the specification, the design artifacts and the named sources at the planning base. `cargo` and `rustc` were not found, so nothing here is a build or test result. The document checks of HF-202, HF-203 and HF-205 and `scripts/test-spec-delivery.py` pass on the planning tree; their self-tests were not run. A checked item says that the requirement is clear, testable and reachable from the present source. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## See only the rows and fields the grant allows

- [X] FR-001 names the entry point, what construction requires, what is refused there and what a caller cannot supply. The definition exposes its actions, resource kinds and facts publicly, so a description can be validated against it. [Work](../tasks/handfest.md#group-1--freeze-single-actions-and-state-the-collection)
- [X] FR-002 is reachable: the present screen judges one action on one resource with no usage and no facts, and a time condition can refuse with the existing typed profile refusal. It is also a change from the present evaluator, which judges every condition of a grant, so the case that separates them exists. [Plan](../plan.md#judgment-in-handfest-core-proposed-fr-002-fr-003-fr-005-to-fr-008-fr-013-to-fr-015)
- [X] FR-003 is comparable with a single decision under a grant without limits. The vocabulary, scope, required-fact and policy functions that it names are reachable inside the crate. [Work](../tasks/handfest.md#group-3--proof-of-the-judgment)
- [X] FR-004 states which field defects refuse the call before the collection is opened and which leave rows out, so an open count separates the two. [Contracts](../contracts/README.md#refusal-behavior)
- [X] SC-001 names the four ways a mixed folder narrows, the two refusals without an open, the refused description and the term in an unreadable field. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)
- [X] SC-002 asks for one case per row with reason, code, denial count and charge, and for adjacent pairs. The codes it uses exist in the present receipt format. [Order](../spec.md#the-order-of-checks)

## Learn nothing from hidden rows

- [X] FR-005 fixes one order of steps and what match and order receive. The server's view has no member that cuts, counts or pages, which the plan lists in full. [Plan](../plan.md#entry-point-in-handfest-pep-proposed-fr-001-fr-005-fr-006-fr-009-fr-012-fr-013)
- [X] FR-006 is measurable with paired collections on equal clock readings and secrets. It holds within the stated limits of the scope: time is not hidden, so on a real clock a long call can also let a short fact age limit leave a visible row out. The guide task states this. [Limits](../spec.md#what-a-caller-can-still-learn)
- [X] FR-007 gives page size and cursor presence as functions of visible matching rows only, with the one stated exception of the candidate bound. [Data](../data-model.md#state-and-constraints)
- [X] SC-003 lists the kinds, positions and numbers of hidden rows, what must be equal and what may differ, and the guard removals. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)
- [X] SC-004 is observable through page lengths, cursor presence and the recorded arguments of the two server functions. [Expected](../quickstart.md#expected-results)

## Charge the declared unit before anything is shown

- [X] FR-008 is reachable: the present limit evaluation takes one fact set, so totals can be handed to it, and the receipt codec refuses a negative sum charge and not a zero one. A declared fact has at least one producer, so the gate can state the row count itself. [Research](../research.md#present-state)
- [X] FR-009 lists what one transaction does. The present resource write path reads revocations, tip, usage and clock in an exclusive transaction and has fault steps up to the commit report, which a list path declared beside it can reuse. [Work](../tasks/handfest.md#group-4--the-atomic-list-write-path)
- [X] FR-010 names both ledger forms, the version 1 refusal and audit without a change of stored forms. No schema, table or frame change is named anywhere. [Contracts](../contracts/README.md#compatibility)
- [X] SC-005 gives exact charges, the smallest overflow and the hidden large values, each against a passing control. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)
- [X] SC-006 orders its concurrent cases by calls made while the first call observes and by injected faults, with no sleep. [Work](../tasks/handfest.md#group-4--the-atomic-list-write-path)

## Page without authority or hidden positions

- [X] FR-011 names each bound member, the form and the length limit. The keyed tag needs only the existing hash crate and has published vectors. [Data](../data-model.md#cursor)
- [X] FR-012 states that each page is a full call and what a changed collection can miss or repeat. [Clarifications](../spec.md#clarifications)
- [X] SC-007 names each changed binding and the two cases that change the collection between pages, each with its expected page or row. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)

## Leave out what cannot be judged, and check afterwards

- [X] FR-013 closes the list of left-out causes and of outputs that may carry no row ID, value, fact or term. The duplicate ID rule says which rows are removed. [Rows left out](../spec.md#rows-that-are-left-out)
- [X] SC-008 asks each cause for its typed entry and an unchanged answer, with canaries that can fail a derived debug form. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)
- [X] FR-014 is reachable through the 32-byte blinding input that the evidence digest already covers, once the list judgment derives it, so no receipt field or evidence byte changes. [Decision](../research.md#decision)
- [X] FR-015 makes the pure authorization the replay function and says which refusals it covers. [Data](../data-model.md#canonical-statement)
- [X] SC-009 lists each bound part to alter and the case of two secrets. [Work](../tasks/handfest.md#group-3--proof-of-the-judgment)

## Embed it in the safe order and change nothing else

- [X] FR-016 names the example, its actions, its two grants and that existing definitions keep their digests. A new example directory needs no manifest or dependency change. [Plan](../plan.md#reference-adapter-proposed-fr-016-fr-017)
- [X] FR-017 names what keeps its behavior. The frozen values are recorded before any shared file is edited, so they can detect a change made through the new seams. [Work](../tasks/handfest.md#group-1--freeze-single-actions-and-state-the-collection)
- [X] FR-018 lists each duty, the table of false statements and the recheck list. One sentence that the HF-203 document check requires becomes false; the plan names it as the only required text to change. [Exceptions](../plan.md#house-rules)
- [X] SC-010 is checkable by running the example and its tests and by a search of its sources for socket types. [Setup](../quickstart.md#setup)
- [X] SC-011 is checkable by literal receipt bytes, reasons and charges and by an unchanged diff of existing tests. [Work](../tasks/handfest.md#group-1--freeze-single-actions-and-state-the-collection)
- [X] SC-012 names the document check with its self-test, the feature sets, the counted code and what may not be done to a test. [Work](../tasks/handfest.md#group-7--reference-adapter-documents-and-closing-evidence)

## Scope and order

- [X] All seven stories have implementation and proof tasks, every requirement and success criterion is on a task, every path of the manifest appears on a task and prerequisites precede consumers. [Dependencies](../tasks/handfest.md#dependencies)
- [X] The plan's recheck list names HF-103, HF-206, HF-207, HF-208, HF-211 and HF-212. The file lists of the refs of HF-206, HF-207 and HF-212 show that they change the evaluator, ledger and gate files that this story touches additively. [Recheck list](../plan.md#recheck-list)
