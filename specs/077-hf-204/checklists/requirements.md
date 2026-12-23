# HF-204 requirements quality

Checked again in the tasks phase at `6f57b4b`, after the operator's ruling on the facts of each action, the three corrections that came with it and the design's later naming of the cause of differing sums and of the text held as false, by reading the specification, the design artifacts and the named sources at the planning base. `cargo` and `rustc` were not found, so nothing here is a build or test result. The document checks of HF-202, HF-203 and HF-205 with their self-tests and `scripts/test-spec-delivery.py` pass on the planning tree, with one test skipped. A checked item says that the requirement is clear, testable and reachable from the present source. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## See only the rows and fields the grant allows

- [X] FR-001 names the entry point, what construction requires, what is refused there and what a caller cannot supply. The definition exposes its actions, resource kinds and facts publicly, so a description can be validated against it. [Work](../tasks/handfest.md#group-1--freeze-single-actions-and-state-the-collection)
- [X] FR-002 is reachable: the present screen judges one action on one resource with no usage and no facts, and records proofs, revocations and request syntax before the blinding value. A time condition can refuse with the existing typed profile refusal. It also differs from the present evaluator, which judges every condition of a grant, so a separating case exists. [Plan](../plan.md#judgment-in-handfest-core-proposed-fr-002-fr-003-fr-005-to-fr-008-fr-011-to-fr-015-fr-019)
- [X] FR-003 judges every judged action on its own facts and is comparable, for each field action, with a single decision under a grant without limits. The vocabulary, scope, required-fact and policy functions that it names are reachable inside the crate. [Work](../tasks/handfest.md#group-3--proof-of-the-judgment)
- [X] FR-004 states which field defects refuse the call before the collection is opened and which leave rows out, so an open count separates the two. Grant validation accepts a list action on the collection beside field actions on rows. [Contracts](../contracts/README.md#refusal-behavior)
- [X] SC-001 names the four ways a mixed folder narrows, the two refusals without an open, the refused description and the term in an unreadable field. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)
- [X] SC-002 asks for one case per check with reason, code, denial count and charge, and for adjacent pairs. An overlong cursor belongs to check 5 and any other bad cursor to check 10. [Order](../spec.md#the-order-of-checks)
- [X] FR-019 names which actions are judged, what a question names, that every question is asked, how a failed or absent set and a summed value are judged, what the receipt binds and the bounds of 18 and 18,000. It is reachable: the helper that observes takes a request and can be called once for each action, and the required-fact rules compare an observation with the resource of the request and not with its action, so the list action on a row can be asked. That a server answered for the action named cannot be checked, which the specification states as a limit. [Present state](../research.md#present-state)
- [X] SC-013 compares each listed field, the order field included, with a single read through `ResourceGate` on the same facts and clock, counts the questions and names five guard removals in the gate and one in core, for the absent set that the gate never leaves out. The list action on a row has no single read, so the fixture states it. [Gate test](../plan.md#verification)

## Learn nothing from hidden rows

- [X] FR-005 fixes one order of steps and what match and order receive. The server's view has no member that cuts, counts or pages. [Plan](../plan.md#entry-point-in-handfest-pep-proposed-fr-001-fr-005-fr-006-fr-009-fr-012-fr-013-fr-019)
- [X] FR-006 is stated for equal clock readings and at most 1,000 candidates, and so is measurable with paired collections under a controlled clock. What a longer call can change is a stated limit. [Limits](../spec.md#what-a-caller-can-still-learn)
- [X] FR-007 gives page size and cursor presence as functions of visible matching rows only, with the stated exceptions of the candidate bound and the time that judging takes. [Data](../data-model.md#state-and-constraints)
- [X] SC-003 lists the kinds, positions and numbers of hidden rows, what must be equal and what may differ. Every left-out kind of the specification can arise under equal clock readings. [Rows left out](../spec.md#rows-that-are-left-out)
- [X] SC-004 is observable through page lengths, cursor presence and the recorded arguments of the two server functions. [Expected](../quickstart.md#expected-results)

## Charge the declared unit before anything is shown

- [X] FR-008 is reachable: the present limit evaluation takes one fact set, so totals can be handed to it, and the receipt codec refuses a negative sum charge and not a zero one. A declared fact has at least one producer, so the gate can state the row count itself. A summed value is charged once and only when every judged set states it alike. [Research](../research.md#present-state)
- [X] FR-009 lists what one transaction does, the second judgment of every candidate included. The present resource write path reads revocations, tip, usage and clock in one transaction and has fault steps up to the commit report. [Work](../tasks/handfest.md#group-4--the-atomic-list-write-path)
- [X] FR-010 names both ledger forms, the version 1 refusal and audit without a change of stored forms. No schema, table or frame change is named anywhere. [Contracts](../contracts/README.md#compatibility)
- [X] SC-005 gives exact charges, the smallest overflow and the hidden large values, each against a passing control. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)
- [X] SC-006 orders its concurrent cases by calls made while the first call observes and by injected faults, with no sleep. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)

## Page without authority or hidden positions

- [X] FR-011 names each bound member, the form and the bound at check 5. The keyed tag needs only the existing hash crate; the published vectors with short keys apply to the 32-byte key when padded with zeros. [Data](../data-model.md#cursor)
- [X] FR-012 states that each page is a full call and what a changed collection can miss or repeat. [Clarifications](../spec.md#clarifications)
- [X] SC-007 names each changed binding, the overlong cursor, the revoked grant and the two cases that change the collection between pages, each with its expected page or check. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)

## Leave out what cannot be judged, and check afterwards

- [X] FR-013 closes the list of left-out causes and of outputs that may carry no row ID, value, fact or term, and has the call record name the judged action where facts decided. The duplicate ID rule says which rows are removed. [Rows left out](../spec.md#rows-that-are-left-out)
- [X] SC-008 asks each cause for its typed entry and an unchanged answer, with canaries that can fail a derived debug form. [Work](../tasks/handfest.md#group-6--proof-through-the-gate)
- [X] FR-014 is reachable through the 32-byte blinding input that the evidence digest covers. It binds each set of facts with its action and says which receipts bind what: only refusals at checks 6 to 9 and 13 and permits bind more of a list call than a receipt of HF-203, and a code 1 receipt has no digest. No receipt field or evidence byte changes. [Decision](../research.md#decision)
- [X] FR-015 names the pure functions that replay a permit, each refusal with a digest and the code 1 refusals of checks 5, 10, 11 and 12. The record keeps which of the two source faults occurred, `Unavailable` or `TooManyCandidates`, so checks 11 and 12 reproduce apart. [Data](../data-model.md#canonical-statement)
- [X] SC-009 lists each bound part to alter, limits the changed-digest cases to receipts that carry the value and states the case of two secrets. [Work](../tasks/handfest.md#group-3--proof-of-the-judgment)

## Embed it in the safe order and change nothing else

- [X] FR-016 names the example, its actions, its two grants and that existing definitions keep their digests. A new example directory needs no manifest or dependency change. [Plan](../plan.md#reference-adapter-proposed-fr-016-fr-017)
- [X] FR-017 names what keeps its behavior. The frozen values are recorded before any shared file is edited, so they can detect a change made through the new seams. [Work](../tasks/handfest.md#group-1--freeze-single-actions-and-state-the-collection)
- [X] FR-018 lists each duty, those on questions included, the table of false statements and the recheck list. One sentence that the HF-203 document check requires becomes false and is the only required text to change; every other required sentence stays word for word, with list text added beside it where needed. [Exceptions](../plan.md#house-rules)
- [X] SC-010 is checkable by running the example and its tests and by a search of its sources for socket types. [Setup](../quickstart.md#setup)
- [X] SC-011 is checkable by literal receipt bytes, reasons and charges and by an unchanged diff of existing tests. [Work](../tasks/handfest.md#group-1--freeze-single-actions-and-state-the-collection)
- [X] SC-012 names the document check with its self-test, the feature sets, the counted code and what may not be done to a test. [Work](../tasks/handfest.md#group-7--reference-adapter-documents-and-closing-evidence)

## Scope and order

- [X] All seven stories have implementation and proof tasks, every requirement and success criterion is on a task, every path of the manifest appears on a task and prerequisites precede consumers. [Dependencies](../tasks/handfest.md#dependencies)
- [X] The corrections of the earlier analyses reach the tasks: equal clock readings, the two statement values and which receipts carry them, the byte bound over one row, the overlong cursor at check 5 and the recheck and stale lists. [Clarifications](../spec.md#clarifications)
- [X] The four latest findings reach the tasks. Facts are asked, judged and bound for each action, with their own gate test. The comments of `crates/handfest-pep/src/facts.rs` and the further guide sentences have tasks and document check entries. The third line of the status page is in the documents task. The delivery record keeps what the HF-207 ref holds apart from what it plans. [Dependencies](../tasks/handfest.md#dependencies)
- [X] The statements that the design added to its table reach the tasks: the opening sentence and the source-and-time sentence of the receipt reference, the header of the architecture page, the three digest comments and the host's blinding comment of `crates/handfest-core/src/receipt/evidence.rs`. Each has a task and a document check entry. [Task list](../tasks/handfest.md#group-2--the-list-judgment-in-core)
- [X] FR-013 and FR-019 name a differing summed value without the value: the cause holds the field and two judged actions, and work, core proof, gate proof and call record carry it. [Data model](../data-model.md#types)
- [X] FR-018 is checkable against named text. Each string that the plan holds as false occurs once in its file on the planning tree. Only three of them overlap a sentence that an earlier document check requires, the three the plan handles, and the two rewordings it gives keep the statements the HF-203 check requires of those two documents. Source comments, guide, references and the new check each have this in their task. [Plan](../plan.md#text-held-as-false)
- [X] The plan's recheck list names HF-103, HF-206, HF-207, HF-208, HF-211 and HF-212 and the files for each. [Recheck list](../plan.md#recheck-list)
