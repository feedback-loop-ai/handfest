# HF-203 requirements quality

Checked again in the tasks phase at `c076397`, after the specification and design took in the findings of the analysis, by reading the specification, the design artifacts and the named sources. `cargo` and `rustc` were not found, so nothing here is a build or test result. `scripts/check-hf202-documents.py` passes on the planning tree, also with `--self-test`, and `scripts/check-review-packet.py` fails there. A checked item says that the requirement is clear, testable and reachable from the present source. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

The operator changed the artifacts after that check, to answer the last two analyses: four source comments and more document sentences were added to the plan's table of false statements, with their tasks. Each added sentence was found in its file at the planning base. The rest of this checklist was not repeated; the analysis judges the changes.

## Use a resource only after a recorded, charged permit

- [X] FR-001 names the crate, the order of screen, view, observation, commit and use, what construction requires and what a caller cannot supply. SC-001 separates the behavior from today's decision call, which records and charges nothing, by an order log and a second handle read during the use. [Work](../tasks/handfest.md#group-4--the-gate-in-the-enforcement-crate)
- [X] FR-002 lists what is read and written in one transaction and what may not run inside it. The present evaluation transaction reads revocations, usage and tip inside an exclusive transaction but takes its time from the caller, so the clock read inside is a new and observable part. The revocation authenticator already runs inside that transaction, so the server code under the lock is named together with its wait duty, which the specification states as unchecked. [Plan](../plan.md#design)
- [X] FR-003 and SC-002 state the result of a failed commit, an unconfirmed commit, a failed use and a panic. The write module already has fault steps from the read of revocations to the commit report and settles a failed commit, so the cases can be injected. [Work](../tasks/handfest.md#group-3--the-atomic-write-path)
- [X] FR-004 and SC-003 are measurable against the present ledger: a write refuses a version 1 layout, a version 2 frame column holds any receipt, and the witnessed hooks serve evaluations on verified facts, so a witnessed entry beside them is needed and its removal is detectable. No schema change is named anywhere. [Contracts](../contracts/README.md#interface)

## Refuse the wrong owner, tenant, actor or scope first

- [X] FR-005 gives one precedence of eleven rows with a reason and code each, and says which mandate IDs every receipt names. The mandate ID of a grant cannot fail. SC-004 asks for each row against a permitted control and each adjacent pair that can fail together. [Order](../spec.md#the-order-of-checks)
- [X] FR-006 separates the caller from the operation and compares tenants for equality. The evaluator already compares the request's actor key with the last grantee's, so the actor row is its own. [Data](../data-model.md#state-and-constraints)
- [X] FR-007 keeps the policy format, rules and causes. The present authorize call runs the unprofiled gate first, which refuses a profiled chain, and the admission method is private, so the gate needs the extraction that T003 and T005 name. [Trust reference](../../../docs/reference/trust-policy.md)
- [X] FR-008 is observable: the present profiled evaluation judges ALLOW and ON after the facts, so a case that expects no view and no source call separates the new order from the old. The present loader refuses a widened child before any gate could record it, so the envelope-only loader of T015 is needed for that row. [Work](../tasks/handfest.md#group-2--one-pure-judgment)
- [X] SC-005 names the permitted control, the three refused reads of the narrowed child and the widened child, each with whether the message is opened and what is recorded. [Work](../tasks/handfest.md#group-5--the-example-and-its-two-fixtures)
- [X] SC-006 is reachable for a view that fails after the clock has left the receipt range: the evaluator judges the clock before the proofs, and the receipt codec requires a time in range only of a permit and a pre-gate denial, so the row 3 refusal can be recorded and a row 9 refusal cannot carry such a time. [Data](../data-model.md#invariants)

## Decide and use one state of the resource

- [X] FR-009 makes the view the existing source interface, so the same value can be handed to the use. SC-007 and SC-008 order their cases by probes and by calls made from inside the source, the clock and the use, with no sleep; the busy case ends by the ledger's own bounded lock wait. [Proof](../quickstart.md#expected-results)
- [X] FR-010 and SC-009 are checkable by paired rustdoc programs, a practice the core crate already follows. The permit owns its data, so the trial that loosens its lifetime can leave the library compiling. That this is so is an inference until T038 runs the trial. [Contracts](../contracts/README.md#interface)
- [X] FR-011 lists duties that a document check can hold one by one, the wait duty of clock, authenticator and witness among them, and the specification says that Handfest cannot check that a server meets them. [Clarifications](../spec.md#clarifications)

## Say why without parsing text or showing secrets

- [X] FR-012 names every typed member. The design reports that on the profiled path the plain failure is called only by the runtime, revocation and request syntax checks, so one cause for every denial is reachable without deriving it from a code. [Plan](../plan.md#design)
- [X] FR-013 and SC-010 name the returned inputs and the pure functions that reproduce each kind of receipt; a pre-gate denial uses the existing builder. [Contracts](../contracts/README.md#interface)
- [X] FR-014 and SC-011 name the outputs searched, the one published amount and that the use's value and error are never printed, which a derived debug form would do, so the canary test can fail. [Data](../data-model.md#state-and-constraints)

## Answer the same over REST and MCP, and state the limits

- [X] FR-015 and SC-012 compare verdict, receipt bytes, charges and data on equal history, clock and blinding value. The present dependencies of the enforcement crate cover signing and JSON, so none is added. [Work](../tasks/handfest.md#group-5--the-example-and-its-two-fixtures)
- [X] FR-016 and SC-013 name each document and source statement. The sentences that the design lists as false were each found in the code and documents of the planning base, in the eight source comments, the receipt reference, the profile guide, the trust policy reference, the status page and the embedding guide. The source comments are restated in T008 and T028. [Work](../tasks/handfest.md#group-6--shared-ledger-documents-and-closing-evidence)
- [X] FR-017 and SC-014 name what keeps its behavior, the feature sets, the counted code, the isolated copies and the rule for outside failures. Manifests, lock file, example definitions and ledger fixtures are outside the declared paths, so a change to one fails verification. [Manifest](../repos.yaml)

## Scope and order

- [X] All five stories have implementation and proof tasks, every requirement and success criterion is on a task, every path of the manifest appears on a task and prerequisites precede consumers. [Dependencies](../tasks/handfest.md#dependencies)
- [X] The recheck rows cover the shared files that `refs/operator/hf-907` (`09dfeb0`) and `refs/operator/hf-904` (`cc90a34`) change and that this story also changes. HF-205 and HF-212 cannot be read, so their rows are expectations to repeat on the merged tree. [Contracts](../contracts/README.md#other-unmerged-stories)
