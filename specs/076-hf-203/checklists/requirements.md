# HF-203 requirements quality

Checked in the tasks phase at `abeef82` by reading the specification, the design artifacts and the named sources. No Cargo toolchain was available, so nothing here is a build or test result. The one command run is `scripts/check-hf202-documents.py`, which passes on the planning tree. A checked item says that the requirement is clear, testable and reachable from the present source. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## Use a resource only after a recorded, charged permit

- [X] FR-001 names the crate, the order of screen, view, observation, commit and use, what construction requires and what a caller cannot supply. SC-001 separates the behavior from today's decision call, which records and charges nothing, by an order log and a second handle read during the use. [Work](../tasks/handfest.md#group-4--the-gate-in-the-enforcement-crate)
- [X] FR-002 lists what is read and written in one transaction and what may not run inside it. The present evaluation transaction reads revocations, usage and tip inside an exclusive transaction but takes its time from the caller, so the clock read inside is a new and observable part. [Plan](../plan.md#design)
- [X] FR-003 and SC-002 state the result of a failed commit, an unconfirmed commit, a failed use and a panic. The write module already has fault steps from the read of revocations to the commit report and settles a failed commit, so the cases can be injected. [Work](../tasks/handfest.md#group-3--the-atomic-write-path)
- [X] FR-004 and SC-003 are measurable against the present ledger: a write refuses a version 1 layout, a version 2 frame column holds any receipt, and the witnessed hooks anchor permits only of evaluations on verified facts, so a witnessed entry beside them is needed and its removal is detectable. No schema change is named anywhere. [Contracts](../contracts/README.md#interface)

## Refuse the wrong owner, tenant, actor or scope first

- [X] FR-005 gives one precedence of eleven rows with a reason and code each, and says which mandate IDs every receipt names. The mandate ID of a grant cannot fail, as the present early denial uses it. SC-004 asks for each row against a permitted control and each adjacent pair that can fail together. [Order](../spec.md#the-order-of-checks)
- [X] FR-006 separates the caller from the operation and compares tenants for equality. The evaluator already compares the request's actor key with the last grantee's, so the actor row is its own. [Data](../data-model.md#state-and-constraints)
- [X] FR-007 keeps the policy format, rules and causes. The present authorize call runs the unprofiled gate first, which refuses a profiled chain, and the admission method is private, so the gate needs the extraction that T003 and T005 name. [Trust reference](../../../docs/reference/trust-policy.md)
- [X] FR-008 is observable: the present profiled evaluation judges ALLOW and ON after the facts, so a case that expects no view and no source call separates the new order from the old. The present loader refuses a widened child before any gate could record it, so the envelope-only loader of T014 is needed for that row. SC-005 and SC-006 name permitted controls and refusals. [Work](../tasks/handfest.md#group-2--one-pure-judgment)

## Decide and use one state of the resource

- [X] FR-009 makes the view the existing source interface, which has one method on a mutable reference, so the same value can be handed to the use. SC-007 and SC-008 order their cases by probes and by calls made from inside the source, the clock and the use, with no sleep; the busy case ends by the ledger's own lock wait of 5 s. [Proof](../quickstart.md#expected-results)
- [X] FR-010 and SC-009 are checkable by paired rustdoc programs, a practice the observation type already follows. [Contracts](../contracts/README.md#interface)
- [X] FR-011 lists duties that a document check can hold one by one, and the specification says that Handfest cannot check that a server meets them. [Clarifications](../spec.md#clarifications)

## Say why without parsing text or showing secrets

- [X] FR-012 names every typed member. On the profiled path the plain failure is called only by the runtime, revocation and request syntax checks, and every predicate and quota failure uses the signed-term failure, so one cause for every denial is reachable without deriving it from a code. [Work](../tasks/handfest.md#group-1--scope-checks-typed-causes-and-policy-admission)
- [X] FR-013 and SC-010 name the returned inputs and the pure functions that reproduce each kind of receipt; a pre-gate denial uses the existing builder. [Contracts](../contracts/README.md#interface)
- [X] FR-014 and SC-011 name the outputs searched, the one published amount and that the use's value and error are never printed, which a derived debug form would do, so the canary test can fail. [Data](../data-model.md#state-and-constraints)

## Answer the same over REST and MCP, and state the limits

- [X] FR-015 and SC-012 compare verdict, receipt bytes, charges and data on equal history, clock and blinding value. The enforcement crate has no example yet, and its present dependencies cover signing and JSON, so none is added. [Work](../tasks/handfest.md#group-5--the-example-and-its-two-fixtures)
- [X] FR-016 and SC-013 name each document. The architecture page's account of the decision path, the receipt reference's statement that code 29 comes only after a permit and the earlier check's limit of the supported use were each found as described, and each has a task. [Work](../tasks/handfest.md#group-6--shared-ledger-documents-and-closing-evidence)
- [X] FR-017 and SC-014 name what keeps its behavior, the feature sets, the counted code, the isolated copies and the rule for outside failures. Manifests, lock file, example definitions and ledger fixtures are outside the declared paths, so a change to one fails verification. [Manifest](../repos.yaml)

## Scope and order

- [X] All five stories have implementation and proof tasks, every requirement and success criterion is on a task, every path of the manifest appears on a task and prerequisites precede consumers. The manifest has no shared ledger test module for a profiled fixture, so the two ledger test files each state the grant text and policy and take the definition and grant builder from existing files. [Dependencies](../tasks/handfest.md#dependencies)
