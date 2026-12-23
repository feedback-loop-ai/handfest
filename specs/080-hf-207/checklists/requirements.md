# HF-207 requirements quality

Checked in the tasks phase at `cf83255` by reading the specification, the design artifacts and the named sources. No Cargo toolchain was available, so nothing here is a test result. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## A retry returns the same operation

- [X] FR-001 gives the identity an exact alphabet and length, with accepted and refused values on both sides, tested by SC-005. [Data](../data-model.md#values-in-memory)
- [X] FR-006 can be built on the existing ledger write, which runs one exclusive transaction and commits only what its body returned without error. SC-002 is measurable with the fault module's visit hook and a second connection without a busy wait. [Work](../tasks/handfest.md#group-4--the-identified-call)
- [X] FR-007 and SC-001 compare bytes and rows: the ledger already yields each verified decision with its reason. [Plan](../plan.md#the-identified-call)
- [X] FR-008 fits the existing record rule that a denial has a reason and a permit has none, so both can be stored and replayed. [States](../data-model.md#states)
- [X] FR-012 and SC-008 are held by the absence of any statement that changes a row, which a source check can show. [Work](../tasks/handfest.md#group-4--the-identified-call)
- [X] FR-016 and SC-012 name the paths to compare with. The candidate set constructor already refuses a profiled chain. [Contracts](../contracts/README.md#interface)
- [X] FR-018 and SC-015 are testable: the whole-ledger reconciliation already runs inside a caller's transaction, and a removed identity row changes the entry hash that must be recomputed. [Plan](../plan.md#the-identified-call)
- [X] FR-019 and SC-016 ask for reported measurements with no pass time, and SC-016 binds their presence by a document check. The writer's busy wait is 5 seconds in the source. [Measurement](../plan.md#measurement)
- [X] SC-002 and SC-003 name the concurrency and fault cases and the required end state: one entry, one identity record, one charge. [Proof](../quickstart.md#expected-results)

## A different request cannot take over an identity

- [X] FR-002 takes the actor from the candidate set, which the host builds, never from the request. SC-005 separates two actors and a mismatched request. [Contracts](../contracts/README.md#interface)
- [X] FR-003 and SC-004 list bound and unbound items one by one. The fact types of the data model are exactly the five scalar variants of the source. [Encodings](../data-model.md#encodings)
- [X] FR-004 is checkable: the key type has no Display or serialization, and canaries cover results, errors and Debug forms. The RFC 4231 vectors need a unit test beside the private function, which T004 places there. [Work](../tasks/handfest.md#group-2--identity-and-commitment-in-core)
- [X] FR-005 is a variant without data, so disclosure is excluded by its type and tested by canaries. [Refusals](../contracts/README.md#refusals-and-errors)

## An old receipt is not permission to act

- [X] FR-009 and SC-006 are testable by compile-failure examples paired with ones that compile. A trait implementation must have every method, so the fresh check joins the traits and both ledgers in one commit. [Work](../tasks/handfest.md#group-5--fresh-authority-and-the-witness)
- [X] FR-010 names each refusal. Its witness conditions are those of the existing check before a witnessed write, which also checks the coverage that the policy requires. [Plan](../plan.md#the-fresh-check)
- [X] FR-011 and SC-007 are limited to a local fixture and claim no exactly-once delivery. [Operation states](../spec.md#operation-states-and-the-outbox)

## Audit and upgrade

- [X] FR-013 and SC-009 rest on the entry hash, which the ledger tip and checkpoints already cover, and state what only a retained checkpoint shows. [Invariants](../data-model.md#invariants-checked-by-audit)
- [X] FR-014 and SC-010 can be met: the existing classification refuses any unknown schema object, so an earlier program refuses the whole upgraded ledger. [Compatibility](../contracts/README.md#compatibility)
- [X] FR-017 and SC-013 list statements that a document check can hold one by one. The plan's sentence table now holds the seven rows that the earlier tasks visit reported missing, and every file it asks to change is in the manifest. A further search of the guides, references and source comments for statements about every or each decision showed no other. That was a spot check and not a new full sweep. [Sentence table](../plan.md#sentences-and-comments-this-story-makes-false)
- [X] FR-020 and SC-017 are testable on the altered ledger of SC-015, on the existing single read snapshot. [Contracts](../contracts/README.md#interface)

## Nothing changes without an identity

- [X] FR-015 and SC-011 freeze values from programs built at the base. The upgraded-layout case must upgrade through the command so that the shared test file compiles at the base, as T033 states. [Work](../tasks/handfest.md#group-7--command)
- [X] SC-014 names the feature sets, the counted code, the disposable copies and the rule for outside failures. [Proof](../quickstart.md#setup)

## Scope and order

- [X] All five stories have implementation and proof tasks, every path of the manifest appears on a task and prerequisites precede consumers. The unmerged heads that the design read are still the `refs/operator` heads `5fca98d` for HF-203 and `caa5b11` for HF-212. The changes of this branch since the planning base are planning files only. [Dependencies](../tasks/handfest.md#dependencies)
