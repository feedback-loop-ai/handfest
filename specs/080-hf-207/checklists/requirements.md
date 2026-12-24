# HF-207 requirements quality

Checked in the tasks phase at `ecf6fee` and again at `cc58148`, by reading the specification, the design artifacts and the named sources. The design change between the two is one row of the plan's recheck list, which now names three test-only fault steps as T011 counts them. The task list needs no change for it. No Cargo toolchain was available, so nothing here is a test result. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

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
- [X] FR-003 and SC-004 list bound and unbound items one by one. The fact types of the data model are the five scalar variants of the source. The text, key and count writers and the scalar encoder exist in the receipt module, whose two submodules are visible inside the crate, so wider visibility of the four functions is enough and no encoding is copied. [Encodings](../data-model.md#encodings)
- [X] FR-004 is checkable: the key type has no Display or serialization, and canaries cover results, errors and Debug forms. The RFC 4231 vectors need a unit test beside the private function, which T004 places there. [Work](../tasks/handfest.md#group-2--identity-and-commitment-in-core)
- [X] FR-005 is a variant without data, so disclosure is excluded by its type and tested by canaries. [Refusals](../contracts/README.md#refusals-and-errors)

## An old receipt is not permission to act

- [X] FR-009 and SC-006 are testable by compile-failure examples paired with ones that compile. A trait implementation must have every method, so the fresh check joins the traits and both ledgers in one commit. [Work](../tasks/handfest.md#group-5--the-witness-the-late-clock-and-fresh-authority)
- [X] FR-010 names each refusal. Its witness conditions are those of the existing check before a witnessed write, which also checks the coverage that the policy requires. The usage less the operation's charge can be formed with the public decimal addition and constructor, without a core change. [Plan](../plan.md#the-fresh-check)
- [X] FR-011 and SC-007 are limited to a local fixture and claim no exactly-once delivery. The payload digest of the fixture can be computed with a public core function, without a new dependency. [Operation states](../spec.md#operation-states-and-the-outbox)

## No judgment at an early time

- [X] FR-021 is stated for the identified call and the fresh check, plain and witnessed: a function and never a number, one reading under the lock after verification and lookup, none for a replay, a conflict or an earlier refusal. Both trait methods of the contracts take it, and T028 to T030 keep the library entry points from reading it. [One reading](../plan.md#the-one-clock-reading)
- [X] FR-021 can be built on the existing write: the body runs inside the exclusive transaction, and the hook that carries the witnessed check runs first in it, so that check precedes any reading. The lock wait of 5 seconds is what a time read before the call would span. [Work](../tasks/handfest.md#group-5--the-witness-the-late-clock-and-fresh-authority)
- [X] SC-018 names a deterministic test: the fault module's visit hook runs on the calling thread while it holds its locks, so the clock can change at a step and probe the write lock without a sleep or time limit. Each guard removal has a case that fails, in three named tests, and T021, T025 and T030 require the failure. [Clock cases](../plan.md#clock-cases)
- [X] The other values read before the lock are listed with why each cannot give a stale judgment or what remains a host duty. The existing calls, which read their clock before the lock, stay unchanged and are named for the operator. [Values read before the lock](../plan.md#values-read-before-the-lock)

## Audit and upgrade

- [X] FR-013 and SC-009 rest on the entry hash, which the ledger tip and checkpoints already cover, and state what only a retained checkpoint shows. [Invariants](../data-model.md#invariants-checked-by-audit)
- [X] FR-014 and SC-010 can be met: the existing classification refuses any unknown schema object, so an earlier program refuses the whole upgraded ledger. The layout matches of the source are in the files that T005 names. [Compatibility](../contracts/README.md#compatibility)
- [X] FR-017 and SC-013 list statements that a document check can hold one by one. The plan's sentence table holds the authenticator sentence of the verified evidence reference, read at its line, its path is in the manifest and T041 carries it. This phase did not sweep all guides and comments again. [Sentence table](../plan.md#sentences-and-comments-this-story-makes-false)
- [X] FR-020 and SC-017 are testable on the altered ledger of SC-015, on the existing single read snapshot. [Contracts](../contracts/README.md#interface)

## Nothing changes without an identity

- [X] FR-015 and SC-011 freeze values from programs built at the base. The existing prior-program script copies its test file into the base tree and compiles it there, so the HF-207 file holds only the captured case and an upgrade by command, and the receipt equality, which needs the new call, is a ledger test that the base never compiles. [Work](../tasks/handfest.md#group-7--command-and-the-checks-against-the-base)
- [X] SC-014 names the feature sets, the counted code, the disposable copies and the rule for outside failures. The receipt module may differ from the base only in four visibility keywords. [Proof](../quickstart.md#setup)

## Scope and order

- [X] All five stories have implementation and proof tasks, every path of the manifest appears on a task and prerequisites precede consumers. The unmerged heads that the design read are the `refs/operator` heads `12d1066` for HF-203 and `ee1a8c8` for HF-212, unchanged at this pass. The changes of this branch since the planning base are planning files only. [Dependencies](../tasks/handfest.md#dependencies)
