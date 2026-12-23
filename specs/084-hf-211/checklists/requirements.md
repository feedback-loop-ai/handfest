# HF-211 requirements quality

Checked in the tasks phase at `92eb2f1` by reading the specification, the design artifacts and the named sources. `cargo` and `rustc` were not found, so nothing here is a build or test result. On the planning tree `scripts/check-hf202-documents.py`, `scripts/check-hf203-documents.py` and `scripts/check-hf205-documents.py` pass, and `scripts/check-review-packet.py` and `scripts/check-retrospec.py` fail; this story has changed only its own directory under specs. A checked item says that the requirement is clear, testable and reachable from the present source. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## Act on the run store only after a recorded, charged permit

- [X] FR-001 names four rows, the only route to an action and what an unmapped call records. The public record_denial of the SQLite ledger appends a denial with code 1 and charges nothing, so no library change is needed. [Source](../../../crates/handfest-ledger/src/sqlite.rs)
- [X] SC-002 lists the refused operations and name forms, and requires a grant that allows every action, no lookup and no request text in the ledger, so that a mapped unknown name or a recorded client string can fail it. [Work](../tasks/handfest.md#group-3--refusals-narrowing-trusted-facts-and-failures)
- [X] FR-002 and SC-003 bind one table to one definition ID and digest. The gate is constructed from a reference and definition bytes and an unknown revision has its own refusal, so both directions are observable. [Gate](../../../crates/handfest-pep/src/resource.rs)
- [X] FR-003 and SC-001 state an order that the present gate gives: screen, opening, one observation request even when no field is needed, commit, use, release. So every operation reaches the observe step that the order log and the fault cases rely on. [Source](../../../crates/handfest-pep/src/facts.rs)
- [X] FR-004 and SC-004 are reachable with the shipped commands: an existing test drives revoke and audit on a ledger that a resource gate writes. The new test needs no dependency that the command crate lacks. [Existing test](../../../crates/handfest-cli/tests/resource_gate_ledger_tests.rs)

## Give a worker host less than your own authority

- [X] FR-005 and SC-005 fit the grammar: one ON line takes several selectors, and a child of a grant with a call limit must carry one no higher. The claimed queue needs a third waiting entry, or the third claim would be refused for an empty queue and not for the limit; T005 states it. [Delegation checks](../../../crates/handfest-core/src/lattice/mod.rs)
- [X] FR-006 and SC-006 name each refusal with its reason and code. The gate judges the chain's structure before the definition and the signed scope before the policy, so a widened child is attenuation_failed and another realm under the narrowed grant is code 15. The operator holds alpha and beta, so the widened realm of the case is one outside both. [Order](../../../crates/handfest-core/src/gate/resource.rs)
- [X] FR-007 and SC-007 are decidable on the present matcher: a pattern without a star matches one string, a star spans a slash, and a selector is tied to its resource kind. The tenant name form excludes slash and star. [Matcher](../../../crates/handfest-core/src/ast/mod.rs)
- [X] FR-008 gives two guards with a case for each: the policy bound to the caller's realm, which refuses as code 29, and the broker's lookup, shown under a broad policy. Rules of one tenant for two resource kinds are allowed. [Policy decoder](../../../crates/handfest-core/src/trust/decode.rs)

## Decide on what the broker knows

- [X] FR-009 names each fact and its source. The gate's operation has no member for a caller, a tenant or a fact. A waiting entry can only be read under the queue's hold, so that precondition is judged there; T004 and T008 say so. [Data](../data-model.md#held-by-the-store)
- [X] SC-008 lists each false statement and each unmet precondition with an unchanged store and an exact cause, and separates a differing label, code 19, from a missing one, code 38. Each guard removal has its own case. [Work](../tasks/handfest.md#group-3--refusals-narrowing-trusted-facts-and-failures)

## Know what a failure between the gate and the broker leaves

- [X] FR-010 states the outcome before the commit, at a ledger error and after a committed permit, without claiming reconciliation. The gate holds no ledger lock while the server opens, observes or uses. [Gate](../../../crates/handfest-pep/src/resource.rs)
- [X] FR-011 and SC-009 can inject each case: the store's watcher fails a change; recording a revocation does not authenticate it, so a forged row written at observe fails the commit; and a hold that does not wait orders the second claim without a sleep. [Existing support](../../../crates/handfest-pep/tests/common/resource_gate.rs)

## Adopt the contract knowing what is proposed and what ran

- [X] FR-012 lists what a server supplies, holds and never does, each a statement that a document check can hold, and marks all of it as proposed. [Contracts](../contracts/README.md#proposed-contract-for-a-server)
- [X] FR-013 separates what ran against the fixture from what a real integration has to show and from operator decisions. The specification names the unproved points. [Clarifications](../spec.md#clarifications)
- [X] FR-014 needs only new files, a status row and sentence and a guide index row. The status sentence in the plan's table is at the head of that page, and no earlier document check holds it. No statement in the artifacts says that Brokkr supports the mapping. [Plan](../plan.md#sentences-and-comments-made-false)
- [X] SC-010 is a script with a self-test, the form that the repository's earlier document checks take, and names what must make it fail. [Work](../tasks/handfest.md#group-5--documents-and-their-check)
- [X] SC-011 names the feature sets, the counted code, the offline condition and what may not change, each checkable against the planning base. [Proof](../quickstart.md)
- [X] SC-012 names the isolated target directories, the deletion, the rule for outside failures and the severity bar. [Work](../tasks/handfest.md#group-6--closing-evidence)

## Scope and order

- [X] All five stories have implementation and proof tasks, every requirement and success criterion is on a task of its story, every path of the manifest appears on a task and prerequisites precede consumers. [Dependencies](../tasks/handfest.md#dependencies)
- [X] The recheck rows of the contracts name places for HF-103, HF-204, HF-205, HF-206, HF-207, HF-208 and HF-212, and the delivery record takes them over. The unmerged refs were not read again in this phase, so their rows rest on the earlier phases' reading. [Contracts](../contracts/README.md#rechecks-with-other-stories)
