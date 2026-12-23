# HF-203 requirements quality

Checked in the tasks phase at `c045e0b` by reading the specification, the design artifacts and the named sources. No Cargo toolchain was available, so nothing here is a build or test result. The HF-202 document check passed on this tree. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## Use a resource only after a recorded, charged permit

- [X] FR-001 names the owning crate, the order of the steps and what a caller cannot supply. The order is observable through a log of view, source, commit and use. No present entry point records a profiled decision, so the new behavior differs from the old. [Work](../tasks/handfest.md#group-4--the-gate)
- [X] FR-002 lists what is read and written in one transaction and the only server code allowed inside it. The present write path opens one exclusive transaction, refuses a version 1 layout and settles a failed commit, and a profiled receipt is an ordinary version 2 frame, so no schema change is needed. [Work](../tasks/handfest.md#group-3--ledger-write-path)
- [X] FR-003 fixes the result of a failed commit, a failed use and a second call, with no refund path. SC-002 names fault points that exist in the ledger's test seam, from the revocation read to the commit report. [Work](../tasks/handfest.md#group-4--the-gate)
- [X] FR-004 covers plain, witnessed, version 1 and shared ledgers. A writable open refuses a version 1 layout before any statement that writes, the witnessed hooks take a verdict and a receipt that a resource permit has, and the receipt reference states that the shipped check records code 30 for a pinned chain. [Work](../tasks/handfest.md#group-3--ledger-write-path)
- [X] SC-001, SC-002 and SC-003 give observable results with a permitted control, and each has a guard to remove in the plan. [Proof](../quickstart.md#guard-trials)

## Refuse the wrong owner, tenant, actor or scope

- [X] FR-005 gives an order of rows with one reason and code each and says which transaction records an early refusal. Rows 3 to 6 are the checks that the present early refusal runs, so their bytes can be compared. The envelope-only verification exists as a private helper. [Failure cases](../spec.md#failure-cases)
- [X] FR-006 separates caller from operation and states the tenant comparison for both tenancies. The evaluator already compares the request's actor key with the last grantee's. [Work](../tasks/handfest.md#group-4--the-gate)
- [X] FR-007 keeps the policy format, rules and causes. The present authorize call runs the unprofiled gate first and its admission method is private, so a crate-private method is needed and task T004 adds it. [Work](../tasks/handfest.md#group-1--core-moves-that-change-no-output)
- [X] FR-008 is testable: ALLOW and ON are judged today after the observations, grant by grant, so a root condition can be tested on a resource a child excludes. A registry of one entry refuses another identifier or revision with a stable code. [Work](../tasks/handfest.md#group-1--core-moves-that-change-no-output)
- [X] SC-004, SC-005 and SC-006 each differ from a permitted control in one respect and state the reason, the absence of a charge and whether the view was opened. SC-005 depends on the example, so its proof follows the fixtures. [Work](../tasks/handfest.md#group-5--example-and-fixtures)

## Decide and use one state of the resource

- [X] FR-009 states where the view is held and released and that no ledger lock spans it, giving one lock order. [Data](../data-model.md#state-and-constraints)
- [X] FR-010 is checkable by programs that must not compile: private members, no clone and a higher-ranked use. [Contracts](../contracts/README.md#interface)
- [X] FR-011 lists duties that a document check can hold one by one and that Handfest cannot enforce. The specification says so for the verified chain, since the evidence-free constructor is public. [Work](../tasks/handfest.md#group-6--documents-and-closing-evidence)
- [X] SC-007 and SC-008 order concurrency by lock probes and nested calls without sleeps. The busy case rests on the ledger's 5 s lock wait while the outer transaction cannot end, so its result does not depend on load. SC-009 pairs each rejected program with an accepted one. [Proof](../quickstart.md)

## Say why without parsing text or showing secrets

- [X] FR-012 closes the set of causes. The profiled sink keeps no typed runtime or revocation value today, and the revocation denial type holds hop, target and revocation ID, so the value can come from the deciding judgment. [Work](../tasks/handfest.md#group-2--one-pure-judgment-and-its-replay)
- [X] FR-013 names every input of replay; the receipt holds its previous hash and decision time. Scope and policy denials differ from the version 2 evaluator, which is why the pure resource functions exist. [Contracts](../contracts/README.md#interface)
- [X] FR-014 names the outputs searched and the one published amount. Quota totals are kept out of refusals by FR-012, and the tasks require redacted debug forms where usage is carried. [Work](../tasks/handfest.md#group-4--the-gate)
- [X] SC-010 and SC-011 require exact fields, byte equality, a changed input and canaries raw and hex, with guards to remove. [Proof](../quickstart.md#guard-trials)

## One answer over REST and MCP, and true documents

- [X] FR-015 needs only dependencies that the PEP crate already has, and an example directory that Cargo finds without a manifest change. The existing example definitions are outside the manifest. [Plan](../plan.md#design)
- [X] FR-016 names each document. Two present statements become false and both files are in the manifest: that no writer records a profile-aware decision in the receipt reference, and that profiled chains cannot be enforced yet in the profile guide. The limit statement held by the HF-202 check exists and is restated by T041. [Work](../tasks/handfest.md#group-6--documents-and-closing-evidence)
- [X] FR-017 is measurable against the planning base, which differs from the checked revision only under this change's directory. [Compatibility](../contracts/README.md#compatibility)
- [X] SC-012 compares verdict, receipt bytes, charges and data on equal history, clock and blinding, and leaves transport framing errors to the adapters. [Work](../tasks/handfest.md#group-5--example-and-fixtures)
- [X] SC-013 and SC-014 name the checks, feature sets, counted code, disposable copies and the rule for outside failures. The listed product brief lines were found. The review packet check cannot run its Cargo rows here and already reports a failed row, so its failure alone says nothing about this change. [Stale documents](../spec.md#stale-documents)

## Scope and order

- [X] All five stories have implementation and proof tasks, every path of the manifest appears on a task, prerequisites precede consumers and no design step was found that the named sources rule out. [Dependencies](../tasks/handfest.md#dependencies)
