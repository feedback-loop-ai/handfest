# HF-205 requirements quality

Checked in the tasks phase at `c743aeb` by reading the specification, the design artifacts and the named sources. No Cargo toolchain was available, so nothing here is a test result. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## One eligible grant is chosen

- [X] FR-001 fixes a total order from signed text only: a mandate ID is 32 bytes with derived ordering, and vector ordering puts a prefix first. Duplicate sequences are refused, so no two admitted candidates compare equal. SC-001 compares with an independent sort, which separates the order from supply order. [Work](../tasks/handfest.md#group-2--the-pure-rule)
- [X] FR-002 and SC-002 are measurable as byte equality with the single-chain path. Quota updates read usage by mandate ID only and the snapshot loader already deduplicates IDs, so a union snapshot can give each chain the single-chain entries. [Data](../data-model.md#state-and-constraints)
- [X] FR-003 and SC-003 can be built on the existing write function, which runs one exclusive transaction, and on the fault module's visit hook, which can run a second writer at a chosen step. The added step lies before the transaction, so a read moved ahead of the lock is observable. [Work](../tasks/handfest.md#group-3--the-ledger-transaction)
- [X] FR-004 states what one candidate may share with another: one counter for a mandate that occurs in both. SC-002 requires every other counter unchanged. [Specification](../spec.md#functional-requirements)
- [X] FR-011 matches the engine's present early denial, which resolves a chain or revocation failure before the mismatch text and reads no counter. A discarded judgment would not show in the ledger, so the count of judgments is asserted on the pure rule. [Work](../tasks/handfest.md#dependencies)
- [X] FR-013 and SC-008 name every input of the rule; the gate and trust entry points it calls take the same explicit inputs today. [Contracts](../contracts/README.md#interface)
- [X] FR-014 states the grouping, the exclusion, the output and the witness duty, each with a test. The present chain option is required by itself; no existing command-line test depends on that for check. Grouped occurrences in the pinned clap release were not checked, because its source was not available here; T027 binds the behavior. [Work](../tasks/handfest.md#group-4--library-and-command)

## A candidate that cannot serve

- [X] FR-005 and SC-005 give every whole-request refusal a typed error and a ledger state, in both supply orders. A key ID has private fields and only validating constructors, so the malformed actor key row is held by the type. [Refusals](../contracts/README.md#refusal-of-the-whole-request)
- [X] FR-006 and SC-004 limit skipping to a gate or policy denial of an admitted chain and give each row an exact version 2 code. No condition that stops every decision today appears in the skip table. [Failure cases](../spec.md#failure-cases)
- [X] FR-012 has exact bounds with accepted and refused values on both sides, checked from counts before any file is read. [Work](../tasks/handfest.md#group-2--the-pure-rule)

## The refusal of all candidates

- [X] FR-007 uses an existing frame shape: the pre-gate receipt builder accepts an empty chain list and the engine writes such a frame when no chain can be loaded. No new code or field. [Data](../data-model.md#records)
- [X] FR-008 and SC-006 fix the reason byte for byte and build it from typed codes. The canaries are chosen so that the single-chain reason quotes them, which separates the value-free list from a copy of that reason. [Contracts](../contracts/README.md#interface)
- [X] FR-009 and SC-007 require equality with the single-chain path for a permit, a gate denial, a policy denial and an early denial. [Work](../tasks/handfest.md#group-3--the-ledger-transaction)
- [X] FR-010 states both what the caller receives and what the ledger does not record. [Clarifications](../spec.md#clarifications)

## Nothing changes for one chain

- [X] FR-015 and SC-009 can be captured through the base's public interface: listed receipts, the version 2 frame encoding, the entry hashes of the verified chain hashes and the audit's call and sum totals. No new development dependency is needed; keys must come from fixed seeds. [Work](../tasks/handfest.md#group-1--frozen-values-from-the-planning-base)
- [X] FR-016 lists statements that a document check can hold one by one. Existing command tests read the CLI reference and the security model, so T032 keeps their sentences. [Work](../tasks/handfest.md#group-5--documents-and-closing-evidence)
- [X] SC-010 names the unchanged enforcement points and the two-root regression. The design edits neither the main command file nor the proxies or approver. [Plan](../plan.md#approach)
- [X] SC-011 names a removal trial for each documented statement and forbids describing an open prompt defect. [Proof](../quickstart.md#guard-trials)
- [X] SC-012 names the feature sets, the counted code, the disposable copies and the rule for outside failures. The review packet lists core `lib.rs`, so its check is expected to fail; the CI workflow does not run that check. [Stale documents](../spec.md#stale-documents)

## Scope and order

- [X] All four stories have implementation and proof tasks, every path of the manifest appears on a task and prerequisites precede consumers. The unmerged heads that the specification read are the present `refs/operator` heads `09dfeb0` and `cc90a34`. The changes of this branch since the planning base are planning files only. [Dependencies](../tasks/handfest.md#dependencies)
