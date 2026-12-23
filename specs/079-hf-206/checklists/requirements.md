# HF-206 requirements quality

Checked in the tasks phase at `756b1db`, and again at `b497ea4` after the design was corrected for the findings of analyze, by reading the specification, the design artifacts and the named sources. No Cargo toolchain was available, so nothing here is a test result. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## The signed text and the rule

- [X] FR-001 gives one spelling per length and one order. The derived order of `Quota` follows variant and field order, so variants declared after `Sum` give the stated line order. SC-001 names each boundary. [Work](../tasks/handfest.md#group-2--signed-text-and-delegation)
- [X] FR-002 and SC-002 are checkable. `parse_quota_line` ends both lifetime forms with an end-of-line check, so a base program refuses the clause. The base audit reconciles counters with receipt charges, whose shape does not change. [Proof](../quickstart.md)
- [X] FR-003 and SC-003 fix the edge and the counted time. The stretch guarantee alone holds without the counted time, so the generated test must compare every verdict with a test-side copy of the rule; T014 says so. [Data](../data-model.md#the-counting-rule-srcwindowrs-new)

## Clocks, the ledger and history

- [X] FR-004 and SC-004 name each clock case with its outcome and the excess. The gate and both write transactions take the time as an argument and compare it with no recorded time. [Clock rules](../spec.md#clock-rules)
- [X] FR-005 and SC-005 are bounded to two transactions: only `write.rs` and `write_select.rs` load usage and record a ruling, and trust-policy and witnessed writes use them. The existing fault step before the transaction can interleave a second writer. A guard trial that moves only the reading of the receipts ends as a contradiction, so the plan and T024 move the load of the counters with the derivation that is compared with them. [Data](../data-model.md#derivation-in-the-sqlite-ledger-srcwindowrs-new)
- [X] FR-006 and SC-006 separate unknown, which is refused and recorded, from contradiction, which is a typed error. A permit charges only a linked chain from its root, which the head rule relies on. Edited frames for the contradiction cases can be built with the ledger's test helpers. [Failure cases](../spec.md#failure-cases)

## Delegation and several limits

- [X] FR-007 and SC-007 give every pair of limit kinds a verdict. The factor k equals the largest number of closed child windows of C + 1 seconds that start within P + 1 seconds. [Delegation rule](../spec.md#delegation-rule)
- [X] FR-008 matches the charge accumulator, which charges every mandate of a permitted chain, and two sum limits on one unit and field stage one charge. [Work](../tasks/handfest.md#group-4--ledger)
- [X] FR-009 and SC-008 fix codes, order and reasons. Lifetime lines sort first, so the first failure is the lifetime one when both fail. Reasons add only the signed length. [Refusals](../contracts/README.md#refusals)

## Evidence, selection and cost

- [X] FR-010 and SC-009 use the existing prior entries, which already encode an absent value apart from zero, keyed by hop and line. [Contracts](../contracts/README.md#interface)
- [X] FR-011 and SC-010 keep the candidate order, which reads IDs only, and add usage inside the one selection transaction, which reads none for another actor. [Work](../tasks/handfest.md#group-4--ledger)
- [X] FR-012 and SC-011 are measurable by counted queries and decodes, with times recorded and not asserted. [Proof](../quickstart.md)

## Surfaces, documents and delivery

- [X] FR-013 and SC-014 give each surface a behavior and a case. The commands, proxies and approver hold no match on `Quota`; profile validation has two sites. [Surfaces](../contracts/README.md#surfaces)
- [X] FR-014 and SC-012 list statements and rows that a document check can hold one by one. The planned corrections can keep the sentences that the HF-205 and HF-202 document checks require, and both checks pass before the change. The search command of the quickstart, run as written at `b497ea4`, printed 875 blocks of 277 files, 358 of them source comments. Judging the blocks stays with T043. [Plan](../plan.md#sentences-and-comments-that-become-false)
- [X] FR-015 is checkable against the plan's table of shared edits. The two exhaustive matches outside the edited production files are declared in the manifest. The production matches without a wildcard, delegation and profile validation among them, are all in the first commit of group 2. [Plan](../plan.md#approach)
- [X] SC-013 names the feature sets, the counted code, the disposable copies and the rule for outside failures. The review packet check fails already at the planning base, which the task list records. [Work](../tasks/handfest.md#dependencies)

## Scope and order

- [X] All five stories have implementation and proof tasks, every path of the manifest appears on a task and prerequisites precede consumers. The unmerged heads that the specification read are the present `refs/operator` heads `5fca98d` and `caa5b11`. The changes of this branch since the planning base are planning files only. [Dependencies](../tasks/handfest.md#dependencies)
