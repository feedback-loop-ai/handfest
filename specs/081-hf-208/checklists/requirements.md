# HF-208 requirements quality

Checked in the tasks phase at `e142359`, after the further revision of the design, and for FR-019, SC-004 and SC-005 again after the analysis findings that followed `53de6b1`, by reading the amended specification and design and the named sources. `cargo` and `rustc` were not found, so nothing here is a build or test result. A checked item says that the requirement is clear, testable and reachable from the present source. It does not prove that the plan's table of false sentences is complete. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## Receive each event only after its own recorded and charged decision

- [X] FR-001 names what is bound and that nothing is permitted by it. The chain, caller and action are owned values that can be copied into an entry. [Data](../data-model.md#state-and-constraints)
- [X] FR-002 is reachable through the existing screening method of the resource ledger, which records a refusal and writes nothing when clear. [Contracts](../contracts/README.md#interface)
- [X] FR-003 keeps one order: the body of the present gate call is one function, and the committed facts, usage and revocations are still in scope where its use runs, so they can be handed to the new step. [Plan](../plan.md#design)
- [X] FR-004 is measurable against the receipts and counters that a single call writes; the only write methods it uses are those of the resource ledger.
- [X] FR-005 is checkable: an exclusive borrow prevents a second delivery, and the present record debug form shows the receipt alone, so canaries can falsify the claim.
- [X] SC-001 separates the behavior from a charge at registration and from a permit used twice, through a read-only handle inside each use, a means that the ledger already offers.
- [X] SC-002 names a permitted control and each refusal with its code and record, and a compile_fail pair, a practice the enforcement crate already follows.

## Disclose nothing after a revocation and end the idle wait

- [X] FR-006 can be met with the public pure judgment of core on the returned usage and revocations. The returned usage is the prior one, so asking again gives the same quota answer, and the previous receipt hash is read from the committed receipt. [Plan](../plan.md#design)
- [X] FR-007 states unit, default, smallest value, the measure of age and the clock reading on which an answer is judged, and the revocation sets of core can be united, so a later answer cannot withdraw an entry.
- [X] FR-008 is reachable: stored revocations are loaded and authenticated in a read transaction today, the exclusive screening records an ending, and the report has one field for each of the two failures. [Contracts](../contracts/README.md#interface)
- [X] FR-009 is decidable without a wildcard, for a recorded refusal and for the one of step 6: neither the refusal cause nor the profile code is marked non-exhaustive, and a judgment without an answer is its own case.
- [X] SC-003 names each moment of a revocation with its code and outcome, and the accepted window is shown with barriers.
- [X] SC-004 is drivable: the resource call is copyable with public members, so a double can replace the clock function and advance clocks after the commit, and a source double can move either clock while it answers. The state after each withholding is asserted, so ending and keeping can be told apart.
- [X] SC-005 is observable by counting and by a lock held on another handle, for which a public read snapshot exists. The write-lock case is in the ledger crate, since the enforcement crate has no SQLite dependency of its own.

## Stop while contact is lost and resume with a new decision

- [X] FR-010 is reachable also without needed fields: the gate asks the source once whatever the fields are, so a wrapped view sees the failure.
- [X] FR-011 states that no event, content or permit is stored, which the entry of the data model holds to.
- [X] SC-006 names each loss, the registration after it and the new decision after recovery, with a single call as the control where the behavior differs.

## Cancel a wait at once

- [X] FR-012 names who may cancel, what another caller learns, that no ledger is touched and the last point at which it withholds. [Races](../plan.md#races)
- [X] SC-007 orders its cases by barriers, including a cancellation beside an exclusive transaction held on a second handle.

## Keep a queued send unsent after revocation

- [X] FR-013 says when the single attempt is spent and that the effect belongs inside the use; the contracts name the cause reported. [Contracts](../contracts/README.md#refusals-and-endings)
- [X] FR-014 lists five results as types and forbids reading a permit as proof of sending.
- [X] SC-008 uses a fake provider, whose calls are counted, and lists each way out after which a second attempt must do nothing.
- [X] SC-009 asserts every result and states what a ledger cannot tell apart.

## Stay bounded and trust no clock that goes back or stands still

- [X] FR-015 gives no default for numbers and lifetime, refuses zero and says what counts against a number. [Bounds](../data-model.md#bounds)
- [X] FR-016 needs a new monotonic seam, because the present clock counts whole seconds only; both directions of a backward step are stated. [Time](../data-model.md#time)
- [X] SC-010 asks for each boundary and for no ledger access on a refused number.
- [X] SC-011 is deterministic with two test clocks and no sleep.

## Follow a runnable example and keep single calls as they were

- [X] FR-017 names the flow and forbids a confidential value in the output, an async runtime and a service; the present dependencies cover it.
- [X] FR-018 names what keeps its bytes. In shared code, one function body moves, visibility widens inside the crate and one contract statement is added.
- [X] FR-019 lists the guide's content and duties and ties corrections to searches, one table and a reproducible check, so a missed sentence can be shown. The table now also holds the status sentence on every decision, invariants 5 and 6 of the architecture notes, the lead of the receipt reference and the security model's quota proposition and its sentence on when a stored revocation counts. Each restated base text of these, of the guide, of the two page leads and of the core comments was found in its file. The plan's eight searches, run again here and read apart from tests and the delivery records, showed no further one. That was wrong: the analysis then found the security model's sentence on stored revocations. A further search of the same pages and source comments for the authentication of stored revocations found no other that becomes false. The implementation repeats the searches on the finished source. The HF-202, HF-203 and HF-205 document checks pass on the present pages, and none of the three holds a restated sentence in the form that changes. The security model's lead already left out HF-203 and HF-205 at the base. [Table](../plan.md#sentences-and-comments-that-this-story-makes-false)
- [X] SC-012 is checked by a test over the example's own code and by running it offline.
- [X] SC-013 freezes values before the first source edit, so a change of the shared path shows. A witnessed ledger is audited with the plain audit command.
- [X] SC-014 names the document check, the feature sets, the counted code and the rule against weakening any test. [Manifest](../repos.yaml)
