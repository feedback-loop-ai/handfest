# HF-202 requirements quality

Checked in the tasks phase at `64624b4`, and again at `6565e8e` for the points analysis returned, by reading the specification, the design artifacts and the named sources. No Cargo toolchain was available, so nothing here is a test result. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## Decide from server-sourced facts

- [X] FR-001 names the owning crate of the rules and of the call, the order of source and clock and everything returned. SC-001 separates the required order from the reverse one by a source that stamps from an advancing clock. The core crate is `no_std` and the clock seam is already in `handfest-pep`. [Work](../tasks/handfest.md#group-4--embedding-call-loader-and-replay)
- [X] FR-002 lists every excluded channel and SC-002 requires rejected programs that differ from accepted ones in one part. The request type has four members and no fact, and no conversion to an observation exists today. [Work](../tasks/handfest.md#group-1--bound-observations-definition-limit-and-check-order)
- [X] FR-003 lists the eight bound parts, the same as in the data model and contracts. The present observation type has three, so the change is observable. [Data](../data-model.md#state-and-constraints)
- [X] FR-004 and SC-003 state who sets each limit, that the smaller applies and a half-open window with exact boundary cases. The present fact decoder requires an exact member count, which supports the statement that an earlier verifier refuses the new member. The definition limit has a stated maximum and error precedence; the existing canonical integer parser returns a 64-bit signed value, so that maximum is what it reads, and T006 tests it and the next value. [Work](../tasks/handfest.md#group-1--bound-observations-definition-limit-and-check-order)
- [X] FR-005 is testable: the present chain loader refuses a profiled chain after the envelope checks, so the new path is distinguishable and the old refusal has a regression. [Work](../tasks/handfest.md#group-4--embedding-call-loader-and-replay)

## Refuse defective evidence

- [X] FR-006 and SC-004 give each condition its own reason and code, one precedence and a permitted control. In the shared evaluation the vocabulary and fact checks precede the signed grants, so the stated order can be reached. [Failure cases](../spec.md#failure-cases)
- [X] FR-007 and SC-005 define conflict on typed values. Decimal equality compares minimal forms and the evidence encoding prints that form, so equal values of different scale neither conflict nor change bytes. The existing second-observation test remains true: each of its pairs shares a source or holds an unverified claim. Today insertion refuses and drops a second item, so a caller that ignores the error is decided on the first; the compatibility notes record the change, T007 proves each result and T032 documents it. [Work](../tasks/handfest.md#group-3--evidence-and-the-profiled-version-2-evaluator)
- [X] FR-008 fixes the result of a failing source and names what is never read. A unit failure type leaves no place for source text. [Contracts](../contracts/README.md#interface)

## Reproduce offline

- [X] FR-009 and SC-006 require the same checks, first refusal and charges at both versions and a code for every reason. The predicate and quota evaluators already pass a version 2 code for each signed-term failure, and those codes match the specification. [Work](../tasks/handfest.md#group-2--version-2-codes)
- [X] FR-010 changes one match arm that today gives `InvalidMandate`, and states that the evidence digest does not change. [Compatibility](../contracts/README.md#compatibility)
- [X] FR-011 and SC-007 are measurable against the planning base, which differs from the checked revision only under this change's directory. The decoder rejects an unassigned code byte, so the earlier-reader statement matches the source. [Work](../tasks/handfest.md#group-3--evidence-and-the-profiled-version-2-evaluator)
- [X] FR-012, FR-013 and SC-008 give exact framing and recorded inputs. Scopes 0 to 20 are in use and 21 to 23 are free. The encoder half and the replay half of SC-008 have separate tasks. [Framing](../contracts/README.md#evidence-framing)

## Keep values out and state the limits

- [X] FR-014, FR-015 and SC-009 name the outputs searched and the one published amount. The present observation derives its debug form, which prints the value, so the canary test separates old from new. [Work](../tasks/handfest.md#group-5--confidentiality-documents-and-closing-evidence)
- [X] FR-016 lists statements that a document check can hold one by one, including what the software cannot prove. [Work](../tasks/handfest.md#group-5--confidentiality-documents-and-closing-evidence)
- [X] FR-017 and SC-010 name each document to make true and the two left stale. The listed product brief lines and the packet digest rows for the three edited core files were found, and the profile sources carry no packet digest. The packet check already reports failed rows on the planning tree, for anchors `lib.rs`, core `lib.rs`, `gate.rs` and `Cargo.lock`, so its failure alone says nothing about this change. The trust policy reference also names the version 2 evaluators that take no policy; it is in the manifest and T033 adds the profiled entry points. [Stale documents](../spec.md#stale-documents)
- [X] SC-011 names the feature sets, the counted code, the disposable copies and the rule for outside failures. HF-110's gate test has 1,999 lines at `96cd317` and matches the refusal codes without a wildcard, so T014 moves its reason cases on a merged tree and otherwise records the step. [Proof](../quickstart.md#guard-trials)

## Scope and order

- [X] All four stories have implementation and proof tasks, every path of the manifest appears on a task and prerequisites precede consumers. The unmerged heads that the specification read are the present `refs/operator` heads `96cd317`, `c94994c` and `183ab21`, and HF-110 assigns code 29 to its trust policy refusal. [Dependencies](../tasks/handfest.md#dependencies)
