# HF-106 requirements quality

These marks cover requirement wording, traceability to the design and tasks, and facts that could be confirmed by reading this checkout. They are not implementation progress or proof. All delivery tasks remain open. Nothing was built or run with Cargo in this phase, which has no Cargo toolchain.

- [X] FR-001 names the five criteria and what counts as audit, portability and licensing evidence. T010 and T011 cover the current verifier and both release lines.
- [X] FR-002 separates primitive, adapter and revocation results and keeps both gaps at low. Reading the fixtures confirmed 60 selected NIST values of 32 bytes with no leading zero byte. T010 covers it.
- [X] FR-003 lists the effects of adoption to be stated and requires unverified marks where they are not demonstrated. The seven P256Error variants it depends on were read in the source, as were the two P-256 entries in the default registry and the benchmark example's adapter use. T011 covers it.
- [X] FR-004 gives three outcomes for a recheck and requires an open decision. The design makes the recommendation's conditions observable against a baseline. T009 and T012 cover it.
- [X] FR-005 defines distinguishable claim classes, a command or source for each unverified claim and the ban on calling internal work an audit. T005, T015 and T017 cover both documents.
- [X] FR-006 enumerates the packet's contents and the blank report fields. All 29 reviewed paths in the data model exist at the base revision. T004 and T008 cover it.
- [X] FR-007 has observable pass, fail and not-run outcomes, and the contract binds the block, rule and file inventory that the runner alone would not. The clone and checkout steps precede the runner, so T008 exercises them by hand and T001, T002, T003, T006 and T007 cover the runner.
- [X] FR-008 lists the excluded content. T001 and T018 cover test identities and the added lines. The quickstart scan showed no hit on the lines added so far.
- [X] FR-009 names all four absent stories and asserts no conflict. T014 covers it.
- [X] SC-001 is countable from five criteria, three subjects, one recommendation and one decision line. T010, T012 and T013 cover it.
- [X] SC-002 figures for both corpora match the tracked fixture manifest. They remain expectations until T008 replays them, and T010 and T013 carry them into the record.
- [X] SC-003 lists each earlier statement and a diff that can be checked. T009 and T013 cover it.
- [X] SC-004 defines both umasks, the offline set, the failing cases and the restored pass. The design fixes eight offline and five network blocks, three damaged full runs and four damaged inventories. T004, T006, T007 and T008 cover it.
- [X] SC-005 is bounded to added lines and tracked links. T018 covers it with a scan and a read.
- [X] SC-006 is a review of both documents with external review shown as outstanding. T005 and T017 cover it.
- [X] SC-007 names each gate and requires a gate that cannot run to be reported as not run. T016 covers it.
- [X] SC-008 requires an entry for each of four stories with an action. T014 and T017 cover it.
