# HF-106 requirements quality

These marks cover requirement wording, traceability to the design and tasks, and facts that could be confirmed by reading this checkout. They are not implementation progress or proof. All delivery tasks remain open. Nothing was built or run with Cargo in this phase, which has no Cargo toolchain.

- [X] FR-001 names the five criteria and what counts as audit, portability and licensing evidence. T009 and T010 cover the current verifier and both release lines.
- [X] FR-002 separates primitive, adapter and revocation results and keeps both gaps at low. Reading the fixtures confirmed 60 selected NIST values of 32 bytes with no leading zero byte. T009 covers it.
- [X] FR-003 lists the effects of adoption to be stated and requires unverified marks where they are not demonstrated. The seven P256Error variants it depends on were read in the source. T010 covers it.
- [X] FR-004 gives three outcomes for a recheck and requires an open decision. T008 and T011 cover it.
- [X] FR-005 defines distinguishable claim classes, a command or source for each unverified claim and the ban on calling internal work an audit. T005, T014 and T016 cover both documents.
- [X] FR-006 enumerates the packet's contents and the blank report fields. All reviewed paths in the data model exist at the base revision. T004 and T007 cover it.
- [X] FR-007 has observable pass, fail and not-run outcomes. The clone and checkout steps precede the runner, so T007 exercises them by hand and T001, T002, T003 and T006 cover the runner.
- [X] FR-008 lists the excluded content. T001 and T017 cover test identities and the added lines.
- [X] FR-009 names all four absent stories and asserts no conflict. T013 covers it.
- [X] SC-001 is countable from five criteria, three subjects, one recommendation and one decision line. T009, T011 and T012 cover it.
- [X] SC-002 figures for both corpora match the tracked fixture manifest. They remain expectations until T007 replays them, and T009 and T012 carry them into the record.
- [X] SC-003 lists each earlier statement and a diff that can be checked. T008 and T012 cover it.
- [X] SC-004 defines both umasks, the offline set, three damaged copies and the restored pass. T004, T006 and T007 cover it.
- [X] SC-005 is bounded to added lines and tracked links. T017 covers it with a scan and a read.
- [X] SC-006 is a review of both documents with external review shown as outstanding. T005 and T016 cover it.
- [X] SC-007 names each gate and requires a gate that cannot run to be reported as not run. T015 covers it.
- [X] SC-008 requires an entry for each of four stories with an action. T013 and T016 cover it.
