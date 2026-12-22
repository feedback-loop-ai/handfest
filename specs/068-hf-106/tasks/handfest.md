# HF-106 delivery tasks

All tasks are open. Contracts: [interfaces](../contracts/README.md) · [data model](../data-model.md) · [research](../research.md) · [verification](../quickstart.md). Commit locally only. No dependency, manifest, lockfile, policy, toolchain, workflow, fixture or production file changes. No tracked text may hold a local record or its path, a private path, an address or draft review text.

## Runner

- [ ] T001 [US2] Write the runner's outcome and refusal tests over temporary repositories, covering each exit code, output line form and exact refusal message, an altered committed file, an uncommitted edit, a network block that must not run, a missing tool and a canary variable, with no key and only the placeholder commit identity, and see them fail while the runner is absent (FR-007, FR-008) in `scripts/test-review-packet.py`.
- [ ] T002 [US2] After T001, implement the runner as the contract states, with the Python standard library only, until T001 passes (FR-007) in `scripts/check-review-packet.py`.
- [ ] T003 [US2] After T002, remove each refusal and guard in turn on a disposable copy, confirm that a named test fails, and restore it, adding any test that is missing (FR-007) in `scripts/check-review-packet.py` and `scripts/test-review-packet.py`.

## Review packet

- [ ] T004 [US2] After T002, write the packet with the reviewed files and digests taken from the base revision, scope and open questions, public sources with identifiers and checksums, toolchain, features, platforms, every command block with its expected lines, exclusions and blank report fields, giving clone and checkout steps as a text block (FR-006, SC-004) in `docs/reference/p256-review-packet.md`.
- [ ] T005 [US3] After T004, give every claim in the packet one of the five classes, give each unverified claim a numbered entry with its exact command or source, label test results as internal and list external independent review as outstanding (FR-005, SC-006) in `docs/reference/p256-review-packet.md`.
- [ ] T006 [US2] After T003 and T005, add the test that fixes the five network block ids of the real packet and the controls that commit a failing command, an altered reviewed file and a wrong expected count to disposable clones, require each to fail by name and require the restored clone to pass (FR-007, SC-004) in `scripts/test-review-packet.py`.
- [ ] T007 [US2] After T006, on the committed revision with a populated Cargo cache, run the runner and its tests under umask 0022 and again under umask 0002, compare each observed line with the packet and find the cause of any difference before changing an expectation, returning a changed specification figure upstream, then follow the packet's clone and checkout steps in a new empty directory against the local repository and keep the public fetch marked as not run (FR-006, FR-007, SC-004) with `scripts/check-review-packet.py`, `scripts/test-review-packet.py` and `docs/reference/p256-review-packet.md`.

## Decision record

- [ ] T008 [US1] Recheck each of the seven earlier statements against tracked files and the retained copies of public material that the commission names, record confirmed, corrected or unverified with what was compared, its digest and its date, and leave anything not repeatable offline unverified with its command or source (FR-004, SC-003) in `docs/reference/p256-dependency-decision.md`.
- [ ] T009 [US1] After T007 and T008, write the five comparison criteria with a row each for the current verifier and both library lines and no empty cell, taking conformance figures only from the T007 replay in three separate tables and showing both test gaps as open and low (FR-001, FR-002, SC-001, SC-002) in `docs/reference/p256-dependency-decision.md`.
- [ ] T010 [US1] After T009, write what adopting each line would change in versions, exceptions, refusals, encodings, adapter rules, exports, callers, test signers and ownership, marking undemonstrated effects unverified, and list the libraries not compared in depth with the reason (FR-001, FR-003) in `docs/reference/p256-dependency-decision.md`.
- [ ] T011 [US1] After T010, write the interim recommendation, its observable conditions, unresolved questions, missing review evidence and the owner decision line reading not made (FR-004, SC-001) in `docs/reference/p256-dependency-decision.md`.
- [ ] T012 [US1] After T011, prove the record with the quickstart document and scope checks, showing five criteria with three rows each, no empty cell, one recommendation, one open decision, figures equal to the packet's and no change from the base revision in any dependency, policy, toolchain or production file (SC-001, SC-002, SC-003) in `docs/reference/p256-dependency-decision.md`.

## Evidence limits and integration

- [ ] T013 [US3] After T011, write one integration row each for HF-107, HF-910, HF-904 and HF-907 with the statement bound to this revision or why none is affected and the recheck action, and state that no default gate runs the packet, so a later change to a reviewed file is seen only by running the runner (FR-009, SC-008) in `docs/reference/p256-dependency-decision.md`.
- [ ] T014 [US3] After T013, give every claim in the record one of the five classes, complete the numbered unverified register and list external independent review as outstanding (FR-005) in `docs/reference/p256-dependency-decision.md`.
- [ ] T015 [US3] After T007, T012 and T014, run format, locked Clippy, the locked workspace tests under umask 0022 and under 0002 and the witness-ots CLI tests, and record each result as internal with revision, temporary-file location, every failure and every gate not run, stating that in-memory temporary files say nothing about slow disks (SC-007) in `docs/reference/p256-dependency-decision.md`.
- [ ] T016 [US3] After T015, read every mention of tests, reviews and audits in both documents, correct any internal result presented as an audit or unverified claim without its command or source, and check the four integration rows against the specification (FR-005, SC-006, SC-008) in `docs/reference/p256-dependency-decision.md` and `docs/reference/p256-review-packet.md`.
- [ ] T017 [US2] After T016, scan and then read every line added since the base revision for excluded content, confirm that both documents link only to tracked files and public sources, and confirm that the final committed revision still passes the runner (FR-008, SC-005) in `scripts/check-review-packet.py`, `scripts/test-review-packet.py`, `docs/reference/p256-review-packet.md` and `docs/reference/p256-dependency-decision.md`.

## Dependencies

- The runner chain is T001, T002, T003. The packet chain starts at T004 after T002 and runs through T005. T006 joins T003 and T005, and T007 follows on a committed revision.
- T008 is independent of the runner and packet chains and can start at once. T009 joins T007 and T008, then T010, T011, T012 and T013 follow in order, with T012 and T013 independent of each other after T011. T014 follows T013.
- T015 joins T007, T012 and T014. T016 and T017 follow it and close the delivery.
- A later change to either script or the packet repeats T007 and T015. A later change to the record repeats the T012 document checks and T017.
- A task whose tool or package is missing stays open and is reported as not run. It is not marked complete on an assumption.
