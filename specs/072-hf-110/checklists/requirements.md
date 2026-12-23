# HF-110 requirements quality

Each item records a review of the wording in [spec.md](../spec.md) against the brief and the planning documents. It says nothing about implementation: this review ran no test or build and made no product change. Implementation progress stays in the [task list](../tasks/handfest.md).

## Scope and stories

- [X] All six stories have a priority, a Given/When/Then example and failure cases, and each owns its own requirements and success criteria.
- [X] The non-goals bound the change: no change to authorization, charging rules, mandate language or v2 receipt bytes, and no replay, new witnessing, recovery of historical amounts, automatic recovery of an interrupted write, rebuilding of a lost ledger or protection against someone who can delete the retained checkpoint copies.
- [X] All three operator rulings of 2026-12-22 are recorded with their consequences, and the other answers and the planning choices made under the rulings are marked as not operator approvals.
- [X] The assumptions are numbered R1 to R18 and name main d02429f as the planning revision, the rechecks against the merged HF-105 and HF-107 and against HF-101 and HF-909 are recorded, each assumption that HF-910 can change is paired with what to recheck and each other unmerged story has its own recheck list.

## Functional requirements

- [X] FR-001 names the receipt version for permits and both kinds of denial and the four effects that take place together against one ledger state.
- [X] FR-002 fixes the counter change per distinct mandate and declared sum, including a declared zero, and an unchanged result for every denial.
- [X] FR-003 limits unchanged verdicts, first refusal, reason text and typed errors to the new format, keeps the merged evidence-binding refusal ahead of any change and names the added refusals and outcomes: FR-013, FR-021, FR-026, FR-027 and FR-029.
- [X] FR-004 states where each expected total comes from, requires equality in both directions and separates a missing row from a stored zero and requires a reason exactly on denials.
- [X] FR-005 lists the histories that audit refuses and requires one snapshot with no writes.
- [X] FR-006 gives a comparable result: track-record counts do not depend on the receipt version.
- [X] FR-007 states the source, the checks that precede any change, which checkpoint log is judged (the canonical one for the command, the caller's for the library transition), the witness policy that judges it, refusal of an unpublished checkpoint and of a lost saved record beside that log, atomicity, repetition, the one permitted journal-mode restore and the retained copies that the transition keeps before it commits, none of them from a refused run.
- [X] FR-008 lists what is preserved and forbids re-encoding, backfill and estimates.
- [X] FR-009 names the contents of the coverage boundary, its tamper evidence and the later sum check.
- [X] FR-010 states the report contents, the label for carried sums, the bans on showing unavailable history as zero and on claiming full reconciliation over partial history, and how an amount that cannot be represented is reported.
- [X] FR-011 states the permitted orderings and the only permitted rewrites by the write-ahead-log revision and a later rollback-journal refusal, with the database-header fields that they also move and that need not return. It covers every earlier revision, while SC-009 demonstrates three of them.
- [X] FR-012 requires a typed reason, unchanged bytes and a warning that new-ledger usage starts at zero.
- [X] FR-013 defines the new-ledger default, one typed refusal with the exact command, no automatic transition, what the command says when only the strict rule rejects a batch-witnessed log and continued read-only audit, and requires the upgrade warning before the first build or install step on each of eight named pages.
- [X] FR-014 requires the caller's reason text under the receipt's tamper evidence and checkpoint coverage without changing frame bytes.
- [X] FR-015 gives the inclusive eligibility formula, the tie rule, continuing effect, independent statement IDs and both target kinds.
- [X] FR-016 says which observations of the winning envelope the single digest commits to and under which condition.
- [X] FR-017 forbids assigning evidence to v1 receipts and waiving a mismatch.
- [X] FR-018 states what a checkpoint commits to, including the boundary and carried amounts after a transition, and binds every record that a current writer stages or publishes for a new-format ledger, a revocation with no new receipt included.
- [X] FR-019 requires old checkpoints to keep verifying and existing records to stay unwritten.
- [X] FR-020 requires the covered position and boundary inclusion, forbids claims beyond them or about historical correctness, keeps the failure for a later permit or revocation and gives one coverage rule for failures, keyed on the failure that is reported.
- [X] FR-021 states which writes are refused, when, until what, that no later write, opening or audit changes the unpublished record and that the command line prints one exact line.
- [X] FR-022 lists what repair checks, the one case in which it publishes and what it must never do to the log, the ledger or a committed record. It requires durable publication before a record that may have committed is removed, requires each published record to stay under its own name for FR-027, and lets a writer remove a record it knows did not persist.
- [X] FR-023 separates a known commit, refused with no override, from a partly staged record, set aside unasked, and a complete unconfirmed one, which needs an explicit operator choice where the ledger lacks nothing but that write's own entry and has no override where it lacks more. It keeps every set-aside record, which the log need not hold, and limits what a caller may be told about a stored revocation: an anchoring revocation write with neither a mark nor a retained copy is not a plain success.
- [X] FR-024 orders a repair one at a time with other writes and repairs and gives a comparable result for an interrupted and a repeated one.
- [X] FR-025 states what read-only audit reports, that witnessed verification does not succeed and which of a lost record, a log failure and an unpublished record it reports first; FR-007 states that the transition refuses.
- [X] FR-026 forbids inferring failure from a commit error, fixes what the outcome may claim and names the writes it binds. For a write that leaves no unpublished record, the outcome names none and no repair command, and each host that can make it reports it.
- [X] FR-027 defines the saved records by two tests, first to cover a revocation and published or found published by repair, and names the comparison, what each witnessed write, witnessed audit, repair and transition does when a copy fails, the order against the staged-record refusal, that nothing recovers on its own and that hosts without a witness policy are not refused.
- [X] FR-028 requires documentation of the way out, of the step for a log moved aside on purpose, of the step for an unpublished file that repair cannot read and of each limit that remains, from deleted copies to revocations that no record covered. Both manual procedures correct permissions first, bounded by the log's access, and the way out names the transition of a ledger that is still in the old format.
- [X] FR-029 refuses before commit, with a typed error and nothing changed, where a name beside the log cannot be created, applies the same to the transition, requires the documented limits, the names that stop witnessing and a rename that leaves no file behind and exempts unwitnessed writes.
- [X] FR-030 bounds the access of every new file beside the log by the log's own, says what happens where owner or group cannot be set, where an access list exists or cannot be ruled out and where no log exists, names its one exception, a list that applies apart from the mode bits, and what the documentation must then state, and forbids widening access to get past an unreadable file.

## Success criteria

- [X] SC-001 names the fixture variety and exact per-mandate totals before and after a restart in another process, with unchanged counters on denial.
- [X] SC-002 fixes the minimum trials, writer count and both storage media, and keeps every storage refusal visible without retry.
- [X] SC-003 names the failure points, the prior record count, tip, counters and checkpoint log that must remain without a later write, and the repair needed when a staged record is left.
- [X] SC-004 pairs each alteration with an integrity error, an unchanged file and an unaltered control, so a missing check is detectable. The two reason cases isolate the presence rule.
- [X] SC-005 uses the locked gates for both feature sets and the line and branch coverage of the house rules, keeps every existing test, assertion and timeout, requires each restated expectation to check at least as much and to be listed, and records a failure outside the story with its owner.
- [X] SC-006 names the fixture classes, including write-ahead-log mode and a boundary at position 0, the preserved and reported values, unavailable v1 evidence and a committed amount that cannot be represented.
- [X] SC-007 covers interruption at each step, repetition, a failing source and writer races, with only the prior or completed state allowed, and both witness policies.
- [X] SC-008 names the three pre-revocation files and compares their published digests after every attempt.
- [X] SC-009 names the three earlier programs, built from the planning revision, 77b81c18d and 04f08b8, their order and what stays unchanged after each. The other earlier revisions are recorded as not demonstrated.
- [X] SC-010 fixes the envelope pair shapes, orders, assignments, target kinds and decision points relative to the cutoffs, and uses an independently written oracle.
- [X] SC-011 requires a control that fails on a skipped observation with an unchanged verdict, a review of the two-parent diff and a rerun on the delivered revision.
- [X] SC-012 requires failure after recomputed local hashes and removed covered records, with old checkpoints still verifying, and the ledger tip in every new-format record, with a case where a revocation-only record omits it.
- [X] SC-013 requires the exact covered position for unwitnessed, partly and fully witnessed ledgers. It says which partly witnessed audits pass and which fail.
- [X] SC-014 covers every write entry point, unchanged files, no tool or credential use, a printed command that completes the transition and works under `sh` and a check of each of the eight pages for the warning before its first step.
- [X] SC-015 fixes the write kinds, log states, policies and interruption points, the form of the refusal on each surface and the state after one repair.
- [X] SC-016 names the restored-ledger case that must be refused three ways and two further restored cases that offer no choice, a batched revocation restored away and a v1 copy beside a newer record, forbids an unmarked result that says no new revoke is needed, requires that a revocation write whose mark and retention both fail does not report plain success and names three controls that must fail.
- [X] SC-017 fixes the kill-before-commit result, also where the record is the first to cover a revocation the ledger still holds, the unasked set-aside of a partly staged record, resumability, two runs at once, repetition, unchanged files on every refusal, a failed sync that keeps the unpublished record with a control that must fail, and a retained copy of every record that repair publishes or finds published.
- [X] SC-018 pairs a persisted and an unpersisted commit error with a control that must fail, and repeats the persisted case on each host where a write without a checkpoint can report it.
- [X] SC-019 fixes the exit status and typed output of every repair result, refusal and usage error, in a build without the witness feature.
- [X] SC-020 names the staged states and both ledger answers that read-only audit reports with every file unchanged, a control that must fail and the coverage that each combination of faults carries.
- [X] SC-021 names the test that publishes a revocation by repair, removes its line, restores an older ledger and requires refused writes, a repeat of a revocation that the restored ledger holds included, and refused witnessed audit, with a control that removes the check.
- [X] SC-022 covers the current ledger, an older log restored with the older ledger, missing and empty logs, a restored v1 copy, damaged copies, a revocation first covered by a batched permit and one published before the transition, at the canonical path and at a host's own path, records set aside that must not refuse and unaffected unwitnessed writes, with six controls that must fail.
- [X] SC-023 proves both ways out, the one on an old-format ledger with its transition included, the moved log with its copies, the step for an unreadable unpublished file, a ledger with many copies and the documentation that the refusals point to.
- [X] SC-024 fixes both sides of the ledger name limit and of a host's own log name limit, the unchanged rows, log and directory after the refusal, the tested documented limit, the documented ranges of names now refused and rename and two controls that must fail.
- [X] SC-025 compares the access of each kind of new file at two log modes and after three operations, gives the cases where an access list exists or cannot be ruled out and where no log exists yet, says which rules are tested as rules, requires an unreadable file to refuse until its mode is restored, checks the documented permission step, account requirement and access-list exception and reports what one account cannot exercise.
