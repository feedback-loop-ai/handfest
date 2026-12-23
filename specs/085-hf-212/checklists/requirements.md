# HF-212 requirements quality

Checked in the tasks phase at `d76ccf6`, after the design was updated for the architecture pages and the limits of the trust choice, by reading the specification, the design artifacts and the named sources. No Cargo toolchain was available, so nothing here is a result of building or testing this story. Implementation and proof stay open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

The operator changed the artifacts after that check: `842b16a`, `adb7288` and the commit that added this sentence settle how a ledger that cannot be read differs from one that fails its audit (FR-012, FR-013, SC-008, SC-009) and what a report on one named receipt says of carried sums (FR-010, SC-009). This checklist was not repeated for those changes; the analysis judges them.

## Record what a decision read

- [X] FR-001 names every member, and the members match what the evaluation transaction reads: chain, request, facts, supplied and stored revocations, time, prior usage, previous hash and trust binding. The public usage map keeps an absent row apart from zero, the evidence digest observes prior values as optional, and the fact map yields items in field and supply order. The writer escapes only quote, backslash and control characters and the parser refuses raw controls, so a largest policy at most doubles. Each kind of member has one JSON form, timestamps as integer seconds and an explicit zero as "0.0", the text `Decimal` writes. [Data](../data-model.md#value-forms)
- [X] FR-002 is testable: the existing parser refuses repeated keys and trailing characters and its writer has one member order with no white space, so one byte comparison decides every other spelling, and the contracts divide not canonical from unreadable. A later version needs the parse to stay apart from the version 1 bounds, which T002 states. [Work](../tasks/handfest.md#group-1--record-format-and-storage)
- [X] FR-003 and SC-001 name the four programs and compare capture off with on. Existing tests construct the check arguments and the HTTP flag struct member by member, so the plan's new values beside them keep those tests unedited. [Work](../tasks/handfest.md#group-6--the-four-programs)
- [X] FR-004 can be met without a schema change: one transaction loads tip, usage and authenticated revocations, the witnessed ledger already has a child module for a second ruling call, and today the reloader keeps verified mandates only, so T032 has to keep the envelopes. [Work](../tasks/handfest.md#group-2--what-the-ledger-hands-out)
- [X] FR-005 is distinguishable from the existing owner-only writer of the CLI, which renames and so replaces; a hard link does not. The opening rule follows the trust policy loader, which opens without blocking and checks the opened file; T009 observes each of its three guards. [Work](../tasks/handfest.md#group-1--record-format-and-storage)
- [X] FR-006 names each program's result, and SC-004 makes writing fail after the commit by a known receipt name or a removed directory. The MCP error conversion matches every enforcement error variant, so T020 adds the arm in the same commit. [Contracts](../contracts/README.md#capture-failure)
- [X] FR-007 is implementable without a core change: the profiled inputs are public but the blinding value has no accessor, so the host passes it and the record is checked by rebuilding. [Data](../data-model.md#guards-at-capture)
- [X] SC-002 and SC-003 name observable results for each program, a reload, stored with supplied revocations, a frozen encoding, each bound and absent against zero. [Success criteria](../spec.md#success-criteria)

## Reproduce recorded decisions offline

- [X] FR-008 uses the existing reconciliation and authentication in one read transaction, and names listing before the snapshot, for one named receipt too. SC-006 holds the order with a barrier; a capture made only after the directory is read cannot show a wrong order, so T040 captures on both sides of that read. Each row of the trust refusal table has a code that `TrustConfigError` already returns, and it carries a path only for an unreadable file, so the loader of T028 keeps the path beside the error. [Trust refusals](../contracts/README.md#trust-refusals)
- [X] FR-009 lists each comparison, and the verified receipt view exposes the version 2 receipt whose bytes are compared. [Causes](../contracts/README.md#causes)
- [X] FR-010 can be met without editing reconciliation. Its coverage reports a known zero where no sum was carried, but a sum row is carried only for a mandate with a version 1 permit, so presence follows from coverage as T013 states. [Data](../data-model.md#replay-entry)
- [X] FR-011 returns a success type of its own, so a library replay cannot be taken for a ledger replay. No receipt commits which policy or tenant refused, so the library call cannot tell two refusing choices apart; T017 shows that limit and T044 states it. [Contracts](../contracts/README.md#library)
- [X] SC-005 and SC-007 name the histories, the expected exit and the retained receipts, and require no clock or source. [Success criteria](../spec.md#success-criteria)
- [X] SC-006 separates what must mismatch from what stays reproduced: the evaluator asks a trust policy only after the grants permit, so a permit moved between two accepted choices that admit it rebuilds, and the reported policy identity and tenant show the move. It can be run with no new dependency: only the ledger crate has SQLite as one, existing command tests already edit and lock ledgers through python3, and a record store double orders a capture against the listing. [Work](../tasks/handfest.md#group-7--proof-of-replay-through-the-command)

## Tell every shortfall apart

- [X] FR-012 and SC-008 give a closed set with distinct codes and exit statuses, an entry precedence and a run severity order, both testable pair by pair. A reproduced entry also states its trust choice and, under a multi-tenant policy, its tenant. [Contracts](../contracts/README.md#handfest-replay)
- [X] FR-013 and SC-009 give each history its result and cause. Frozen version 1 ledgers exist in the ledger fixtures. No ledger write path seals codes 31 to 47, so T042 inserts such an entry itself. [Precedence](../data-model.md#precedence)
- [X] FR-014 and SC-010 list the only places of the marker and fix one result for any marker. [Redaction](../data-model.md#redaction)
- [X] FR-015 binds name, content and entry, and keeps other files from changing a result. [Failure cases](../spec.md#failure-cases)

## Keep records confidential and state the limits

- [X] FR-016 and SC-011 name the outputs searched, leave each decision's own output as it is and give the directory and file modes. Capture is refused where they cannot be established. [Files](../data-model.md#files)
- [X] FR-017 lists statements that a document check can hold one by one and names eight documents and the new reference, each on a task. The five command lists and both proposal sentences are where the plan says, and the `write.rs` link of the architecture summary starts two lines before `evaluate_and_record_atomic` and ends at the commit of `write`, so T046 and T048 can hold it. None of the manifest's paths is a file in the review packet's digest list, and the HF-202 document check passes on this tree and requires no sentence that leaves replay to HF-212. Existing command tests and the packaging script read some of these pages, which T045 and T046 keep. HF-904 as read adds `preview-revocation` to three of the lists and changes the CLI entry file and reference; HF-907 as read changes no code path of this story. [Work](../tasks/handfest.md#group-8--documents-and-closing-evidence)
- [X] SC-012 and SC-013 name the document check, with each command list, architecture sentence and link end that its self-test removes or moves, the feature sets, the counted code, the disposable copies and the rule for failures outside the story. [Proof](../quickstart.md)

## Scope and order

- [X] All four stories have implementation and proof tasks, every requirement and criterion is named by a task of its story, every manifest path appears on a task and prerequisites have lower numbers. Rebuilding one record precedes the profiled record that checks itself with it. [Dependencies](../tasks/handfest.md#dependencies)
