# HF-209 requirements quality

Checked in the tasks phase at `04e73c7d` and again at `1a36e9b0`, after the later corrections of the specification and the design. The second pass compared those corrections with the specification and the design artifacts and read the fact age check, the wait clocks and table, the observation calls of the three gates and the confirmation before a use. The items that the corrections do not touch rest on the first reading. **No Rust toolchain was used, so nothing here is a build or test result.** At `1a36e9b0` the nine `scripts/check-hf2*-documents.py` checks passed, only this change's directory differed from the planning base and the diff command of the quickstart printed nothing. A checked item says that the requirement is clear, testable and reachable from the present source. It says nothing about implementation or proof, which are open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## Get the same disclosure and the same record through REST and MCP

- [X] FR-001 names five actions, two resource kinds, two facts, their producers and ages, so the published bytes can be compared member by member. [Profile](../spec.md#the-mail-profile)
- [X] FR-002 is reachable: the gates take a definition and a bound policy, each with its own ledger handle, and a wait gate wraps a resource gate. The list gate refuses the list action as a field action, which the profile respects. [Resource gate](../../../crates/handfest-pep/src/resource.rs) [List description](../../../crates/handfest-core/src/gate/list/description.rs)
- [X] FR-003 lists each part and each denial with a control that differs in one respect. A part that cannot be opened is an uncharged refusal. Every published grant verifies, and the changed signature is presented by the runner. [Resource gate](../../../crates/handfest-pep/src/resource.rs) [Data](../data-model.md#grants-policy-and-keys)
- [X] FR-004 is decidable from the source of each adapter: it may name only the closed types, and its trait has parse and frame alone, as the plan, the research and the contracts now all say. [Contracts](../contracts/README.md#core)
- [X] FR-005 names what is compared and what may differ. Equal receipt bytes need equal keys, clocks, blinding values and ledger history, all of which a run controls. [Agreement](../spec.md#agreement-between-the-adapters)
- [X] SC-001 has a failing form: a wrapper of an adapter that drops, adds, alters or answers. [Plan](../plan.md#verification)
- [X] SC-002 names the expected reason, code and charges beside controls, and a source check for the adapters.

## Learn nothing hidden through what you may see

- [X] FR-006 states what a code reader gets on each of five ways. The list gate checks every grant for the action of every field that a call reads, matches a term only against asked searchable fields and returns no total. [List gate](../../../crates/handfest-core/src/gate/list.rs) [Page](../../../crates/handfest-core/src/gate/list/page.rs)
- [X] FR-007 is testable as a closed set of replies with exact expected bytes and a search against what the table says each session sees. It does not cover response time, which the specification states as a limit.
- [X] FR-008 names equal and differing content and a marker in every hidden value. A cursor holds the last returned row's order value and ID with a tag bound to the caller, grants and query, so equal visible rows and equal keys can give equal bytes. [Cursor](../../../crates/handfest-core/src/gate/list/cursor.rs)
- [X] FR-009 fixes the form of a code, 4 to 12 ASCII letters and digits, so both sides of each bound can be tried.
- [X] SC-003 asks for equal bytes and for no marker, which finds a derived value and a copy. Its four guard removals are each reachable: an order value is a text of at most 256 bytes that a view returns, so a trial can return a subject. An offered message without its part adds a record and no byte, so the paired test must also hold the records. [List view](../../../crates/handfest-pep/src/list.rs) [Data](../data-model.md#messages-markers-and-hidden-values)
- [X] SC-004 names one reply and one uncharged record for two causes and the four code lengths.

## Name one mailbox in one way

- [X] FR-010 states accepted forms, one change and each refusal, a slash and a star in an ID among them. It needs no library change: the public ledger call that records a denial takes fixed words before a gate. [Ledger](../../../crates/handfest-ledger/src/lib.rs) [Data](../data-model.md#the-directory-and-the-identity-rule)
- [X] FR-011 is testable with grants that write an address or another spelling of an ID: patterns are matched on their signed text.
- [X] SC-005 compares receipts for accepted spellings and counts opens and charges for refused ones, with a failing form for each guard. A REST path cannot state a slash, so the shared table leaves it out and the adapter tests require the same refusal of both transports. [Contracts](../contracts/README.md#adapters)

## Decide on what the server vouches for

- [X] FR-012 names six faults, and the profile refusal codes hold one for each. A fact is stale from the moment its age reaches the limit, so 29 seconds is accepted and 30 refused, as the specification now states. A fact refusal is about one event and leaves a registration open. [Age check](../../../crates/handfest-core/src/profile/observation.rs) [Standing refusals](../../../crates/handfest-pep/src/wait/confirm.rs)
- [X] FR-013 holds for the closed operation, which has no member for a caller, a tenant or a fact. The table states each claim and an unknown operation with four tampers. [Data](../data-model.md#operations-and-tampers)
- [X] SC-006 names the six codes on a read, a list and a wait, the two ages on each side of the limit, and the later good event that shows that the wait stayed open. A step can state each age. [Data](../data-model.md#state-and-constraints)

## Stop waits and pushes when the authority ends

- [X] FR-014 matches the wait gate: each delivery is one whole gate call, a check judges with no usage and so does not find a used-up call limit, a use whose stored reading is too old is withheld, and a ledger error at a delivery leaves the registration open. [Delivery](../../../crates/handfest-pep/src/wait/attempt.rs) [Check](../../../crates/handfest-pep/src/wait/check.rs)
- [X] FR-015 states one time and one reply for the notice. The gate reports each ending to the server, so the server can hold the notice. The gate counts a clock that reads below its registration reading as over every bound, so the server needs its own measure, which the design states with a case for each clock that goes back. [Check](../../../crates/handfest-pep/src/wait/check.rs) [Clocks](../../../crates/handfest-pep/src/wait/time.rs) [Data](../data-model.md#state-and-constraints)
- [X] FR-016 is reachable: both clocks are supplied by the server, the observation and the use are its own code, and the commit reads the clock after the observation. The resource and wait gates ask the view on every decision that opens it, also with no field to ask, and the list gate asks a row only where a fact is needed, so a step at the observation of a read or of an event is reached with or without a condition. A step at a commit or a use is allowed for an arriving event alone, where the wait gate reads the monotonic clock inside the commit; the table refuses it elsewhere. [Observation](../../../crates/handfest-pep/src/facts.rs) [List gate](../../../crates/handfest-pep/src/list.rs) The ledger is locked during a commit, so the table refuses a revocation there. [Order](../../../crates/handfest-pep/src/resource.rs) [Delivery](../../../crates/handfest-pep/src/wait/attempt.rs)
- [X] SC-007 gives the age boundary at one second and just over it and twin runs for the notices. A revocation age of exactly the maximum is accepted. That nothing is queued has a failing form: a canceller reports that a use may be running only between the last judgment and the return of the delivery, so a push written after it is told otherwise. [Clocks](../../../crates/handfest-pep/src/wait/time.rs) [Table](../../../crates/handfest-pep/src/wait/table.rs)

## Take the table to your own server

- [X] FR-017 names the version, the exact and relational members and what needs no private key. Signed revocations are published, since a stored revocation must authenticate. The version's digest can be computed with the core library's public SHA-256. [Data](../data-model.md#the-case-table)
- [X] FR-018 names three failures, a case or step not run, an unsupported operation and an absent case, each testable through the runner's one seam.
- [X] FR-019 lists the items of the page and the limits, which a document check can hold.
- [X] SC-008 names five changes that must each fail, with their own errors.
- [X] SC-009 is a check that reads the published files without the fixture's types, with no grant excepted from verification.

## Read what is covered and what only a Swarmail build can answer

- [X] FR-020 names the four issues, the form of each row, the separate downstream list and the date and state of the reading. The issue texts are those of the local copy, as data. [Mapping](../data-model.md#the-mapping)
- [X] FR-021 forbids one claim and names the four parts of the record, so both can be held by a document check and a reading.
- [X] FR-022 names the table and the recheck list. No file outside this change has changed since the design's search, and a new search of the guides, references, architecture pages and source comments found no further false sentence. The HF-208 check holds words of the status introduction, so the new words go before them. [Plan](../plan.md#sentences-and-comments-that-this-story-makes-false)
- [X] SC-010 is a script with a self-test, the form of the earlier document checks, and names what must make it fail.
- [X] SC-011 names the feature sets, the counted code, what may not change and the rule of no socket, each checkable against the planning base. [Quickstart](../quickstart.md)
- [X] SC-012 names the isolated target directories, the deletion, the rule for outside failures and the severity bar.

## Scope and order

- [X] All seven stories have implementation and proof tasks, every requirement and success criterion is on a task of its story, every path of the manifest is on a task and prerequisites precede consumers. The design needs no ledger schema change, receipt field, evidence byte change or library change. [Dependencies](../tasks/handfest.md#dependencies)
