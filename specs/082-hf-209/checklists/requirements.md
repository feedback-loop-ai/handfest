# HF-209 requirements quality

Checked in the tasks phase at `5a60e6ef` by reading the specification, the design artifacts and the named sources. **No Rust toolchain was used, so nothing here is a build or test result.** The nine `scripts/check-hf2*-documents.py` checks passed on that tree. A checked item says that the requirement is clear, testable and reachable from the present source. It says nothing about implementation or proof, which are open in the [task list](../tasks/handfest.md). [Specification](../spec.md)

## Get the same disclosure and the same record through REST and MCP

- [X] FR-001 names five actions, two resource kinds, two facts, their producers and ages, so the published bytes can be compared member by member. No existing mail definition has both the search action and both facts. [Work](../tasks/handfest.md#group-1--the-profile-the-identity-rule-and-the-closed-types)
- [X] FR-002 is reachable: each of the three gates takes a definition and a bound policy, each with its own ledger handle, and a wait gate wraps a resource gate. The list gate requires every field action to be declared for the row kind and refuses the list action as a field action, which the profile respects. [Resource gate](../../../crates/handfest-pep/src/resource.rs) [List description](../../../crates/handfest-core/src/gate/list/description.rs)
- [X] FR-003 lists each part and each denial with a control that differs in one respect. A part that no grant allows is refused before the view is opened, and a missing part is a view that did not open, uncharged. [Resource gate](../../../crates/handfest-pep/src/resource.rs)
- [X] FR-004 is decidable from the source of each adapter: it may name only the closed types. The contracts give the trait two methods; the plan and research name a third, which the task list settles for the contracts. [Contracts](../contracts/README.md#core)
- [X] FR-005 names what is compared and what may differ. Equal receipt bytes need equal keys, clocks, blinding values and ledger history, all of which a run controls. [Agreement](../spec.md#agreement-between-the-adapters)
- [X] SC-001 has a failing form: a wrapper of an adapter that drops, adds, alters or answers. [Plan](../plan.md#verification)
- [X] SC-002 names the expected reason, code and charges beside controls, and a source check for the adapters.

## Learn nothing hidden through what you may see

- [X] FR-006 states what a code reader gets on each of five ways. The list gate refuses a whole call that asks for a field the grants do not allow, matches a term only against asked searchable fields and returns no total. [Guide](../../../docs/guides/embedding-facts.md#11-list-and-search-your-own-resources)
- [X] FR-007 is testable as a closed set of replies with exact expected bytes. It does not cover response time, which the specification states as a limit.
- [X] FR-008 names equal and differing content and one marker in every hidden value. A cursor holds only the last returned row's order value and ID, so equal visible rows can give equal bytes. [Cursor](../../../crates/handfest-core/src/gate/list/cursor.rs)
- [X] FR-009 fixes the form of a code, 4 to 12 ASCII letters and digits, so both sides of each bound can be tried.
- [X] SC-003 asks for equal bytes and for no marker, which finds a derived value and a copy. The tasks give each marker at least six characters, so that the six-byte search covers it.
- [X] SC-004 names one reply and one uncharged record for two causes and the four code lengths.

## Name one mailbox in one way

- [X] FR-010 states accepted forms, one change and each refusal. It needs no library change: the public `record_denial` of the SQLite ledger records a refusal before a gate with fixed words, as the run broker example does. [Ledger](../../../crates/handfest-ledger/src/sqlite.rs) [Broker](../../../crates/handfest-pep/examples/run_broker/broker.rs)
- [X] FR-011 is testable with grants that write an address or another spelling of an ID: patterns are matched on their signed text.
- [X] SC-005 compares receipts for accepted spellings and counts opens and charges for refused ones, with a failing form for each guard.

## Decide on what the server vouches for

- [X] FR-012 names six faults with a refusal code each. A fact is stale from the moment its age reaches the limit, so 30 seconds is stale and 29 is fresh. A fact refusal is about one event and leaves a registration open. [Observations](../../../crates/handfest-core/src/profile/observation.rs) [Standing refusals](../../../crates/handfest-pep/src/wait/confirm.rs)
- [X] FR-013 holds for the closed operation, which has no member for a caller, a tenant or a fact.
- [X] SC-006 names the six codes on a read, a list and a wait, and the later good event that shows that the wait stayed open.

## Stop waits and pushes when the authority ends

- [X] FR-014 matches the wait gate: each delivery is one whole gate call, a check finds revocations and passed windows and not a used-up call limit, a use whose stored reading is too old is withheld with its charge, and a ledger error at a delivery leaves the registration open. [Delivery](../../../crates/handfest-pep/src/wait/attempt.rs) [Check](../../../crates/handfest-pep/src/wait/check.rs)
- [X] FR-015 states one time and one reply for the notice. The gate reports each ending to the server and calls no caller, so the server can hold the notice. [Wait gate](../../../crates/handfest-pep/src/wait/mod.rs)
- [X] FR-016 is reachable: both clocks are supplied by the server, the observation and the use are its own code, and the commit reads the clock, after which a controlled clock can move. The ledger is locked then, so no revocation can be recorded during a commit, and the table type refuses one. [Delivery](../../../crates/handfest-pep/src/wait/attempt.rs)
- [X] SC-007 gives the age boundary at one second and just over it and twin runs for the notices. A revocation age of exactly the maximum is accepted. [Clocks](../../../crates/handfest-pep/src/wait/time.rs)

## Take the table to your own server

- [X] FR-017 names the version, the exact and relational members and what needs no private key. Signed revocations are published, since a stored revocation must authenticate. A generated set is checkable from the public keys. [Data](../data-model.md#the-case-table)
- [X] FR-018 names three failures, a case or step not run, an unsupported operation and an absent case, each testable through the runner's one seam.
- [X] FR-019 lists the items of the page and the limits, which a document check can hold.
- [X] SC-008 names five changes that must each fail, with their own errors.
- [X] SC-009 is a check that reads the published files without the fixture's types.

## Read what is covered and what only a Swarmail build can answer

- [X] FR-020 names the four issues, the form of each row, the separate downstream list and the date and state of the reading. The issue texts were read from the local copy alone, as data. [Mapping](../data-model.md#the-mapping)
- [X] FR-021 forbids one claim and names the four parts of the record, so both can be held by a document check and a reading.
- [X] FR-022 names the table and the recheck list. The search was repeated in this phase over the guides, references, architecture pages and source comments and found no further false sentence. The HF-208 check holds words of the status introduction, so the new words go beside them. [Plan](../plan.md#sentences-and-comments-that-this-story-makes-false)
- [X] SC-010 is a script with a self-test, the form of the earlier document checks, and names what must make it fail.
- [X] SC-011 names the feature sets, the counted code, what may not change and the rule of no socket, each checkable against the planning base. [Quickstart](../quickstart.md)
- [X] SC-012 names the isolated target directories, the deletion, the rule for outside failures and the severity bar.

## Scope and order

- [X] All seven stories have implementation and proof tasks, every requirement and success criterion is on a task of its story, every path of the manifest is on a task and prerequisites precede consumers. The design needs no ledger schema change, receipt field, evidence byte change or library change. [Dependencies](../tasks/handfest.md#dependencies)
