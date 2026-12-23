# HF-203 research · Choices and their costs

## Decision

One gate call that runs the server's use itself, over one pure judgment in core that the ledger calls inside its own exclusive transaction.

The main tradeoff: **safety of the order over availability and convenience.** The charge commits before the use, so a use that fails is still charged and never refunded. A permitted call takes the ledger's exclusive lock twice, once to screen and once to commit, so that a caller who fails rows 1 to 8 cannot make the server open or read anything, and so that every recorded reason matches the entry it is recorded beside. Writers of one ledger file are serialized more, and a lock wait of 5 s ends in an error. The alternatives that avoid these costs either let a use act without a record or let a refused caller drive the server's lookups.

A second tradeoff follows from the first: the gate judges `ALLOW` and `ON` before the facts, while `authorize_profiled_v2` judges them after. For a permit the bytes are equal. For a scope or policy denial they differ, so replay of a gate decision uses the new pure functions.

Design choices made in this phase, within what the [specification](spec.md#clarifications) fixed:

| Choice | Taken | Why, and what it costs |
| --- | --- | --- |
| Where the judgment runs | The ledger calls core's functions with what it read | The ledger appends only what Handfest judged, as it does for the trust policy. The ledger trait is specific to the resource gate. |
| Unverified envelope | A core function and a method of the resource ledger trait | Row 1 keeps one home and every gate append goes through one trait, where HF-212 can store inputs in the same transaction. One method more than calling `record_denial`. |
| Mandates on a refusal | `mandate_id` of every grant given, at rows 1, 2 and 9 | As the specification fixes it. No resolution is needed, so a chain whose structure is the defect is named too. An ID shows what was presented, not that it was sound. |
| Trait bounds | `ResourceLedger` asks for no `ReceiptLedger` method | The gate uses none, and a test wrapper or another backend implements only what is used. Unlike `TrustPolicyLedger`. |
| Return of a clear screen | The resolved chain | The gate needs the required fields and needs no second resolution with an impossible error branch. |
| Typed causes | One defaulted sink method and one `RefusalCause` on every profiled denial | The value comes from the judgment that sealed the receipt, and mapping it needs no unreachable branch. One shared trait grows and one crate-private member changes type. |
| Loader for the gate | Make envelope-only verification public | A widened child reaches row 2 and is recorded. A second pair of public functions. |
| Permit proof | An owned copy of receipt and operation, marked with a higher-ranked lifetime | It cannot outlive the use, at the cost of one copy. Because nothing is borrowed, a trial can loosen the lifetime and the library still compiles. It shows that some gate committed, not which policy it had: a server that builds its own permissive gate is trusted code. |
| Server code under the ledger lock | Clock and authenticator, and witness when witnessed, with a stated duty not to wait for a view, a resource or the ledger | The recorded time and revocations belong to the appending transaction. The cost is a duty that no type or test can enforce on a server. |
| False statements | The document check requires the new statements and the absence of the old ones | A restored old sentence is found even beside the new one. It matches text, not meaning. |
| Shared test support | Only what several targets need; `#[expect(dead_code, reason)]` on an include that leaves items unused | No artificial uses. Some helpers stay in one target and may be written twice. |
| Opening the view | A closure given the operation | No new trait with one implementer. The caller's tenant is captured by the server, not passed back. |
| Refusal value | Code, recorded reason and closed cause | An embedder matches variants. The reason repeats what the cause says. |
| Errors | The existing `ProfileRegistryError` and `LedgerError` | No new variant breaks an exhaustive match. An embedder cannot tell a gate failure from another ledger caller's by type. |
| Example's definition | Its own file beside the example | The two published definitions and their digests stay untouched. |

## Alternatives

**A simpler design: decide, then record.** In `handfest-pep` alone, call `decide_profiled` with usage read from the ledger, then append the returned receipt only if the previous hash is still the tip, and retry otherwise. It needs no new core function and no sink change. It is rejected: usage, revocations and policy would be read outside the deciding transaction, which FR-002 excludes; the ledger would accept a receipt that a caller computed; busy ledgers would retry without bound; and the source would be asked before anything is screened.

| Alternative | Gain | Cost that decided against it |
| --- | --- | --- |
| A ledger call that takes any closure returning a receipt | Small and reusable | Appends whatever a caller returns and runs caller code under the lock. |
| Screen outside a write transaction and write only on refusal | One lock per permit | The write may find the condition gone, needing a second path; FR-005 asks for judgment in the appending transaction. |
| Observe inside the transaction | Fresher facts | A slow or blocked source stops every writer and can deadlock against a view. |
| Read the clock and authenticate revocations before the lock | No server code under the lock | A recorded time and reason could belong to an older history, and HF-903 and FR-002 require authentication of the rows that the transaction read. |
| A borrowed permit | No copy | The trial that lets it outlive the use then stops the library compiling, so the guard cannot be shown to matter. |
| Reserve, use, then confirm | No charge for a failed use | A second record and an expiry; belongs with HF-207. |
| Return a permit the server spends later | Flexible | Late, repeated or misplaced use. |
| Extend `GateEngine` with a view | One engine | It takes `VerifiedFacts` and refuses profiled chains; its callers would change. |
| Call `TrustBinding::authorize` for the gate | No new admission method | It runs the unprofiled gate, which refuses a profiled chain before the policy. |
| Derive typed causes again after a denial | No sink change | A second derivation that can disagree and needs a fallback branch. |
| A gate that takes signed envelopes | Verification cannot be skipped | Repeats signature work and fixes the verifier per call; the server is trusted either way. |
| Record an unverified envelope from the gate with `ReceiptLedger::record_denial` | No new ledger method | The gate cannot read the bound tenant, so it would need an accessor and a second copy of row 1, and one append would pass by the trait that HF-212 has to extend. |
| Name mandates only of a resolved chain | One source of the IDs | A wrong tenant, a refused grant or an unavailable view would leave an audit unable to say whose grant was refused. |
| A new crate for the gate | Separate surface | `handfest-pep` already owns `Clock`, the source interface and the ledger seam. |

Evidence used: the [HF-203 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-203.md), the [HF-202 design](../075-hf-202/plan.md) and [delivery record](../../docs/reference/embedded-facts-delivery.md), the sources in the [plan](plan.md#current-behavior-existing-files), the findings that the [specification](spec.md#clarifications) records after analysis, and `git diff` of `refs/operator/hf-907` (`09dfeb0`) and `refs/operator/hf-904` (`cc90a34`) against `30965c2`. None of their code is copied. The brief's notes on fixtures that failed to compile against earlier drafts concern stories merged before this base; the HF-202 record reports the whole workspace passing, and delivery confirms it on the prepared tree.
