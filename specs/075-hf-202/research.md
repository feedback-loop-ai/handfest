# HF-202 research · Choices and their costs

## Decision

Bind provenance inside HF-201's observation type, judge it in `handfest-core`, and record it in the existing version 2 evidence digest. Put only the source trait, the call that uses it and the profiled chain loader in `handfest-pep`.

The main tradeoff: this breaks source compatibility for library callers of `ProfileObservation`, version 1 included, to close the path on which evidence for one resource could decide another. No release tag exists, so no released embedder is broken. Signed text, definitions, digests and receipts do not change. [Clarifications](spec.md#clarifications)

Design choices made in this phase:

| Choice | Taken | Why, and what it costs |
| --- | --- | --- |
| Profiled chain loading | A loader pair in `handfest-pep` | A host that calls the verifier itself can omit `verify_verifier_postconditions`. Two more public functions. |
| Source failure | `FactsUnavailable`, a unit type | The type cannot carry source text, so FR-008 needs no redaction rule. A source logs its own cause. |
| Duplicates | Keep every item and compute duplication | An ignored error cannot hide the second item, the digest covers both, and order cannot matter. Memory grows with what the host supplies. |
| Profiled version 1 and 2 | One evaluation with optional recorders | Checks cannot drift apart. `ProfiledSink` gains state. |
| When the source is asked | Once, after the checks that precede the observations pass at a first clock reading; the decision is taken at a second | A revoked agent or a request outside the vocabulary causes no lookup. The clock is read twice and those checks run twice. The signed terms still follow the observations, so a lookup must change and reveal nothing. |
| How the call reaches those checks | A public `refuse_before_observations` in core, the first stage of the one evaluation | `handfest-pep` holds no copy of a check. One more public function. |
| Definition limit | Optional member of the existing schema | Old definitions keep their digests. A new schema tag would force every grant to be reissued. |
| Largest definition limit | `i64::MAX` | The existing canonical integer parser reads it. Reaching `u64::MAX` would need a second parse for a range that no time limit uses. A signed grant pins the definition, so the bound is part of the contract. |
| Where the reader moves | `receipt/reader.rs` takes the view and cursor | The code tables stay where HF-110 edits them, so its merge there is small. |

## Alternatives

**A simpler design: check provenance in the embedding layer only.** Leave HF-201's types alone, let `handfest-pep` take richer observations, check resource and age itself, and pass plain values to `authorize_profiled`. It touches fewer files and breaks no caller. It is rejected: the rules would run outside the pure core, a second observation model would exist, the receipt digest could not bind the provenance, replay would depend on PEP code, and `authorize_profiled` would still accept an unbound value for any resource.

| Alternative | Gain | Cost that decided against it |
| --- | --- | --- |
| A wrapper `BoundObservation` around the HF-201 struct | HF-201 callers still compile | Two observation shapes; the old one keeps the hole. |
| A new crate for the interface | Separate surface | A public crate with one consumer; `handfest-pep` already owns `Clock`. |
| The interface only in core | No PEP change | Each host orders source and clock itself. |
| Ask on every call and read the clock once | One reading, one evaluation, no new core function | A revoked or wrong-key actor makes the server read a resource of that actor's choosing. FR-001 excludes it. |
| Judge `ALLOW` and `ON` before asking too | Fewer lookups | It changes the first reason HF-201 gives. |
| Call `authorize_profiled_v2` with empty facts and sort its result into early and late refusals | No new core function | It runs the signed terms on empty facts, and a new refusal code could be sorted wrongly. |
| Repeat the checks in `handfest-pep`, as the ledger's pre-gate reason does | No new core function | A second copy of the checks that can drift. FR-001 excludes it. |
| A source that returns its own error type | Richer host diagnostics | Its text could reach a Handfest output; discarding it by rule is weaker than having no place for it. |
| Refuse a second item at insertion and set a flag | Less memory | A flag and the items can disagree, and the digest would not show what was refused. |
| Ignore a bad observation when a good one exists | More availability | A host or broken source can hide a disagreement. |
| A second digest for provenance | Existing evidence code untouched | A new receipt layout; HF-109 decided one digest. |
| A new receipt version | Old readers say "unsupported version" | Every new receipt changes, unprofiled ones included. |
| One generic evidence code | Smaller table | The receipt could not say why; HF-109 asks version 2 to identify the version 1 failure. |
| Blinding optional or generated by the library | Less host work | Hosts would omit it; core has no randomness. |
| Keep the host-built `VerifiedFacts` path for profiled grants with a documented rule | No work | Caller arguments could stand in for trusted observations by a single mistake. |

Evidence used: [HF-202 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-202.md), [HF-201 delivery record](../../docs/reference/domain-profile-delivery.md), [receipt reference](../../docs/reference/decision-receipts.md), [house rules](../../docs/house-rules.md), the sources named in the [plan](plan.md#current-behavior-existing-files), and `git diff` of `refs/operator/hf-110` (`96cd317`), `hf-907` (`c94994c`) and `hf-904` (`183ab21`) against their merge bases. None of their code is copied.
