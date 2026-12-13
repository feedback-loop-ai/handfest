# HF-906 design decision

## Decision

Add one explicit clean-input example to the shared charter and bind it to both independent recipe declarations in the existing delivery test suite. Require one fixed outgoing `clean` bullet that delegates its inputs to the linked section. Check the entire bullet and its boundary so neither the panel illustration nor a valid linked block alongside an incompatible instruction can satisfy the regression. Preserve the existing review floor and Brokkr's authority to seal the result. [Shared review charter](../../.brokkr/agents/charters/review-chief.md) · [Base spec recipe](../../.brokkr/recipes/spec/bundle.json) · [Qwen review override](../../.brokkr/recipes/story-claude-dsh-qwen4chief/bundle.json)

Use source checks to establish the required key sets, recipe ancestry and agent linkage in a Python-only checkout. Reuse the suite's CLI integration for the effective final gate and charter when Brokkr is available. The tested source families are small. Follow their existing `extends` declarations for this review seat and let the Brokkr compiler provide the effective configuration. The compiler branch must fail if an installed CLI cannot compile a consumer or if the resolved evidence disagrees. [Recipe tests](../../scripts/test-spec-delivery.py)

The brief attributes the failure to the clean response carrying only the specification flag after both panels passed. That input reproduces the omitted fields deterministically in a disposable copy. The evidence is the record of HF-905 event 561 and HF-901 event 1534 in the brief, plus the old charter's outgoing bullet and the two `seats.review.inputs` lists at the prepared revision. The design relies on the brief for the incident account. [HF-906 brief](../../.brokkr/state/tasks/handfest-roadmap/HF-906.md) · [Clarified specification](spec.md)

## Alternatives

| Alternative | Tradeoff |
| --- | --- |
| Edit the charter alone and review the wording manually | The smallest diff repairs today's example. It cannot catch recurrence or a mismatch with an inherited recipe. |
| Search the charter for the three names or snapshot an exact JSON string | Short test, weak binding. A search can pass on the incoming panel illustration or another valid example while the clean instruction is wrong. A byte-level snapshot ties the check to key order and formatting. |
| Check only the link and the typed object in the dedicated section | Simple to scan, but the old one-field instruction can coexist with a valid link and block. The returned analysis at `456eedd` exposes this false positive. |
| Check the complete outgoing bullet, decode the linked example and verify recipe resolution | Fixes the Markdown wording of one line and its boundary. That small formatting constraint makes competing instructions detectable while allowing JSON whitespace and key order to vary. It reuses the existing compiler checks for wiring drift. |
| Add defaults or a second live-result validator | Changes result handling at the trust boundary and risks treating missing evidence as clean. The brief leaves result enforcement with Brokkr. |


## Reconsideration after review 982

The earlier checker inferred the meaning of free prose and simulated Markdown and HTML rendering. A later reviewer could produce both missed directives and false rejections despite 32 green tests. The last review identified 13 medium observations, all in the test. The actual charter was confirmed. Retaining a parser would still require an interpretation of arbitrary English. A reviewed reference gives explicit coverage of changes to the complete text, at the cost of updating it on intentional edits. Keep the JSON outside this comparison so its field set, duplicates, types, clean values and binding to real recipe declarations are exercised independently. Direct review of the actual diff remains essential.
