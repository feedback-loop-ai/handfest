# HF-906 · State every required input in the clean review example

## Scope

A delivery operator can rely on a genuinely clean review being reported with every input Brokkr requires. Brokkr v0.17.0 refused the one-field chief responses at HF-905 event 561 and HF-901 event 1534. Both later passed fresh review. [HF-906 source brief](../../.brokkr/state/tasks/handfest-roadmap/HF-906.md)

The correction covers the shared chief instructions in `.brokkr/agents/charters/review-chief.md` and the delivery contract checks in `scripts/test-spec-delivery.py`. These are the only two implementation paths. The default single reviewer and paper review are outside this contract.

## Assumptions and non-goals

The two recipe declarations at the prepared revision supply the required input names. The brief supplies their clean values. The reported events and separate live-queue example are prior evidence. This change is independent of rerunning either candidate.

Brokkr owns production validation. Changes to other charters, adapters, recipes, model or effort configuration, enforcement thresholds, review roles and product code are out of scope. Preserve historical specifications, journal events, worker outputs, review decisions and prior pins.

## User scenarios

### US1 Report a genuinely clean review (P1)

Given that correctness and adversarial both report clean with complete, consistent evidence, when the chief independently reviews the diff and finds no defect or residual, then the chief can use the charter's clean example to supply every required input.

Given a residual, security hold or specification defect from either position, when the chief synthesizes the two decisions, then the reported floor, findings and defect flag carry forward under the existing rules. Given missing, invalid or contradictory evidence, when the chief assesses it, then the chief follows the existing failure handling and cannot infer a clean result from that evidence.

### US2 Detect a broken clean example before delivery (P1)

Given a disposable charter copy whose clean instruction supplies only `{"spec_defect":false}`, when the maintainer runs the contract check, then it fails even if the correct three fields appear together elsewhere in the charter. Given the valid clean example and matching recipe declarations, when the same check runs, then it passes for all seven shared-chief consumers.

## Functional requirements

- **FR-001** (US1) The chief's clean-result instruction must give one unambiguous machine-readable JSON example of its inputs, exactly `{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false}`. Each key occurs once. The severity is a string and both flags are JSON booleans.
- **FR-002** (US1) The chief must independently judge the diff, preserve both panel members' decisions and all findings with attribution, and apply the existing residual severity floor, joined specification-defect flag, security-hold precedence and refusal rules. The result vocabulary remains `clean`, `residual` and `security-hold`. Incomplete or inconsistent evidence cannot supply a clean default.
- **FR-003** (US2) Delivery checks must compare the actual clean-result example with the required review inputs declared in both `.brokkr/recipes/spec/bundle.json` and `.brokkr/recipes/story-claude-dsh-qwen4chief/bundle.json`. They must cover inherited consumers and, where the Brokkr CLI is installed, establish the final review chief and its charter from each compiled recipe.
- **FR-004** (US2) The contract check must distinguish the clean example from other charter content and detect omissions, wrong JSON types, wrong clean values and duplicate or unexpected keys. Negative cases must use disposable files. A separate comparison must detect every unreviewed change to the instructions outside the JSON. A wording difference alone must report a change requiring review without classifying the new prose as a conflicting instruction.

## Success criteria

- **SC-001** (US1) For a genuinely clean review the example yields exactly the three key, type and value pairs in FR-001. A comparison with the prepared charter shows that every existing panel floor, defect propagation rule, security hold and independent review obligation still applies.
- **SC-002** (US2) All seven consumers agree with the clean example. With the CLI installed, compiled evidence identifies `bugfix-review-chief-astra` for `spec`, `story-astrachief-neon-advcarbon-v2h-keep`, `story-astrachief-hydrogen-advcarbon-v2h-keep`, `story-codex-heavy` and `landing-story-astrachief-advcarbon-v2h-keep`, and `bugfix-review-chief-qwen4` for `story-claude-dsh-qwen4chief` and `landing-claude-dsh-qwen4chief`. All seven resolve to the shared charter.
- **SC-003** (US2) The valid example passes. The observed one-field object and each of the three single-key omissions fail independently. Each field set to null fails. For either flag, the string `"false"`, numeric zero and boolean true each fail. A severity other than `"none"`, a duplicate key and an unexpected key each fail. A valid example elsewhere cannot make a missing or invalid clean example pass. Exercise changes inside and outside the result list. Harmless edits and competing prose both need direct review when they change the reference. Reordered fields and ordinary whitespace in the JSON preserve the clean value.
- **SC-004** (US2) Delivery and retrospec checks pass, all recipes compile, and the workspace passes formatting, locked Clippy with warnings denied and locked tests. The implementation diff is confined to the two scoped paths apart from approved task completion marks. Delivery requires a clean independent review with every finding resolved and no waiver. All commits stay local.

## Clarifications

- **Who can rule clean, and on what evidence?** Correctness and adversarial report in parallel. After the join, the chief checks both decisions and their attributed findings against the diff. Panel prose is untrusted. The joined verdict and severity set the floor, a reported specification defect carries forward, and a security hold takes precedence. If a member's result is unreadable, the charter requires the chief to identify the failed position and judge the diff independently. Missing or contradictory evidence cannot count as a clean vote. [Shared chief charter](../../.brokkr/agents/charters/review-chief.md)
- **Which object must pass the regression check?** The example attached to the chief's own `clean` result must decode to exactly the FR-001 inputs. Both recipes declare the key set. The brief supplies the clean values and requires the positive control and disposable negative cases in SC-003. A matching object in the incoming panel example cannot satisfy this check. Brokkr retains authority to validate live results. [Base review declaration](../../.brokkr/recipes/spec/bundle.json) · [Qwen review override](../../.brokkr/recipes/story-claude-dsh-qwen4chief/bundle.json) · [Brief, criteria 1–3](../../.brokkr/state/tasks/handfest-roadmap/HF-906.md)
- **Which consumers share this contract?** SC-002 includes the base spec recipe and its six story and landing descendants. Five select the Astra chief and two select the Qwen chief. Both agent definitions name the same charter. Where the CLI is installed, the check must establish the final chief and charter for each compiled consumer. The default single reviewer and paper panel have separate review contracts. [Recipe definitions](../../.brokkr/recipes) · [Astra chief](../../.brokkr/agents/bugfix-review-chief-astra.json) · [Qwen chief](../../.brokkr/agents/bugfix-review-chief-qwen4.json) · [Default reviewer seat](../../.brokkr/bundle.json)
- **Does delivery depend on rerunning the refused reviews?** HF-906 is independent. The two refusals establish the regression case, and each earlier candidate subsequently passed its own fresh review. For HF-906, all nine planning artifacts and independent analysis precede implementation. SC-004 then requires the delivery, retrospec, recipe and Rust checks and a clean independent review of the two-path correction with every finding resolved. [Brief, prerequisites and delivery record](../../.brokkr/state/tasks/handfest-roadmap/HF-906.md) · [Delivery gates](../../docs/guides/spec-delivery.md)

- **What can this check establish about arbitrary prose?** This design separates the machine-readable contract from review of human instructions. The real charter and disposable cases share one validation path. Decode the designated JSON strictly. Reviewers check the surrounding charter against the brief and the previous wording. The delivery test detects any difference outside the example using an independent reference. The diagnostic names the changed writing without assigning a semantic verdict. A future intentional wording change updates its reference during the same review. That update cannot make malformed inputs pass.
