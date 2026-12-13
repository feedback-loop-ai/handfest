# HF-906 design plan

## Approach

Use `129-hf-906` from `context.results.specify.inputs.change`. This draft requires fresh clarification and analysis after review 982. Independent analysis returned the design at `456eedd` because the link check could pass when the old one-field instruction and the valid linked example both appeared in the outgoing `clean` bullet. The correction belongs to FR-001, FR-004 and SC-003. [Clarified specification](spec.md)

The prepared revision is `f49a673035cf1cc217d08e74ba1a41781357225f`. The brief records Brokkr v0.17.0 refusing the one-field chief result in HF-905 event 561 and HF-901 event 1534. Those recorded incidents supply the one-field input for the regression fixtures. [Original brief](../../.brokkr/state/tasks/handfest-roadmap/HF-906.md)

At the prepared revision the shared charter's outgoing `clean` bullet names only `inputs.spec_defect`. The base and Qwen recipe override both declare three required names at `seats.review.inputs`. Their `seats.review.sequence` ends in the `chief` gate after the `positions` step, which aggregates correctness and adversarial with `review-panel`. The two chief agent declarations point to the same charter. [Shared charter](../../.brokkr/agents/charters/review-chief.md) · [Base spec recipe](../../.brokkr/recipes/spec/bundle.json) · [Qwen override](../../.brokkr/recipes/story-claude-dsh-qwen4chief/bundle.json) · [Astra agent](../../.brokkr/agents/bugfix-review-chief-astra.json) · [Qwen agent](../../.brokkr/agents/bugfix-review-chief-qwen4.json)

| Requirement | Design |
| --- | --- |
| FR-001 | Make the dedicated `## Clean result` section the sole source of the outgoing `clean` inputs. Use the single-line linked bullet specified in [the contract](contracts/README.md) and give the section one fenced JSON object. The object represents the contents of `inputs` and contains exactly `max_residual_severity` as the string `"none"`, `has_security_residual` as boolean `false` and `spec_defect` as boolean `false`. |
| FR-002 | Put the example after the chief's synthesis rules. Require complete, consistent evidence and the chief's own judgment for genuine clean. Preserve both position decisions and attributed findings, including attribution after deduplication. Retain the joined severity and verdict floor, specification-defect propagation, refusal rules and security-hold precedence. An unreadable position is identified under the existing failure handling and the chief judges the diff independently. An absent, invalid or contradictory submission supplies no clean vote or default. |
| FR-003 | Extend `RecipeTests` in the existing delivery suite. Compare the extracted key set separately with both `seats.review.inputs` declarations. Exercise the source inheritance and shared charter linkage across all seven consumers. In the existing CLI-backed compile test, check each consumer's final review chief and resolve its actual agent charter. |
| FR-004 | Check the full outgoing `clean` entry in the synthesis result list, including its boundary before `residual`. Reject extra inline text and continuation content even when the link and target are valid. Use one section-bound extractor and one strict example check for the real charter and disposable cases. Compare the bytes before and after the JSON independently of decoding. Review changes in prose explicitly, including apparently unrelated edits. Require a single object and detect duplicate keys during decoding. Require the exact key set, exact JSON types and clean values. Prove that a correct object in another section cannot satisfy the outgoing instruction. |

### Existing files and proposed paths

| Existing path to edit | Planned evidence or change |
| --- | --- |
| `.brokkr/agents/charters/review-chief.md` | Outgoing clean instruction and its machine-readable example. |
| `scripts/test-spec-delivery.py` | Contract, mutation and resolved-recipe assertions alongside `load` and `RecipeTests.test_resolved_recipes_compile`. |

There are no new implementation or evidence files. The recipe and agent declarations above are read-only inputs. The default `.brokkr/bundle.json` resolves the single `reviewer` agent. The paper recipe selects `paper-review-chief-astra` and declares a different input set. Both still participate in the all-recipe compile smoke check. [Default bundle](../../.brokkr/bundle.json) · [Paper bundle](../../.brokkr/recipes/arxiv-paper-verify/bundle.json) · [Delivery tests](../../scripts/test-spec-delivery.py)

## House rules

The chief still owns independent judgment across the untrusted panel-prose boundary. Brokkr owns validation and policy routing across the result boundary. The Python check reads the committed instructions and declarations offline, with standard-library decoding and exact assertions. This keeps JSON parsing, policy and judgment in their existing homes. The consumer names in the tests identify recipe fixtures.

The change introduces no Rust branches, APIs, dependencies or persistent data. New example checks have targeted negative controls for their rejection paths. Existing fail-closed policy remains the baseline, including the joined floor, the typed finding hold and the restriction on shipping medium or higher residuals. The story requires a clean independent review with every finding resolved and no waiver. [House rules](../../docs/house-rules.md) · [Spec review policy](../../.brokkr/recipes/spec/policy.json) · [Story review policy](../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json)

## Verification

| Criterion | Measurable proof |
| --- | --- |
| SC-001 | The checker accepts the real clean example with the three exact key, type and value pairs. Compare the charter diff with the prepared revision for independent judgment, both position decisions and findings, verdict and severity floor, defect propagation, unreadable-position handling and typed security rules. |
| SC-002 | Check seven named consumers through their source declarations. With Brokkr installed, assert the compiled final review gate and shared charter for each, yielding five Astra and two Qwen selections. Keep the starter and paper compile checks outside the shared-chief assertions. |
| SC-003 | Run the valid example and the complete rejection matrix in [the contract](contracts/README.md). Every mutation fails through the same check as the real charter. Regenerate T006 with the one-field instruction alongside the valid link and block, including a wrapped variant. Both must fail at the outgoing bullet binding. Assert the specific failure category so a setup error cannot satisfy a case. Include all distinct problems in the review 982 matrix. Compare changed prose and invalid machine inputs independently. Check the original and restored files. |
| SC-004 | Run the delivery suite, historical checker and its tests, all-recipe compiles, and formatting, locked Clippy and locked tests. Compare the implementation commit to the independent-analysis approval pin for the two declared paths and task completion marks only. Preserve historical planning and review evidence and obtain a clean independent review before close-out. |

The [quickstart](quickstart.md) gives the commands and distinguishes a source-only check from a compiled check. Tasks and independent analysis follow this design. Implementation starts after the nine artifacts are committed and analysis approves them. Record command outcomes and tool availability with the applicable run evidence.


## Independent evidence

Review 982 reproduced 13 medium findings at `d71fc32`. Retain the old attempts with their own review and approval. Rebuild the checker on the prepared source, with separate results for wording and JSON. Start with the [contract](contracts/README.md) and compare the prospective wording to the prepared revision before adopting the reference. All checked-in tests must also work in a standalone checkout without access to the prior journal or the ignored briefing folder. Confirm each source declaration and compiled binding against the real file. An unavailable compiler must be recorded and checked by the operator on the identical revision before closure.
