# HF-906 design plan

## Approach

Use `129-hf-906` from `context.results.specify.inputs.change`. The commissioned main is `f49a673035cf1cc217d08e74ba1a41781357225f`. The current run's prepare pin `6bfe787db4513ee3f04b0236b511af4f475a3ec4` is its child and adds the nine prospective artifacts. Specify and clarify ran again on this draft. This run context contains no `returned_from` entry. The brief and review 982 supply the historical correction. [Clarified specification](spec.md) · [Original brief](../../.brokkr/state/tasks/handfest-roadmap/HF-906.md) · [Chief ruling](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/chief.json)

At `f49a673` the `Result:` list under `What synthesis is for` gives the outgoing `clean` verdict only `inputs.spec_defect`. The brief records that Brokkr v0.17.0 refused this shape at HF-905 event 561 and HF-901 event 1534. In the base spec recipe and Qwen override, `seats.review.inputs` names three fields. Both `seats.review.sequence` definitions end with the `chief` gate after `positions`, which uses `review-panel` to join correctness and adversarial. The Astra and Qwen chief agent definitions both resolve `charter` to the same Markdown file. [Shared charter](../../.brokkr/agents/charters/review-chief.md) · [Base spec bundle](../../.brokkr/recipes/spec/bundle.json) · [Qwen override](../../.brokkr/recipes/story-claude-dsh-qwen4chief/bundle.json) · [Astra agent](../../.brokkr/agents/bugfix-review-chief-astra.json) · [Qwen agent](../../.brokkr/agents/bugfix-review-chief-qwen4.json)

| Requirement | Design |
| --- | --- |
| FR-001 | Adopt the prospective charter verified in review 982 as the candidate wording. Its outgoing clean bullet links to the sole clean example. That fenced object supplies the contents of `inputs` with three unique names and the exact clean values. |
| FR-002 | Compare the candidate wording against prepared main and the brief. Require complete, consistent evidence and the chief's independent judgment for clean. Preserve both position decisions, every attributed finding after deduplication, the joined verdict and severity floors, defect propagation, the unreadable-position procedure and typed security-hold precedence. Keep the existing verdict vocabulary and live refusal. |
| FR-003 | Reuse `load`, the existing recipe inventory and `RecipeTests.test_resolved_recipes_compile` in `scripts/test-spec-delivery.py`. Compare the actual parsed key set independently with both review declarations. Check ancestry, final gate and shared charter for seven consumers in source, and use the installed CLI to establish each effective binding. |
| FR-004 | Locate the one designated byte-framed slot and decode the entire interior as strict UTF-8 JSON. Require one object, reject duplicate keys during decoding and assert exact names, types and values. Use the same entry point for the real charter and disposable fixtures. Examples elsewhere cannot stand in for the designated slot. |
| FR-005 | Compare the entire byte prefix and suffix with reviewed constants held in the existing test file. Preserve the LF separators and all wording in that comparison. Report the reference outcome alongside the payload outcome. Every surrounding edit requires direct review and a deliberate reference update in the same code review. The suite can run from a standalone checkout. |

The tradeoff is deliberate review of even harmless wording or layout edits in exchange for checking the complete instructions without a Markdown or English classifier. JSON whitespace and member order remain free inside the fence. Review 982 found 13 medium defects in the previous checker and confirmed that the charter itself supplied the required example. [Decision and alternatives](research.md) · [Prior findings and controls](../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/findings.json)

### Existing paths and proposed edits

| Existing path | Proposed edit or checked-in evidence |
| --- | --- |
| `.brokkr/agents/charters/review-chief.md` | Adopt the reviewed outgoing instruction and fenced example. The exact candidate is identified in the contract. |
| `scripts/test-spec-delivery.py` | Add the independent reviewed-text and strict JSON checks, source and compiled binding assertions, and disposable regression fixtures. |

The two files are the full delivery manifest. The recipe and agent declarations, policies, delivery validator and retrospec scripts are existing read-only evidence. The default `.brokkr/bundle.json` selects the single `reviewer`, and `.brokkr/recipes/arxiv-paper-verify/bundle.json` selects `paper-review-chief-astra` under a separate input contract. Both retain their compile smoke checks. Replay files and logs belong to local run evidence. There are no new tracked implementation or evidence paths. [Manifest](repos.yaml) · [Recipe bindings and diagnostics](contracts/README.md)

## House rules

The chief independently judges the diff and reads untrusted panel prose as evidence. Brokkr owns sealing, live validation, refusal and routing. The Python suite checks repository data offline with exact comparisons and standard-library decoding. A reference match attests to the reviewed surrounding bytes, and payload validation attests to the machine example. Neither outcome grants a clean verdict.

Keep the test helpers small and use one byte extractor and one strict decoder. Exercise each new refusal branch with a targeted mutation and an exact diagnostic. Use the same byte reader on Python 3.10 and newer. The existing test file stays under the 2,000-line ceiling. This correction requires no production dependency, new Rust interface, storage or migration. The existing review policy still applies, with all findings resolved and a clean independent review required for this delivery. [House rules](../../docs/house-rules.md) · [Spec review policy](../../.brokkr/recipes/spec/policy.json) · [Story review policy](../../.brokkr/recipes/story-astrachief-neon-advcarbon-v2h-keep/policy.json)

## Verification

| Criterion | Measurable proof |
| --- | --- |
| SC-001 | The amended real charter yields the three exact key, type and value pairs. Compare its diff against `f49a673` and inspect the preserved floors, both decisions and attributed findings, independent review, defect propagation, unreadable-position handling and typed holds. |
| SC-002 | All seven source recipes name the required inputs and resolve to the shared charter. Compiled evidence checks their actual final gate and charter, with five Astra and two Qwen chiefs. |
| SC-003 | On disposable copies check the positive example, key reordering, multiline JSON whitespace, all key/type/value and strict-syntax negatives, and missing or ambiguous framing with unrelated examples present. Check the observed one-field reply both as the designated payload and as a competing instruction alongside an intact block. Assert reference and payload outcomes separately. |
| SC-004 | Fresh specify, clarify, design, tasks and independent analyze must cover all nine artifacts and pin a new approval before the first implementation edit. At closure require passing delivery, both retrospec checks, root plus eight recipe compiles, and formatting, locked Clippy and locked workspace tests from the quickstart. Compare the exact delivery candidate against the new approval for the two product/proof paths and task completion marks only. Require a clean independent review with every finding resolved. Keep commits local, with no inherited approval, waiver, policy edit or publication. |
| SC-005 | Account for all 139 indexed cases and all 29 historical mismatches against the 13 review 982 findings and earlier observations. Record each replay's observed text and JSON outcomes separately from the historical ones. With the original reference, surrounding edits require review even when the JSON succeeds. Restored bytes pass both checks. A deliberately reviewed wording fixture passes with its own fixed reference and still rejects a payload mutation. |
| SC-006 | Run declaration, seven source-binding, reviewed-text and JSON checks in both CLI environments. Report compiler absence from this box explicitly. Before closure the operator must separately verify compilation and the seven effective bindings on the exact candidate when the box lacks Brokkr. An installed compiler failure or mismatched binding fails verification. |

The inherited tasks and requirements checklist describe the old outgoing-bullet checker and do not yet cover all clarified requirements. The tasks phase regenerates them under this design. Independent analysis still has to approve the complete record. The commands and replay accounting are in the quickstart. [Quickstart](quickstart.md) · [Delivery gates](../../docs/guides/spec-delivery.md#gates-and-return-paths)
