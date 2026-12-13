# HF-906 clean review contract

## Interface

The shared chief is the last gate in `seats.review.sequence`. In the reviewed charter, the outgoing `clean` bullet under `What synthesis is for` reads ``- `clean` with [Clean result](#clean-result) inputs.`` The linked fenced example supplies the contents of `inputs`.

```json
{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false}
```

### Reviewed instructions and payload framing

Read the charter with `Path.read_bytes()` and use literal LF line boundaries. The reserved slot starts at the unique complete LF-terminated line `## Clean result`, beginning at byte zero or directly after LF. The heading is followed by one empty line and the literal opening line `\x60\x60\x60json\n`. The first bare closing fence line within this slot, before a subsequent raw level-two heading or EOF, must use exactly three backticks and end in LF. The prefix ends immediately after the LF that terminates the opening fence. The suffix starts with the line ending immediately before the closing fence. Treat CRLF there as one structural separator and compare both bytes to the reference. The reviewed separators are LF. A closing fence immediately after the opening line leaves no body and fails framing. A missing heading, opener or closer is a framing failure. Multiple literal reserved headings are ambiguous. A second literal JSON opener inside the slot before its closer is an ambiguous frame. A raw level-two heading here means a line beginning `## `. Everything after its closing fence belongs to the reviewed suffix, including any subsequently added examples. Check these literal delimiters without resolving headings, links or visibility across Markdown and HTML. The original reviewed charter has one visible clean example, and a reviewer must check that property on any candidate reference change.

Compare the prefix's SHA-256 and the exact suffix to fixed, independently derived expectations. Review 982's charter has whole-file SHA-256 `65de1c89d5ff7a18b7c5ae0570ae4ad6102ee1105d9fec833d810eede0297001`. Its prefix is 6,929 bytes with SHA-256 `78715cdfb360c82458d50d46a39373220121d9a46ac3a6cbe8a58fc803e3dfd9`, and its suffix is `0a6060600a` in hex. The whole-file digest identifies the historical positive control. The expected prefix and suffix are maintained in the test file and never derived from its live input. Directly review the complete diff, the link and its unique target, and all existing chief obligations before accepting any deliberate reference update in the same code review.

Decode the unmodified interior as strict UTF-8 and exactly one JSON object. Use the standard JSON decoder with duplicate-name detection in `object_pairs_hook` and rejection of `NaN` and infinities through `parse_constant`. Reject syntax and decoding errors, including extra values, comments, trailing commas and non-JSON separators. The decoder compares names after JSON unescaping, so an escaped spelling of an existing name is a duplicate. Require the exact three decoded names and exact types and values shown above. Check types before values so numeric zero cannot satisfy a boolean `false`. Spaces, tabs, LF and CR inside the payload are allowed wherever JSON permits whitespace. Internal CRLF is ordinary JSON whitespace. The structural separators follow the byte reference. Key order is immaterial. Feed the original interior to the decoder without Unicode line splitting, trimming or reserialization. The incoming panel illustration under `What you are handed` is outside this slot.

The check reports the charter path and two outcomes. The text outcome is matched, changed, or requires review because the frame is missing or ambiguous. The payload outcome is valid or gives the specific failure, such as a frame, UTF-8 or JSON syntax error, duplicate name, non-object, missing or unexpected names, wrong type or wrong value. Once the slot is identifiable, run both checks even if one fails. A legacy instruction beside the correct link and object gives changed text and valid JSON. If the object is also malformed, report changed text and its specific payload failure. A payload-only mutation keeps the reference matched. An overall pass requires a matched reference and a valid payload. An absent or ambiguous slot requires reference review and reports the frame failure as the payload outcome. Assert the conditions and affected fields in tests using stable diagnostics.

### Recipe bindings

| Consumer | Source ancestry to owning review seat | Final gate agent |
| --- | --- | --- |
| `spec` | Declares the base review seat | `bugfix-review-chief-astra` |
| `story-astrachief-neon-advcarbon-v2h-keep` | Extends `spec` | `bugfix-review-chief-astra` |
| `story-astrachief-hydrogen-advcarbon-v2h-keep` | Extends Neon, then `spec` | `bugfix-review-chief-astra` |
| `story-codex-heavy` | Extends Neon, then `spec` | `bugfix-review-chief-astra` |
| `landing-story-astrachief-advcarbon-v2h-keep` | Extends Neon, then `spec` | `bugfix-review-chief-astra` |
| `story-claude-dsh-qwen4chief` | Extends Neon and declares the Qwen review override | `bugfix-review-chief-qwen4` |
| `landing-claude-dsh-qwen4chief` | Extends the Qwen story | `bugfix-review-chief-qwen4` |

Use `load` with the existing `STORIES` and `LANDINGS` inventory to check actual declarations and `extends` pointers. For the seven known consumers, walk to the owning `seats.review` declaration and assert the expected source ancestry, exact required key set, last sequence step named `chief` with class `gate`, expected agent and actual `charter` path relative to the selected agent definition. Use the actual parsed JSON keys for comparison to each of the two declaration lists and reject duplicate names in the lists. Missing or cyclic ancestry, an absent review seat, incorrect final step, agent mismatch and wrong charter path fail the source check with the recipe and failed condition. Include disposable controls for the new source refusal paths. [Base bundle](../../../.brokkr/recipes/spec/bundle.json) · [Qwen override](../../../.brokkr/recipes/story-claude-dsh-qwen4chief/bundle.json) · [Astra agent](../../../.brokkr/agents/bugfix-review-chief-astra.json) · [Qwen agent](../../../.brokkr/agents/bugfix-review-chief-qwen4.json)

Extend `RecipeTests.test_resolved_recipes_compile`, which already reads `manifest.agents` from the JSON written by `brokkr library compile --bundle <directory>`. Check the compiler's `manifest.agents["review:chief"]` entry for each of the seven consumers. Require the actual compiled chief identity and charter evidence for each consumer. Compare any emitted charter path to the shared path and any emitted charter digest to the digest of the actual shared file bytes. When the manifest supplies an agent reference, resolve it through the agent definition and require its charter to resolve to the shared file. Require each applicable comparison to pass. A manifest that reports only the model fails for missing agent identity. Assert the effective input declarations where the CLI exposes them. Establish the exact identity and charter field names from real output of the installed CLI. An unrecognized output shape, missing identity or charter evidence, compiler failure or mismatched binding fails verification. Keep the root and paper bundles in the smoke check. Skip real compilation only when the CLI is absent and require separate operator verification of all nine compiles and seven bindings on the exact candidate before closure. [Existing compile test](../../../scripts/test-spec-delivery.py) · [Prior compiled-check evidence](../../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/positions-correctness.json)

Use one manifest assertion on decoded compiler output and in a test that runs without the CLI. Keep a minimal valid manifest fixture in the test file using the field layout confirmed by real output, including the compiler's agent identity and charter digest. Compare against the expected agent for that recipe and the digest of the actual shared charter. Run the valid control first. For each negative, take a fresh disposable copy and change only the indicated field. In every case assert the exact failure condition, recipe and affected field. For mismatches assert the expected and observed values as well.

| Manifest fixture | Expected observation |
| --- | --- |
| Valid `review:chief` entry | The same assertion used on all seven real manifests accepts the binding. |
| Replace the chief identity with the other known review-chief agent, keeping the correct charter digest | Agent mismatch for the recipe. Both chiefs share the charter, so a digest match alone cannot satisfy this check. |
| Replace the charter digest with a well-formed different digest, keeping the correct agent and any matching path evidence | Charter digest mismatch for the recipe. |
| Remove only the chief identity field, keeping other valid evidence | Missing chief identity for the recipe. |

Add exact refusal controls for each manifest shape or evidence field the assertion must handle, including a missing `review:chief` entry, missing charter evidence and an unrecognized entry shape. For any supported emitted charter path or effective input list, independently alter that field and assert its exact mismatch. Demonstrate that removing each new guard fails its corresponding test. The disposable tests prove the assertion, while the real compiler run supplies effective bindings for the candidate.

### Acceptance and refusal checks

Run the real charter and disposable cases through the same byte reader, framing and decoder. Locate payload mutations by the frame, so the fixtures work against both the compact example and a reformatted positive. For duplicate tests, modify raw JSON so both occurrences reach the decoder.

| Fixture | Expected observation |
| --- | --- |
| Real amended charter, reversed member order and multiline JSON whitespace using spaces, tabs, LF and internal CRLF | Text matches and payload is valid. |
| Add CR to the structural LF immediately before the closing fence | Text changes and the payload remains valid. |
| Observed `{"spec_defect":false}`, each of the three single-key omissions and an unexpected key | Text matches and the payload reports the exact name mismatch. |
| Null for each field, and a string or numeric zero in each flag independently | Text matches and the payload reports the affected field's wrong type. |
| Boolean true in each flag independently and a severity string other than `"none"` | Text matches and the payload reports the affected field's wrong value. |
| Duplicate name with the original value repeated, including an escaped spelling of the same name | Text matches and the payload reports that decoded duplicate. |
| Invalid UTF-8, malformed syntax, a second value, a trailing comma, comments, `NaN`, `Infinity`, `-Infinity`, or U+2028 between members | Text matches and decoding fails. |
| A valid JSON scalar or array in the slot | Text matches and the payload fails the object check. |
| Missing heading, opener, body or closer, a duplicate reserved heading, or a second opener within the slot, with valid JSON elsewhere | Reference review is required and the frame reports the specific failure. A fence in a later section cannot close the designated slot. |
| Legacy outgoing bullet, or canonical bullet with inline or wrapped one-field instructions and valid block | Text changes and the designated payload remains valid. |
| Competing instructions and harmless attribution or quoted examples elsewhere, including an EOF-terminated appendix fence after the closed slot | Text changes and the original valid payload passes. Break the identifiable payload in the changed charter and require both the text change and the payload error. |
| Exact restoration, then a deliberately reviewed attribution fixture with its own fixed reference | The restored and reviewed text each match their respective reference and pass JSON. Corrupt the latter payload and require the specific JSON failure with the reviewed text still matched. |

### Review 982 controls

Run the archived cases locally and retain standalone disposable controls in the delivery test file. The 13 review findings name these case IDs. Apply the same independent expectations to all 139 indexed inputs, including the 29 mismatches shown here and the earlier observations. [Finding-to-case map](../../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/findings.json) · [Replay index](../../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/record.json) · [Earlier observations](../../../.brokkr/state/tasks/handfest-roadmap/HF-906-prior/prior.json)

| Finding | Replay controls |
| --- | --- |
| `list-clean-directive` | `no-defects` |
| `clean-directive-section-scope` | `shorthand` |
| `diagnostic-as-clean-inputs` | `copy-verbatim` |
| `attribution-as-directive` | `different-verdict` |
| `ordered-list-sibling-boundary` | `ordered-bracket`, `empty-sibling`, `sibling-ordered`, `sibling-result` |
| `html-comment-in-attribute` | `attribute-anchor`, `attribute-prose` |
| `html-raw-text-state` | `title-marker`, `inline-hidden-marker`, `double-state`, `surround-noembed`, `surround-xmp` |
| `html-section-headings` | `span-result`, `span-synthesis` |
| `hidden-outgoing-result-list` | `dialog-closed`, `dialog-list`, `scoped-object` |
| `competing-result-code-block` | `invisible-ref`, `invisible-comment` |
| `competing-clean-payload-shapes` | `comma`, `nested-payload`, `string-flag` |
| `residual-bullet-continuation` | `residual-abbreviation`, `residual-second` |
| `hidden-result-label` | `label-hidden-template`, `label-hidden-div` |

For the indexed conflicts, hidden text and harmless edits, require reference review without classifying intent. Where the designated byte frame is intact and unique, assert the JSON outcome on its actual body. Where the frame is missing or ambiguous, assert the corresponding frame error. Check both `initial` and `restored` as positive controls. Earlier observations also require direct controls for multiline JSON, U+2028, Python 3.10 compatibility, an unrelated EOF fence and inheritance errors. The checked-in fixtures must cover all 13 findings without relying on the ignored archive. Additional malformed-object controls edit the designated payload directly. Exercise each new refusal branch by removing its guard and confirming its specific test fails.

## Compatibility

Brokkr continues to seal and validate live results with the existing `clean`, `residual` and `security-hold` vocabulary and review policy. The chief independently checks both positions and their attributed findings against the diff. The existing verdict and severity floors, security precedence, schema-invalid member procedure and specification-defect propagation continue to apply. Missing, invalid or contradictory evidence never supplies a clean vote or default.

The shared contract applies to the seven consumers above. The default single reviewer and paper review retain their separate interfaces. There is no schema or data migration. HF-905 event 561, HF-901 event 1534 and all earlier review results remain historical evidence. New review takes place at the candidate revision holding the amended charter. [Brief](../../../.brokkr/state/tasks/handfest-roadmap/HF-906.md) · [Delivery gates](../../../docs/guides/spec-delivery.md#gates-and-return-paths)
