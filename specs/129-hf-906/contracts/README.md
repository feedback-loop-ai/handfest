# HF-906 clean review contract

## Interface

The shared chief is the last step of `seats.review.sequence`. Its verdict and typed inputs go to Brokkr. The charter's clean example supplies the value of `inputs` for the chief's genuinely clean verdict.

```json
{"max_residual_severity":"none","has_security_residual":false,"spec_defect":false}
```

The outgoing `clean` bullet delegates its entire `inputs` value to the `## Clean result` section. In the `Result:` list under `## What synthesis is for`, require this exact single-line bullet.

```markdown
- `clean` with [Clean result](#clean-result) inputs.
```

Require one outgoing `clean` entry in this list. Match the whole line immediately after `Result:` and require the `residual` bullet to begin on the next line. Additional text on the line or a continuation before `residual` fails the outgoing binding check even when the link and target are valid.

Require one `## Clean result` section outside fenced content. Its only content is one fenced JSON block, bounded by that heading and the next level-two section or end of file. Ignore the incoming example under `## What you are handed`. Reject a missing or ambiguous section or block, decode exactly one object with duplicate detection, and check the field set, types and values. Report the charter or recipe path and the violated condition through `unittest`. This interface exercises the prompt contract. Brokkr handles live refusal and routing. [Shared charter](../../../.brokkr/agents/charters/review-chief.md) · [Delivery tests](../../../scripts/test-spec-delivery.py)

### Recipe bindings

| Recipe | Source of effective review seat | Final gate agent |
| --- | --- | --- |
| `spec` | Base spec recipe | `bugfix-review-chief-astra` |
| `story-astrachief-neon-advcarbon-v2h-keep` | Inherits from `spec` | `bugfix-review-chief-astra` |
| `story-astrachief-hydrogen-advcarbon-v2h-keep` | Inherits through Neon | `bugfix-review-chief-astra` |
| `story-codex-heavy` | Inherits through Neon | `bugfix-review-chief-astra` |
| `landing-story-astrachief-advcarbon-v2h-keep` | Inherits through Neon | `bugfix-review-chief-astra` |
| `story-claude-dsh-qwen4chief` | Qwen review override | `bugfix-review-chief-qwen4` |
| `landing-claude-dsh-qwen4chief` | Inherits the Qwen override | `bugfix-review-chief-qwen4` |

Both IDs resolve to `.brokkr/agents/charters/review-chief.md`. Reuse the JSON from `brokkr library compile --bundle <directory>` already consumed by `RecipeTests.test_resolved_recipes_compile`. Inspect the effective review binding, including the compiled manifest's `review:chief` seat, and establish agent identity and the actual charter from the compiled evidence. Where the compiler yields the agent reference, resolve it through the corresponding repository agent declaration. Use the actual reference for this lookup. Compare the resolved path to the shared charter and check the effective input declarations wherever exposed by the CLI. Keep declaration checks unconditional. [Recipe sources](../../../.brokkr/recipes) · [Astra chief declaration](../../../.brokkr/agents/bugfix-review-chief-astra.json) · [Qwen chief declaration](../../../.brokkr/agents/bugfix-review-chief-qwen4.json)

### Acceptance and refusal checks

| Test fixture | Expected observation |
| --- | --- |
| Real amended charter | The outgoing example passes exact key, type and value checks against both declarations. |
| Observed `{"spec_defect":false}` and three independent single-key omissions | A field-set mismatch identifies the missing names. |
| Set each field to null in turn | Each field fails its type check. |
| For each flag independently use `"false"`, `0` or `true` | Strings and numbers fail type checks. Boolean true fails the value check. |
| Change severity to another string, such as `"low"` | The severity value check fails. |
| Duplicate an existing key with the same value | Decoding fails on the duplicate even though a last-value-wins decode would yield valid contents. |
| Add an unexpected key | The field-set check fails. |
| Remove the clean example, or replace it with the one-field object, while placing a valid object in another charter section | The former fails extraction and the latter fails the field-set check. |
| Restore the one-field outgoing bullet while leaving the valid clean section in place | The clean instruction fails the binding check. |
| Append the instruction to use `{"spec_defect":false}` to the canonical outgoing bullet on a disposable charter copy. Keep the exact link and valid section and block. | The checker rejects the T006 fixture at the outgoing binding check. The link still resolves and the example still passes the object checks. |
| Add the same conflicting instruction on an indented continuation line between the canonical outgoing line and `residual`, with the valid section and block intact | The checker rejects the T006 fixture at the outgoing binding check even though the canonical line matches. |
| Duplicate the clean section or block, insert malformed JSON, or substitute a valid non-object JSON value | The checker fails at the relevant extraction, decoding or object-shape check. |

## Compatibility

The verdicts remain `clean`, `residual` and `security-hold`. The chief preserves both panel decisions and attributed findings, judges the diff independently, carries the joined specification-defect flag, and applies the same verdict and severity floors. For an unreadable position, retain the charter's instruction to identify the failure and judge the diff independently. Missing, invalid or contradictory evidence never supplies a clean vote. A typed finding with `security: true` still binds the verdict to `security-hold`. A lower-severity security residual still reports its severity and sets `has_security_residual` under `residual`. The starter single reviewer and paper review have their own contracts. [Shared charter](../../../.brokkr/agents/charters/review-chief.md) · [Default bundle](../../../.brokkr/bundle.json) · [Paper recipe](../../../.brokkr/recipes/arxiv-paper-verify/bundle.json)

Adopt the revised charter for fresh reviews at a revision containing the correction. There is no schema or data migration. The old refused results and their pins remain historical evidence, and HF-905 and HF-901 passed separate fresh reviews. [Brief prerequisites](../../../.brokkr/state/tasks/handfest-roadmap/HF-906.md)


### Reviewed instructions

Use the exact prospective wording checked in review 982, subject to a fresh independent comparison against the brief. Before the payload, the 6,929 UTF-8 bytes through the opening JSON fence and its LF have SHA-256 `78715cdfb360c82458d50d46a39373220121d9a46ac3a6cbe8a58fc803e3dfd9`. The suffix has exactly five bytes in hex `0a6060600a`. Never compute the expected prefix from the checkout being validated. The target heading and opening fence are literal full lines. The final JSON is a single line and the closing fence ends the file. Require exactly one target. Match the fixed outgoing bullet and both neighboring boundaries explicitly. Check these independently of the reference. Compare the outer text including every separator without newline conversion. Parse the full intervening line as strict JSON. Preserve semantically equivalent object order, spaces and horizontal tabs on that line. Reject a second value, duplicate keys, nonstandard numeric values, embedded line breaks and non-JSON input. Never trust a digest of a whole document as a substitute for typed checks. Explicitly diagnose an altered instruction reference apart from any failed payload or boundary checks. On unreviewed text the overall contract cannot pass.

A deliberate prose edit needs a matching change to the test reference and direct review of both changes. Reviewers independently check the wording, exact link and boundaries, unique visible example, all existing policies and the proposed reference. There is no automatic update step. Test a harmless attribution paragraph and a quoted historical diagnostic. Both must keep the original JSON result, identify only a changed reference and pass a fixture-only comparison with an independently reviewed positive reference. Use fixed expected data for those controls. Never generate an expected digest from the actual fixture being tested. A one-field reply must still fail with matching surrounding text. Report the exact structural cause for the old outgoing bullet and inline and wrapped conflicts.

### Regression evidence from review 982

| Observation | Representative controls |
| --- | --- |
| Implicit clean condition | A one-field instruction triggered by the absence of defects or residuals |
| Second instruction in another section | A separate output shorthand section with the old one-field bullet |
| Diagnostic interpreted as an instruction | A request to copy a historical payload verbatim |
| Panel attribution | Two sentences recording clean votes and then spelling out a residual rule |
| Ordered siblings | A second ordered item and a separate empty marker followed by a result label |
| Attribute text | Comment delimiters in HTML attributes and a duplicate anchor between them |
| Raw text | Title, script, xmp and noembed, including a literal anchor in a closed script |
| Split heading | Inline spans inside the title of a competing section |
| List visibility | Closed dialog, datalist and quoted object around the list |
| Example context | Reference definition or comment between a clean instruction and a contradictory payload |
| Payload forms | Trailing comma, wrapper without a verdict and string flag beside severity none |
| Residual continuation | Alternative clean reply after an abbreviation or on a following paragraph |
| Inert labels | A hidden div and a template containing a second label |

For each row, exercise the change in a disposable fixture and retain the original findings. Conflicting or obscured examples must fail the overall check. Harmless prose must have a successful direct payload result and a separate change-of-reference diagnostic. The real approved wording must pass. Preserve the earlier controls on the seven recipe bindings, incoming panel example, wrong JSON fields, duplicates, explicit handling of CLI absence and compiled agent or charter mismatch. The ordinary delivery gates require the installed compiler evidence before closure.
