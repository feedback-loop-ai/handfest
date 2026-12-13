# HF-906 data model

## State and constraints

The inputs are transient. The persisted sources are the charter's outgoing clean example, the recipe declarations and the agent definitions. HF-906 introduces no storage or migration. The tests read the actual charter and JSON declarations, and create mutated charter files within a disposable Python temporary directory. Compiled output is read from stdout for assertions. [Shared charter](../../.brokkr/agents/charters/review-chief.md) · [Delivery tests](../../scripts/test-spec-delivery.py)

| Element | Source and invariant |
| --- | --- |
| Joined panel context | `context.prior_results.positions` carries a result, typed inputs and `notes.members` and `notes.verdicts` for correctness and adversarial. The aggregate takes the worst verdict and severity and ORs the flags. Panel prose is evidence the chief checks against the diff. |
| Chief clean example | The outgoing `clean` bullet in the synthesis result list is one fixed line followed immediately by the `residual` bullet. The linked object in `## Clean result` is the sole value for `inputs`. The `max_residual_severity` value is the JSON string `"none"`. The other values are JSON booleans and both are `false`. Names are unique and object member order has no meaning. |
| Required review inputs | Each of the two source `seats.review.inputs` lists names the same three fields. Compare each set to the extracted example. The contract test separately checks values and their exact types. Detect duplicate object member names before ordinary JSON object construction can overwrite them. |
| Effective review binding | Each applicable recipe has a final `chief` gate in `review`. The expected source chief IDs are fixed per recipe as recorded in [the contract](contracts/README.md). The selected agent definition resolves `charter` relative to the agent file's directory. Where available, the compiler establishes the effective binding. |
| Mutation fixture | Derive each disposable file from the same real charter that passes the positive control. Change the scoped example or remove it for one independent case. An unrelated example can be inserted elsewhere in the fixture to prove isolation. For the competing-instruction fixtures, preserve the valid link and section and add the one-field instruction inline or on a continuation before `residual`. Duplicate-key cases modify raw JSON text to preserve both entries. |

An outgoing binding mismatch, extraction error, invalid JSON, duplicate key, wrong field set, wrong type or value, or a recipe or charter mismatch is a failed test. Python considers `False` equal to zero, so boolean identity and exact types are checked before relying on equality. A missing CLI skips the compiler-dependent assertions only. The source checks still run.


### Reference and observation

Read bytes to preserve line endings. A reviewed prefix includes the full charter up to and including the opening JSON fence line. A reviewed suffix starts with the line ending before the closing fence. The intervening payload contains one logical JSON object on one line. The contract stores a reference identity, independent of the source under test. Report differences as changes to the surrounding instructions. Extraction, outgoing binding, duplicate key, value, type and declaration failures remain distinct. The assertion must expose the actual failing input and condition on disposable cases even when a separate wording check also fails.
