# HF-906 data model

## State and constraints

The production state is the existing charter, recipe and agent sources, and the typed review response Brokkr already consumes. The reviewed reference and checked-in fixtures live in `scripts/test-spec-delivery.py`. A run reads raw charter bytes, parses declaration files and inspects compiler stdout when available. Disposable fixture bytes and replay outcomes are transient. There is no data or schema migration. [Shared charter](../../.brokkr/agents/charters/review-chief.md) · [Delivery tests](../../scripts/test-spec-delivery.py)

| Element | Source and invariant |
| --- | --- |
| Panel aggregate | `context.prior_results.positions` carries the joined verdict and inputs plus `notes.members` and `notes.verdicts` for both positions. `review-panel` takes the worse verdict, maximum severity and OR of the flags. Panel prose is untrusted evidence. |
| Outgoing clean example | One fenced JSON object supplies `inputs` under `## Clean result`. The prefix contains the heading and opening fence through its LF. The suffix starts with the line ending before the closing fence. The interior alone is variable and supports multiline JSON whitespace. Read raw bytes and locate the boundaries with literal LF. |
| Reviewed text reference | Fixed SHA-256 of the UTF-8 prefix and literal suffix bytes from the independently reviewed candidate. Compare both, with no newline normalization. The reviewed fixture for a deliberate wording change has separate fixed expected bytes or a fixed digest derived during its review. |
| Clean values | Exactly three decoded names. `max_residual_severity` has the string value `"none"`. `has_security_residual` and `spec_defect` have the JSON boolean value `false`. Preserve duplicate detection before building the object, and require exact boolean types so Python's equality between `False` and `0` cannot admit zero. |
| Required review inputs | Each actual `seats.review.inputs` list must agree with the decoded key set. The declaration supplies the names and the brief supplies the clean types and values. |
| Effective binding | For each named consumer, a source path through `extends` identifies the owning `review` seat. The final sequence step is the `chief` gate. The selected agent declaration resolves `charter` relative to its directory. The compiled manifest supplies separate evidence of the final seat and agent, with charter evidence checked against the exact shared file. |
| Fixture and observation | One disposable charter per change. Capture a text outcome and a framing or JSON outcome on that file. Preserve the original replay case ID, expected and actual historical results and digest as evidence. Record the new pair separately. |

Outcomes and failure categories are defined in the contract. An overall pass requires a matched text reference and valid strict JSON. Source and compiler bindings have their own results. An unavailable CLI affects the compiled result only. [Interface](contracts/README.md#interface)
