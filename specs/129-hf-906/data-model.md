# HF-906 data model

## State and constraints

The production state is the existing charter, recipe and agent sources, and the typed review response Brokkr already consumes. The reviewed reference and checked-in fixtures live in `scripts/test-spec-delivery.py`. A run reads raw charter bytes, parses declaration files and inspects compiler stdout when available. Disposable fixture bytes and replay outcomes are transient. There is no data or schema migration. [Shared charter](../../.brokkr/agents/charters/review-chief.md) · [Delivery tests](../../scripts/test-spec-delivery.py)

| Element | Source and invariant |
| --- | --- |
| Panel aggregate | `context.prior_results.positions` carries the joined verdict and inputs plus `notes.members` and `notes.verdicts` for both positions. `review-panel` takes the worse verdict, maximum severity and OR of the flags. Panel prose is untrusted evidence. |
| Outgoing clean example | One fenced JSON object supplies `inputs` under `## Clean result`. Read with `Path.read_bytes()`. The prefix includes the heading, empty line and opening fence through its LF. The suffix starts with the structural line ending before the closing fence. The bytes between them can vary with legal JSON formatting. |
| Reviewed text reference | Fixed SHA-256 of the UTF-8 prefix and literal suffix bytes from the independently reviewed candidate. Compare both, with no newline normalization. The reviewed fixture for a deliberate wording change has separate fixed expected bytes or a fixed digest derived during its review. |
| Clean values | Exactly three decoded names. `max_residual_severity` has the string value `"none"`. `has_security_residual` and `spec_defect` have the JSON boolean value `false`. Preserve duplicate detection before building the object, and require exact boolean types so Python's equality between `False` and `0` cannot admit zero. |
| Required review inputs | The base spec and Qwen override each supply an actual `seats.review.inputs` array of unique names. Compare each set independently with the decoded example keys. The brief supplies the clean types and values. |
| Effective binding | For each named consumer, a source path through `extends` identifies the owning `review` seat. The final sequence step is the `chief` gate. The selected agent declaration resolves `charter` relative to its directory. The compiled `manifest.agents` entry for `review:chief` supplies actual agent identity and charter evidence checked against the exact shared file. The same assertion accepts a minimal valid manifest fixture and checks disposable copies that change one field at a time. |
| Fixture and observation | Use disposable copies for byte edits and malformed objects. A replay observation records candidate SHA, case ID, reconstructed digest, historical expected and actual outcomes, a finding or regression family, and the fresh text and payload outcomes. Preserve the archived index as historical evidence. |

Outcomes and failure categories are defined in the contract. An overall pass requires a matched text reference and valid strict JSON. Source and compiler bindings have their own results. An unavailable CLI leaves real compilation evidence due. The source checks and disposable manifest assertions still run. [Interface](contracts/README.md#interface)
