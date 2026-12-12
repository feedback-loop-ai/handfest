# Design record · Deliver a prepared story with independent reviews

## Observed decision

The Neon parent supplies the ordinary implement → verify → review → ship path. Hydrogen and Codex-heavy specialize implementation. The verifier checks locked tests, Clippy and formatting. Separate correctness and adversarial reviews feed the chief. Documentation-only fixes can go back to review directly.

## Inferred rationale

Sharing the parent keeps model selection independent of the verification commands and retry rules.

## Alternative and tradeoff

Copying the entire phase table for each implementer would create multiple places to revise the same review rules.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
