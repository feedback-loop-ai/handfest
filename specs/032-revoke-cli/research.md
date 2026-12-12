# Design record · Issue and record a signed withdrawal from the CLI

## Observed decision

The revoke command resolves the target and actor, signs the statement, checks and writes any requested output, then optionally records it through `record_revocation_with_witness`.

## Inferred rationale

Writing the optional file first avoids recording an event when the file destination cannot be used.

## Alternative and tradeoff

Committing before writing the file could leave the operator with a recorded event and no requested copy after a write failure.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
