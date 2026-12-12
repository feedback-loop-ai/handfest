# Design record · Audit retained history from the CLI

## Observed decision

`cmd_audit` opens the database read-only. Witness mode uses a consistent snapshot, checks stored revocation signatures and validates the sidecar against the snapshot and any expected checkpoint.

## Inferred rationale

An independently stored pin gives the auditor a reference outside the two local files. Operators must retain and update it as checkpoints advance.

## Alternative and tradeoff

Comparing only the database and sidecar can detect disagreement between them while accepting an equally old pair.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
