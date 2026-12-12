# Design record · Verified ledger replay and actor track records

## Observed decision

`verify_and_project_in_conn` reconstructs receipts in sequence, validates hashes and collects expected usage while building a requested actor projection. Audit checks the schema, revocations and accounting rows before releasing results.

## Inferred rationale

Computing the projection during verification avoids separate reads drifting apart. It requires a full history scan even for a single actor.

## Alternative and tradeoff

A direct actor-filtered SQL aggregate could omit corruption in other rows of the shared chain.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
