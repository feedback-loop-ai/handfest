# Design record · Initialize a Handfest profile and identify principals

## Observed decision

PrincipalKeyArgs selects one principal source. The initializer resolves directory precedence, checks Git ancestry, prepares directories, opens and verifies the ledger and creates or reuses the agent key. It publishes the public profile with a temporary file and returns InitSummary.

## Inferred rationale

A public profile lets drafting software use names and paths without opening key files. Deployment permissions still determine which processes can access the directory.

## Alternative and tradeoff

Generating a fresh agent key on every invocation would leave previous grants bound to obsolete identifiers.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
