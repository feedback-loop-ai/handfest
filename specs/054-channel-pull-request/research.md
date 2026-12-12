# Design record · Prepare a reviewable downstream channel update

## Observed decision

The release workflow invokes the downstream helper after stable assets are available. The script validates the destination, works in a separate checkout and resolves existing proposals against repository, base and head before deciding whether another request is necessary.

## Inferred rationale

Scoping a proposal by both owning repository and branch makes retries reproducible across similarly named branches.

## Alternative and tradeoff

Creating a new request unconditionally would give reviewers duplicate work after an interrupted release.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
