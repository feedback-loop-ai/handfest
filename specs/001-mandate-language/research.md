# Design record · Canonical mandate text and identifiers

## Observed decision

`parse_mandate` consumes the header, optional parent, parties, delegation limit, actions, resources and optional conditions and limits. It checks for trailing input and constructs `HandfestAst`. `try_mandate_id` hashes the validated canonical rendering with SHA-256.

## Inferred rationale

The same renderer feeds display and hashing. That makes review reproducible while requiring exact output stability across releases.

## Alternative and tradeoff

Hashing draft bytes directly would give distinct identities to reordered lists.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
