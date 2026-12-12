# Design record · Bind package channels to stable release checksums

## Observed decision

The update script consumes a stable version and release sums, resolves each target digest, stages the edited files and replaces the manifests with recovery on error. Tests parse active platform definitions independently for all three formats.

## Inferred rationale

Resolving checksums together helps keep three package definitions consistent through repeated updates.

## Alternative and tradeoff

Editing each digest manually would increase the risk of exchanging architectures or carrying forward an older version.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
