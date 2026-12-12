# Design record · Install a verified release archive

## Observed decision

The Bash installer detects Linux or macOS and processor type, copies the archive and sums to private staging, verifies and inspects the archive, then replaces each target by rename. It applies private modes to the configuration and state directories before updating executables.

## Inferred rationale

Copying into private staging lets extraction use the same local input that passed validation. A rollback list limits damage from an ordinary mid-install failure.

## Alternative and tradeoff

Unpacking directly into the active directory would mix old and new binaries if validation or extraction failed.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
