# Design record · Prepare signed Linux package indexes

## Observed decision

The Debian builder creates package lists and signed Release metadata. The RPM builder prepares repository metadata and a detached signature. Both source shared path checks and can export an ASCII-armored public key for distribution.

## Inferred rationale

Signing indexes permits native package managers to validate repository state. Shared path validation keeps both builders consistent.

## Alternative and tradeoff

Publishing only a directory of packages would leave index creation and verification to each consumer.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
