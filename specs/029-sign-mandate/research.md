# Design record · Prepare and sign canonical terms from the CLI

## Observed decision

The command parser routes drafts through `cmd_fmt` or `cmd_sign`. Signer resolution returns a MandateSigner for the selected source. The signed envelope is serialized to standard output or the selected file.

## Inferred rationale

Formatting and signing share canonicalization so a reviewed draft has a reproducible identifier.

## Alternative and tradeoff

Signing arbitrary presentation bytes would make spacing or list order change the signed representation.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
