# Design record · Verify an ordered delegation from the CLI

## Observed decision

`cmd_verify` verifies the signed envelopes, checks for a parentless root and applies `subsumes` to adjacent hops. It verifies supplied and stored withdrawals before checking them at the requested time or current UTC time.

## Inferred rationale

A separate structural check lets a recipient examine a delivery without recording a charge or spending quota.

## Alternative and tradeoff

Treating a verified signature as permission would omit request facts, current time and usage accounting.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
