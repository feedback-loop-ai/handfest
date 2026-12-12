# Design record · Authorization of a concrete action

## Observed decision

`authorize_with_revocations` derives the ordered mandate IDs and calls `evaluate_chain`. Runtime checks require a nonempty chain beginning at a root without a parent. Revocations precede request shape checks, then `evaluate_mandate` checks each hop including its quotas.

## Inferred rationale

Explicit inputs and a pure core support replay. The host bears responsibility for input freshness.

## Alternative and tradeoff

Reading the system clock inside the gate would allow a replay near expiry to produce a different result.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
