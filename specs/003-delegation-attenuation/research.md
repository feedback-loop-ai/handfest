# Design record · Limits on delegated authority

## Observed decision

`subsumes` checks two adjacent mandates, then compares their actions, resources, predicate domains and limits. `FieldDomain` accumulates constraints per field and handles discrete bounds when proving inclusion in a finite set.

## Inferred rationale

Per-field domains make conjunctions provable without executing a request. Cross-field relations lie outside this representation.

## Alternative and tradeoff

Literal comparison of predicate strings would reject a strictly tighter numeric bound expressed with a different operator.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
