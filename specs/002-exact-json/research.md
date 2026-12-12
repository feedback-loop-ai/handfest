# Design record · Exact JSON values for policy facts

## Observed decision

`parse_exact_json_with_max_depth` decodes strings and numbers recursively, tracking nesting on container entry. `JsonNumber` retains validated text. The numeric helpers check integer syntax, decimal exponents and fit before constructing typed values.

## Inferred rationale

Keeping the token through parsing lets the field type decide which conversions are acceptable. The cost is storage for each numeric string.

## Alternative and tradeoff

Converting all values through a floating point representation could collapse adjacent large integers into one fact.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
