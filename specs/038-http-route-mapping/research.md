# Design record · Resolve HTTP routes and extract policy facts

## Observed decision

`HttpPolicyMap::from_json_str` decodes an exact JSON tree. `compile` validates the origin and optional authentication, parses templates and compares route pairs. `match_route` selects by method and specificity, then `extract_request` checks the route body limit and converts configured values.

## Inferred rationale

Pairwise ambiguity checks add compilation work but make dispatch independent of configuration order.

## Alternative and tradeoff

First-match routing would let an earlier generic template shadow a specific operation.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
