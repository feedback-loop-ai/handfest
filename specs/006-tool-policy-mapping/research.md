# Design record · Mapping tool calls to requests and typed facts

## Observed decision

`ToolPolicyMap::from_json_str` decodes the rules with `ExactJson` and rejects duplicate keys. `compile` validates and caches static facts. `map_policy_call` resolves the resource and derives argument facts before applying operator facts with precedence over collisions.

## Inferred rationale

Compiling static facts once saves repeated parsing while tying each compiled mapping to the policy used to create it.

## Alternative and tradeoff

Letting caller fields take precedence would allow an argument to replace a configured operator fact.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
