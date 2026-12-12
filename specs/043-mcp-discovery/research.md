# Design record · Filter MCP tool discovery by the active chain

## Observed decision

`relay_filtered_tools_list` passes through valid upstream errors and validates successful results. It refreshes the chain and samples time at response handling before checking `is_chain_active`. `is_tool_permitted` evaluates each candidate against every mandate with `evaluate_predicate_if_known`.

## Inferred rationale

Deciding only predicates with known operands keeps argument-dependent tools discoverable. Callers must still handle a later refusal.

## Alternative and tradeoff

Hiding every tool that needs an argument fact would exclude usable tools before a caller could supply the argument.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
