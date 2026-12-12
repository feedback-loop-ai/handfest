# Design record · Authorize MCP tool calls and record refusals

## Observed decision

`handle_tools_call` refreshes the chain, samples time and validates call parameters. `map_call_exact` produces the request and facts or a mapping error for `record_pre_gate_denial`. The proxy checks upstream liveness before `authorize_at` and dispatches only after a permit.

## Inferred rationale

Keeping the original frame avoids reformatting input after policy evaluation. The upstream and mapping policy must share argument semantics.

## Alternative and tradeoff

Rebuilding the payload from mapped facts would discard unrelated tool parameters.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
