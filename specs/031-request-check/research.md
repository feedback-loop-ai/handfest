# Design record · Evaluate a direct action or mapped tool call

## Observed decision

CheckSource chooses direct fact parsing or the shared ToolPolicyMap codec. Both produce ActionRequest and VerifiedFacts. The command verifies the chain and extra revocations, opens the selected ledger and calls `evaluate_with_witness`.

## Inferred rationale

Sharing the tool codec with MCP makes identical mapped inputs resolve consistently. Direct mode remains available for calls without a tool policy.

## Alternative and tradeoff

Parsing numeric input through binary floating point could change a decimal before its comparison with a mandate limit.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
