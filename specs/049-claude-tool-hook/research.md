# Design record · Check non-MCP tool calls before execution

## Observed decision

The Bash wrapper starts isolated Python, decodes the event strictly and calls `handfest check --policy-map`. It validates the returned verdict and receipt before returning success. The sample matcher scopes the hook to Bash, Write and Edit.

## Inferred rationale

Reusing the CLI policy decoder keeps scalar parsing and quota accounting consistent across client integrations.

## Alternative and tradeoff

Duplicating the gate in a shell hook would give the hook a second interpretation of the signed rules.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
