# Contract · Shared authorization for a verified mandate chain

## Inputs, outputs and failures

`GateEngine::authorize` accepts an `ActionRequest` and `VerifiedFacts` and returns `GateDecision::Permit` with a receipt or `Deny` with reason and receipt. Ledger integrity failures propagate as `PepError::Ledger`.

## Implementation entry points

[`verify_mandate_chain_with`](../../../crates/handfest-pep/src/chain.rs#L18) · [`authorize_at`](../../../crates/handfest-pep/src/engine.rs#L156)

## Compatibility

The extraction from the MCP proxy gave process and HTTP adapters the same gate. Preserve receipt ordering, reason precedence and the explicit time entry point.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
