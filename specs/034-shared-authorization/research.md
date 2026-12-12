# Design record · Shared authorization for a verified mandate chain

## Observed decision

`verify_mandate_chain_with` verifies signed hops and checks the verifier output. `GateEngine::new` checks the parentless root, digest links, delegation narrowing and actor. `authorize` samples the clock once, then `authorize_at` routes actor mismatches to denial recording and other actions to the ledger for atomic evaluation and recording.

## Inferred rationale

Keeping decision and accounting together in the ledger binds a permit to durable usage. Ledger failure therefore blocks progress.

## Alternative and tradeoff

Separate quota reads and writes would let concurrent requests observe the same available allowance.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
