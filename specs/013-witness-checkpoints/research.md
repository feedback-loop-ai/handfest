# Design record · Checkpoint policies and verification of ledger history

## Observed decision

`AnchoredLedger` checks prior checkpoints inside the write transaction, then stages required proofs before commit. File verification reads the sidecar under a consistent ledger read snapshot and uses `WitnessRegistry` to verify each proof against its checkpoint.

## Inferred rationale

Staging the append under the ledger lock coordinates readers and writers. Witness latency therefore affects write throughput.

## Alternative and tradeoff

An asynchronous witness after commit could leave an accepted operation without its required proof.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
