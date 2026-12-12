# Design record · OpenTimestamps checkpoint adapter

## Observed decision

`OtsWitness::anchor` validates the checkpoint, writes `checkpoint.bin` in a private temporary directory and runs `ots stamp`. It reads a bounded regular `checkpoint.bin.ots` file. Verification reconstructs both files and invokes `ots verify -f` with the digest and proof paths.

## Inferred rationale

Delegating protocol verification to a command runner keeps the ledger independent of an embedded client while making the executable part of the trust boundary.

## Alternative and tradeoff

A native client would move proof interpretation and network participation into the ledger process.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
