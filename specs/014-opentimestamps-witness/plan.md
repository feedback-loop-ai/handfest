# Implementation plan · OpenTimestamps checkpoint adapter

**Handfest** · Rust 2021 · `handfest-ledger`, `handfest-core` · [Repository pin](repos.yaml)

## Technical approach

`OtsWitness::anchor` validates the checkpoint, writes `checkpoint.bin` in a private temporary directory and runs `ots stamp`. It reads a bounded regular `checkpoint.bin.ots` file. Verification reconstructs both files and invokes `ots verify -f` with the digest and proof paths.

## Project structure

- [`crates/handfest-ledger/src/ots.rs`](../../crates/handfest-ledger/src/ots.rs)
- [`crates/handfest-ledger/src/witness.rs`](../../crates/handfest-ledger/src/witness.rs)
- [`crates/handfest-ledger/src/preflight_open.rs`](../../crates/handfest-ledger/src/preflight_open.rs)
- [`crates/handfest-ledger/Cargo.toml`](../../crates/handfest-ledger/Cargo.toml)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [013 · Checkpoint policies and verification of ledger history](../013-witness-checkpoints/spec.md)
- [033 · Audit retained history from the CLI](../033-audit-cli/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Allow an operator to stamp and verify a ledger checkpoint with OpenTimestamps while keeping individual ledger records local. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`a34c665` · feat(ledger,cli): optional CheckpointWitness, AnchoredLedger, and witness-ots OpenTimestamps adapter

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
