# Implementation plan · Audit retained history from the CLI

**Handfest** · Rust 2021 · `handfest-cli` · [Repository pin](repos.yaml)

## Technical approach

`cmd_audit` opens the database read-only. Witness mode uses a consistent snapshot, checks stored revocation signatures and validates the sidecar against the snapshot and any expected checkpoint.

## Project structure

- [`crates/handfest-cli/src/witness.rs`](../../crates/handfest-cli/src/witness.rs)
- [`crates/handfest-cli/src/revoke.rs`](../../crates/handfest-cli/src/revoke.rs)
- [`crates/handfest-cli/src/main.rs`](../../crates/handfest-cli/src/main.rs)
- [`crates/handfest-cli/Cargo.toml`](../../crates/handfest-cli/Cargo.toml)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [012 · Verified ledger replay and actor track records](../012-ledger-audit/spec.md)
- [013 · Checkpoint policies and verification of ledger history](../013-witness-checkpoints/spec.md)
- [014 · OpenTimestamps checkpoint adapter](../014-opentimestamps-witness/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Operators can verify the ledger and actor history against local records and optionally an independently retained checkpoint. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`a34c665` · feat(ledger,cli): optional CheckpointWitness, AnchoredLedger, and witness-ots OpenTimestamps adapter

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
