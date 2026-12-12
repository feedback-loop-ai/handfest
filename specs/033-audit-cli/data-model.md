# Data model · Audit retained history from the CLI

## State and constraints

- The report describes verified history and an optional actor track record. A failed witnessed verification has a structured error result.
- The checkpoint sidecar appends `.checkpoints.jsonl` to the canonical ledger path. The pin can match the latest record hash or checkpoint digest.

## Type definitions

[`WitnessAuditError`](../../crates/handfest-cli/src/witness.rs#L40) · [`WitnessMode`](../../crates/handfest-cli/src/witness.rs#L28)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
