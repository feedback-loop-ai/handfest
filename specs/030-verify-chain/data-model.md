# Data model · Verify an ordered delegation from the CLI

## State and constraints

- The ordered inputs are signed grants starting at a parentless root. Each child links to its parent and stays within the parent’s bounds.
- The result carries `status`, `hops` and ordered `chain_ids`. Withdrawal evidence can include a read-only ledger snapshot.

## Type definitions

[`Commands`](../../crates/handfest-cli/src/main.rs#L53)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
