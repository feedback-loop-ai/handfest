# Data model · Initialize a Handfest profile and identify principals

## State and constraints

- `handfest.profile/v1` stores participant names and identifiers, mandates directory, ledger path and policy map path. The parser rejects unknown fields.
- On Unix the configuration directory uses mode 0700, the generated agent key 0600 and the profile 0644. The ledger lives at `state/handfest-ledger.sqlite`.

## Type definitions

[`ConfigDirs`](../../crates/handfest-cli/src/init.rs#L93) · [`InitSummary`](../../crates/handfest-cli/src/init.rs#L72)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
