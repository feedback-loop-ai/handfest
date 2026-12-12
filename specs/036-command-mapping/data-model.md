# Data model · Map command flags to actions and facts

## State and constraints

- A command policy binds an action and resource kind to `resource_id_flag` or `static_resource_id`.
- A `FlagSpec` declares a typed value or a bare boolean switch and an optional `fact_field`. The `required` flag defaults to false.
- `MappedCommand` holds an `ActionRequest`, `VerifiedFacts` and `validated_argv` as a vector of strings.

## Type definitions

[`MappedCommand`](../../crates/handfest-exec/src/argv.rs#L14) · [`FlagSpec`](../../crates/handfest-exec/src/policy.rs#L30) · [`CommandPolicy`](../../crates/handfest-exec/src/policy.rs#L41)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
