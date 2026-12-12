# Data model · Mapping tool calls to requests and typed facts

## State and constraints

- `ToolPolicyMap.tools` maps names to `ToolPolicy`. Exactly one of `resource_id_arg` and `static_resource_id` supplies the resource ID.
- `arg_facts` maps argument keys to `FactSpec` and `static_facts` maps target fields to `TypedScalar`. Both default to empty maps. The gate owns `context.time`.

## Type definitions

[`ToolPolicyMap`](../../crates/handfest-core/src/policy.rs#L322) · [`CompiledPolicyMap`](../../crates/handfest-core/src/policy.rs#L416) · [`FactSpec`](../../crates/handfest-core/src/policy.rs#L48)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
