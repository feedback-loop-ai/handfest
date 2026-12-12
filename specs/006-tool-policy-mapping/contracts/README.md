# Contract · Mapping tool calls to requests and typed facts

## Inputs, outputs and failures

`CompiledPolicyMap::map_call_exact` accepts a key, tool name and optional `ExactJson` object. It returns `(ActionRequest, VerifiedFacts)` or `MappingError`, including `UnmappedTool` and `MissingArgumentFact`. Absent arguments act as an empty object.

## Implementation entry points

[`map_call_exact`](../../../crates/handfest-core/src/policy.rs#L436) · [`from_json_str`](../../../crates/handfest-core/src/policy.rs#L455)

## Compatibility

The shared core supports both a direct JSON call path and precompiled mappings. An already decoded policy still passes through validation when compiled.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
