# Contract · Resolve HTTP routes and extract policy facts

## Inputs, outputs and failures

`CompiledHttpPolicyMap::extract_request` accepts an actor, matched route, path parameters, query map and body bytes. It returns an `ActionRequest` and `VerifiedFacts` or `HttpPolicyError`. `denial_resource_id` can return an empty string when extraction is unsafe.

## Implementation entry points

[`match_route`](../../../crates/handfest-http/src/policy.rs#L325) · [`extract_request`](../../../crates/handfest-http/src/policy.rs#L350)

## Compatibility

The HTTP adapter added path, query and body sources to the shared action model. Preserve exact field names and specificity when extending a route map.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
