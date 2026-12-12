# Data model · Resolve HTTP routes and extract policy facts

## State and constraints

- `RoutePolicy` binds a method and path template to an action, resource kind, four fact maps and an optional `max_body_bytes` defaulting to 1 MiB.
- `ResourceIdSource` selects a path parameter, query parameter, JSON body field or static string. JSON decoding runs when the route depends on the body.

## Type definitions

[`ResourceIdSource`](../../crates/handfest-http/src/policy.rs#L24) · [`RoutePolicy`](../../crates/handfest-http/src/policy.rs#L34) · [`CompiledRoute`](../../crates/handfest-http/src/policy.rs#L85)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
