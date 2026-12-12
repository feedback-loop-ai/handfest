# Data model · Receive bounded HTTP requests on loopback

## State and constraints

- `HttpRequest` holds a supported method, origin-form target, ordered header pairs and body bytes. `ParsedTarget` separates the path, segments and query map.
- Header defaults are 64 KiB and 128 fields. The wire body limit uses the largest configured route limit and client I/O timeouts default to 30 seconds.

## Type definitions

[`HttpRequest`](../../crates/handfest-http/src/http1.rs#L66) · [`BodyFraming`](../../crates/handfest-http/src/http1_wire.rs#L410) · [`ParsedTarget`](../../crates/handfest-http/src/http1.rs#L97)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
