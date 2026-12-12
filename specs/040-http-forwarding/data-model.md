# Data model · Authorize and forward an HTTP request

## State and constraints

- The denial request carries the mapped action and recoverable identifier. Rejected JSON metadata prevents using that body for a denial identifier.
- `UpstreamAuth` supplies an optional bearer or custom header. The forwarded method, target and body come from the inbound `HttpRequest`.

## Type definitions

[`HttpResponse`](../../crates/handfest-http/src/http1.rs#L75) · [`HttpProxyError`](../../crates/handfest-http/src/proxy.rs#L28)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
