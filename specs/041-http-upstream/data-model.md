# Data model · Send HTTP and HTTPS requests and validate responses

## State and constraints

- `UpstreamRequest` groups method, URL, target, Host, headers and body. Its debug format hides header values and body bytes.
- `UpstreamResponse` contains a final status, reason, headers and decoded bytes. Defaults allow 64 KiB of headers and 16 MiB of response body.

## Type definitions

[`UpstreamRequest`](../../crates/handfest-http/src/transport.rs#L36) · [`UpstreamResponse`](../../crates/handfest-http/src/transport.rs#L61) · [`TransportError`](../../crates/handfest-http/src/transport.rs#L70)

[Caller contract](contracts/README.md) · [Acceptance criteria](spec.md#success-criteria)
