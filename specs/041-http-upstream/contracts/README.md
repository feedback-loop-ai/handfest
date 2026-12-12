# Contract · Send HTTP and HTTPS requests and validate responses

## Inputs, outputs and failures

`UpstreamTransport::send` returns `UpstreamResponse` or `TransportError`. The curl parser accepts HTTP/2 status lines and rejects trailing header bytes. The proxy accepts final statuses from 200 through 599.

## Implementation entry points

[`AutoUpstreamTransport`](../../../crates/handfest-http/src/transport.rs#L381) · [`validate_upstream_response`](../../../crates/handfest-http/src/proxy.rs#L426)

## Compatibility

HTTP and HTTPS gained one transport interface. Replacement transports must satisfy the same final response conditions as the built-in clients.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
