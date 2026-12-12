# Contract · Receive bounded HTTP requests on loopback

## Inputs, outputs and failures

`handfest-http` defaults to `127.0.0.1:8080`. Wire failures use `http_framing_error` JSON with statuses including 400 for malformed input, 413 for a large body and 431 for oversized headers. An empty stream closes silently.

## Implementation entry points

[`serve_listener`](../../../crates/handfest-http/src/proxy.rs#L287) · [`read_http_request`](../../../crates/handfest-http/src/http1_wire.rs#L63)

## Compatibility

This local endpoint introduced an HTTP/1.1 client boundary. Clients must open a new connection per exchange and use origin-form targets.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
