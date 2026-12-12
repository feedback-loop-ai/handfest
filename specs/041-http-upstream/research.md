# Design record · Send HTTP and HTTPS requests and validate responses

## Observed decision

`AutoUpstreamTransport` selects a transport by URL scheme and that transport validates the request. `Http1TcpTransport` uses the wire codec over TCP, while `CurlTlsTransport` separates dumped headers from the captured body. `validate_upstream_response` checks status, reason, headers and body framing even for custom transports.

## Inferred rationale

Delegating TLS to curl keeps the Rust TCP client small and adds an external executable and file lifecycle.

## Alternative and tradeoff

An in-process TLS client could stream and limit response bytes before buffering, with a different library dependency.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
