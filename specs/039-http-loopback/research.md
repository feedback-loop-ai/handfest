# Design record · Receive bounded HTTP requests on loopback

## Observed decision

`serve_listener` checks the bound address and passes accepted streams to `serve_connection`. `read_http_request` reads CRLF lines and resolves framing before body decoding. After framing, `parse_request_target` checks decoded segments and query keys during request handling.

## Inferred rationale

Single-request connections keep each policy decision tied to one framed message. Sequential serving makes slow clients visible to other callers.

## Alternative and tradeoff

Persistent connections would need to retain unread bytes and associate multiple requests with one stream.

This comparison is retrospective. [History and affected code](plan.md#history) · [Interface](contracts/README.md)
