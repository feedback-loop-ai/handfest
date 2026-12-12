# Implementation plan · Send HTTP and HTTPS requests and validate responses

**Handfest** · Rust 2021 · `handfest-http` · [Repository pin](repos.yaml)

## Technical approach

`AutoUpstreamTransport` selects a transport by URL scheme and that transport validates the request. `Http1TcpTransport` uses the wire codec over TCP, while `CurlTlsTransport` separates dumped headers from the captured body. `validate_upstream_response` checks status, reason, headers and body framing even for custom transports.

## Project structure

- [`crates/handfest-http/src/transport.rs`](../../crates/handfest-http/src/transport.rs)
- [`crates/handfest-http/src/http1_wire.rs`](../../crates/handfest-http/src/http1_wire.rs)
- [`crates/handfest-http/src/proxy.rs`](../../crates/handfest-http/src/proxy.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [039 · Receive bounded HTTP requests on loopback](../039-http-loopback/spec.md)
- [040 · Authorize and forward an HTTP request](../040-http-forwarding/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Send a validated request to its configured origin and return one complete, bounded upstream response. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4400ae3` · feat(pep,exec,http,mcp): extract shared handfest-pep and add zero-dep handfest-exec & handfest-http PEPs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
