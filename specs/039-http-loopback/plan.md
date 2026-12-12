# Implementation plan · Receive bounded HTTP requests on loopback

**Handfest** · Rust 2021 · `handfest-http` · [Repository pin](repos.yaml)

## Technical approach

`serve_listener` checks the bound address and passes accepted streams to `serve_connection`. `read_http_request` reads CRLF lines and resolves framing before body decoding. After framing, `parse_request_target` checks decoded segments and query keys during request handling.

## Project structure

- [`crates/handfest-http/src/http1_wire.rs`](../../crates/handfest-http/src/http1_wire.rs)
- [`crates/handfest-http/src/http1.rs`](../../crates/handfest-http/src/http1.rs)
- [`crates/handfest-http/src/http1_target.rs`](../../crates/handfest-http/src/http1_target.rs)
- [`crates/handfest-http/src/main.rs`](../../crates/handfest-http/src/main.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [038 · Resolve HTTP routes and extract policy facts](../038-http-route-mapping/spec.md)
- [040 · Authorize and forward an HTTP request](../040-http-forwarding/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Accept a single unambiguous HTTP/1.1 request per local connection for policy evaluation. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4400ae3` · feat(pep,exec,http,mcp): extract shared handfest-pep and add zero-dep handfest-exec & handfest-http PEPs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
