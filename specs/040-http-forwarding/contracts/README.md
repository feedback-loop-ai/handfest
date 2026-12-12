# Contract · Authorize and forward an HTTP request

## Inputs, outputs and failures

`handle_request` returns `HttpResponse` or `HttpProxyError`. Recorded refusals use `handfest_denied` JSON with `reason` and `receipt_hash`. `serve_connection` maps credential failures to 500 and transport failures to 502. Ledger failures terminate serving after a 500 attempt.

## Implementation entry points

[`handle_request`](../../../crates/handfest-http/src/proxy.rs#L197) · [`forward_permitted_request`](../../../crates/handfest-http/src/proxy.rs#L389)

## Compatibility

The HTTP adapter exposed shared gate decisions as REST responses. Preserve the refusal fields and the distinction between policy errors and service failures.

[State and constraints](../data-model.md) · [Verification](../quickstart.md)
