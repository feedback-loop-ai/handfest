# Implementation plan · Authorize and forward an HTTP request

**Handfest** · Rust 2021 · `handfest-http` · [Repository pin](repos.yaml)

## Technical approach

`HttpProxy::handle_request` samples time, validates the target and headers, matches the route and checks JSON metadata before extraction. It records mapping failures or calls `authorize_at`. Only a permit reaches `forward_permitted_request`, which builds the origin URL, injects credentials and validates the response.

## Project structure

- [`crates/handfest-http/src/proxy.rs`](../../crates/handfest-http/src/proxy.rs)
- [`crates/handfest-http/src/http1.rs`](../../crates/handfest-http/src/http1.rs)
- [`crates/handfest-http/src/policy_upstream.rs`](../../crates/handfest-http/src/policy_upstream.rs)

[All scoped files and last changes](quickstart.md#file-history) · [Completed work](tasks/handfest.md)

## Related responsibilities

- [034 · Shared authorization for a verified mandate chain](../034-shared-authorization/spec.md)
- [035 · Load operator credentials after authorization](../035-credential-delivery/spec.md)
- [038 · Resolve HTTP routes and extract policy facts](../038-http-route-mapping/spec.md)
- [039 · Receive bounded HTTP requests on loopback](../039-http-loopback/spec.md)
- [041 · Send HTTP and HTTPS requests and validate responses](../041-http-upstream/spec.md)

## Constitution check

Apply the [shared review of all eleven house rules](../assurance.md#house-rules) with these local findings.

| Rule | Evidence and limits |
| --- | --- |
| 1 · Responsibility | PASS · Forward permitted requests under the configured upstream identity and return a traceable refusal for denied actions. |
| 6 · Size | PASS · Scoped Rust files meet the file length guidelines. |
| 10 · Coverage | OPEN · [Story evidence](checklists/requirements.md) covers the selected outcomes. Full branch and mutation coverage is unmeasured. |

## History

`4400ae3` · feat(pep,exec,http,mcp): extract shared handfest-pep and add zero-dep handfest-exec & handfest-http PEPs

The [snapshot](repos.yaml) includes later changes through `8c38fc6`. The history entry identifies an implementation change within this scope.
